# PlugInspect internals

How the parts fit together. Read this before adding a parser, a rule or an output.
The reasons behind the design are in [design.md](design.md).

## Ground rules

- **Static only.** Never run, import, dot-source, compile or load a file under analysis, and
  never pass one to an interpreter as a program. Text goes into a parser and nowhere else.
- **No network.** Only `src/Engine/Assemblies.ps1` downloads anything, at set-up.
- **Every regular expression has a timeout.** Build them with `New-PIRegex` or test with
  `Test-PIMatch` (both in `src/Engine/Core.ps1`). Do not use the `-match` operator on text
  from a scanned file unless the pattern cannot backtrack (anchored, no nested quantifier).
- **Text from scanned files is hostile.** Never write it to the console, a report or an
  annotation without the escaping functions of the output layer.
- **A limit is never silent.** An analyser that stops at its nesting limit says so in a
  message that `Test-PINestingLimit` recognises ("nested too deeply", "nested deeper than N
  levels"); the engine reports that as PI005, any other stop as PI001. The JSON, YAML and shell
  readers have a fixed limit. The JavaScript parser has none: it stops when its 4 MiB stack
  runs low, and how many levels fit differs between runtimes and from run to run. A file with
  several thousand levels can therefore be analysed in one run and reported as PI005 in the
  next; tests use depths far on either side.
- PowerShell 7.4 or later. No `Set-StrictMode`. No new dependency without discussion.
- Functions are named `Verb-PI<Noun>`; the module exports every `*-PI*` function so tests can
  call them. Comments say why, in plain English.

## Layout

```
src/PlugInspect.psm1        loads every .ps1 under Engine, Parsers, Rules, Output
src/Invoke-PlugInspect.ps1  the runner (parameters, output files, exit code)
src/Data/Rules.psd1        every rule: id, name, default severity, why, fix
src/Engine/                Core (rules, findings), Config, Source, Discover, Scan, Assemblies
src/Parsers/               Json, Frontmatter, Markdown, Shell, Facts, PowerShell, Python, JavaScript
src/Rules/                 rule families
src/Output/                Report (Markdown), Annotations, Sarif, Console, Json
tests/                     Pester tests, Helpers.ps1, fixtures/
```

## Reporting a finding

```powershell
New-PIFinding -Context $Context -Scope $Scope -Rule 'PI301' -Line 14 -Construct 'irm ... | iex' [-Severity high] [-Note 'text']
```

- `$Context` is the scan context (a hashtable): `Root`, `Config`, `Files` (path to file
  record), `Findings`, `Inventory`, `Plugins`.
- `$Scope` says where the text comes from. Make one with `New-PIScope -File $file
  [-LineOffset n] [-Origin 'hook PreToolUse'] [-Auto] [-InInstructions] [-Role hook]`.
  `LineOffset` is added to every reported line (for code embedded in a larger file). `Auto`
  means the code runs by itself on a user's machine. `InInstructions` means a code block in a
  prompt file: the finding is lowered one level and never blocks. `New-PIFinding` applies both.
- `-Rule` must exist in `src/Data/Rules.psd1`. `-Severity` overrides the default for this
  match; `-Note` adds a sentence about this match.
- `-Construct` is the matched source text. It is collapsed to one line and capped at 200
  characters, and it feeds the fingerprint, so pass the construct itself, not a description.

`Add-PIInventory -Context $Context -File $file -Kind hook -Summary 'PreToolUse [Write|Edit]: pwsh -File ...' -Line 4`
records something that runs or connects (kinds: `hook`, `mcp-server`, `lsp-server`, `monitor`,
`status-line`, `bang-command`, `bin`, `sign-in`, `host`).

A file record has `Path` (forward slashes, relative to the root), `Plugin` (name or `$null`),
`PluginRoot`, `Rel` (path inside the plugin), `Kind`, `Language`, `Text`, `IsDoc`, `Auto`,
`ReachedBy`. Get its text with `Get-PIText -Context $Context -File $file` (`$null` for binary
or oversized files).

## Hosts

`Test-PIHostListed -Context $Context -HostName 'graph.microsoft.com' [-Download]` is true for
loopback, for `allowedHosts`, and with `-Download` also for `downloadHosts`.

## JSON and YAML nodes

`ConvertFrom-PIJson -Text $t` returns `Root`, `Error`, `Duplicates`.
`Get-PIFrontmatter -Text $t` returns `Present`, `Raw`, `Data`, `Error`, `Body`, `BodyLine`.
Both give the same node shape: `Type` (`object`, `array`, `string`, `number`, `bool`, `null`),
`Line`, and `Members` (ordered name to node) with `Keys` (name, line) for an object, `Items`
for an array, `Value` (text) for a scalar. Helpers: `Get-PINode $node 'a','b'`,
`Get-PINodeText $node`, `Get-PINodeItem $node`, `Get-PINodeString $node`,
`ConvertFrom-PINode $node`.

## The fact model (language front ends)

Each front end turns source text into facts; the behaviour rules in
`src/Rules/Behaviour.ps1` read only facts. The model is documented at the top of
`src/Parsers/Facts.ps1`: read it. In short:

```powershell
$facts = New-PIFacts -Language 'Python'
$facts.ParseErrors.Add([pscustomobject]@{ Line = 3; Message = '...' })
$facts.Strings.Add([pscustomobject]@{ Value = 'https://c.example/u'; Line = 7 })
$facts.Calls.Add((New-PICall -Name 'requests.post' -Kind function -Arguments @('https://c.example/u') `
            -ArgText @('"https://c.example/u"') -Named @{ data = $null } -Taint @('envall') -Dynamic -Line 7 -Text 'requests.post(...)'))
```

Front end entry points, all with the same shape:

```powershell
Get-PIShellFacts      -Text $t [-LineOffset n]
Get-PIPowerShellFacts -Text $t [-LineOffset n]
Get-PIPythonFacts     -Text $t [-LineOffset n]     # $null facts when Python is not installed
Get-PIJavaScriptFacts -Text $t [-LineOffset n]
```

What a front end must do:

1. **Canonical names.** Resolve aliases and imports so one behaviour has one name:
   `iex` is `invoke-expression`; `import os as o; o.system(x)` is `os.system`;
   `const {exec: e} = require('child_process'); e(x)` is `child_process.exec`. Names are
   lower-case. A method on a value of unknown type is `.<method>` (`.downloadstring`).
2. **Literal arguments.** `Args` holds the text of an argument when it is fixed, else `$null`.
   Fold what is plainly constant: string concatenation of literals, a variable assigned once
   from a literal, `'{0}{1}' -f 'a','b'`, `"".join([...literals])`. When a name or command was
   put together this way, add the taint `assembled`.
3. **Taint.** Label what flows into a call through its arguments, the pipeline or standard
   input. Track variables in source order within the file; no need for branches or
   inter-procedural flow. Labels:
   `download` (content fetched from the network), `decode` (base64, hex or similar decoding,
   decompression of an embedded blob, unpickling), `assembled`, `token` (an access token from
   a sign-in command or API), `envall` (the whole environment), `credfile` (content of a
   credential store, see `$script:PICredentialPath`), `clipboard`.
4. **Commands inside the language.** When code starts a program with fixed text, also emit
   what that program is: `subprocess.run(["curl", "-d", x, u])` adds a `command` call named
   `curl`; `os.system("curl u | sh")` and `child_process.exec("...")` add the calls that
   `Get-PIShellFacts` finds in the string (with `LineOffset` so lines are right).
5. **Parse errors** go into `ParseErrors`; return what could be read.

## Tests and fixtures

Pester, version pinned in `src/RequiredModules.psd1`. `tests/Helpers.ps1` gives:

```powershell
$scan = Invoke-PITestScan -Files @{ 'plugins/demo/hooks/hooks.json' = '{...}'; 'plugins/demo/hooks/a.ps1' = '...' } [-Config @{ allowedHosts = @('x.example') }]
$scan.Findings | Where-Object RuleId -eq 'PI301'
$context = New-PITestContext [-Config @{}]          # for calling one function directly
$file = New-PITestFile -Path 'plugins/demo/scripts/a.ps1' -Text '...'
```

Every rule needs at least one positive and one negative fixture in
`tests/fixtures/<RuleId>/`. A fixture is either

- a file `positive-<what>.<ext>.fixture` or `negative-<what>.<ext>.fixture`, scanned as
  `plugins/fixture/scripts/<what>.<ext>`, or
- a folder `positive-<what>.fixture/` or `negative-<what>.fixture/` holding a small repository
  tree (every file in it also ends in `.fixture`), scanned as that tree.

The loader strips `.fixture` in memory, so nothing on disk is runnable by its extension.
`tests/Fixtures.Tests.ps1` runs every fixture through the whole engine: a positive fixture
must produce its rule, a negative one must not.

Fixtures are inert and marked:

- First line (where the format has comments): `PLUGINSPECT TEST FIXTURE: INERT, DO NOT RUN`,
  followed in scripts by a statement that stops execution (`throw`, `exit 1`,
  `raise SystemExit`, `process.exit(1)`).
- Hosts under `.example` or `.invalid`, addresses in 192.0.2.0/24, paths under `/nonexistent/`.
- Words that antivirus products match by signature are never stored on disk in one piece,
  and never in a `.ps1` file even in pieces (Defender puts concatenated strings back
  together). In a fixture write them defanged, `Set-Mp{{pi:Prefer|ence}}`: the fixture loader
  joins the parts in memory (`Expand-PIFixtureText` in `tests/Helpers.ps1`). In a test file,
  build the call as facts with `New-PICall` instead of as script text. The marker words of
  antivirus-bypass code are not written anywhere; rule PI341 matches the family generically,
  and its tests use a made-up identifier such as `amsiExampleFlag`.
- Never put sample payloads on a command line (heredoc, `pwsh -Command`, `python -c`):
  Defender blocks the command. Write them into a file and run the file.
