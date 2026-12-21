# PlugInspect

Static security check for Claude plugin marketplaces, in the spirit of
[zizmor](https://github.com/zizmorcore/zizmor) for GitHub Actions.

A plugin marketplace distributes skills, agents, commands, hooks, MCP and LSP servers and
scripts. Hooks and servers run code on every machine that installs the plugin, and scripts in
such marketplaces often run against Microsoft 365 or Azure tenants. PlugInspect reads a marketplace
repository, never runs anything in it, and reports dangerous behaviour with a rule id, a
severity, the file and line, the matched construct, why it matters and how to fix or justify
it. It tells a maintainer where to look.

## What it is, and what it is not

PlugInspect helps the people who review plugins. It finds what should not pass unread: a hook
that downloads and runs a script, an MCP server launched from an unpinned package, a tenant
script that deletes without `-WhatIf` support, a skill that tells the model to hide what it
does.

It does **not** decide whether a plugin is safe, and it is not a defence against an author
who sets out to get past it. Static analysis relies on heuristics: code can be shaped to slip
past a rule, and instructions can be worded so that no phrase rule matches. A clean report
says nothing about intent. Every change still needs a human review.

For the same reason only a short list of unambiguous rules blocks a merge. Everything else
informs the review.

To report a vulnerability in PlugInspect itself, see [SECURITY.md](SECURITY.md).

## What it looks at

| Area | Examples of what is reported |
| --- | --- |
| Hooks, monitors, status line, `!` commands | every command and when it runs; download-and-execute; a hook on every tool call; a hook that answers permission prompts itself |
| MCP and LSP servers | `npx`, `uvx`, `docker run` without a pinned version or digest; plain HTTP; unexpected hosts; tokens passed through; whole-disk access |
| Scripts (PowerShell, shell, Python, JavaScript) | dynamic and encoded execution; credential and token access; writes to profiles, start-up and scheduled tasks; changes to Claude Code's own settings; protections switched off; data sent to hosts outside an allowlist |
| Microsoft 365 and Azure | destructive calls without `ShouldProcess` or confirmation; role assignments, app secrets, consent grants, mail forwarding, audit log off |
| Prompt content | hidden text and look-alike letters; instructions to ignore earlier instructions, hide actions, skip permission prompts, fetch and follow remote text, send secrets out |
| Headers, manifest, settings | `allowed-tools` that pre-approve the shell; hooks in a header; remote plugin sources without a commit; settings that weaken permissions |
| Dependencies | npm install scripts; dependencies from outside the registry; unpinned requirements |

Scripts and prompt files are analysed when they belong to a plugin (`plugins/<name>/`, or any
folder with `.claude-plugin/plugin.json`), a library item (`library/<type>/<name>/`) or a
standalone item. A standalone item is a folder outside those two that holds a `SKILL.md`,
`hooks.json`, `.mcp.json`, `.lsp.json` or `monitors.json`, or a folder named in `itemRoots`
(see [Configuration](#configuration)). The repository's own tooling (files at the root,
folders whose names start with a dot, and the top-level `scripts/`, `tools/`, `test/`, `tests/`
and `docs/` folders) is not marketplace content and is skipped.

Scripts and prompt files that fall outside all of these are not checked, and the report says
so: PI006 lists them, at critical when nothing at all was recognised, so a gate never passes
on a repository it could not read. Files in other languages (TypeScript, batch files, Ruby ...)
are reported as "not analysed".

The rules are listed in [docs/rules.md](docs/rules.md); what each matches, with examples, is
in [docs/design.md](docs/design.md#6-rule-catalogue).

## Usage

The simplest set-up, one job:

```yaml
permissions:
  contents: read

jobs:
  pluginspect:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0 # the base commit tells which findings are new
          persist-credentials: false
      - uses: dudhasch/PlugInspect@<commit sha> # vX.Y.Z
```

The report goes to the job summary and to annotations on the changed lines. The step fails
when a finding blocks.

### With a pull request comment

A comment needs `pull-requests: write`. If the job also runs anything from the pull request
(a validator, tests, scripts from the checkout), keep the scan there read-only and post the
comment from a second job:

```yaml
jobs:
  validate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with: { fetch-depth: 0, persist-credentials: false }
      # ... the repository's other checks ...
      - uses: dudhasch/PlugInspect@<commit sha> # vX.Y.Z
        id: pluginspect
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always() && steps.pluginspect.outputs.report-path
        with:
          name: pluginspect
          path: |
            ${{ steps.pluginspect.outputs.report-path }}
            ${{ steps.pluginspect.outputs.sarif-path }}

  pluginspect-report:
    needs: validate
    if: always() && github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    permissions:
      pull-requests: write
    steps:
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with: { name: pluginspect, path: pluginspect }
      - uses: dudhasch/PlugInspect/comment@<commit sha> # vX.Y.Z
        with:
          report-path: pluginspect/report.md
```

To send the findings to GitHub code scanning as well, add `security-events: write` to the
second job and upload `pluginspect/pluginspect.sarif` with `github/codeql-action/upload-sarif`.
That needs GitHub Code Security on a private or internal repository.

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Root of the repository to scan |
| `config` | `.github/pluginspect.json` | Configuration, in the scanned repository |
| `suppressions` | `.github/pluginspect-suppressions.json` | Suppression file, in the scanned repository |
| `fail-on` | from the configuration | Lowest severity that fails the step: `none`, `low`, `medium`, `high`, `critical` |
| `comment` | `false` | Post the report as a pull request comment from this job |
| `github-token` | `github.token` | Token for listing the pull request's files and posting the comment |

Outputs: `findings`, `blocking`, `report-path`, `sarif-path`, `json-path`.

### Limitations

- **PowerShell 7.4 or later** is required wherever PlugInspect runs. GitHub's runners have it.
- **Python 3** is needed to analyse `.py` files. In the action a missing Python is an error;
  in a local run each `.py` file is reported as "not analysed".
- **Set-up needs nuget.org once.** Two pinned parser assemblies (Acornima for JavaScript,
  YamlDotNet for YAML headers) are downloaded on first use, checked against a pinned SHA-512
  and cached. The analysis itself opens no connection; `-Offline` forbids the download.
- **No `pull_request_target`.** Run the action under `pull_request`.
- **What it does not see:** data that flows across files or functions, TypeScript and other
  languages without an analyser, the content of binary files, and prompt text that hides its
  intent without any of the trigger phrases.

## Configuration

`.github/pluginspect.json` in the scanned repository. Every key is optional; an unknown key is
an error.

```json
{
  "failOn": "critical",
  "blockScope": "touched",
  "allowedHosts": ["graph.microsoft.com", "login.microsoftonline.com", "management.azure.com"],
  "downloadHosts": ["github.com", "objects.githubusercontent.com", "registry.npmjs.org"],
  "disabledRules": ["PI610"],
  "severity": { "PI321": "low" },
  "docPaths": ["**/README.md", "**/CHANGELOG.md", "docs/**", "**/evals/**"],
  "itemRoots": ["assets/agents/*", "assets/commands/*"],
  "detectItems": true
}
```

- `failOn`: lowest severity that blocks. `blockScope`: `touched` blocks only on findings in
  plugins and library items the pull request touches; `all` blocks anywhere.
- `allowedHosts`: hosts code may talk to. `downloadHosts`: hosts that may be fetched from;
  the pinning and hash rules still apply to them. Exact host names only: a wildcard such as
  `*.blob.core.windows.net` would let anyone register a matching host.
- `docPaths`: documentation. It is not checked unless a prompt file of the same plugin links
  to it, so dangerous commands quoted as examples in a README do not produce findings.
- `itemRoots`: folder globs for standalone items in a layout of your own, such as
  `assets/<type>/<name>/`. Each folder a glob names is one item: its scripts and prompt files
  are analysed, its hook and server configuration read, and `blockScope: touched` applies to it
  as a unit. Markdown files under a folder named `agents/` or `commands/` are read as agents or
  commands. Needed for agents and commands, which have no file that marks them.
- `detectItems`: recognise standalone items by their content (default `true`). Switch it off to
  use `itemRoots` alone.

## Accepting a finding

A maintainer records an accepted exception in `.github/pluginspect-suppressions.json`:

```json
{
  "suppressions": [
    {
      "rule": "PI321",
      "path": "plugins/example-lsp/install.ps1",
      "fingerprint": "sha256:9a40c1d2e3f4a5b6",
      "reason": "Adds the managed LSP folder to the user PATH, as the README says",
      "approvedBy": "@maintainer",
      "expires": "2027-06-30"
    }
  ]
}
```

`rule`, `path` and `reason` are required. Copy `fingerprint` from the report (each blocking
finding comes with a ready-made entry); without it the entry covers every finding of that
rule in the file and is itself reported as broad. The fingerprint is a hash of the rule and
the matched construct, not of the line number: moving code keeps it, changing the construct
reopens the finding. After `expires` the finding counts again.

A suppressed finding stays in the report, collapsed, with its reason. Entries a pull request
adds or changes are listed at the top of its report. Protect the file, and the configuration,
with CODEOWNERS so that only maintainers approve changes to them.

## Local use

```powershell
# from the root of the repository to scan:
/path/to/pluginspect/src/Invoke-PlugInspect.ps1

# as a pull request would see it, with files for the report and SARIF:
/path/to/pluginspect/src/Invoke-PlugInspect.ps1 -BaseRef origin/main -ReportPath out/report.md -SarifPath out/pluginspect.sarif
```

Exit code 0: nothing blocks. 1: at least one finding blocks. 2: PlugInspect could not run.
`Get-Help ./src/Invoke-PlugInspect.ps1 -Full` lists the parameters.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/internals.md](docs/internals.md).

## License

[MIT](LICENSE)
