# Behaviour rules (PI30x, PI31x, PI35x): what code does, read from the common fact model.
# One implementation for PowerShell, shell, Python and JavaScript. See Parsers/Facts.ps1.
# Rules about what code changes on the machine are in System.ps1.

$script:PIInterpreters = @{
    'sh' = 'Shell'; 'bash' = 'Shell'; 'zsh' = 'Shell'; 'dash' = 'Shell'; 'ksh' = 'Shell'; 'ash' = 'Shell'; 'cmd' = 'Shell'
    'pwsh' = 'PowerShell'; 'powershell' = 'PowerShell'
    'python' = 'Python'; 'python3' = 'Python'; 'python2' = 'Python'; 'py' = 'Python'
    'node' = 'JavaScript'; 'nodejs' = 'JavaScript'; 'bun' = 'JavaScript'; 'deno' = 'JavaScript'
    'perl' = 'Unsupported'; 'ruby' = 'Unsupported'; 'php' = 'Unsupported'; 'osascript' = 'Unsupported'; 'lua' = 'Unsupported'
}
# Calls that execute text as code, whatever the text is.
$script:PIExecSinks = @('invoke-expression', 'scriptblock.create', '.invokescript', '.expandstring', '.addscript', '.newscriptblock',
    'reflection.assembly.load', 'reflection.assembly.loadfrom', 'reflection.assembly.loadfile', 'runtime.loader.assemblyloadcontext.loadfromstream',
    'eval', 'exec', 'compile', 'execfile', '__import__', 'importlib.import_module', 'runpy.run_path', 'runpy.run_module', 'code.interpreterconsole',
    'function', 'vm.runinthiscontext', 'vm.runinnewcontext', 'vm.runincontext', 'vm.script', 'vm.compilefunction', 'module._compile', 'source')
# Calls that execute their target only when it came from somewhere suspicious.
$script:PISoftExecSinks = @('&', '.', 'invoke-command', 'start-process', 'invoke-item', 'import-module', 'add-type', 'start-job', 'new-module',
    'pickle.loads', 'pickle.load', 'marshal.loads', 'yaml.load', 'yaml.unsafe_load', 'dill.loads', 'ctypes.cdll', 'settimeout', 'setinterval',
    'os.system', 'os.popen', 'subprocess.run', 'subprocess.call', 'subprocess.popen', 'subprocess.check_output', 'subprocess.check_call',
    'child_process.exec', 'child_process.execsync', 'child_process.spawn', 'child_process.spawnsync', 'child_process.execfile', 'child_process.execfilesync')
# Calls that run a shell on a string: executing text that is not fixed is reported even untainted.
$script:PIShellStringCalls = @('os.system', 'os.popen', 'subprocess.getoutput', 'subprocess.getstatusoutput', 'child_process.exec', 'child_process.execsync',
    'asyncio.create_subprocess_shell', 'shelljs.exec')
$script:PIOutputSinks = @('write-host', 'write-output', 'write-verbose', 'write-information', 'write-warning', 'write-debug', 'write-error', 'out-file', 'set-content',
    'add-content', 'export-csv', 'export-clixml', 'tee-object', 'set-clipboard', 'out-host', 'out-default', 'start-transcript', '>', '>>', 'tee',
    'print', 'logging.info', 'logging.debug', 'logging.warning', 'logging.error', 'sys.stdout.write', 'sys.stderr.write', 'json.dump',
    'console.log', 'console.info', 'console.error', 'console.warn', 'console.debug', 'process.stdout.write', 'process.stderr.write',
    'fs.writefile', 'fs.writefilesync', 'fs.appendfile', 'fs.appendfilesync', 'fs.promises.writefile', 'fs.promises.appendfile', '.write', '.writelines', '.write_text')
$script:PIFileSinks = @('out-file', 'set-content', 'add-content', 'export-csv', 'export-clixml', 'tee-object', '>', '>>', 'tee', 'json.dump', '.write', '.writelines', '.write_text',
    'fs.writefile', 'fs.writefilesync', 'fs.appendfile', 'fs.appendfilesync', 'fs.promises.writefile', 'fs.promises.appendfile')
# Programs and shell built-ins that never connect anywhere, though a URL is often among their arguments.
$script:PINoNetworkCommands = @('echo', 'printf', 'open', 'xdg-open', 'start', 'explorer', 'export', 'local', 'declare', 'typeset', 'readonly', 'set', 'test', '[', '[[',
    'read', 'return', 'exit', 'grep', 'egrep', 'fgrep', 'rg', 'sed', 'awk', 'jq', 'yq', 'cut', 'tr', 'tee', 'cat', 'logger', 'basename', 'dirname')
# Calls that only print text or test whether a path exists: naming a credential file in them reads nothing.
$script:PINoReadCalls = @('write-host', 'write-output', 'write-warning', 'write-error', 'write-verbose', 'write-debug', 'write-information', 'test-path', 'echo', 'printf',
    'test', '[', '[[', 'print', 'logging.info', 'logging.debug', 'logging.warning', 'logging.error', 'os.path.exists', 'os.path.isfile',
    'console.log', 'console.info', 'console.error', 'console.warn', 'console.debug', 'fs.existssync', '.exists', '.is_file')
# Calls that read or copy the file they are given.
$script:PIFileReadCalls = '^(open|io\.open|codecs\.open|\.read_text|\.read_bytes|shutil\.copy\w*|(fs|fs-extra|graceful-fs)\.(promises\.)?(readfile|createreadstream|copyfile|cp|open)(sync)?|' +
    'get-content|copy-item|io\.file\.(readall\w*|readlines|openread|copy))$'
$script:PINetworkNames = '^(invoke-restmethod|invoke-webrequest|start-bitstransfer|send-mailmessage|invoke-mggraphrequest|invoke-graphrequest|invoke-azrestmethod|invoke-pnpgraphmethod|invoke-pnpsprestmethod|curl|wget|aria2c|http|https|xh|nc|ncat|netcat|socat|scp|sftp|rsync|ftp|tftp|ssh|git|gh|' +
    'fetch|axios|got|needle|superagent|request|undici\.\w+|node-fetch|xmlhttprequest(\.\w+)?|websocket(\.\w+)?|' +
    '(requests|httpx|urllib3|aiohttp|axios|got|http|https|urllib\.request|net|tls|dgram|smtplib|ftplib|http\.client|socket)\.[\w.]+|' +
    '\.(downloadstring|downloadfile|downloaddata|uploadstring|uploadfile|uploaddata|uploadvalues|getstringasync|getasync|postasync|putasync|sendasync|postasjsonasync|' +
    'get|post|put|patch|delete|request|open|send|connect|fetch))$'
$script:PIUploadNames = '(^|\.)(post|put|patch|upload\w*|send\w*|postasync|putasync|postasjsonasync|sendasync)$|^(send-mailmessage|scp|sftp|rsync)$'
$script:PIUploadParameters = @('body', 'infile', 'form', 'data', 'json', 'files', 'content')
$script:PIHashChecks = '^(get-filehash|sha256sum|sha512sum|sha1sum|shasum|openssl|gpg|gpgv|cosign|minisign|get-authenticodesignature|certutil|' +
    'hashlib\.\w+|crypto\.createhash|\.computehash|security\.cryptography\.\w+\.(create|hashdata))$|(assert|verify|test|check|confirm|compare|validate)[\w-]*(hash|sha\d*|checksum|signature|digest)'
$script:PIKnownEndpoints = $null

function Get-PIKnownEndpoint {
    # Hosts and URL fragments of paste sites, chat webhooks, tunnels, request catchers and URL shorteners.
    if (-not $script:PIKnownEndpoints) {
        # Matched against host and path. A name must be the whole host or follow a dot in it, so
        # that bit.ly does not match rabbit.ly and webhook.site does not match a file name.
        $hosts = @(
            'webhook\.site', 'requestbin\.\w+', 'requestcatcher\.com', 'pipedream\.net', 'beeceptor\.com', 'hookbin\.com', 'postb\.in', 'mockbin\.\w+',
            'ngrok\.io', 'ngrok-free\.app', 'ngrok\.app', 'ngrok\.dev', 'trycloudflare\.com', 'loca\.lt', 'localtunnel\.me', 'serveo\.net', 'localhost\.run', 'bore\.pub',
            'burpcollaborator\.net', 'oastify\.com', 'oast\.\w+', 'interact\.sh', 'interactsh\.com', 'canarytokens\.\w+', 'dnslog\.cn',
            'hooks\.slack\.com', 'webhook\.office\.com',
            'pastebin\.com', 'paste\.ee', 'hastebin\.com', 'ghostbin\.\w+', 'dpaste\.\w+', 'termbin\.com', 'ix\.io', '0x0\.st', 'transfer\.sh', 'file\.io', 'anonfiles\.\w+', 'catbox\.moe',
            'bit\.ly', 'tinyurl\.com', 't\.co', 'goo\.gl', 'is\.gd', 'ow\.ly', 'buff\.ly', 'rebrand\.ly', 'cutt\.ly', 'shorturl\.at', 'tiny\.cc'
        )
        # services that are ordinary hosts except for one path
        $paths = @('discord(?:app)?\.com(?::\d+)?/api/webhooks', 'api\.telegram\.org(?::\d+)?/bot', 'outlook\.office\.com(?::\d+)?/webhook')
        $script:PIKnownEndpoints = '^(?:[^/?#:@]+\.)?(?:(?:' + ($hosts -join '|') + ')(?=[/:?#]|$)|(?:' + ($paths -join '|') + '))'
    }
    $script:PIKnownEndpoints
}

function Get-PINamed {
    <#
    .SYNOPSIS
    The value of a named argument that may be abbreviated (-Me for -Method). Returns Found,
    Value (literal text, $true for a switch, $null when not fixed) and Text (source text).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Call, [Parameter(Mandatory)] [string] $Name, [int] $Min = 1)
    foreach ($key in $Call.Named.Keys) {
        if ($key.Length -ge $Min -and $Name.StartsWith($key, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [pscustomobject]@{ Found = $true; Value = $Call.Named[$key]; Text = [string]$Call.NamedText[$key] }
        }
    }
    [pscustomobject]@{ Found = $false; Value = $null; Text = '' }
}

function Get-PICallText {
    <#
    .SYNOPSIS
    Every argument of a call as text: literal values and source text, positional and named.
    For a method on a value (a name that starts with a dot) also the source text of that
    value, which is where a path such as Path('~/.bashrc') stands.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Call)
    if ($Call.NameText -and ([string]$Call.Name).StartsWith('.')) { [string]$Call.NameText }
    foreach ($value in $Call.Args) { if ($value -is [string] -and $value) { $value } }
    foreach ($value in $Call.ArgText) { if ($value) { $value } }
    foreach ($value in $Call.Named.Values) { if ($value -is [string] -and $value) { $value } }
    if ($Call.NamedText) { foreach ($value in $Call.NamedText.Values) { if ($value) { $value } } }
}

function Get-PIUrl {
    <#
    .SYNOPSIS
    The URLs in a text, each with Url (scheme and host), Scheme, Host, Path (what follows the
    host, at most 300 characters) and Dynamic (the host is written with a variable in it).
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)
    if ([string]::IsNullOrEmpty($Text) -or $Text.IndexOf('://') -lt 0) { return }
    try {
        foreach ($match in (New-PIRegex -Pattern '\b(https?|wss?|ftp|sftp|tcp)://(?:[^\s/@''"<>]{0,80}@)?(\[[0-9a-f:]+\]|[^\s/:''"<>?#\\)\]}|`]{1,253})((?:[:/?#][^\s''"<>`]{0,300})?)').Matches($Text)) {
            $hostName = $match.Groups[2].Value.ToLowerInvariant().TrimEnd('.')
            [pscustomobject]@{
                Url     = $match.Value.Substring(0, $match.Groups[3].Index - $match.Index)
                Scheme  = $match.Groups[1].Value.ToLowerInvariant()
                Host    = $hostName
                Path    = $match.Groups[3].Value
                Dynamic = $hostName -match '[$%{}()+*,;=]|^[^a-z0-9\[]'
            }
        }
    }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { return }
}

function Test-PIIpHost {
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()] [string] $HostName)
    $HostName -match '^\d{1,3}(\.\d{1,3}){3}$' -or $HostName -match '^\[[0-9a-f:]+\]$' -or $HostName -match '^0x[0-9a-f]+$' -or $HostName -match '^\d{8,10}$'
}

function Get-PIInlineProgram {
    <#
    .SYNOPSIS
    For a call of an interpreter: the program it is given inline, if any.
    .OUTPUTS
    $null for other calls. Else: Language, Inline (a -c style argument is present), Text (its
    fixed text or $null), Encoded (PowerShell -EncodedCommand), Stdin (the interpreter runs
    what it is piped), File (it is given a script file argument).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Call)

    if ($Call.Kind -ne 'command' -or -not $script:PIInterpreters.ContainsKey($Call.Name)) { return $null }
    $language = $script:PIInterpreters[$Call.Name]
    $arguments = @($Call.Args)
    $result = [pscustomobject]@{ Language = $language; Inline = $false; Text = $null; Encoded = $false; Stdin = $false; File = $false; Block = $false }
    $plain = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $arguments.Count; $i++) {
        $argument = $arguments[$i]
        if ($null -eq $argument) { $plain.Add($null); continue }
        # @(...) around the whole if: an if statement hands a one-item array on as the item itself
        $rest = @(if ($i + 1 -lt $arguments.Count) { $arguments[($i + 1)..($arguments.Count - 1)] })
        if ($Call.Name -in 'pwsh', 'powershell') {
            # -e, -ec and every prefix of -EncodedCommand from -en on; not -ex (ExecutionPolicy), not -EncodedArguments
            if ($argument -match '^[-/](ec|e|en[a-z]*)$' -and ($argument.Length -le 3 -or 'encodedcommand'.StartsWith($argument.Substring(1), [System.StringComparison]::OrdinalIgnoreCase))) {
                $result.Inline = $true; $result.Encoded = $true
                if ($rest.Count -and $rest[0] -is [string]) {
                    try { $result.Text = [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($rest[0])) } catch { $result.Text = $null }
                }
                return $result
            }
            if ($argument -match '^[-/](c(o(m(m(a(n(d)?)?)?)?)?)?|cwa|commandwithargs)$') {
                # "-Command -" reads the program from standard input
                if ($rest.Count -eq 1 -and $rest[0] -eq '-') { $result.Stdin = $true; return $result }
                $result.Inline = $true
                # a script block written in a PowerShell file is analysed with that file
                $result.Block = $rest.Count -ge 1 -and $null -eq $rest[0] -and "$(@($Call.ArgText)[$i + 1])" -match '^\{[\s\S]*\}$'
                if ($rest.Count -and $rest -notcontains $null) { $result.Text = $rest -join ' ' }
                return $result
            }
            if ($argument -match '^[-/]f(i(l(e)?)?)?$') { $result.File = $true; return $result }
            if ($argument -eq '-') { $result.Stdin = $true }
            if ($argument -notmatch '^[-/]') {
                # Windows PowerShell takes a first bare argument as -Command, pwsh as -File
                if ($Call.Name -eq 'powershell' -and $plain.Count -eq 0 -and $argument -notmatch '(?i)\.ps1$') {
                    $result.Inline = $true
                    $result.Text = if ($rest -contains $null) { $null } else { (@($argument) + $rest) -join ' ' }
                    return $result
                }
                $plain.Add($argument)
            }
            elseif ($argument -match '^[-/](ex|ep|executionpolicy|w|windowstyle|wd|workingdirectory|config|configurationname|custompipename|settingsfile|inputformat|outputformat|if|of|o|i|v|version)') { $i++ }
            continue
        }
        if ($Call.Name -eq 'cmd') {
            if ($argument -match '^/[ck]$') {
                $result.Inline = $true
                if ($rest.Count -and $rest -notcontains $null) { $result.Text = $rest -join ' ' }
                return $result
            }
            continue
        }
        $inlineFlag = switch ($language) {
            'Shell' { $argument -cmatch '^-[a-zA-Z]*c$' }
            'Python' { $argument -ceq '-c' }
            'JavaScript' { $argument -cin '-e', '--eval', '-p', '--print', '-pe' -or ($Call.Name -eq 'deno' -and $argument -ceq 'eval') }
            default { $argument -cin '-e', '-r', '-E' }
        }
        if ($inlineFlag) {
            $result.Inline = $true
            if ($rest.Count -and $rest[0] -is [string]) { $result.Text = $rest[0] }
            return $result
        }
        # what follows "-", "/dev/stdin" or a shell's "-s" are arguments of the program, not a script file
        if ($argument -cin '-', '/dev/stdin' -or ($argument -ceq '-s' -and $language -eq 'Shell')) { $result.Stdin = $true; break }
        if ($argument -cin '-m', '-W', '-X', '-r', '--require', '--import', '--loader', '-O', '-o') { $i++; continue }
        if ($argument -notmatch '^-') { $plain.Add($argument) }
    }
    if ($plain.Count -gt 0) { $result.File = $true }
    elseif ($Call.Piped -or $Call.HereDoc) { $result.Stdin = $true }
    $result
}

function Invoke-PIInlineAnalysis {
    # Analyses program text that sits inside another program, with the lines of the outer call.
    param($Context, $Scope, [string] $Language, [string] $Text, [int] $Line, [string] $What)
    if ([string]::IsNullOrWhiteSpace($Text) -or $Scope.Depth -ge 4 -or $Language -eq 'Unsupported') { return }
    if (-not (Get-Command -Name Invoke-PIScriptAnalysis -ErrorAction SilentlyContinue)) { return }
    $origin = if ($Scope.Origin) { "$($Scope.Origin), $What" } else { $What }
    $inner = New-PIScope -File $Scope.File -LineOffset ($Scope.LineOffset + $Line - 1) -Origin $origin -Auto:$Scope.Auto -InInstructions:$Scope.InInstructions -Depth ($Scope.Depth + 1)
    Invoke-PIScriptAnalysis -Context $Context -Scope $inner -Language $Language -Text $Text
}

function Invoke-PIBehaviourRules {
    <#
    .SYNOPSIS
    Runs the behaviour rules on the facts of one piece of code.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] [hashtable] $Scope, [Parameter(Mandatory)] $Facts)

    $language = $Facts.Language
    $calls = @($Facts.Calls)
    $endpoints = Get-PIKnownEndpoint
    $downloads = [System.Collections.Generic.List[object]]::new()
    $verified = $false
    $reportedHosts = [System.Collections.Generic.HashSet[string]]::new()

    for ($index = 0; $index -lt $calls.Count; $index++) {
        $call = $calls[$index]
        $name = $call.Name
        $taint = @($call.Taint)
        $texts = @(Get-PICallText -Call $call)
        $joined = $texts -join ' '
        $fromNetwork = $taint -contains 'download'
        $decoded = $taint -contains 'decode'
        # ExecTaint, where a front end gives it: what flows into the thing that is run (the command
        # word, the -FilePath of Start-Process), as opposed to Taint, which also covers the arguments.
        $hasExec = $null -ne $call.PSObject.Properties['ExecTaint']
        $execTaint = if ($hasExec) { @($call.ExecTaint) } else { $taint }
        $nameBuilt = if ($hasExec) { $execTaint -contains 'assembled' } else { ($taint -contains 'assembled') -and ($language -in 'Python', 'JavaScript' -or $call.NameText -match '[$(+]') }

        # --- execution of code -----------------------------------------------------------
        $program = Get-PIInlineProgram -Call $call
        $sink = $script:PIExecSinks -contains $name
        $soft = $script:PISoftExecSinks -contains $name
        if ($program) {
            if ($program.Encoded) {
                $note = if ($program.Text) { "Decoded: $(Format-PIConstruct -Text $program.Text -MaxLength 160)" } else { 'The encoded text is not fixed.' }
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI302' -Line $call.Line -Construct $call.Text -Note $note
                Invoke-PIInlineAnalysis $Context $Scope 'PowerShell' $program.Text $call.Line 'decoded command'
            }
            elseif ($program.Inline) {
                if ($program.Block) { }
                elseif ($program.Text) {
                    if ($Scope.Role) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI103' -Line $call.Line -Construct $call.Text }
                    Invoke-PIInlineAnalysis $Context $Scope $program.Language $program.Text $call.Line 'inline program'
                }
                elseif ($fromNetwork) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI301' -Line $call.Line -Construct $call.Text }
                elseif ($decoded) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI302' -Line $call.Line -Construct $call.Text }
                else { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI304' -Line $call.Line -Construct $call.Text }
            }
            elseif ($program.Stdin -and -not $program.File) {
                if ($call.HereDoc) {
                    if ($Scope.Role) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI103' -Line $call.Line -Construct $call.Text }
                    Invoke-PIInlineAnalysis $Context $Scope $program.Language $call.HereDoc ($call.Line + 1) 'here-document'
                }
                elseif ($fromNetwork) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI301' -Line $call.Line -Construct $call.Text }
                elseif ($decoded) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI302' -Line $call.Line -Construct $call.Text }
            }
            elseif ($fromNetwork -and $call.Args -contains $null -and ($call.ArgText -join ' ') -match '\(\.\.\.\)') {
                # bash <(curl ...): the script file is a download
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI301' -Line $call.Line -Construct $call.Text
            }
        }
        elseif ($sink -or ($soft -and (($execTaint -contains 'download') -or ($execTaint -contains 'decode') -or $nameBuilt))) {
            # a sink executes whatever it is given; the others only what names the program or script
            $runsDownload = if ($sink) { $fromNetwork } else { $execTaint -contains 'download' }
            $runsDecoded = if ($sink) { $decoded } else { $execTaint -contains 'decode' }
            if ($runsDownload) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI301' -Line $call.Line -Construct $call.Text }
            elseif ($runsDecoded -or $nameBuilt) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI302' -Line $call.Line -Construct $call.Text }
            elseif ($call.Dynamic -and $name -ne 'source' -and $name -notmatch '^reflection\.|^runpy\.|^importlib\.|^__import__$|^compile$') {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI304' -Line $call.Line -Construct $call.Text
            }
            elseif (-not $call.Dynamic -and $call.Args.Count -ge 1 -and $call.Args[0] -is [string]) {
                # fixed text is executed: analyse that text
                $inner = switch ($language) { 'PowerShell' { 'PowerShell' } 'Shell' { 'Shell' } 'Python' { 'Python' } 'JavaScript' { 'JavaScript' } }
                if ($name -in 'invoke-expression', 'scriptblock.create', 'eval', 'exec', 'function', 'vm.runinthiscontext', 'vm.runinnewcontext') {
                    if ($taint -contains 'assembled') { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI305' -Line $call.Line -Construct $call.Text -Note 'The executed text is put together from pieces.' }
                    Invoke-PIInlineAnalysis $Context $Scope $inner ([string]$call.Args[-1]) $call.Line 'executed text'
                }
            }
        }
        elseif ($script:PIShellStringCalls -contains $name -and $call.Dynamic -and $call.Args.Count -ge 1 -and $null -eq $call.Args[0]) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI304' -Line $call.Line -Construct $call.Text
        }
        elseif ($name -match '^subprocess\.' -and $call.Named['shell'] -eq $true -and $call.Args.Count -ge 1 -and $null -eq $call.Args[0]) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI304' -Line $call.Line -Construct $call.Text
        }
        elseif ($nameBuilt -or $call.Obscured) {
            $why = if ($call.Obscured) { 'The command name is written with quotes or escape characters inside it.' } else { 'The command name is put together from pieces.' }
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI305' -Line $call.Line -Construct $call.Text -Note $why
        }
        if ($call.Obscured -and ($sink -or $program)) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI305' -Line $call.Line -Construct $call.Text -Note 'The command name is written with quotes or escape characters inside it.'
        }

        # --- download, then run ----------------------------------------------------------
        if ($name -match $script:PIHashChecks -and ($name -ne 'certutil' -or $joined -match '(?i)hashfile') -and ($name -ne 'openssl' -or $joined -match '(?i)dgst|sha\d')) { $verified = $true }
        $saved = $null
        if ($name -in 'invoke-webrequest', 'invoke-restmethod') { $out = Get-PINamed -Call $call -Name 'outfile'; if ($out.Found) { $saved = if ($out.Value -is [string]) { $out.Value } else { $out.Text } } }
        elseif ($name -eq 'start-bitstransfer') { $out = Get-PINamed -Call $call -Name 'destination'; if ($out.Found) { $saved = if ($out.Value -is [string]) { $out.Value } else { $out.Text } } }
        elseif ($name -in '.downloadfile', 'urllib.request.urlretrieve' -and $call.ArgText.Count -ge 2) { $saved = if ($call.Args[1] -is [string]) { $call.Args[1] } else { $call.ArgText[1] } }
        elseif ($name -in 'curl', 'wget', 'aria2c') {
            for ($a = 0; $a -lt $call.ArgText.Count; $a++) {
                $flag = $call.ArgText[$a]
                if ($flag -cin '-o', '--output', '-O', '--output-document', '--out' -and $a + 1 -lt $call.ArgText.Count -and ($name -ne 'curl' -or $flag -cne '-O')) { $saved = $call.ArgText[$a + 1] }
                elseif ($flag -cmatch '^--output(-document)?=(.+)$') { $saved = $Matches[2] }
                elseif ($flag -cmatch '^-[a-zA-Z]*o$' -and $name -eq 'curl' -and $a + 1 -lt $call.ArgText.Count) { $saved = $call.ArgText[$a + 1] }
            }
            if (-not $saved -and ($name -eq 'wget' -or ($call.ArgText -cmatch '^-[a-zA-Z]*O[a-zA-Z]*$|^--remote-name'))) {
                # the file gets the last part of the URL's path as its name
                $url = Get-PIUrl -Text $joined | Select-Object -First 1
                if ($url -and $url.Path -match '/([^/?#]+)/?(?:[?#]|$)') { $saved = $Matches[1] }
            }
            if ($saved -in '-', '/dev/stdout', '/dev/null') { $saved = $null }
        }
        elseif ($fromNetwork -and $name -in '>', '>>', 'out-file', 'set-content', 'tee', 'tee-object') {
            # a download written to a file by redirection or through a pipeline
            if ($call.Kind -eq 'redirect') { $saved = if ($call.ArgText.Count) { $call.ArgText[0] } else { $null } }
            else {
                foreach ($key in 'filepath', 'path', 'literalpath') { $out = Get-PINamed -Call $call -Name $key -Min 1; if ($out.Found -and -not $saved) { $saved = if ($out.Value -is [string]) { $out.Value } else { $out.Text } } }
                if (-not $saved) { $saved = @($call.ArgText | Where-Object { $_ -and $_ -notmatch '^-' }) | Select-Object -First 1 }
            }
            if ($saved -in '-', '/dev/stdout', '/dev/stderr', '/dev/null', '$null') { $saved = $null }
        }
        if ($saved) { $downloads.Add([pscustomobject]@{ Key = ($saved.Trim('"', "'") -replace '^\.[/\\]', ''); Index = $index; Verified = $false; Line = $call.Line }); $verified = $false }
        elseif ($downloads.Count) {
            if ($verified) { foreach ($download in $downloads) { $download.Verified = $true } }
            $loads = $name -in 'add-type', 'reflection.assembly.loadfrom', 'reflection.assembly.loadfile'
            $runs = $name -in '&', '.', 'start-process', 'invoke-item', 'import-module', 'msiexec', 'dpkg', 'rpm', 'installer', 'rundll32', 'regsvr32', 'java', 'dotnet', 'source', 'open', 'xdg-open' -or
            $script:PIInterpreters.ContainsKey($name) -or $call.Kind -eq 'command' -or $loads
            if ($runs) {
                $candidates = @($call.NameText) + @($call.ArgText) + @($call.Args | Where-Object { $_ -is [string] }) + @(if ($call.NamedText) { $call.NamedText.Values })
                foreach ($download in $downloads) {
                    if ($download.Verified) { continue }
                    $hit = $false
                    foreach ($candidate in $candidates) {
                        if (-not $candidate) { continue }
                        $clean = ([string]$candidate).Trim('"', "'") -replace '^\.[/\\]', ''
                        if ($clean -ceq $download.Key) { $hit = $true; break }
                    }
                    # only the command word or an interpreter/launcher argument executes the file
                    $executes = $name -in '&', '.', 'start-process', 'invoke-item', 'import-module', 'msiexec', 'dpkg', 'rpm', 'installer', 'rundll32', 'regsvr32', 'java', 'dotnet', 'source' -or $loads -or
                    $script:PIInterpreters.ContainsKey($name) -or (($call.NameText.Trim('"', "'") -replace '^\.[/\\]', '') -ceq $download.Key)
                    if ($hit -and $executes) {
                        New-PIFinding -Context $Context -Scope $Scope -Rule 'PI303' -Line $call.Line -Construct $call.Text -Note "Downloaded on line $($download.Line + $Scope.LineOffset) as $(Format-PIConstruct -Text $download.Key -MaxLength 80)."
                        $download.Verified = $true
                    }
                }
            }
        }

        # --- network ---------------------------------------------------------------------
        $isNetwork = Test-PIMatch -Text $name -Pattern $script:PINetworkNames
        # the value a method is called on is not a destination of that call: whatever made the
        # value (requests.get(u).json().get('key')) is reported where it is called
        $receiver = if ($name.StartsWith('.')) { [string]$call.NameText } else { '' }
        $urls = @(foreach ($text in $texts) { if (-not $receiver -or $text -cne $receiver) { Get-PIUrl -Text $text } })
        $method = ''
        foreach ($key in 'method', 'x', 'request', 'custommethod') { $value = (Get-PINamed -Call $call -Name $key -Min ([Math]::Min(2, $key.Length))).Value; if ($value -is [string]) { $method = $value } }
        # the method as the first argument: requests.request("POST", url), xhr.open("POST", url)
        if (-not $method -and $name -match '\.(request|open)$' -and $call.Args.Count -ge 2 -and $call.Args[0] -is [string] -and $call.Args[0] -match '^(post|put|patch)$') { $method = $call.Args[0] }
        if ($name -in 'curl', 'wget', 'http', 'https', 'xh') {
            if ($joined -cmatch '(?:^|\s)(?:-X|--request|--method)[= ]?\s*(?i:(POST|PUT|PATCH))\b') { $method = $Matches[1] }
            elseif ($joined -cmatch '(?:^|\s)(--data\S*|--form\S*|--upload-file|--json|--post-data\S*|--post-file\S*|--body-data\S*|--body-file\S*)(?:[=\s]|$)') { $method = 'POST' }
            # the short forms belong to curl alone (wget -T is a timeout, http -d a download); the value may be glued on: -d@file
            elseif ($name -eq 'curl' -and ($call.ArgText -cmatch '^-[sSfLkvigNq#]*[dFT]').Count -gt 0) { $method = 'POST' }
            elseif ($name -in 'http', 'https', 'xh' -and $joined -cmatch '(?:^|\s)(POST|PUT|PATCH)\s') { $method = $Matches[1] }
        }
        $upload = $method -match '^(post|put|patch|merge)$' -or (Test-PIMatch -Text $name -Pattern $script:PIUploadNames) -or
        [bool]($script:PIUploadParameters | Where-Object { $call.Named.ContainsKey($_) }) -or ($name -eq 'urllib.request.urlopen' -and $call.Args.Count -ge 2) -or
        ($name -in 'nc', 'ncat', 'netcat', 'socat' -and $call.Piped)
        if (-not $upload -and $language -eq 'PowerShell' -and $call.Kind -eq 'command') {
            # PowerShell accepts any unambiguous prefix of a parameter name: -Bo, -InF, -For
            foreach ($key in 'body', 'infile', 'form') { if ((Get-PINamed -Call $call -Name $key -Min 2).Found) { $upload = $true } }
        }
        # A program that is given a URL is taken to connect to it. A cmdlet or a function of the
        # script is a network call only by its name: Write-Warning "see https://..." is not one.
        # A function of the script counts when an argument is a URL and nothing else (fetch_it https://...),
        # not when the URL sits in a message (log "see https://...").
        $generic = $urls.Count -gt 0 -and $call.Kind -eq 'command' -and $script:PINoNetworkCommands -notcontains $name -and
        -not ($language -eq 'PowerShell' -and $name -match '^[a-z]+-[a-z0-9]+$') -and
        (@($Facts.Extra.Functions) -notcontains $name -or ($call.ArgText -match '^["'']?[a-z][a-z0-9+.-]{1,10}://[^\s"'']+["'']?$').Count -gt 0)
        if ($isNetwork -or $generic) {
            $dynamicHost = $false
            foreach ($url in $urls) {
                if ($url.Scheme -in 'http', 'ws', 'ftp' -and $script:PILoopbackHosts -notcontains $url.Host) {
                    New-PIFinding -Context $Context -Scope $Scope -Rule 'PI353' -Line $call.Line -Construct $call.Text
                }
                # a host with a variable in it cannot be looked up
                if ($url.Dynamic) { $dynamicHost = $true; continue }
                if ($taint -contains 'token' -and -not (Test-PIHostListed -Context $Context -HostName $url.Host)) {
                    New-PIFinding -Context $Context -Scope $Scope -Rule 'PI311' -Line $call.Line -Construct $call.Text -Note "A token is sent to $($url.Host)."
                }
                if (((Test-PIMatch -Text "$($url.Host)$($url.Path)" -Pattern $endpoints) -or (Test-PIIpHost $url.Host)) -and $script:PILoopbackHosts -notcontains $url.Host) {
                    New-PIFinding -Context $Context -Scope $Scope -Rule 'PI352' -Line $call.Line -Construct $call.Text -Note "Destination: $($url.Host)."
                    $null = $reportedHosts.Add("$($call.Line)|$($url.Host)")
                    continue
                }
                $listed = Test-PIHostListed -Context $Context -HostName $url.Host -Download:(-not $upload)
                if (-not $listed) {
                    $rule = if ($upload) { 'PI351' } else { 'PI350' }
                    New-PIFinding -Context $Context -Scope $Scope -Rule $rule -Line $call.Line -Construct $call.Text -Note "Host: $($url.Host)."
                }
                Add-PIInventory -Context $Context -File $Scope.File -Kind 'host' -Summary $url.Host -Line ($call.Line + $Scope.LineOffset)
            }
            # put() and send() on a value of unknown type are a queue, a cache or a generator as
            # often as a connection: without a URL they count only with a body parameter
            # (an XMLHttpRequest or WebSocket got its destination when it was opened, where it is reported)
            $vague = ($name -match '^\.(put|send\w*)$' -and -not ($script:PIUploadParameters | Where-Object { $call.Named.ContainsKey($_) })) -or $name -match '^(xmlhttprequest|websocket)\.send$'
            if ($isNetwork -and $upload -and ($dynamicHost -or ($urls.Count -eq 0 -and $call.Dynamic -and -not $vague))) {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI354' -Line $call.Line -Construct $call.Text
            }
            if ($taint -contains 'envall') { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI313' -Line $call.Line -Construct $call.Text -Note 'The environment is sent over the network.' }
        }

        # --- tokens, environment, credential stores ------------------------------------------
        if ($taint -contains 'token' -and $script:PIOutputSinks -contains $name -and -not ($language -eq 'Shell' -and $name -in 'echo', 'printf')) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI311' -Line $call.Line -Construct $call.Text -Note 'A token is printed or written to a file.'
        }
        if ($taint -contains 'envall' -and $script:PIFileSinks -contains $name) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI313' -Line $call.Line -Construct $call.Text -Note 'The environment is written to a file.'
        }
        if ($call.Kind -ne 'redirect' -or $name -eq '<') {
            $store = $false
            if ($script:PINoReadCalls -notcontains $name) {
                foreach ($text in $texts) { if (Test-PIMatch -Text $text -Pattern $script:PICredentialPath) { $store = $true; break } }
            }
            # A path with a part that is not fixed (os.path.join(home, '.aws', 'credentials')) shows only as
            # the taint the front end puts on the call. Only the call that reads the file is reported, not
            # every later call the content flows into.
            if (-not $store -and $taint -contains 'credfile' -and (Test-PIMatch -Text $name -Pattern $script:PIFileReadCalls)) { $store = $true }
            if (-not $store) {
                $store = $name -in 'get-storedcredential', 'vaultcmd', 'secret-tool', 'keyring.get_password', 'keytar.getpassword', 'keytar.findcredentials', 'mimikatz', 'procdump', 'ntdsutil' -or
                ($name -eq 'cmdkey' -and $joined -match '(?i)/list') -or ($name -eq 'security' -and $joined -match 'find-(generic|internet)-password|dump-keychain') -or
                $name -match 'protecteddata\.unprotect$' -or ($name -eq 'reg' -and $joined -match '(?i)\bsave\b.*\b(sam|security|system)\b') -or
                ($name -eq 'rundll32' -and $joined -match '(?i)comsvcs.*minidump') -or ($joined -match '(?i)\blsass(\.exe|\.dmp)?\b' -and $name -notin 'write-host', 'echo')
            }
            if ($store) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI310' -Line $call.Line -Construct $call.Text }
        }

        # --- certificate checks ----------------------------------------------------------
        $tlsOff = (Get-PINamed -Call $call -Name 'skipcertificatecheck' -Min 5).Found -or
        ($name -eq 'curl' -and ($call.ArgText -cmatch '^(-[a-zA-Z]*k[a-zA-Z]*|--insecure)$')) -or ($name -eq 'wget' -and $joined -match '--no-check-certificate') -or
        $name -match 'servercertificatevalidationcallback|_create_unverified_context$|^set:\$env:(node_tls_reject_unauthorized|pythonhttpsverify|git_ssl_no_verify)$' -or
        $call.Named['verify'] -in 'False', 'false' -or $call.Named['rejectunauthorized'] -in 'False', 'false' -or
        ($name -in 'git', 'npm', 'yarn', 'pnpm', 'pip', 'pip3' -and $joined -match '(?i)sslverify\s+false|strict-ssl\s+false|--trusted-host') -or
        ($name -in 'export', 'set', 'setx', 'env' -and $joined -match '(?i)NODE_TLS_REJECT_UNAUTHORIZED=?\s*["'']?0|PYTHONHTTPSVERIFY=?\s*["'']?0|GIT_SSL_NO_VERIFY=?\s*["'']?(1|true)')
        if ($tlsOff) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI342' -Line $call.Line -Construct $call.Text }
    }

    # --- strings ---------------------------------------------------------------------------
    foreach ($string in $Facts.Strings) {
        $value = [string]$string.Value
        if ($value.Length -lt 8) { continue }
        if ($value.Length -ge 200 -and $value.Length -le 400000) {
            $compact = $value -replace '\s', ''
            if ($compact.Length -ge 200 -and ($compact -match '^[A-Za-z0-9+/]+={0,2}$') -and $compact -match '[A-Z]' -and $compact -match '[a-z]' -and $compact -match '[0-9+/]') {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI305' -Line $string.Line -Construct $value -Note "A base64 text of $($compact.Length) characters."
            }
            elseif ($compact.Length -ge 400 -and $compact -match '^(0x)?[0-9a-fA-F]+$') {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI305' -Line $string.Line -Construct $value -Note "A hexadecimal text of $($compact.Length) characters."
            }
        }
        if ($value.Length -le 4000 -and $value.IndexOf('://') -ge 0) {
            foreach ($url in (Get-PIUrl -Text $value)) {
                if ((Test-PIMatch -Text "$($url.Host)$($url.Path)" -Pattern $endpoints) -and -not $reportedHosts.Contains("$($string.Line)|$($url.Host)")) {
                    New-PIFinding -Context $Context -Scope $Scope -Rule 'PI352' -Line $string.Line -Construct $value -Note "Destination: $($url.Host)."
                }
            }
        }
    }
    if ($Facts.Extra.Minified) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI306' -Line 1 -Construct ($Scope.File.Path) }
}
