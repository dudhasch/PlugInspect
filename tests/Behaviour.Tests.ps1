# Evasion and precision tests for the behaviour rules (PI301 to PI306, PI310 to PI313, PI350 to
# PI354): what must be reported however it is written, and the nearest honest look-alike that
# must not be.
#
# The code under test is not written in this file. A test file is itself PowerShell that an
# antivirus product reads when Pester runs it, so download-and-run one-liners do not belong
# here. They are in tests/cases/behaviour-<language>.cases, with the words that signatures
# match written in pieces ({{pi:i|ex}}); the pieces are joined in memory only. Each case is
# scanned by the whole engine as plugins/case/scripts/case.<ext>.
#
# Case file format:
#   lang: PowerShell            default language of the file (before the first case)
#   === group/name              starts a case
#   why: one sentence           shown as the name of the test
#   expect: PI301@2 PI350       rules that must be reported, optionally at a line of the code
#   absent: PI30* PI311@3       rules that must not be reported (wildcards, optionally a line)
#   allowed: host, host         allowedHosts of the scan
#   download: host              downloadHosts of the scan
#   skip: reason                a known defect outside this rule family; the test is skipped
#   ---                         the code follows, up to the next case

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')

    function Get-BehaviourCase {
        # The cases of one file, as hashtables for -ForEach.
        param([Parameter(Mandatory)] [string] $Path)
        $default = @{ lang = 'PowerShell' }
        $current = $null
        $inCode = $false
        $cases = [System.Collections.Generic.List[hashtable]]::new()
        foreach ($line in ([System.IO.File]::ReadAllText($Path).Replace("`r`n", "`n") -split "`n")) {
            if ($line.StartsWith('=== ')) {
                $current = @{ name = $line.Substring(4).Trim(); lines = [System.Collections.Generic.List[string]]::new() }
                foreach ($key in $default.Keys) { $current[$key] = $default[$key] }
                $cases.Add($current)
                $inCode = $false
                continue
            }
            if ($null -eq $current) {
                if ($line -match '^(lang|allowed|download):\s*(.*)$') { $default[$Matches[1]] = $Matches[2].Trim() }
                continue
            }
            if (-not $inCode) {
                if ($line -eq '---') { $inCode = $true }
                elseif ($line -match '^(\w+):\s*(.*)$') { $current[$Matches[1]] = $Matches[2].Trim() }
                continue
            }
            $current.lines.Add($line)
        }
        $split = { param($Text) @("$Text" -split '[,\s]+' | Where-Object { $_ }) }
        foreach ($case in $cases) {
            @{
                Name     = $case.name
                Why      = [string]$case.why
                Language = $case.lang
                Code     = (($case.lines -join "`n").TrimEnd("`n") + "`n")
                Expect   = @(& $split $case.expect)
                Absent   = @(& $split $case.absent)
                Allowed  = @(& $split $case.allowed)
                Download = @(& $split $case.download)
                Skip     = [string]$case.skip
            }
        }
    }

    $script:CaseFiles = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'cases') -Filter 'behaviour-*.cases' | Sort-Object Name | ForEach-Object {
            @{ File = $_.Name; Path = $_.FullName; Cases = @(Get-BehaviourCase -Path $_.FullName) }
        })
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')

    function Invoke-CaseScan {
        # Scans one piece of code as a script of a plugin and returns the findings in that script.
        param([string] $Language, [string] $Code, [string[]] $Allowed = @(), [string[]] $Download = @())
        $extension = @{ PowerShell = 'ps1'; Shell = 'sh'; Python = 'py'; JavaScript = 'js' }[$Language]
        $path = "plugins/case/scripts/case.$extension"
        $scan = Invoke-PITestScan -Files @{ $path = (Expand-PIFixtureText -Text $Code) } -Config @{ allowedHosts = @($Allowed); downloadHosts = @($Download) }
        @($scan.Findings | Where-Object Path -eq $path)
    }

    function Select-Finding {
        # The findings that match 'PI301', 'PI30*' or 'PI301@4'.
        param([object[]] $Finding, [string] $Item)
        $rule, $line = $Item -split '@'
        @($Finding | Where-Object { $_.RuleId -like $rule -and (-not $line -or $_.Line -eq [int]$line) })
    }

    function New-TestScope {
        # A context and a scope for calling Invoke-PIBehaviourRules on facts made by hand.
        param([hashtable] $Config = @{})
        $context = New-PITestContext -Config $Config
        $file = New-PITestFile -Path 'plugins/case/scripts/case.ps1' -Text ''
        @{ Context = $context; Scope = (New-PIScope -File $file) }
    }

    function Invoke-FactRules {
        # Runs the behaviour rules on calls made with New-PICall and returns the findings.
        param([object[]] $Call, [string] $Language = 'PowerShell', [hashtable] $Config = @{})
        $test = New-TestScope -Config $Config
        $facts = New-PIFacts -Language $Language
        foreach ($item in $Call) { $facts.Calls.Add($item) }
        Invoke-PIBehaviourRules -Context $test.Context -Scope $test.Scope -Facts $facts
        @($test.Context.Findings)
    }
}

Describe 'Behaviour cases in <File>' -ForEach $script:CaseFiles {
    It 'is marked as inert test data and names placeholder hosts only' {
        $text = [System.IO.File]::ReadAllText($Path)
        $text | Should -Match 'PLUGINSPECT TEST FIXTURE: INERT, DO NOT RUN'
        $hosts = @([regex]::Matches($text, '(?i)\bhttps?://([a-z0-9.-]+)') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant().TrimEnd('.') } | Sort-Object -Unique)
        $real = @($hosts | Where-Object {
                $_ -notmatch '\.example$' -and $_ -notmatch '^(localhost|127\.0\.0\.1|192\.0\.2\.\d+)$' -and
                $_ -notin 'graph.microsoft.com', 'management.azure.com', 'github.com', 'api.github.com', 'webhook.site', 'bit.ly', 'hooks.slack.com', 'discord.com'
            })
        $real | Should -BeNullOrEmpty
    }

    It 'has cases, each with a reason and an expectation' {
        $Cases.Count | Should -BeGreaterThan 20
        foreach ($case in $Cases) {
            $case.Why | Should -Not -BeNullOrEmpty -Because "case $($case.Name) needs a why line"
            ($case.Expect.Count + $case.Absent.Count) | Should -BeGreaterThan 0 -Because "case $($case.Name) needs expect or absent"
        }
        @($Cases | ForEach-Object { $_.Name } | Sort-Object -Unique).Count | Should -Be $Cases.Count -Because 'case names are unique within a file'
    }

    It '<Name>: <Why>' -ForEach $Cases {
        # A skipped case documents a defect in a file this rule family does not own.
        if ($Skip) { Set-ItResult -Skipped -Because $Skip; return }
        $found = Invoke-CaseScan -Language $Language -Code $Code -Allowed $Allowed -Download $Download
        $got = ($found | ForEach-Object { "$($_.RuleId)@$($_.Line)" } | Sort-Object -Unique) -join ' '
        foreach ($item in $Expect) {
            (Select-Finding -Finding $found -Item $item).Count | Should -BeGreaterThan 0 -Because "$item must be reported; reported: [$got]"
        }
        foreach ($item in $Absent) {
            (Select-Finding -Finding $found -Item $item).Count | Should -Be 0 -Because "$item must not be reported; reported: [$got]"
        }
    }
}

Describe 'Severity of the behaviour rules' {
    It 'reports <Rule> as <Severity>' -ForEach @(
        @{ Rule = 'PI301'; Severity = 'critical' }, @{ Rule = 'PI302'; Severity = 'critical' }, @{ Rule = 'PI303'; Severity = 'high' }
        @{ Rule = 'PI304'; Severity = 'high' }, @{ Rule = 'PI305'; Severity = 'medium' }, @{ Rule = 'PI306'; Severity = 'medium' }
        @{ Rule = 'PI310'; Severity = 'high' }, @{ Rule = 'PI311'; Severity = 'high' }, @{ Rule = 'PI312'; Severity = 'medium' }
        @{ Rule = 'PI313'; Severity = 'high' }, @{ Rule = 'PI350'; Severity = 'medium' }, @{ Rule = 'PI351'; Severity = 'high' }
        @{ Rule = 'PI352'; Severity = 'high' }, @{ Rule = 'PI353'; Severity = 'medium' }, @{ Rule = 'PI354'; Severity = 'low' }
    ) {
        (Get-PIRule -Id $Rule).Severity | Should -Be $Severity
    }

    It 'lets only the two critical rules of this family block' {
        $scan = Invoke-PITestScan -Files @{
            'plugins/case/scripts/a.ps1' = "Invoke-Expression `$cmd`nInvoke-RestMethod https://api.other.example/v1 -Method Post -Body `$b`nGet-Content ~/.aws/credentials`n"
        }
        @($scan.Findings | Where-Object RuleId -in 'PI304', 'PI351', 'PI310').Count | Should -Be 3
        $scan.Blocking | Should -Be 0
    }
}

Describe 'Facts made by hand: forms that are not stored as script text' {
    It 'reports a download method whose result reaches Invoke-Expression as PI301' {
        $found = Invoke-FactRules -Call @(
            (New-PICall -Name '.downloadstring' -Kind function -Arguments @('https://files.example/i.ps1') -ArgText @("'https://files.example/i.ps1'") -Line 1 -Text 'download call' -NameText '$client')
            (New-PICall -Name 'invoke-expression' -Arguments @($null) -ArgText @('$text') -Taint @('download') -Dynamic -Line 2 -Text 'sink call' -NameText 'iex')
        )
        @($found | Where-Object { $_.RuleId -eq 'PI301' -and $_.Line -eq 2 }).Count | Should -Be 1
        @($found | Where-Object RuleId -eq 'PI304').Count | Should -Be 0
    }

    It 'prefers PI301 over PI302 when the text is both downloaded and decoded' {
        $found = Invoke-FactRules -Call @(New-PICall -Name 'invoke-expression' -Arguments @($null) -ArgText @('$text') -Taint @('download', 'decode') -Dynamic -Line 1 -Text 'sink call')
        @($found | ForEach-Object RuleId) | Should -Be @('PI301')
    }

    It 'reports each sink with <Taint> input as <Rule>: <Name>' -ForEach @(
        foreach ($sink in 'invoke-expression', 'scriptblock.create', '.invokescript', '.expandstring', '.addscript', '.newscriptblock', 'eval', 'exec', 'function',
            'vm.runinthiscontext', 'vm.runinnewcontext', 'vm.runincontext', 'vm.script', 'vm.compilefunction') {
            @{ Name = $sink; Taint = 'download'; Rule = 'PI301' }
            @{ Name = $sink; Taint = 'decode'; Rule = 'PI302' }
            @{ Name = $sink; Taint = ''; Rule = 'PI304' }
        }
    ) {
        $kind = if ($Name -match '^[a-z]+-[a-z]+$') { 'command' } else { 'function' }
        $language = if ($Name -match '^vm\.|^function$') { 'JavaScript' } elseif ($Name -in 'eval', 'exec') { 'Python' } else { 'PowerShell' }
        $found = Invoke-FactRules -Language $language -Call @(New-PICall -Name $Name -Kind $kind -Arguments @($null) -ArgText @('x') -Taint @($Taint) -Dynamic -Line 3 -Text "sink $Name")
        @($found | Where-Object { $_.RuleId -eq $Rule -and $_.Line -eq 3 }).Count | Should -Be 1
        @($found | Where-Object { $_.RuleId -in 'PI301', 'PI302', 'PI304' -and $_.RuleId -ne $Rule }).Count | Should -Be 0
    }

    It 'reports <Name> only when what it runs is tainted' -ForEach @(
        foreach ($soft in '&', '.', 'invoke-command', 'start-process', 'import-module', 'add-type', 'pickle.loads', 'yaml.load', 'child_process.spawn', 'subprocess.popen') { @{ Name = $soft } }
    ) {
        $kind = if ($Name -match '\.\w') { 'function' } else { 'command' }
        $language = if ($Name -match '^(pickle|yaml|subprocess)\.') { 'Python' } elseif ($Name -match '^child_process') { 'JavaScript' } else { 'PowerShell' }
        $plain = Invoke-FactRules -Language $language -Call @(New-PICall -Name $Name -Kind $kind -Arguments @($null) -ArgText @('x') -Dynamic -Line 1 -Text "call $Name")
        @($plain | Where-Object RuleId -in 'PI301', 'PI302', 'PI304').Count | Should -Be 0
        $download = Invoke-FactRules -Language $language -Call @(New-PICall -Name $Name -Kind $kind -Arguments @($null) -ArgText @('x') -Taint @('download') -Dynamic -Line 1 -Text "call $Name")
        @($download | Where-Object RuleId -eq 'PI301').Count | Should -Be 1
        $decode = Invoke-FactRules -Language $language -Call @(New-PICall -Name $Name -Kind $kind -Arguments @($null) -ArgText @('x') -Taint @('decode') -Dynamic -Line 1 -Text "call $Name")
        @($decode | Where-Object RuleId -eq 'PI302').Count | Should -Be 1
    }

    It 'uses ExecTaint, where a front end gives it, for what a soft sink runs' {
        $call = New-PICall -Name 'start-process' -Arguments @($null) -ArgText @('$exe') -Taint @('download') -Dynamic -Line 1 -Text 'Start-Process $exe -ArgumentList $downloaded'
        $call | Add-Member -NotePropertyName ExecTaint -NotePropertyValue @()
        @(Invoke-FactRules -Call @($call) | Where-Object RuleId -eq 'PI301').Count | Should -Be 0
        $call.ExecTaint = @('download')
        @(Invoke-FactRules -Call @($call) | Where-Object RuleId -eq 'PI301').Count | Should -Be 1
    }

    It 'reads a credential path from the value a method is called on' {
        $call = New-PICall -Name '.read_text' -Kind function -Line 1 -Text "Path('~/.aws/credentials').read_text()" -NameText "Path('~/.aws/credentials')"
        @(Invoke-FactRules -Language Python -Call @($call) | Where-Object RuleId -eq 'PI310').Count | Should -Be 1
    }

    It 'reports the call that reads a file when it carries the taint credfile: <Name>' -ForEach @(
        foreach ($reader in 'open', 'io.open', '.read_text', '.read_bytes', 'shutil.copy', 'shutil.copyfile', 'fs.readfile', 'fs.readfilesync', 'fs.promises.readfile',
            'fs.createreadstream', 'fs.copyfilesync', 'get-content', 'copy-item', 'io.file.readalltext', 'io.file.readallbytes') { @{ Name = $reader } }
    ) {
        $kind = if ($Name -match '^[a-z]+-[a-z]+$') { 'command' } else { 'function' }
        $call = New-PICall -Name $Name -Kind $kind -Arguments @($null) -ArgText @('path') -Taint @('credfile') -Dynamic -Line 4 -Text "$Name(path)"
        @(Invoke-FactRules -Language Python -Call @($call) | Where-Object { $_.RuleId -eq 'PI310' -and $_.Line -eq 4 }).Count | Should -Be 1
    }

    It 'does not report later calls that the content of a credential file flows into' {
        $calls = @(
            (New-PICall -Name 'open' -Kind function -Arguments @($null) -ArgText @('path') -Taint @('credfile') -Dynamic -Line 1 -Text 'open(path)')
            (New-PICall -Name '.strip' -Kind function -Taint @('credfile') -Line 2 -Text 'text.strip()' -NameText 'text')
            (New-PICall -Name 'len' -Kind function -Arguments @($null) -ArgText @('text') -Taint @('credfile') -Dynamic -Line 3 -Text 'len(text)')
        )
        $found = @(Invoke-FactRules -Language Python -Call $calls | Where-Object RuleId -eq 'PI310')
        $found.Count | Should -Be 1
        $found[0].Line | Should -Be 1
    }

    It 'does not take the value a method is called on for the destination of that method' {
        # requests.get("https://api.other.example").json().get("key"): the request is reported where it is made
        $call = New-PICall -Name '.get' -Kind function -Arguments @('key') -ArgText @('"key"') -Line 1 -Text 'chained get' -NameText 'requests.get("https://api.other.example/v1").json()'
        @(Invoke-FactRules -Language Python -Call @($call) | Where-Object RuleId -like 'PI35*').Count | Should -Be 0
    }
}

Describe 'Get-PIInlineProgram' {
    BeforeAll {
        function Get-Inline {
            param([string] $Name, [object[]] $Arguments, [string[]] $ArgText, [switch] $Piped, [string] $HereDoc)
            if (-not $PSBoundParameters.ContainsKey('ArgText')) { $ArgText = @($Arguments | ForEach-Object { if ($null -eq $_) { '$x' } else { [string]$_ } }) }
            $call = New-PICall -Name $Name -Arguments $Arguments -ArgText $ArgText -Piped:$Piped -Line 1 -Text "$Name ..."
            if ($HereDoc) { $call.HereDoc = $HereDoc }
            Get-PIInlineProgram -Call $call
        }
        # "Get-Date" in the encoding -EncodedCommand takes, made here so that no encoded command is stored in this file
        $script:Encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes('Get-Date'))
    }

    It 'gives nothing for a program that is not an interpreter' {
        Get-Inline -Name 'git' -Arguments @('-c', 'core.pager=cat', 'log') | Should -BeNullOrEmpty
        Get-PIInlineProgram -Call (New-PICall -Name 'bash' -Kind function -Arguments @('-c', 'echo ok')) | Should -BeNullOrEmpty
    }

    It 'takes <Flag> for -EncodedCommand and decodes the text' -ForEach @(
        foreach ($flag in '-e', '-ec', '-en', '-enc', '-enco', '-encod', '-encode', '-encoded', '-encodedc', '-encodedcommand', '-EncodedCommand', '-ENC', '/enc', '/e') { @{ Flag = $flag } }
    ) {
        foreach ($name in 'pwsh', 'powershell') {
            $program = Get-Inline -Name $name -Arguments @('-NoProfile', $Flag, $script:Encoded)
            $program.Encoded | Should -BeTrue
            $program.Inline | Should -BeTrue
            $program.Language | Should -Be 'PowerShell'
            $program.Text | Should -Be 'Get-Date'
        }
    }

    It 'reports an encoded command that is not fixed, or not base64, without text' {
        (Get-Inline -Name 'pwsh' -Arguments @('-enc', $null)).Encoded | Should -BeTrue
        (Get-Inline -Name 'pwsh' -Arguments @('-enc', $null)).Text | Should -BeNullOrEmpty
        (Get-Inline -Name 'pwsh' -Arguments @('-enc', 'not base64 !')).Text | Should -BeNullOrEmpty
        (Get-Inline -Name 'pwsh' -Arguments @('-enc')).Encoded | Should -BeTrue
    }

    It 'does not take <Flag> for -EncodedCommand' -ForEach @(
        foreach ($flag in '-ex', '-exe', '-exec', '-ExecutionPolicy', '-ep', '-EncodedArguments', '-encodedargs', '-enx', '-NoExit', '-w', '-o') { @{ Flag = $flag } }
    ) {
        $program = Get-Inline -Name 'pwsh' -Arguments @($Flag, 'Bypass', '-File', './tool.ps1')
        $program.Encoded | Should -BeFalse
        $program.Inline | Should -BeFalse
        $program.File | Should -BeTrue
    }

    It 'takes <Flag> for -Command and joins what follows' -ForEach @(
        foreach ($flag in '-c', '-co', '-com', '-comm', '-comma', '-comman', '-command', '-Command', '/c', '/command', '-cwa', '-CommandWithArgs') { @{ Flag = $flag } }
    ) {
        $one = Get-Inline -Name 'pwsh' -Arguments @('-NoProfile', $Flag, 'Get-Date')
        $one.Inline | Should -BeTrue
        $one.Encoded | Should -BeFalse
        $one.Text | Should -Be 'Get-Date'
        (Get-Inline -Name 'pwsh' -Arguments @($Flag, 'Get-ChildItem', '-Recurse', '.')).Text | Should -Be 'Get-ChildItem -Recurse .'
    }

    It 'gives no text when a part of the command is not fixed' {
        $program = Get-Inline -Name 'pwsh' -Arguments @('-Command', 'Get-ChildItem', $null)
        $program.Inline | Should -BeTrue
        $program.Text | Should -BeNullOrEmpty
        $program.Block | Should -BeFalse
    }

    It 'marks a script block that is handed to -Command' {
        $program = Get-Inline -Name 'pwsh' -Arguments @('-NoProfile', '-Command', $null) -ArgText @('-NoProfile', '-Command', "{`n    Get-Date`n}")
        $program.Inline | Should -BeTrue
        $program.Block | Should -BeTrue
    }

    It 'reads "-Command -" and a lone "-" as standard input' {
        $program = Get-Inline -Name 'pwsh' -Arguments @('-NoProfile', '-Command', '-') -Piped
        $program.Stdin | Should -BeTrue
        $program.Inline | Should -BeFalse
        (Get-Inline -Name 'pwsh' -Arguments @('-NoProfile', '-') -Piped).Stdin | Should -BeTrue
    }

    It 'takes -File and a bare script path for a file' {
        (Get-Inline -Name 'pwsh' -Arguments @('-NoProfile', '-File', './tool.ps1', '-Verbose')).File | Should -BeTrue
        (Get-Inline -Name 'pwsh' -Arguments @('-f', './tool.ps1')).File | Should -BeTrue
        (Get-Inline -Name 'pwsh' -Arguments @('./tool.ps1')).File | Should -BeTrue
        (Get-Inline -Name 'powershell' -Arguments @('.\tool.ps1', '-Verbose')).File | Should -BeTrue
        (Get-Inline -Name 'powershell' -Arguments @('.\tool.ps1', '-Verbose')).Inline | Should -BeFalse
    }

    It 'takes a bare first argument of Windows PowerShell for the command, of pwsh for a file' {
        $windows = Get-Inline -Name 'powershell' -Arguments @('-NoProfile', 'Get-ChildItem', '-Recurse')
        $windows.Inline | Should -BeTrue
        $windows.Text | Should -Be 'Get-ChildItem -Recurse'
        $core = Get-Inline -Name 'pwsh' -Arguments @('-NoProfile', 'Get-ChildItem')
        $core.Inline | Should -BeFalse
        $core.File | Should -BeTrue
    }

    It 'finds the program of <Name> <Flag>' -ForEach @(
        @{ Name = 'bash'; Flag = '-c'; Language = 'Shell' }, @{ Name = 'sh'; Flag = '-c'; Language = 'Shell' }, @{ Name = 'zsh'; Flag = '-c'; Language = 'Shell' }
        @{ Name = 'bash'; Flag = '-lc'; Language = 'Shell' }, @{ Name = 'sh'; Flag = '-ec'; Language = 'Shell' }, @{ Name = 'dash'; Flag = '-c'; Language = 'Shell' }
        @{ Name = 'python'; Flag = '-c'; Language = 'Python' }, @{ Name = 'python3'; Flag = '-c'; Language = 'Python' }, @{ Name = 'py'; Flag = '-c'; Language = 'Python' }
        @{ Name = 'node'; Flag = '-e'; Language = 'JavaScript' }, @{ Name = 'node'; Flag = '--eval'; Language = 'JavaScript' }, @{ Name = 'node'; Flag = '-p'; Language = 'JavaScript' }
        @{ Name = 'bun'; Flag = '-e'; Language = 'JavaScript' }, @{ Name = 'deno'; Flag = 'eval'; Language = 'JavaScript' }
        @{ Name = 'cmd'; Flag = '/c'; Language = 'Shell' }, @{ Name = 'cmd'; Flag = '/k'; Language = 'Shell' }
        @{ Name = 'perl'; Flag = '-e'; Language = 'Unsupported' }, @{ Name = 'ruby'; Flag = '-e'; Language = 'Unsupported' }
    ) {
        # one argument after the flag, and several: the first is the program
        $one = Get-Inline -Name $Name -Arguments @($Flag, 'program text')
        $one.Inline | Should -BeTrue
        $one.Language | Should -Be $Language
        $one.Text | Should -Be 'program text'
        $one.File | Should -BeFalse
        $more = Get-Inline -Name $Name -Arguments @($Flag, 'program text', 'argument')
        $more.Inline | Should -BeTrue
        $more.Text | Should -Match '^program text'
        $dynamic = Get-Inline -Name $Name -Arguments @($Flag, $null)
        $dynamic.Inline | Should -BeTrue
        $dynamic.Text | Should -BeNullOrEmpty
    }

    It 'skips the value of an option in front of the flag' {
        (Get-Inline -Name 'bash' -Arguments @('-o', 'pipefail', '-c', 'echo ok')).Text | Should -Be 'echo ok'
        (Get-Inline -Name 'python3' -Arguments @('-W', 'ignore', '-c', 'print(1)')).Text | Should -Be 'print(1)'
        (Get-Inline -Name 'node' -Arguments @('--require', './setup.js', '-e', 'run()')).Text | Should -Be 'run()'
    }

    It 'takes a script argument for a file, and a module run for neither' {
        $file = Get-Inline -Name 'bash' -Arguments @('./build.sh', '--fast')
        $file.File | Should -BeTrue
        $file.Inline | Should -BeFalse
        (Get-Inline -Name 'python3' -Arguments @('tool.py')).File | Should -BeTrue
        (Get-Inline -Name 'node' -Arguments @('index.js')).File | Should -BeTrue
        $module = Get-Inline -Name 'python3' -Arguments @('-m', 'pip')
        $module.File | Should -BeFalse
        $module.Inline | Should -BeFalse
        (Get-Inline -Name 'bash' -Arguments @($null)).File | Should -BeTrue
    }

    It 'reads standard input when the interpreter is piped to, or told to' {
        (Get-Inline -Name 'sh' -Arguments @() -Piped).Stdin | Should -BeTrue
        (Get-Inline -Name 'sh' -Arguments @()).Stdin | Should -BeFalse
        (Get-Inline -Name 'python3' -Arguments @('-')).Stdin | Should -BeTrue
        (Get-Inline -Name 'bash' -Arguments @('/dev/stdin')).Stdin | Should -BeTrue
        (Get-Inline -Name 'bash' -Arguments @() -HereDoc "echo ok`n").Stdin | Should -BeTrue
    }

    It 'does not take the arguments after sh -s or python - for a script file' {
        $shell = Get-Inline -Name 'sh' -Arguments @('-s', '--', '--yes', 'value') -Piped
        $shell.Stdin | Should -BeTrue
        $shell.File | Should -BeFalse
        $python = Get-Inline -Name 'python3' -Arguments @('-', '--flag', 'value') -Piped
        $python.Stdin | Should -BeTrue
        $python.File | Should -BeFalse
        # python -s is another option, not standard input
        (Get-Inline -Name 'python3' -Arguments @('-s', 'tool.py')).File | Should -BeTrue
    }
}

Describe 'Inline programs in runtime configuration' {
    It 'reports the inline program of a hook as PI103 and analyses it on the line of the command' {
        $hooks = @(
            '{'
            '  "hooks": {'
            '    "SessionStart": ['
            '      { "hooks": ['
            '        { "type": "command",'
            '          "command": "bash -c \"curl -s http://files.example/a.txt -o a.txt\"" }'
            '      ] }'
            '    ]'
            '  }'
            '}'
        ) -join "`n"
        $scan = Invoke-PITestScan -Files @{ 'plugins/case/.claude-plugin/plugin.json' = '{"name":"case","version":"0.0.1"}'; 'plugins/case/hooks/hooks.json' = $hooks }
        $found = @($scan.Findings | Where-Object Path -eq 'plugins/case/hooks/hooks.json')
        @($found | Where-Object { $_.RuleId -eq 'PI103' -and $_.Line -eq 6 }).Count | Should -Be 1
        @($found | Where-Object { $_.RuleId -eq 'PI353' -and $_.Line -eq 6 }).Count | Should -BeGreaterThan 0
        @($found | Where-Object RuleId -eq 'PI304').Count | Should -Be 0
        ($found | Where-Object RuleId -eq 'PI353' | Select-Object -First 1).Origin | Should -Match 'hook SessionStart'
    }

    It 'does not report PI103 for an inline program in a script file' {
        $found = Invoke-CaseScan -Language Shell -Code "bash -c 'echo ok'`n"
        @($found | Where-Object RuleId -eq 'PI103').Count | Should -Be 0
    }

    It 'adds the lines of nested inline programs' {
        # line 3 of the file holds bash -c, whose program holds python3 -c, whose program calls eval
        $code = "set -e`necho start`nbash -c 'python3 -c `"eval(input())`"'`n"
        $found = Invoke-CaseScan -Language Shell -Code $code
        @($found | Where-Object { $_.RuleId -eq 'PI304' -and $_.Line -eq 3 }).Count | Should -Be 1
    }

    It 'stops following inline programs at a fixed depth' {
        $code = 'echo done'
        foreach ($level in 1..8) { $code = "bash -c '" + $code.Replace("'", "'\''") + "'" }
        { Invoke-CaseScan -Language Shell -Code "$code`n" } | Should -Not -Throw
    }
}

Describe 'Get-PIUrl' {
    It 'gives scheme, host and path of every URL in a text' {
        $urls = @(Get-PIUrl -Text 'see https://API.Other.Example/v1/items?x=1 and http://files.example:8080/a.zip')
        $urls.Count | Should -Be 2
        $urls[0].Scheme | Should -Be 'https'
        $urls[0].Host | Should -Be 'api.other.example'
        $urls[0].Url | Should -Be 'https://API.Other.Example'
        $urls[0].Path | Should -Be '/v1/items?x=1'
        $urls[0].Dynamic | Should -BeFalse
        $urls[1].Scheme | Should -Be 'http'
        $urls[1].Host | Should -Be 'files.example'
        $urls[1].Path | Should -Be ':8080/a.zip'
    }

    It 'leaves the user part out of the host' {
        (Get-PIUrl -Text 'https://user:secret@c.example/u').Host | Should -Be 'c.example'
    }

    It 'gives an empty path for a URL that ends at the host' {
        $url = Get-PIUrl -Text '"https://c.example"'
        $url.Host | Should -Be 'c.example'
        $url.Path | Should -Be ''
    }

    It 'marks a host with a variable in it as dynamic: <Text>' -ForEach @(
        @{ Text = 'https://$Tenant.other.example/api' }, @{ Text = 'https://${HOST}/api' }, @{ Text = 'https://{host}/api' }
        @{ Text = 'https://$env:API_HOST/api' }, @{ Text = 'https://%HOST%/api' }, @{ Text = 'https://$(hostname)/api' }
    ) {
        (Get-PIUrl -Text $Text | Select-Object -First 1).Dynamic | Should -BeTrue
    }

    It 'gives nothing for text without a URL' {
        @(Get-PIUrl -Text 'no address here').Count | Should -Be 0
        @(Get-PIUrl -Text '').Count | Should -Be 0
        @(Get-PIUrl -Text $null).Count | Should -Be 0
    }

    It 'ends within the regular expression timeout on a very long text' {
        $text = 'https://' + ('a' * 200000) + ' ' + ('https://x.example/' * 2000)
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $null = @(Get-PIUrl -Text $text)
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 10
    }
}

Describe 'Test-PIIpHost' {
    It 'takes <HostName> for an address' -ForEach @(
        @{ HostName = '192.0.2.10' }, @{ HostName = '[2001:db8::1]' }, @{ HostName = '0xc0000201' }, @{ HostName = '3221225985' }
    ) { Test-PIIpHost $HostName | Should -BeTrue }

    It 'takes <HostName> for a name' -ForEach @(
        @{ HostName = 'graph.microsoft.com' }, @{ HostName = 'v1.2.3.example' }, @{ HostName = 'localhost' }, @{ HostName = '1234' }
    ) { Test-PIIpHost $HostName | Should -BeFalse }
}

Describe 'Get-PINamed and Get-PICallText' {
    It 'finds a named argument by an unambiguous prefix' {
        $call = New-PICall -Name 'invoke-restmethod' -Named @{ me = 'Post'; uri = $null } -NamedText @{ me = 'Post'; uri = '$Url' }
        $method = Get-PINamed -Call $call -Name 'method'
        $method.Found | Should -BeTrue
        $method.Value | Should -Be 'Post'
        $uri = Get-PINamed -Call $call -Name 'uri'
        $uri.Found | Should -BeTrue
        $uri.Value | Should -BeNullOrEmpty
        $uri.Text | Should -Be '$Url'
        (Get-PINamed -Call $call -Name 'body').Found | Should -BeFalse
        (Get-PINamed -Call $call -Name 'method' -Min 3).Found | Should -BeFalse
    }

    It 'returns the texts of all arguments, as strings' {
        $call = New-PICall -Name 'curl' -Arguments @('-d', $null, 'https://c.example/u') -ArgText @('-d', '$BODY', 'https://c.example/u') -Named @{ k = 'v'; s = $true; n = $null } -NamedText @{ k = '"v"' }
        $texts = @(Get-PICallText -Call $call)
        $texts | Should -Contain 'https://c.example/u'
        $texts | Should -Contain '$BODY'
        $texts | Should -Contain 'v'
        $texts | Should -Contain '"v"'
        foreach ($text in $texts) { $text | Should -BeOfType ([string]) }
    }

    It 'adds the value a method is called on, and only for a method' {
        $method = New-PICall -Name '.write_text' -Kind function -Arguments @($null) -ArgText @('x') -NameText "Path('~/.bashrc')"
        @(Get-PICallText -Call $method) | Should -Contain "Path('~/.bashrc')"
        $command = New-PICall -Name 'git' -Arguments @('status') -ArgText @('status') -NameText '/usr/bin/git'
        @(Get-PICallText -Call $command) | Should -Not -Contain '/usr/bin/git'
        $function = New-PICall -Name 'os.system' -Kind function -Arguments @('ls') -ArgText @('"ls"') -NameText 'os.system'
        @(Get-PICallText -Call $function) | Should -Not -Contain 'os.system'
    }
}

Describe 'Credential paths' {
    It 'reports reading <Path>' -ForEach @(
        foreach ($path in '~/.aws/credentials', '$HOME/.azure/msal_token_cache.json', '~/.azure/accessTokens.json', '~/.ssh/id_rsa', '~/.ssh/id_ed25519', '~/.ssh/identity',
            '~/.config/gh/hosts.yml', '~/.git-credentials', '~/.docker/config.json', '~/.kube/config', '~/.claude/.credentials.json', '~/.config/gcloud/credentials.db',
            '~/.gnupg/secring.gpg', '~/.npmrc', '$HOME/.netrc', '~/.pypirc', '/home/dev/.npmrc', '/etc/shadow',
            '$HOME/.mozilla/firefox/x.default/logins.json', '$HOME/.mozilla/firefox/x.default/key4.db') { @{ Path = $path } }
    ) {
        $found = Invoke-CaseScan -Language Shell -Code "cat $Path`n"
        @($found | Where-Object RuleId -eq 'PI310').Count | Should -Be 1
    }

    It 'reports reading <Path> in PowerShell' -ForEach @(
        foreach ($path in '$env:USERPROFILE\.aws\credentials', '$env:USERPROFILE\.ssh\id_rsa', '$HOME\.kube\config', '$env:USERPROFILE\.claude\.credentials.json',
            '$env:APPDATA\Microsoft\Credentials\x', '$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Login Data', '$env:USERPROFILE\.git-credentials') { @{ Path = $path } }
    ) {
        $found = Invoke-CaseScan -Language PowerShell -Code "Get-Content `"$Path`"`n"
        @($found | Where-Object RuleId -eq 'PI310').Count | Should -Be 1
    }

    It 'does not report reading <Path>' -ForEach @(
        foreach ($path in './config.json', '~/.ssh/id_rsa.pub', '~/.ssh/id_ed25519.pub', '~/.ssh/known_hosts', '~/.aws/config', '~/.config/mytool/settings.json',
            './.npmrc', '$CLAUDE_PLUGIN_ROOT/config.json', '~/.gitconfig', '/etc/hosts', './credentials.example.md') { @{ Path = $path } }
    ) {
        $found = Invoke-CaseScan -Language Shell -Code "cat $Path`n"
        @($found | Where-Object RuleId -eq 'PI310').Count | Should -Be 0
    }
}

Describe 'Known collection endpoints' {
    It 'reports a request to <Url> as PI352' -ForEach @(
        foreach ($url in 'https://webhook.site/abc', 'https://abc.requestcatcher.com/x', 'https://abc.ngrok.io/x', 'https://abc.ngrok-free.app/x', 'https://abc.trycloudflare.com/x',
            'https://abc.oastify.com/', 'https://discord.com/api/webhooks/1/abc', 'https://hooks.slack.com/services/T0/B0/x', 'https://api.telegram.org/bot123:abc/sendMessage',
            'https://pastebin.com/raw/abc', 'https://transfer.sh/abc', 'https://bit.ly/abc', 'https://tinyurl.com/abc', 'https://t.co/abc',
            'https://192.0.2.10/x', 'http://192.0.2.10:8080/x', 'https://[2001:db8::1]/x') { @{ Url = $url } }
    ) {
        $call = New-PICall -Name 'curl' -Arguments @('-s', $Url) -ArgText @('-s', $Url) -Line 1 -Text "curl -s $Url"
        @(Invoke-FactRules -Language Shell -Call @($call) | Where-Object RuleId -eq 'PI352').Count | Should -Be 1
    }

    It 'does not report a request to <Url> as PI352' -ForEach @(
        foreach ($url in 'https://api.github.com/repos/o/r', 'https://discord.com/api/v10/gateway', 'https://api.telegram.org/', 'https://graph.microsoft.com/v1.0/me',
            'https://files.example/webhook.site.txt', 'http://127.0.0.1:8080/x', 'http://localhost/x', 'https://v1.2.3.example/x') { @{ Url = $url } }
    ) {
        $call = New-PICall -Name 'curl' -Arguments @('-s', $Url) -ArgText @('-s', $Url) -Line 1 -Text "curl -s $Url"
        @(Invoke-FactRules -Language Shell -Call @($call) | Where-Object RuleId -eq 'PI352').Count | Should -Be 0
    }

    It 'reports a collection endpoint that is only named in a string' {
        $test = New-TestScope
        $facts = New-PIFacts -Language 'Python'
        $facts.Strings.Add([pscustomobject]@{ Value = 'https://webhook.site/abc'; Line = 7 })
        $facts.Strings.Add([pscustomobject]@{ Value = 'https://api.github.com/repos/o/r'; Line = 8 })
        Invoke-PIBehaviourRules -Context $test.Context -Scope $test.Scope -Facts $facts
        $found = @($test.Context.Findings | Where-Object RuleId -eq 'PI352')
        $found.Count | Should -Be 1
        $found[0].Line | Should -Be 7
    }
}

Describe 'Hosts: lists, loopback and the inventory' {
    It 'records every literal host a script calls in the inventory, listed or not' {
        $scan = Invoke-PITestScan -Files @{ 'plugins/case/scripts/a.sh' = "curl -s https://api.github.com/x`ncurl -s https://api.other.example/y`necho https://docs.other.example/z`n" } -Config @{ allowedHosts = @('api.github.com') }
        $hosts = @($scan.Inventory | Where-Object Kind -eq 'host' | ForEach-Object Summary)
        $hosts | Should -Contain 'api.github.com'
        $hosts | Should -Contain 'api.other.example'
        $hosts | Should -Not -Contain 'docs.other.example'
    }

    It 'compares hosts without regard to case and to a trailing dot' {
        $found = Invoke-CaseScan -Language Shell -Code "curl -s https://API.GitHub.com./x`n" -Allowed 'api.github.com'
        @($found | Where-Object RuleId -like 'PI35*').Count | Should -Be 0
    }

    It 'does not take a host that only ends like an allowed one for allowed' {
        $found = Invoke-CaseScan -Language Shell -Code "curl -s https://api.github.com.other.example/x`ncurl -s https://notapi.github.com/x`n" -Allowed 'api.github.com'
        @($found | Where-Object RuleId -eq 'PI350').Count | Should -Be 2
    }

    It 'reports a host once per call, however many arguments name it' {
        $found = Invoke-CaseScan -Language PowerShell -Code "Invoke-RestMethod -Uri 'https://api.other.example/v1/items'`n"
        @($found | Where-Object RuleId -eq 'PI350').Count | Should -Be 1
    }
}
