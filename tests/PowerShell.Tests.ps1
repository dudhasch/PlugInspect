# Tests of the PowerShell front end (src/Parsers/PowerShell.ps1): ConvertTo-PIPowerShellAst and
# Get-PIPowerShellFacts.
# Every input is an inline string of harmless commands. Hosts are under .example. Nothing here
# is run: the text only goes through the language parser. The rules that read these facts,
# and the forms an antivirus product would object to, are in Behaviour.Tests.ps1 and its case
# files.

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')

    function Get-PsFacts {
        param([Parameter(Mandatory)] [AllowEmptyString()] [string[]] $Line, [int] $LineOffset = 0)
        Get-PIPowerShellFacts -Text ($Line -join "`n") -LineOffset $LineOffset
    }

    function Get-PsCall {
        # The calls with one name in a piece of PowerShell, given as lines.
        param([Parameter(Mandatory)] [AllowEmptyString()] [string[]] $Line, [Parameter(Mandatory)] [AllowEmptyString()] [string] $Name)
        @((Get-PIPowerShellFacts -Text ($Line -join "`n")).Calls | Where-Object Name -eq $Name)
    }
}

Describe 'ConvertTo-PIPowerShellAst' {
    It 'returns the tree, the tokens, the errors, the using lines and the text that was parsed' {
        $parsed = ConvertTo-PIPowerShellAst -Text "Get-Date`nGet-Item ."
        $parsed.Ast | Should -BeOfType ([System.Management.Automation.Language.ScriptBlockAst])
        $parsed.Tokens.Count | Should -BeGreaterThan 3
        $parsed.Errors.Count | Should -Be 0
        $parsed.Usings.Count | Should -Be 0
        $parsed.Text | Should -Be "Get-Date`nGet-Item ."
    }

    It 'parses empty text' {
        $parsed = ConvertTo-PIPowerShellAst -Text ''
        $parsed.Errors.Count | Should -Be 0
        $parsed.Ast.EndBlock.Statements.Count | Should -Be 0
    }

    It 'blanks a using <Kind> line and lists it' -ForEach @(
        @{ Kind = 'module'; Line = 'using module .\lib\Tools.psm1'; Target = '.\lib\Tools.psm1' }
        @{ Kind = 'module'; Line = 'using module Az.Accounts'; Target = 'Az.Accounts' }
        @{ Kind = 'module'; Line = 'using module "C:\nonexistent\My Tools\x.psm1"'; Target = 'C:\nonexistent\My Tools\x.psm1' }
        @{ Kind = 'module'; Line = "using module '..\shared\x.psm1';"; Target = '..\shared\x.psm1' }
        @{ Kind = 'module'; Line = '  USING   MODULE   \\192.0.2.1\share\m.psm1  '; Target = '\\192.0.2.1\share\m.psm1' }
        @{ Kind = 'assembly'; Line = 'using assembly .\bin\Native.dll'; Target = '.\bin\Native.dll' }
        @{ Kind = 'assembly'; Line = 'using assembly System.Windows.Forms'; Target = 'System.Windows.Forms' }
    ) {
        $text = "# header`n$Line`nGet-Date"
        $parsed = ConvertTo-PIPowerShellAst -Text $text
        $parsed.Usings.Count | Should -Be 1
        $parsed.Usings[0].Kind | Should -Be $Kind
        $parsed.Usings[0].Target | Should -Be $Target
        $parsed.Usings[0].Line | Should -Be 2
        # the parser saw blanks where the line was: same length, so every position stays the same
        $parsed.Text.Length | Should -Be $text.Length
        ($parsed.Text -split "`n")[1] | Should -Match '^\s*$'
        $parsed.Ast.UsingStatements.Count | Should -Be 0
        $parsed.Errors.Count | Should -Be 0
    }

    It 'lists several using lines with their own line numbers' {
        $parsed = ConvertTo-PIPowerShellAst -Text "using module A`nusing assembly B.dll`n`nusing module C`nGet-Date"
        @($parsed.Usings | ForEach-Object Line) | Should -Be @(1, 2, 4)
        @($parsed.Usings | ForEach-Object Kind) | Should -Be @('module', 'assembly', 'module')
        $parsed.Ast.UsingStatements.Count | Should -Be 0
    }

    It 'leaves using namespace alone: it names no file' {
        $parsed = ConvertTo-PIPowerShellAst -Text "using namespace System.IO`n[File]::Exists('x')"
        $parsed.Usings.Count | Should -Be 0
        $parsed.Ast.UsingStatements.Count | Should -Be 1
        $parsed.Errors.Count | Should -Be 0
    }

    It 'does not take the word using elsewhere for a using line' {
        $parsed = ConvertTo-PIPowerShellAst -Text "Write-Output 'using module x'`n`$using = 1`n# using module y`nInvoke-Command { `$using:path }"
        $parsed.Usings.Count | Should -Be 0
    }

    It 'reads Windows line ends like Unix ones' {
        $parsed = ConvertTo-PIPowerShellAst -Text "using module A`r`nGet-Date`r`n"
        $parsed.Usings.Count | Should -Be 1
        $parsed.Usings[0].Target | Should -Be 'A'
        $parsed.Errors.Count | Should -Be 0
    }

    It 'reports syntax errors with their position and still returns a tree' {
        $parsed = ConvertTo-PIPowerShellAst -Text "Get-Date`nfunction f { Get-Item .`n"
        $parsed.Errors.Count | Should -BeGreaterThan 0
        $parsed.Errors[0].Extent.StartLineNumber | Should -Be 2
        $parsed.Ast | Should -Not -BeNullOrEmpty
    }
}

Describe 'Static only: a scanned script cannot make the parser read other files' {
    It 'does not load the module a using line names, and lists the line' {
        $folder = Join-Path $TestDrive 'canary'
        $null = New-Item -ItemType Directory -Path $folder
        $marker = Join-Path $TestDrive 'CANARY-MARKER.txt'
        # a module that leaves a marker as soon as anything loads it
        Set-Content -LiteralPath (Join-Path $folder 'canary.psm1') -Value "Set-Content -LiteralPath '$marker' -Value 'canary.psm1 was loaded'`nclass Canary { [string] `$Name }`n"
        $script = "using module .\canary.psm1`n`$c = [Canary]::new()`nGet-Date`n"
        Set-Content -LiteralPath (Join-Path $folder 'run.ps1') -Value $script

        Push-Location -LiteralPath $folder
        try {
            # the current location is where the parser would look for .\canary.psm1
            (Get-Location).Path | Should -Be (Resolve-Path -LiteralPath $folder).Path
            $facts = Get-PIPowerShellFacts -Text $script
            $parsed = ConvertTo-PIPowerShellAst -Text $script
        }
        finally { Pop-Location }

        Test-Path -LiteralPath $marker | Should -BeFalse -Because 'a marker means the parser loaded the module that the scanned script names'
        $facts.Extra.Usings.Count | Should -Be 1
        $facts.Extra.Usings[0].Kind | Should -Be 'module'
        $facts.Extra.Usings[0].Target | Should -Be '.\canary.psm1'
        $facts.Extra.Usings[0].Line | Should -Be 1
        # the rest of the script was still analysed
        @($facts.Calls | Where-Object Name -eq 'get-date').Count | Should -Be 1
        @($facts.Calls | Where-Object Name -eq 'canary.new').Count | Should -Be 1
        # the parser never saw the line
        $parsed.Text | Should -Not -Match 'using\s+module'
        $parsed.Ast.UsingStatements.Count | Should -Be 0
        Get-Module canary | Should -BeNullOrEmpty
    }

    It 'does not load the assembly a using line names' {
        $facts = Get-PIPowerShellFacts -Text "using assembly C:\nonexistent\Nothing.dll`nGet-Date"
        $facts.Extra.Usings.Count | Should -Be 1
        $facts.Extra.Usings[0].Kind | Should -Be 'assembly'
        $facts.ParseErrors.Count | Should -Be 0 -Because 'the parser would report a missing assembly if it had looked for it'
        @($facts.Calls | Where-Object Name -eq 'get-date').Count | Should -Be 1
    }

    It 'reports a using assembly line and a using module line that leaves the plugin when a script is scanned' {
        $scan = Invoke-PITestScan -Files @{ 'plugins/case/scripts/a.ps1' = "using assembly .\bin\Native.dll`nusing module ..\..\other\x.psm1`nusing module .\lib.psm1`nGet-Date`n" }
        $found = @($scan.Findings | Where-Object Path -eq 'plugins/case/scripts/a.ps1')
        @($found | Where-Object { $_.RuleId -eq 'PI002' -and $_.Line -eq 1 }).Count | Should -Be 1
        @($found | Where-Object { $_.RuleId -eq 'PI004' -and $_.Line -eq 2 }).Count | Should -Be 1
        @($found | Where-Object { $_.Line -eq 3 }).Count | Should -Be 0
    }
}

Describe 'Get-PIPowerShellFacts: the shape of the facts' {
    It 'returns the common fact model' {
        $facts = Get-PsFacts 'Get-ChildItem -Path . -Recurse'
        $facts.Language | Should -Be 'PowerShell'
        $facts.ParseErrors.Count | Should -Be 0
        $facts.Calls.Count | Should -Be 1
        $call = $facts.Calls[0]
        $call.Name | Should -Be 'get-childitem'
        $call.Kind | Should -Be 'command'
        $call.Dynamic | Should -BeFalse
        $call.Piped | Should -BeFalse
        $call.Obscured | Should -BeFalse
        $call.Line | Should -Be 1
        $call.Text | Should -Be 'Get-ChildItem -Path . -Recurse'
        $call.NameText | Should -Be 'Get-ChildItem'
        @($call.Args).Count | Should -Be 0
        @($call.Taint).Count | Should -Be 0
        $call.Named | Should -BeOfType ([hashtable])
        $call.Named['path'] | Should -Be '.'
        $call.Named['recurse'] | Should -BeTrue
    }

    It 'returns facts without calls for empty text' {
        $facts = Get-PIPowerShellFacts -Text ''
        $facts.Calls.Count | Should -Be 0
        $facts.ParseErrors.Count | Should -Be 0
    }

    It 'keeps the tree, the tokens, the using lines and the function names in Extra' {
        $facts = Get-PsFacts 'using module X', 'function Get-Thing { 1 }', 'function script:log($m) { $m }', 'Get-Thing'
        $facts.Extra.Ast | Should -BeOfType ([System.Management.Automation.Language.ScriptBlockAst])
        $facts.Extra.Tokens.Count | Should -BeGreaterThan 3
        $facts.Extra.Usings.Count | Should -Be 1
        @($facts.Extra.Functions) | Should -Be @('get-thing', 'log')
    }

    It 'gives a command call its syntax node, for the rules that look at what surrounds it' {
        $call = (Get-PsCall 'if ($x) { Remove-Item ./a }' -Name 'remove-item')[0]
        $call.Ast | Should -BeOfType ([System.Management.Automation.Language.CommandAst])
        $call.Ast.Parent.Parent | Should -BeOfType ([System.Management.Automation.Language.StatementBlockAst])
        $call.Ast.Parent.Parent.Parent | Should -BeOfType ([System.Management.Automation.Language.IfStatementAst])
    }

    It 'collects quoted strings with their lines, and no bare words' {
        $facts = Get-PsFacts 'Write-Output "one $x"', "Write-Output 'two' three", '$h = @"', 'here', '"@'
        $values = @($facts.Strings | ForEach-Object Value)
        $values | Should -Contain 'one $x'
        $values | Should -Contain 'two'
        $values | Should -Contain 'here'
        $values | Should -Not -Contain 'three'
        ($facts.Strings | Where-Object Value -eq 'two').Line | Should -Be 2
    }
}

Describe 'Get-PIPowerShellFacts: canonical names' {
    It 'writes a cmdlet name in lower case' {
        (Get-PsCall 'GET-chilDITEM .' -Name 'get-childitem').Count | Should -Be 1
    }

    It 'resolves the alias <Alias> to <Name>' -ForEach @(
        @{ Alias = 'irm'; Name = 'invoke-restmethod' }, @{ Alias = 'iwr'; Name = 'invoke-webrequest' }, @{ Alias = 'gc'; Name = 'get-content' }
        @{ Alias = 'cat'; Name = 'get-content' }, @{ Alias = 'type'; Name = 'get-content' }, @{ Alias = 'gci'; Name = 'get-childitem' }
        @{ Alias = 'ls'; Name = 'get-childitem' }, @{ Alias = 'dir'; Name = 'get-childitem' }, @{ Alias = 'ri'; Name = 'remove-item' }
        @{ Alias = 'rm'; Name = 'remove-item' }, @{ Alias = 'del'; Name = 'remove-item' }, @{ Alias = 'cp'; Name = 'copy-item' }
        @{ Alias = 'mv'; Name = 'move-item' }, @{ Alias = 'saps'; Name = 'start-process' }, @{ Alias = 'start'; Name = 'start-process' }
        @{ Alias = 'icm'; Name = 'invoke-command' }, @{ Alias = 'ipmo'; Name = 'import-module' }, @{ Alias = 'echo'; Name = 'write-output' }
        @{ Alias = 'sal'; Name = 'set-alias' }, @{ Alias = 'gcm'; Name = 'get-command' }, @{ Alias = 'scb'; Name = 'set-clipboard' }
        @{ Alias = 'gcb'; Name = 'get-clipboard' }, @{ Alias = 'sls'; Name = 'select-string' }, @{ Alias = 'tee'; Name = 'tee-object' }
        @{ Alias = 'IRM'; Name = 'invoke-restmethod' }, @{ Alias = 'Gci'; Name = 'get-childitem' }
    ) {
        $call = @(Get-PsCall "$Alias x" -Name $Name)
        $call.Count | Should -Be 1
        $call[0].NameText | Should -Be $Alias
    }

    It 'resolves the alias of Invoke-Expression' {
        # written in pieces: see the note at the top of Behaviour.Tests.ps1
        $name = Get-PIPsCommandName -Name (Expand-PIFixtureText -Text '{{pi:i|ex}}')
        $name | Should -Be (Expand-PIFixtureText -Text 'invoke-{{pi:express|ion}}')
    }

    It 'resolves % and ? in a pipeline' {
        $facts = Get-PsFacts 'Get-ChildItem | ? { $_.Length -gt 0 } | % { $_.Name }'
        @($facts.Calls | ForEach-Object Name) | Should -Be @('get-childitem', 'where-object', 'foreach-object')
    }

    It 'takes the module prefix off a module-qualified name' {
        $call = @(Get-PsCall 'Microsoft.PowerShell.Management\Get-ChildItem .' -Name 'get-childitem')
        $call.Count | Should -Be 1
        $call[0].NameText | Should -Be 'Microsoft.PowerShell.Management\Get-ChildItem'
        (Get-PsCall 'Microsoft.Graph.Authentication\Connect-MgGraph -Scopes x' -Name 'connect-mggraph').Count | Should -Be 1
    }

    It 'names a program by its base name without .exe: <Text>' -ForEach @(
        @{ Text = 'git status'; Name = 'git' }, @{ Text = 'git.exe status'; Name = 'git' }, @{ Text = 'C:\tools\Terraform.EXE plan'; Name = 'terraform' }
        @{ Text = '/usr/local/bin/terraform plan'; Name = 'terraform' }, @{ Text = '& "C:\Program Files\Git\bin\git.exe" status'; Name = 'git' }
        @{ Text = '& ''git'' status'; Name = 'git' }, @{ Text = './tool.ps1 -Verbose'; Name = 'tool.ps1' }, @{ Text = '. ./common.ps1'; Name = 'common.ps1' }
        @{ Text = 'curl.exe -s https://a.example/x'; Name = 'curl' }, @{ Text = 'tool.cmd /x'; Name = 'tool' }
    ) {
        (Get-PsCall $Text -Name $Name).Count | Should -Be 1
    }

    It 'names a command started through an unknown variable & or .' {
        $call = (Get-PsCall '& $tool --version' -Name '&')[0]
        $call.NameText | Should -Be '$tool'
        $call.Dynamic | Should -BeTrue
        $call.Args | Should -Be @('--version')
        (Get-PsCall '. $script' -Name '.').Count | Should -Be 1
    }

    It 'resolves an alias that the script sets, written as <Text>' -ForEach @(
        @{ Text = 'Set-Alias fetch Invoke-RestMethod' }, @{ Text = 'Set-Alias -Name fetch -Value Invoke-RestMethod' }
        @{ Text = 'New-Alias -Name fetch -Value Invoke-RestMethod' }, @{ Text = 'sal fetch irm' }, @{ Text = 'Set-Alias -Value Invoke-RestMethod -Name fetch' }
        @{ Text = 'Set-Alias fetch -Value Invoke-RestMethod -Scope Script' }
    ) {
        $call = @(Get-PsCall $Text, 'fetch https://a.example/x' -Name 'invoke-restmethod')
        $call.Count | Should -Be 1
        $call[0].NameText | Should -Be 'fetch'
        $call[0].Line | Should -Be 2
        $call[0].Args | Should -Be @('https://a.example/x')
    }

    It 'follows an alias of an alias, and stops on a loop of aliases' {
        (Get-PsCall 'Set-Alias one Invoke-RestMethod', 'Set-Alias two one', 'two https://a.example/x' -Name 'invoke-restmethod').Count | Should -Be 1
        { Get-PsFacts 'Set-Alias a b', 'Set-Alias b a', 'a x' } | Should -Not -Throw
    }

    It 'does not resolve an alias before the line that sets it' {
        (Get-PsCall 'fetch https://a.example/x', 'Set-Alias fetch Invoke-RestMethod' -Name 'invoke-restmethod').Count | Should -Be 0
    }

    It 'resolves a command fetched with Get-Command and started through the variable' {
        $call = @(Get-PsCall '$c = Get-Command Invoke-RestMethod', '& $c https://a.example/x' -Name 'invoke-restmethod')
        $call.Count | Should -Be 1
        $call[0].Line | Should -Be 2
        $call[0].Taint | Should -Contain 'assembled'
        $call[0].ExecTaint | Should -Contain 'assembled'
        (Get-PsCall '$c = gcm -Name Invoke-RestMethod', '& $c https://a.example/x' -Name 'invoke-restmethod').Count | Should -Be 1
    }

    It 'resolves a command named by a variable that is assigned once' {
        $call = @(Get-PsCall '$git = ''git''', '& $git status' -Name 'git')
        $call.Count | Should -Be 1
        $call[0].NameText | Should -Be '$git'
        $call[0].Taint | Should -Not -Contain 'assembled' -Because 'a plain literal in a variable is not a name built from pieces'
        @($call[0].ExecTaint).Count | Should -Be 0
    }

    It 'marks a command name written with escape characters as obscured' {
        $call = (Get-PsFacts 'Get-Chi`ldItem .').Calls[0]
        $call.Obscured | Should -BeTrue
        $call.Name | Should -Be 'get-childitem'
        (Get-PsFacts "Get-ChildItem ``", '  -Recurse').Calls[0].Obscured | Should -BeFalse
        (Get-PsFacts '& "C:\Program Files\x`y\tool.exe"').Calls[0].Obscured | Should -BeFalse
    }
}

Describe 'Get-PIPowerShellFacts: constant folding' {
    It 'folds <Text> to <Value>' -ForEach @(
        @{ Text = "'https://a.example' + '/x'"; Value = 'https://a.example/x' }
        @{ Text = "'a' + 'b' + 'c'"; Value = 'abc' }
        @{ Text = "'{0}/{1}' -f 'https://a.example', 'x'"; Value = 'https://a.example/x' }
        @{ Text = "'{1}{0}' -f 'b', 'a'"; Value = 'ab' }
        @{ Text = "'a', 'b', 'c' -join '/'"; Value = 'a/b/c' }
        @{ Text = "@('a', 'b') -join ''"; Value = 'ab' }
        @{ Text = "-join ('a', 'b', 'c')"; Value = 'abc' }
        @{ Text = '[char]65'; Value = 'A' }
        @{ Text = "[string][char]71 + [char]101 + 't'"; Value = 'Get' }
        @{ Text = '-join [char[]](71, 101, 116)'; Value = 'Get' }
        @{ Text = "[string]::Concat('a', 'b')"; Value = 'ab' }
        @{ Text = "[string]::Join('-', 'a', 'b')"; Value = 'a-b' }
        @{ Text = "'aXb'.Replace('X', '-')"; Value = 'a-b' }
        @{ Text = "'ABC'.ToLower()"; Value = 'abc' }
        @{ Text = "'abc'.ToUpper()"; Value = 'ABC' }
        @{ Text = "' a '.Trim()"; Value = 'a' }
        @{ Text = "'a'.ToString()"; Value = 'a' }
        @{ Text = "('Get-' + 'Date ').Trim().ToLower()"; Value = 'get-date' }
        @{ Text = "('a' + 'b')"; Value = 'ab' }
        @{ Text = '"plain"'; Value = 'plain' }
        @{ Text = '"a$(''b'')c"'; Value = 'abc' }
        @{ Text = '42'; Value = '42' }
        @{ Text = '$true'; Value = 'True' }
        @{ Text = '$false'; Value = 'False' }
    ) {
        $call = (Get-PsCall "Write-Output ($Text)" -Name 'write-output')[0]
        $call.Args[0] | Should -BeExactly $Value
        $call.Dynamic | Should -BeFalse
    }

    It 'does not fold <Text>' -ForEach @(
        @{ Text = "'a' + `$x" }, @{ Text = '"a$x"' }, @{ Text = "'{0}' -f `$x" }, @{ Text = "`$x, 'b' -join ''" }, @{ Text = '[char]$n' }
        @{ Text = "'a' * 3" }, @{ Text = 'Get-Date' }, @{ Text = '$env:HOME' }, @{ Text = "`$x.Replace('a', 'b')" }, @{ Text = "[IO.Path]::Combine('a', 'b')" }
    ) {
        $call = (Get-PsCall "Write-Output ($Text)" -Name 'write-output')[0]
        $call.Args[0] | Should -BeNullOrEmpty
        $call.Dynamic | Should -BeTrue
        $call.ArgText[0] | Should -Be "($Text)"
    }

    It 'folds a variable that is assigned once from fixed text' {
        $call = (Get-PsCall '$u = ''https://a.example/x''', 'Invoke-RestMethod $u' -Name 'invoke-restmethod')[0]
        $call.Args[0] | Should -Be 'https://a.example/x'
        $call.ArgText[0] | Should -Be '$u'
        $call.Dynamic | Should -BeFalse
    }

    It 'folds a variable inside a string and a variable built from another' {
        $call = (Get-PsCall '$base = ''https://a.example''', '$u = "$base/v1"', 'Invoke-RestMethod "$u/items" -Method Get' -Name 'invoke-restmethod')[0]
        $call.Args[0] | Should -Be 'https://a.example/v1/items'
    }

    It 'folds a typed and a scoped assignment' {
        (Get-PsCall '[string] $u = ''https://a.example/x''', 'Invoke-RestMethod $u' -Name 'invoke-restmethod')[0].Args[0] | Should -Be 'https://a.example/x'
    }

    It 'does not fold a variable that <Why>' -ForEach @(
        @{ Why = 'is assigned twice'; Lines = @('$u = ''https://a.example/x''', '$u = ''https://b.example/y''', 'Invoke-RestMethod $u') }
        @{ Why = 'is assigned again later'; Lines = @('$u = ''https://a.example/x''', 'Invoke-RestMethod $u', '$u = $other') }
        @{ Why = 'is added to'; Lines = @('$u = ''https://a.example/x''', '$u += $path', 'Invoke-RestMethod $u') }
        @{ Why = 'is a parameter'; Lines = @('param($u = ''https://a.example/x'')', 'Invoke-RestMethod $u') }
        @{ Why = 'is a loop variable'; Lines = @('foreach ($u in ''https://a.example/x'', ''https://b.example/y'') { Invoke-RestMethod $u }') }
        @{ Why = 'is never assigned'; Lines = @('Invoke-RestMethod $u') }
        @{ Why = 'is assigned from a command'; Lines = @('$u = Get-Content ./url.txt', 'Invoke-RestMethod $u') }
    ) {
        $call = (Get-PsCall $Lines -Name 'invoke-restmethod')[0]
        $call.Args[0] | Should -BeNullOrEmpty
        $call.Dynamic | Should -BeTrue
    }

    It 'resolves a command name built with <Text> and marks it as assembled' -ForEach @(
        @{ Text = "('Get-' + 'Date')" }, @{ Text = "('{0}-{1}' -f 'Get', 'Date')" }, @{ Text = "(('Get', 'Date') -join '-')" }
        @{ Text = "([string][char]71 + 'et-Date')" }, @{ Text = '"Get-$(''Date'')"' }
    ) {
        $call = @(Get-PsCall "& $Text -Format o" -Name 'get-date')
        $call.Count | Should -Be 1
        $call[0].Taint | Should -Contain 'assembled'
        $call[0].ExecTaint | Should -Contain 'assembled'
        $call[0].NameText | Should -Be $Text
        $call[0].Named['format'] | Should -Be 'o'
    }

    It 'marks a command name built in a variable as assembled' {
        $call = (Get-PsCall '$n = ''Get-'' + ''Date''', '& $n' -Name 'get-date')[0]
        $call.Taint | Should -Contain 'assembled'
        $call.ExecTaint | Should -Contain 'assembled'
    }

    It 'does not mark a path written with a constant variable as assembled' {
        $call = (Get-PsCall '$bin = ''./bin''', '& "$bin/tool" --version' -Name 'tool')[0]
        $call.Taint | Should -Not -Contain 'assembled'
        @($call.ExecTaint).Count | Should -Be 0
    }

    It 'does not mark a call as assembled because an argument was put together' {
        $call = (Get-PsCall '$name = ''report-'' + ''2026''', 'Get-Item $name' -Name 'get-item')[0]
        $call.Args[0] | Should -Be 'report-2026'
        @($call.ExecTaint).Count | Should -Be 0
    }

    It 'stops folding at a fixed depth instead of recursing without end' {
        $text = "'a'" + (" + 'a'" * 300)
        { Get-PsFacts "Write-Output ($text)" } | Should -Not -Throw
    }
}

Describe 'Get-PIPowerShellFacts: parameters and arguments' {
    It 'reads named parameters with their values, by lower-case name' {
        $call = (Get-PsCall 'Invoke-RestMethod -Uri https://a.example/x -Method Post -Body $b -ContentType ''application/json''' -Name 'invoke-restmethod')[0]
        $call.Named['uri'] | Should -Be 'https://a.example/x'
        $call.Named['method'] | Should -Be 'Post'
        $call.Named.ContainsKey('body') | Should -BeTrue
        $call.Named['body'] | Should -BeNullOrEmpty
        $call.NamedText['body'] | Should -Be '$b'
        $call.Named['contenttype'] | Should -Be 'application/json'
        $call.NamedText['contenttype'] | Should -Be "'application/json'"
        @($call.Args).Count | Should -Be 0
        $call.Dynamic | Should -BeTrue
    }

    It 'reads a switch as true' {
        $call = (Get-PsCall 'Remove-Item ./x -Recurse -Force' -Name 'remove-item')[0]
        $call.Named['recurse'] | Should -BeTrue
        $call.Named['force'] | Should -BeTrue
        $call.Args | Should -Be @('./x')
        $call.Dynamic | Should -BeFalse
    }

    It 'does not let a known switch take the next argument' {
        $call = (Get-PsCall 'Remove-Item -Force -Recurse ./x' -Name 'remove-item')[0]
        $call.Named['force'] | Should -BeTrue
        $call.Named['recurse'] | Should -BeTrue
        $call.Args | Should -Be @('./x')
    }

    It 'reads a parameter at the end of the command, and before another parameter, as a switch' {
        $call = (Get-PsCall 'Connect-Thing -NoWelcome -Scopes ''User.Read'' -PassThruAll' -Name 'connect-thing')[0]
        $call.Named['nowelcome'] | Should -BeTrue
        $call.Named['scopes'] | Should -Be 'User.Read'
        $call.Named['passthruall'] | Should -BeTrue
    }

    It 'reads -Name:value' {
        $call = (Get-PsCall 'Remove-Item -Path:./x -Recurse:$false -Confirm:$false -Depth:2 -Filter:$pattern' -Name 'remove-item')[0]
        $call.Named['path'] | Should -Be './x'
        $call.Named['recurse'] | Should -Be 'False'
        $call.Named['confirm'] | Should -Be 'False'
        $call.Named['depth'] | Should -Be '2'
        $call.Named.ContainsKey('filter') | Should -BeTrue
        $call.Named['filter'] | Should -BeNullOrEmpty
        $call.NamedText['filter'] | Should -Be '$pattern'
        $call.NamedText['confirm'] | Should -Be '$false'
    }

    It 'reads positional arguments in order, fixed text or null' {
        $call = (Get-PsCall 'Copy-Item ./a.txt $destination "c d.txt"' -Name 'copy-item')[0]
        $call.Args.Count | Should -Be 3
        $call.Args[0] | Should -Be './a.txt'
        $call.Args[1] | Should -BeNullOrEmpty
        $call.Args[2] | Should -Be 'c d.txt'
        $call.ArgText | Should -Be @('./a.txt', '$destination', '"c d.txt"')
    }

    It 'reads an array argument as one argument' {
        $call = (Get-PsCall 'Connect-MgGraph -Scopes ''User.Read.All'', ''Group.Read.All''' -Name 'connect-mggraph')[0]
        $call.NamedText['scopes'] | Should -Be "'User.Read.All', 'Group.Read.All'"
    }

    It 'keeps the arguments of a program as they are written, dashes included' {
        $call = (Get-PsCall 'git commit -m "a message" --no-verify -C:x $file' -Name 'git')[0]
        $call.Named.Count | Should -Be 0
        $call.Args.Count | Should -Be 6
        $call.Args[0..4] | Should -Be @('commit', '-m', 'a message', '--no-verify', '-C:x')
        $call.Args[5] | Should -BeNullOrEmpty
        $call.ArgText[5] | Should -Be '$file'
    }

    It 'reads the parameters of a splatted literal hashtable' {
        $call = (Get-PsCall '$p = @{ Uri = ''https://a.example/x''; Method = ''Post''; Body = $data; "ContentType" = ''text/plain'' }', 'Invoke-RestMethod @p' -Name 'invoke-restmethod')[0]
        $call.Named['uri'] | Should -Be 'https://a.example/x'
        $call.Named['method'] | Should -Be 'Post'
        $call.Named.ContainsKey('body') | Should -BeTrue
        $call.Named['body'] | Should -BeNullOrEmpty
        $call.NamedText['body'] | Should -Be '$data'
        $call.Named['contenttype'] | Should -Be 'text/plain'
        $call.Dynamic | Should -BeTrue
        $call.Line | Should -Be 2
    }

    It 'adds splatted parameters to those written on the command' {
        $call = (Get-PsCall '$p = @{ Method = ''Post'' }', 'Invoke-RestMethod @p -Uri https://a.example/x' -Name 'invoke-restmethod')[0]
        $call.Named['method'] | Should -Be 'Post'
        $call.Named['uri'] | Should -Be 'https://a.example/x'
        $call.Dynamic | Should -BeFalse
    }

    It 'marks a splat that cannot be read: <Why>' -ForEach @(
        @{ Why = 'the automatic variable args'; Lines = @('git @args') }
        @{ Why = 'a variable that is never assigned'; Lines = @('Invoke-RestMethod @p') }
        @{ Why = 'a variable that is assigned twice'; Lines = @('$p = @{ Uri = ''https://a.example/x'' }', '$p = @{ Uri = $u }', 'Invoke-RestMethod @p') }
        @{ Why = 'a hashtable that is changed later'; Lines = @('$p = @{ Uri = ''https://a.example/x'' }', '$p = $p + @{ Body = $b }', 'Invoke-RestMethod @p') }
        @{ Why = 'the bound parameters'; Lines = @('Invoke-RestMethod @PSBoundParameters') }
    ) {
        $call = @((Get-PsFacts $Lines).Calls | Where-Object { $_.Name -in 'git', 'invoke-restmethod' })[-1]
        $call.Named['@'] | Should -BeTrue
        $call.Dynamic | Should -BeTrue
    }

    It 'does not take an array element or a member written with @ for a splat' {
        $call = (Get-PsCall 'Write-Output @(1, 2) @{ a = 1 }' -Name 'write-output')[0]
        $call.Named.ContainsKey('@') | Should -BeFalse
        $call.Args.Count | Should -Be 2
    }
}

Describe 'Get-PIPowerShellFacts: method calls' {
    It 'names a static method by type and method, without the System prefix' -ForEach @(
        @{ Text = "[IO.File]::ReadAllText('x.txt')"; Name = 'io.file.readalltext' }
        @{ Text = "[System.IO.File]::ReadAllText('x.txt')"; Name = 'io.file.readalltext' }
        @{ Text = "[scriptblock]::Create('Get-Date')"; Name = 'scriptblock.create' }
        @{ Text = "[Convert]::ToBase64String(`$bytes)"; Name = 'convert.tobase64string' }
        @{ Text = "[Environment]::GetEnvironmentVariable('HOME')"; Name = 'environment.getenvironmentvariable' }
        @{ Text = '[Net.Http.HttpClient]::new()'; Name = 'net.http.httpclient.new' }
        @{ Text = "[System.Reflection.Assembly]::LoadFile('x.dll')"; Name = 'reflection.assembly.loadfile' }
    ) {
        $call = @(Get-PsCall $Text -Name $Name)
        $call.Count | Should -Be 1
        $call[0].Kind | Should -Be 'function'
        $call[0].Text | Should -Be $Text
    }

    It 'names a method on a value with a leading dot, and keeps the value in NameText' {
        $call = (Get-PsCall '$client.GetStringAsync(''https://a.example/x'')' -Name '.getstringasync')[0]
        $call.Kind | Should -Be 'function'
        $call.NameText | Should -Be '$client'
        $call.Args | Should -Be @('https://a.example/x')
        $call.ArgText | Should -Be @("'https://a.example/x'")
        $call.Dynamic | Should -BeFalse
    }

    It 'reads the arguments of a method, fixed text or null' {
        $call = (Get-PsCall '[IO.File]::WriteAllText($path, ''text'', $encoding)' -Name 'io.file.writealltext')[0]
        $call.Args.Count | Should -Be 3
        $call.Args[0] | Should -BeNullOrEmpty
        $call.Args[1] | Should -Be 'text'
        $call.ArgText | Should -Be @('$path', "'text'", '$encoding')
        $call.Dynamic | Should -BeTrue
    }

    It 'makes a call for every method of a chain' {
        $facts = Get-PsFacts '$text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($blob)).Trim()'
        $names = @($facts.Calls | ForEach-Object Name)
        $names | Should -Contain '.trim'
        $names | Should -Contain '.getstring'
        $names | Should -Contain 'convert.frombase64string'
    }

    It 'resolves a method name that is built from pieces and marks it as assembled' {
        $call = @(Get-PsCall '$o.(''Get'' + ''Type'')()' -Name '.gettype')
        $call.Count | Should -Be 1
        $call[0].Taint | Should -Contain 'assembled'
        $call[0].ExecTaint | Should -Contain 'assembled'
    }

    It 'gives a method whose name is not fixed an empty name' {
        @(Get-PsCall '$o.$method()' -Name '.').Count | Should -Be 1
    }

    It 'does not mark a method as assembled because an argument was put together' {
        $call = (Get-PsCall '$name = ''a'' + ''b''', '$list.Add($name)' -Name '.add')[0]
        @($call.ExecTaint).Count | Should -Be 0
        $call.Args[0] | Should -Be 'ab'
    }

    It 'does not make a call for a property that is only read' {
        (Get-PsFacts '$x = $response.Content.Length', '$y = [Environment]::NewLine').Calls.Count | Should -Be 0
    }
}

Describe 'Get-PIPowerShellFacts: assignments to settings' {
    It 'makes a call for the preference variable <Name>' -ForEach @(
        @{ Name = 'ConfirmPreference'; Value = 'None' }, @{ Name = 'ErrorActionPreference'; Value = 'SilentlyContinue' }
        @{ Name = 'WhatIfPreference'; Value = 'False' }, @{ Name = 'ProgressPreference'; Value = 'SilentlyContinue' }
    ) {
        $text = if ($Value -eq 'False') { "`$$Name = `$false" } else { "`$$Name = '$Value'" }
        $call = @(Get-PsCall 'Get-Date', $text -Name "set:`$$($Name.ToLowerInvariant())")
        $call.Count | Should -Be 1
        $call[0].Kind | Should -Be 'function'
        $call[0].Args | Should -Be @($Value)
        $call[0].Dynamic | Should -BeFalse
        $call[0].Line | Should -Be 2
        $call[0].Text | Should -Be $text
    }

    It 'makes a call for an environment variable that is set' {
        $call = (Get-PsCall '$env:TF_LOG = ''info''' -Name 'set:$env:tf_log')[0]
        $call.Args | Should -Be @('info')
        $dynamic = (Get-PsCall '$env:PATH = "$dir;$env:PATH"' -Name 'set:$env:path')[0]
        $dynamic.Args[0] | Should -BeNullOrEmpty
        $dynamic.Dynamic | Should -BeTrue
        $dynamic.ArgText | Should -Be @('"$dir;$env:PATH"')
    }

    It 'makes a call for the default parameter values' {
        $whole = @(Get-PsCall '$PSDefaultParameterValues = @{ ''*:Confirm'' = $false }' -Name 'set:$psdefaultparametervalues')
        $whole.Count | Should -Be 1
        $whole[0].ArgText[0] | Should -Match 'Confirm'
        $one = @((Get-PsFacts '$PSDefaultParameterValues[''Remove-*:Confirm''] = $false').Calls | Where-Object Name -like 'set:$psdefaultparametervalues*')
        $one.Count | Should -Be 1
        $one[0].Name | Should -Be 'set:$psdefaultparametervalues[''remove-*:confirm'']'
        $one[0].Args | Should -Be @('False')
    }

    It 'makes a call for a static property that is set, without the System prefix' -ForEach @(
        @{ Text = '[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }'; Name = 'set:[net.servicepointmanager]::servercertificatevalidationcallback' }
        @{ Text = '[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }'; Name = 'set:[net.servicepointmanager]::servercertificatevalidationcallback' }
        @{ Text = '[Net.ServicePointManager]::SecurityProtocol = ''Tls12'''; Name = 'set:[net.servicepointmanager]::securityprotocol' }
        @{ Text = '[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12'; Name = 'set:[net.servicepointmanager]::securityprotocol' }
        @{ Text = '[Net.ServicePointManager]::CheckCertificateRevocationList = $false'; Name = 'set:[net.servicepointmanager]::checkcertificaterevocationlist' }
    ) {
        $call = @(Get-PsCall $Text -Name $Name)
        $call.Count | Should -Be 1
        $call[0].Kind | Should -Be 'function'
        $call[0].Line | Should -Be 1
    }

    It 'gives the value of a static property that is set' {
        $call = (Get-PsCall '[Net.ServicePointManager]::SecurityProtocol = ''Tls12''' -Name 'set:[net.servicepointmanager]::securityprotocol')[0]
        $call.Args | Should -Be @('Tls12')
        $call.Dynamic | Should -BeFalse
    }

    It 'makes a call for a property of a value that is set' {
        $call = @(Get-PsCall '$request.Timeout = 30' -Name 'set:$request.timeout')
        $call.Count | Should -Be 1
        $call[0].Args | Should -Be @('30')
    }

    It 'does not make a call for an ordinary variable' {
        (Get-PsFacts '$count = 1', '$name = ''a''', '$script:state = @{}').Calls.Count | Should -Be 0
    }
}

Describe 'Get-PIPowerShellFacts: redirections' {
    It 'makes a call of kind redirect for <Text>' -ForEach @(
        @{ Text = 'Get-Date > out.txt'; Name = '>'; Target = 'out.txt' }
        @{ Text = 'Get-Date >> log.txt'; Name = '>>'; Target = 'log.txt' }
        @{ Text = 'Get-Date *> all.txt'; Name = '>'; Target = 'all.txt' }
        @{ Text = 'Get-Date 2> err.txt'; Name = '>'; Target = 'err.txt' }
        @{ Text = 'Get-Date 2>> err.txt'; Name = '>>'; Target = 'err.txt' }
        @{ Text = "'some text' > note.txt"; Name = '>'; Target = 'note.txt' }
        @{ Text = '$data.Items >> "items.txt"'; Name = '>>'; Target = 'items.txt' }
        @{ Text = 'git log > ''C:\out dir\log.txt'''; Name = '>'; Target = 'C:\out dir\log.txt' }
    ) {
        $call = @((Get-PsFacts 'Get-Item .', $Text).Calls | Where-Object Kind -eq 'redirect')
        $call.Count | Should -Be 1
        $call[0].Name | Should -Be $Name
        $call[0].Args | Should -Be @($Target)
        $call[0].Dynamic | Should -BeFalse
        $call[0].Line | Should -Be 2
        $call[0].Text | Should -Be $Text
    }

    It 'gives a redirection to a path that is not fixed a null argument and its source text' {
        $call = @((Get-PsFacts 'Get-Date > "$dir/out.txt"').Calls | Where-Object Kind -eq 'redirect')[0]
        $call.Args[0] | Should -BeNullOrEmpty
        $call.ArgText | Should -Be @('"$dir/out.txt"')
        $call.Dynamic | Should -BeTrue
    }

    It 'folds the target of a redirection' {
        @((Get-PsFacts '$out = ''out.txt''', 'Get-Date > $out').Calls | Where-Object Kind -eq 'redirect')[0].Args | Should -Be @('out.txt')
    }

    It 'makes no call for a merge of streams or a redirection to null' {
        @((Get-PsFacts 'git status 2>&1', 'git status *>&1').Calls | Where-Object Kind -eq 'redirect').Count | Should -Be 0
        @((Get-PsFacts 'git status 2>$null').Calls | Where-Object Kind -eq 'redirect')[0].ArgText | Should -Be @('$null')
    }

    It 'makes one call for each redirection of a command' {
        $calls = @((Get-PsFacts 'git status > out.txt 2> err.txt').Calls | Where-Object Kind -eq 'redirect')
        $calls.Count | Should -Be 2
        @($calls | ForEach-Object { $_.Args[0] }) | Should -Be @('out.txt', 'err.txt')
    }

    It 'labels a redirection of the output with what the command puts out, and no other stream' {
        $facts = Get-PsFacts 'Invoke-RestMethod https://a.example/x > out.json', 'Invoke-RestMethod https://a.example/x 2> err.txt', 'Invoke-RestMethod https://a.example/x *> all.txt'
        $calls = @($facts.Calls | Where-Object Kind -eq 'redirect')
        $calls[0].Taint | Should -Contain 'download'
        @($calls[1].Taint).Count | Should -Be 0
        $calls[2].Taint | Should -Contain 'download'
    }

    It 'labels a redirected expression with what flows through it' {
        $call = @((Get-PsFacts '$t = (Get-AzAccessToken).Token', '$t > token.txt').Calls | Where-Object Kind -eq 'redirect')[0]
        $call.Taint | Should -Contain 'token'
    }
}

Describe 'Get-PIPowerShellFacts: taint' {
    It 'labels what <Source> gives as <Label>' -ForEach @(
        @{ Source = 'Invoke-RestMethod https://a.example/x'; Label = 'download' }
        @{ Source = 'Invoke-WebRequest -Uri https://a.example/x'; Label = 'download' }
        @{ Source = 'irm https://a.example/x'; Label = 'download' }
        @{ Source = 'curl.exe -s https://a.example/x'; Label = 'download' }
        @{ Source = '$client.GetStringAsync(''https://a.example/x'')'; Label = 'download' }
        @{ Source = '$client.GetByteArrayAsync($u)'; Label = 'download' }
        @{ Source = '[Convert]::FromBase64String($blob)'; Label = 'decode' }
        @{ Source = '[System.Convert]::FromHexString($blob)'; Label = 'decode' }
        @{ Source = 'certutil -decode in.b64 out.bin'; Label = 'decode' }
        @{ Source = 'Get-AzAccessToken'; Label = 'token' }
        @{ Source = 'Get-AzAccessToken -ResourceUrl https://graph.microsoft.com'; Label = 'token' }
        @{ Source = 'az account get-access-token --query accessToken -o tsv'; Label = 'token' }
        @{ Source = 'gh auth token'; Label = 'token' }
        @{ Source = 'Get-MsalToken -ClientId $id'; Label = 'token' }
        @{ Source = 'Get-ChildItem env:'; Label = 'envall' }
        @{ Source = 'Get-ChildItem Env:\'; Label = 'envall' }
        @{ Source = 'gci env:'; Label = 'envall' }
        @{ Source = 'dir env:'; Label = 'envall' }
        @{ Source = 'Get-Item env:*'; Label = 'envall' }
        @{ Source = '[Environment]::GetEnvironmentVariables()'; Label = 'envall' }
        @{ Source = 'Get-Content ~/.aws/credentials'; Label = 'credfile' }
        @{ Source = 'Get-Content "$HOME\.ssh\id_rsa"'; Label = 'credfile' }
        @{ Source = '[IO.File]::ReadAllText("$HOME/.git-credentials")'; Label = 'credfile' }
        @{ Source = 'cmdkey /list'; Label = 'credfile' }
        @{ Source = 'Get-Clipboard'; Label = 'clipboard' }
    ) {
        # the label shows on a later call that takes the value, through a variable
        $call = (Get-PsCall "`$v = $Source", 'Write-Output $v' -Name 'write-output')[0]
        $call.Taint | Should -Contain $Label
    }

    It 'does not label what <Source> gives' -ForEach @(
        @{ Source = 'Get-Date' }, @{ Source = 'Get-Content ./config.json' }, @{ Source = 'Get-ChildItem env:PATH' }, @{ Source = 'Get-ChildItem ./env' }
        @{ Source = '$env:GITHUB_WORKSPACE' }, @{ Source = '[Environment]::GetEnvironmentVariable(''HOME'')' }, @{ Source = 'gh auth status' }
        @{ Source = 'az account show' }, @{ Source = 'Get-Content ~/.ssh/id_rsa.pub' }, @{ Source = '[Convert]::ToBase64String($bytes)' }
        @{ Source = 'Invoke-WebRequest https://a.example/x -OutFile x.zip' }, @{ Source = 'Get-AzContext' }, @{ Source = 'Set-Clipboard -Value x' }
    ) {
        @((Get-PsCall "`$v = $Source", 'Write-Output $v' -Name 'write-output')[0].Taint).Count | Should -Be 0
    }

    It 'does not label the source command itself' {
        @((Get-PsCall 'Invoke-RestMethod https://a.example/x' -Name 'invoke-restmethod')[0].Taint).Count | Should -Be 0
        @((Get-PsCall 'Get-AzAccessToken' -Name 'get-azaccesstoken')[0].Taint).Count | Should -Be 0
    }

    It 'carries a label along a pipeline, and marks the commands that are piped to' {
        $calls = (Get-PsFacts 'Invoke-RestMethod https://a.example/x | ConvertTo-Json -Depth 5 | Out-File out.json').Calls
        @($calls | ForEach-Object Piped) | Should -Be @($false, $true, $true)
        @($calls[0].Taint).Count | Should -Be 0
        $calls[1].Taint | Should -Contain 'download'
        $calls[2].Taint | Should -Contain 'download'
    }

    It 'shows a piped command with the commands before it' {
        $calls = (Get-PsFacts 'Get-ChildItem env: | ConvertTo-Json | Out-File env.json').Calls
        $calls[0].Text | Should -Be 'Get-ChildItem env:'
        $calls[1].Text | Should -Be 'Get-ChildItem env: | ConvertTo-Json'
        $calls[2].Text | Should -Be 'Get-ChildItem env: | ConvertTo-Json | Out-File env.json'
    }

    It 'carries the label of an expression that starts a pipeline' {
        (Get-PsCall '(Get-AzAccessToken).Token | Out-File t.txt' -Name 'out-file')[0].Taint | Should -Contain 'token'
        (Get-PsCall '$t = gh auth token', '$t | Set-Clipboard' -Name 'set-clipboard')[0].Taint | Should -Contain 'token'
    }

    It 'carries a label through <Kind>' -ForEach @(
        @{ Kind = 'a variable'; Lines = @('$r = Invoke-RestMethod https://a.example/x', 'Write-Output $r') }
        @{ Kind = 'a chain of variables'; Lines = @('$a = Invoke-RestMethod https://a.example/x', '$b = $a', '$c = "text: $b"', 'Write-Output $c') }
        @{ Kind = 'member access'; Lines = @('$r = Invoke-WebRequest https://a.example/x', 'Write-Output $r.Content') }
        @{ Kind = 'member access on a command in parentheses'; Lines = @('Write-Output (Invoke-WebRequest https://a.example/x).Content') }
        @{ Kind = 'an index'; Lines = @('$r = Invoke-RestMethod https://a.example/x', 'Write-Output $r[0].name') }
        @{ Kind = 'a method of the value'; Lines = @('$r = Invoke-RestMethod https://a.example/x', 'Write-Output $r.ToString().Trim()') }
        @{ Kind = 'a subexpression in a string'; Lines = @('$r = Invoke-RestMethod https://a.example/x', 'Write-Output "got $($r.name) today"') }
        @{ Kind = 'a compound assignment'; Lines = @('$all = ''start''', '$all += Invoke-RestMethod https://a.example/x', 'Write-Output $all') }
        @{ Kind = 'a typed assignment'; Lines = @('[string] $r = Invoke-RestMethod https://a.example/x', 'Write-Output $r') }
        @{ Kind = 'a property that is set'; Lines = @('$h = @{}', '$h.Body = Invoke-RestMethod https://a.example/x', 'Write-Output $h') }
        @{ Kind = 'an element that is set'; Lines = @('$h = @{}', '$h[''body''] = Invoke-RestMethod https://a.example/x', 'Write-Output $h') }
        @{ Kind = 'a hashtable literal'; Lines = @('$r = Invoke-RestMethod https://a.example/x', '$h = @{ Body = $r }', 'Write-Output $h') }
        @{ Kind = 'a foreach loop'; Lines = @('$r = Invoke-RestMethod https://a.example/x', 'foreach ($item in $r) { Write-Output $item }') }
        @{ Kind = 'ForEach-Object and $_'; Lines = @('Invoke-RestMethod https://a.example/x | ForEach-Object { Write-Output $_.name }') }
        @{ Kind = 'ForEach-Object and $PSItem'; Lines = @('Invoke-RestMethod https://a.example/x | ForEach-Object { Write-Output $PSItem }') }
        @{ Kind = 'Where-Object, then ForEach-Object'; Lines = @('Invoke-RestMethod https://a.example/x | Where-Object { $_.ok } | % { Write-Output $_ }') }
        @{ Kind = 'a conversion in the pipeline'; Lines = @('$r = Invoke-RestMethod https://a.example/x', '$j = $r | ConvertTo-Json', 'Write-Output $j') }
        @{ Kind = 'a named parameter'; Lines = @('$r = Invoke-RestMethod https://a.example/x', 'Write-Output -InputObject $r') }
        @{ Kind = 'a splatted hashtable'; Lines = @('$r = Invoke-RestMethod https://a.example/x', '$p = @{ InputObject = $r }', 'Write-Output @p') }
    ) {
        (Get-PsCall $Lines -Name 'write-output')[-1].Taint | Should -Contain 'download'
    }

    It 'forgets the label of a variable that is assigned again' {
        $call = (Get-PsCall '$r = Invoke-RestMethod https://a.example/x', '$r = ''plain''', 'Write-Output $r' -Name 'write-output')[0]
        @($call.Taint).Count | Should -Be 0
    }

    It 'does not mix up variables' {
        $call = (Get-PsCall '$r = Invoke-RestMethod https://a.example/x', '$other = Get-Date', 'Write-Output $other $response' -Name 'write-output')[0]
        @($call.Taint).Count | Should -Be 0
    }

    It 'adds the labels of everything that flows into a call' {
        $call = (Get-PsCall '$t = (Get-AzAccessToken).Token', '$e = Get-ChildItem env:', 'Write-Output $t $e (Get-Clipboard)' -Name 'write-output')[0]
        $call.Taint | Should -Contain 'token'
        $call.Taint | Should -Contain 'envall'
        $call.Taint | Should -Contain 'clipboard'
    }

    It 'labels a request with what is sent, and its answer only as a download' {
        $facts = Get-PsFacts '$t = (Get-AzAccessToken).Token', '$r = Invoke-RestMethod -Uri https://a.example/x -Headers @{ Authorization = "Bearer $t" }', 'Write-Output $r'
        ($facts.Calls | Where-Object Name -eq 'invoke-restmethod').Taint | Should -Contain 'token'
        $answer = ($facts.Calls | Where-Object Name -eq 'write-output').Taint
        $answer | Should -Contain 'download'
        $answer | Should -Not -Contain 'token'
    }

    It 'does not carry what was piped into a request on to what follows the request' {
        $facts = Get-PsFacts 'Get-ChildItem env: | ConvertTo-Json | Invoke-RestMethod -Method Post -Uri https://a.example/x | Out-File answer.txt'
        ($facts.Calls | Where-Object Name -eq 'invoke-restmethod').Taint | Should -Contain 'envall'
        $after = ($facts.Calls | Where-Object Name -eq 'out-file').Taint
        $after | Should -Not -Contain 'envall'
        $after | Should -Contain 'download'
        $assigned = Get-PsFacts '$r = Get-ChildItem env: | ConvertTo-Json | Invoke-RestMethod -Method Post -Uri https://a.example/x', 'Write-Output $r'
        ($assigned.Calls | Where-Object Name -eq 'write-output').Taint | Should -Not -Contain 'envall'
    }

    It 'labels a method that sends a request with what is sent, and its answer only as a download' {
        $facts = Get-PsFacts '$t = (Get-AzAccessToken).Token', '$r = $client.GetStringAsync("https://a.example/x?key=$t").Result', 'Write-Output $r'
        ($facts.Calls | Where-Object Name -eq '.getstringasync').Taint | Should -Contain 'token'
        $answer = ($facts.Calls | Where-Object Name -eq 'write-output').Taint
        $answer | Should -Contain 'download'
        $answer | Should -Not -Contain 'token'
    }

    It 'gives ExecTaint only what names the program or script of <Name>' -ForEach @(
        @{ Name = 'start-process'; Runs = 'Start-Process -FilePath $d -ArgumentList ''x'''; Passes = 'Start-Process -FilePath git -ArgumentList $d' }
        @{ Name = 'start-process'; Runs = 'Start-Process $d'; Passes = 'Start-Process git $d' }
        @{ Name = 'import-module'; Runs = 'Import-Module -Name $d'; Passes = 'Import-Module Az.Accounts -RequiredVersion $d' }
        @{ Name = 'invoke-command'; Runs = 'Invoke-Command -ScriptBlock ([scriptblock]::Create($d))'; Passes = 'Invoke-Command -ComputerName $d -ScriptBlock { Get-Date }' }
        @{ Name = 'add-type'; Runs = 'Add-Type -TypeDefinition $d'; Passes = 'Add-Type -AssemblyName System.Web -OutputType $d' }
        @{ Name = 'start-job'; Runs = 'Start-Job -FilePath $d'; Passes = 'Start-Job -ScriptBlock { param($x) $x } -ArgumentList $d' }
        @{ Name = 'invoke-item'; Runs = 'Invoke-Item $d'; Passes = 'Invoke-Item ./readme.txt -Credential $d' }
        @{ Name = '&'; Runs = '& $d'; Passes = '& $tool $d' }
        @{ Name = '.'; Runs = '. $d'; Passes = '. $script $d' }
    ) {
        $runs = (Get-PsCall '$d = Invoke-RestMethod https://a.example/x', $Runs -Name $Name)[-1]
        $runs.ExecTaint | Should -Contain 'download'
        $passes = (Get-PsCall '$d = Invoke-RestMethod https://a.example/x', $Passes -Name $Name)[-1]
        $passes.Taint | Should -Contain 'download'
        $passes.ExecTaint | Should -Not -Contain 'download'
    }

    It 'does not take a script block of the file for something downloaded' {
        $facts = Get-PsFacts '& { Invoke-RestMethod https://a.example/x }', 'Start-Job -ScriptBlock { Invoke-RestMethod https://a.example/x }'
        @(($facts.Calls | Where-Object Name -eq '&').ExecTaint).Count | Should -Be 0
        @(($facts.Calls | Where-Object Name -eq 'start-job').ExecTaint).Count | Should -Be 0
        @($facts.Calls | Where-Object Name -eq 'invoke-restmethod').Count | Should -Be 2
    }
}

Describe 'Get-PIPowerShellFacts: syntax errors' {
    It 'reports a syntax error with its line and still analyses the rest' {
        $facts = Get-PsFacts 'Invoke-RestMethod https://a.example/x', 'function Broken { Get-Date', '', 'Get-Item ./after'
        $facts.ParseErrors.Count | Should -BeGreaterThan 0
        $facts.ParseErrors[0].Line | Should -BeIn 2, 4, 5
        $facts.ParseErrors[0].Message | Should -Not -BeNullOrEmpty
        $names = @($facts.Calls | ForEach-Object Name)
        $names | Should -Contain 'invoke-restmethod'
        $names | Should -Contain 'get-date'
        $names | Should -Contain 'get-item'
    }

    It 'analyses the lines around <Kind>' -ForEach @(
        @{ Kind = 'a string that is never closed'; Bad = 'Write-Output "never closed' }
        @{ Kind = 'a stray closing brace'; Bad = '}' }
        @{ Kind = 'an operator without a right side'; Bad = '$x = 1 +' }
        @{ Kind = 'a missing parenthesis'; Bad = 'if ($x { Get-Date }' }
        @{ Kind = 'a here-string that is never closed'; Bad = '$h = @"' }
    ) {
        $facts = Get-PsFacts 'Get-Item ./before', $Bad
        $facts.ParseErrors.Count | Should -BeGreaterThan 0
        @($facts.Calls | Where-Object Name -eq 'get-item').Count | Should -Be 1
    }

    It 'adds LineOffset to the line of a syntax error' {
        $facts = Get-PsFacts 'Get-Date', 'if (' -LineOffset 10
        $facts.ParseErrors[0].Line | Should -BeGreaterThan 10
    }

    It 'reports a script with a syntax error as PI001 and still reports what it finds in the rest' {
        $scan = Invoke-PITestScan -Files @{ 'plugins/case/scripts/a.ps1' = "function Broken { Get-Date`nInvoke-RestMethod https://api.other.example/v1`n" }
        $found = @($scan.Findings | Where-Object Path -eq 'plugins/case/scripts/a.ps1')
        @($found | Where-Object RuleId -eq 'PI001').Count | Should -Be 1
        @($found | Where-Object { $_.RuleId -eq 'PI350' -and $_.Line -eq 2 }).Count | Should -Be 1
    }
}

Describe 'Get-PIPowerShellFacts: line numbers' {
    It 'gives every call the line it starts on' {
        $lines = @(
            '# header'                                       # 1
            'param([string] $Path)'                          # 2
            ''                                               # 3
            'Get-ChildItem -Path $Path `'                    # 4
            '    -Recurse |'                                 # 5
            '    Where-Object { $_.Length -gt 0 } |'         # 6
            '    Out-File files.txt'                         # 7
            '$text = @"'                                     # 8
            'Get-Fake -InHereString'                         # 9
            '"@'                                             # 10
            'function Use-Thing {'                           # 11
            '    [IO.File]::ReadAllText($Path)'              # 12
            '}'                                              # 13
            'if ($Path) {'                                   # 14
            '    Remove-Item $Path > $null'                  # 15
            '}'                                              # 16
            '$ConfirmPreference = ''None'''                  # 17
        )
        $facts = Get-PsFacts $lines
        $line = @{}
        foreach ($call in $facts.Calls) { $line["$($call.Kind) $($call.Name)"] = $call.Line }
        $line['command get-childitem'] | Should -Be 4
        $line['command where-object'] | Should -Be 6
        $line['command out-file'] | Should -Be 7
        $line['function io.file.readalltext'] | Should -Be 12
        $line['command remove-item'] | Should -Be 15
        $line['redirect >'] | Should -Be 15
        $line['function set:$confirmpreference'] | Should -Be 17
        $line.ContainsKey('command get-fake') | Should -BeFalse -Because 'the text of a here-string is not code'
        ($facts.Strings | Where-Object Value -eq 'Get-Fake -InHereString').Line | Should -Be 8
    }

    It 'adds LineOffset to every line' {
        $facts = Get-PsFacts 'Get-Date', '[IO.File]::Exists(''x'')', 'Get-Item . > out.txt', '$env:A = ''b''', 'Write-Output ''text''' -LineOffset 100
        @($facts.Calls | ForEach-Object Line | Sort-Object -Unique) | Should -Be @(101, 102, 103, 104, 105)
        ($facts.Strings | Where-Object Value -eq 'text').Line | Should -Be 105
    }

    It 'keeps the lines right behind a blanked using line' {
        $facts = Get-PsFacts 'using module .\a.psm1', 'using assembly .\b.dll', 'Get-Date'
        ($facts.Calls | Where-Object Name -eq 'get-date').Line | Should -Be 3
        @($facts.Extra.Usings | ForEach-Object Line) | Should -Be @(1, 2)
    }
}

Describe 'PowerShell front end: hostile input' {
    It 'reads a deeply nested script without failing' {
        $text = ('if ($true) { ' * 200) + 'Get-Date' + (' }' * 200)
        $facts = $null
        { $script:deep = Get-PIPowerShellFacts -Text $text } | Should -Not -Throw
        @($script:deep.Calls | Where-Object Name -eq 'get-date').Count | Should -Be 1
    }

    # 60 seconds, not 20: the point is that it finishes; a shared CI runner took 22 seconds.
    It 'reads a script of 500 KB within 60 seconds' {
        $block = @(
            '$items = Get-ChildItem -Path $Path -Recurse | Where-Object { $_.Length -gt 0 }'
            'foreach ($item in $items) { Write-Output "found $($item.Name)" }'
            'Invoke-RestMethod -Uri "https://a.example/v1/items/$id" -Method Get -Headers @{ Accept = ''application/json'' } | Out-Null'
            '[IO.File]::WriteAllText((Join-Path $Path ''out.txt''), ''done'')'
            ''
        ) -join "`n"
        $text = $block * [int][Math]::Ceiling(500KB / $block.Length)
        $text.Length | Should -BeGreaterOrEqual 500KB
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $facts = Get-PIPowerShellFacts -Text $text
        $watch.Stop()
        $facts.ParseErrors.Count | Should -Be 0
        $facts.Calls.Count | Should -BeGreaterThan 10000
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 60
    }
}
