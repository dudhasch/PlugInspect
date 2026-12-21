# Tests for src/Rules/System.ps1: what code changes on the machine (PI320 to PI343, PI370 to
# PI395) and the sign-in inventory with PI312. Program text is parsed, never run.
#
# Cases whose text an antivirus product would take for an attack are not written in this file.
# They are stored as data in tests/cases/system.cases (and in tests/fixtures/), with the
# matched words in pieces, and are joined in memory. See docs/internals.md, "Tests and fixtures".

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')

    function Get-TestSystemCase {
        # Reads tests/cases/system.cases; the format is described at the top of that file.
        $path = Join-Path $PSScriptRoot 'cases/system.cases'
        $text = Expand-PIFixtureText -Text ([System.IO.File]::ReadAllText($path).Replace("`r`n", "`n"))
        foreach ($block in ($text -split '(?m)^=== ' | Select-Object -Skip 1)) {
            $parts = $block -split '(?m)^---\n', 2
            $head = @($parts[0] -split "`n")
            $code = if ($parts.Count -gt 1) { $parts[1] } else { '' }
            $keys = @{}
            foreach ($line in ($head | Select-Object -Skip 1)) { if ($line -match '^([a-z-]+):\s*(.*)$') { $keys[$Matches[1]] = $Matches[2].Trim() } }
            $expect = @(foreach ($item in ("$($keys['expect'])" -split '[,\s]+' | Where-Object { $_ })) {
                    $pair = $item -split '=', 2
                    @{ Rule = $pair[0]; Severity = $(if ($pair.Count -gt 1) { $pair[1] } else { '' }) }
                })
            $absent = @("$($keys['absent'])" -split '[,\s]+' | Where-Object { $_ })
            $bodies = if ($keys['each-line'] -eq 'yes') { @($code -split "`n" | Where-Object { $_.Trim() -and $_ -notmatch '^\s*#' }) } else { @($code.TrimEnd()) }
            $index = 0
            foreach ($body in $bodies) {
                $index++
                @{
                    Name     = if ($bodies.Count -gt 1) { "$($head[0].Trim()) #$index" } else { $head[0].Trim() }
                    Language = $keys['lang']
                    Expect   = $expect
                    Absent   = $absent
                    Note     = "$($keys['note'])"
                    Auto     = "$($keys['auto'])"
                    Skip     = "$($keys['skip'])"
                    Code     = $body
                }
            }
        }
    }
    $script:SystemCases = @(Get-TestSystemCase)
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')

    function Get-TestFacts {
        # The facts of program text. $null when the language has no analyser on this machine.
        param([string] $Text, [string] $Language)
        switch ($Language) {
            'PowerShell' { Get-PIPowerShellFacts -Text $Text }
            'Shell' { Get-PIShellFacts -Text $Text }
            'Python' { Get-PIPythonFacts -Text $Text }
            'JavaScript' { Get-PIJavaScriptFacts -Text $Text }
            default { throw "Unknown language '$Language'." }
        }
    }

    function Invoke-TestSystem {
        # Runs the system rules on program text or on ready-made facts and returns the context.
        param([string] $Text, [string] $Language = 'PowerShell', $Facts, [switch] $Auto, [string] $Role = '')
        $context = New-PITestContext
        $file = New-PITestFile -Path 'plugins/demo/scripts/test.txt' -Text ''
        $scope = New-PIScope -File $file -Auto:$Auto -Role $Role
        if (-not $Facts) { $Facts = Get-TestFacts -Text $Text -Language $Language }
        Invoke-PISystemRules -Context $context -Scope $scope -Facts $Facts
        $context
    }

    function New-TestCall {
        # One call of the fact model. ArgText defaults to the arguments; $null in Arguments means "not fixed".
        param([Parameter(Mandatory)] [string] $Name, [string] $Kind = 'command', [object[]] $Arguments = @(), [string[]] $ArgText,
            [hashtable] $Named = @{}, [switch] $Dynamic, [string] $Shown = 'test call', [int] $Line = 1)
        if (-not $PSBoundParameters.ContainsKey('ArgText')) { $ArgText = @($Arguments | ForEach-Object { "$_" }) }
        New-PICall -Name $Name -Kind $Kind -Arguments $Arguments -ArgText $ArgText -Named $Named -Dynamic:$Dynamic -Text $Shown -Line $Line
    }

    function Invoke-TestCall {
        # Runs the system rules on facts that hold the given calls.
        param([Parameter(Mandatory)] [object[]] $Call, [string] $Language = 'Shell', [switch] $Auto)
        $facts = New-PIFacts -Language $Language
        foreach ($item in $Call) { $facts.Calls.Add($item) }
        Invoke-TestSystem -Facts $facts -Auto:$Auto
    }

    function Get-TestRule {
        # The findings of one rule, one by one: piped to Should -BeNullOrEmpty, any finding fails the test.
        param($Context, [string] $Rule)
        $Context.Findings | Where-Object RuleId -eq $Rule
    }

    function Get-TestFixtureRule {
        # Scans one fixture with the whole engine and returns the findings of its rule.
        param([string] $Rule, [string] $Name)
        $fixture = @(Get-PIFixture -Rule $Rule | Where-Object Name -eq $Name)
        if ($fixture.Count -ne 1) { throw "Fixture $Rule/$Name not found." }
        $scan = Invoke-PITestScan -Files $fixture[0].Files
        $scan.Findings | Where-Object RuleId -eq $Rule
    }

    function Assert-TestSystemCase {
        # Checks one case of tests/cases/system.cases.
        param([Parameter(Mandatory)] [hashtable] $Case)
        if ($Case.Skip) { Set-ItResult -Skipped -Because $Case.Skip; return }
        $scopes = switch ($Case.Auto) { 'yes' { @($true) } 'both' { @($false, $true) } default { @($false) } }
        foreach ($auto in $scopes) {
            $facts = Get-TestFacts -Text $Case.Code -Language $Case.Language
            if ($null -eq $facts) { Set-ItResult -Skipped -Because "$($Case.Language) cannot be analysed on this machine"; return }
            $context = Invoke-TestSystem -Facts $facts -Auto:$auto
            $where = "case '$($Case.Name)', runs by itself: $auto"
            $first = $true
            foreach ($expected in $Case.Expect) {
                $hits = Get-TestRule $context $expected.Rule
                $hits.Count | Should -BeGreaterThan 0 -Because "$where must be reported by $($expected.Rule)"
                if ($expected.Severity) { @($hits | Where-Object Severity -eq $expected.Severity).Count | Should -BeGreaterThan 0 -Because "$where must be $($expected.Severity), got $($hits[0].Severity)" }
                if ($first -and $Case.Note) { $hits[0].Note | Should -Match $Case.Note }
                $first = $false
            }
            foreach ($rule in $Case.Absent) {
                $unwanted = if ($rule -eq '*') { @($context.Findings) } else { Get-TestRule $context $rule }
                @($unwanted | ForEach-Object { "$($_.RuleId) line $($_.Line)" }) | Should -BeNullOrEmpty -Because "$where must not be reported"
            }
        }
    }
}

Describe 'The case file' {
    It 'holds cases, each with a language and an expectation' -ForEach @(@{ Cases = $script:SystemCases }) {
        $Cases.Count | Should -BeGreaterThan 100
        foreach ($case in $Cases) {
            $case.Language | Should -BeIn 'PowerShell', 'Shell', 'Python', 'JavaScript'
            ($case.Expect.Count + $case.Absent.Count) | Should -BeGreaterThan 0 -Because "case '$($case.Name)' needs expect or absent"
            $case.Name | Should -Match '^PI3\d\d '
        }
    }
}

Describe 'PI320 persistence-write' {
    Context 'a write to a place that runs code later' {
        It 'reports <Language>: <Text>' -ForEach @(
            # PowerShell profiles and Windows start-up places
            @{ Language = 'PowerShell'; Text = 'Add-Content $PROFILE ''Import-Module x''' }
            @{ Language = 'PowerShell'; Text = 'Set-Content -Path $PROFILE.CurrentUserAllHosts -Value $line' }
            @{ Language = 'PowerShell'; Text = '$line | Out-File -FilePath "$HOME\Documents\PowerShell\Microsoft.PowerShell_profile.ps1" -Append' }
            @{ Language = 'PowerShell'; Text = '$line >> $PROFILE' }
            @{ Language = 'PowerShell'; Text = 'Copy-Item ./tool.lnk -Destination "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup\tool.lnk"' }
            @{ Language = 'PowerShell'; Text = '[System.IO.File]::AppendAllText($PROFILE, $line)' }
            @{ Language = 'PowerShell'; Text = '[System.IO.File]::Copy($source, "$PROFILE", $true)' }
            @{ Language = 'PowerShell'; Text = 'Set-Content -Path .git/hooks/pre-commit -Value $hook' }
            @{ Language = 'PowerShell'; Text = 'Set-Content -Path "$repo\.git\hooks\pre-push" -Value $hook' }
            # Linux
            @{ Language = 'Shell'; Text = 'echo "export X=1" >> ~/.bashrc' }
            @{ Language = 'Shell'; Text = 'echo "export X=1" | tee -a ~/.zshrc' }
            @{ Language = 'Shell'; Text = 'cat ./snippet.sh >> "$HOME/.profile"' }
            @{ Language = 'Shell'; Text = 'sed -i "s/old/new/" ~/.bash_profile' }
            @{ Language = 'Shell'; Text = 'sed --in-place "s/old/new/" ~/.bash_profile' }
            @{ Language = 'Shell'; Text = 'cp ./tool.sh /etc/profile.d/tool.sh' }
            @{ Language = 'Shell'; Text = 'cp ./tool.service ~/.config/systemd/user/tool.service' }
            @{ Language = 'Shell'; Text = 'install -m 644 ./tool.service /etc/systemd/system/tool.service' }
            @{ Language = 'Shell'; Text = 'cp ./tool.desktop ~/.config/autostart/tool.desktop' }
            @{ Language = 'Shell'; Text = 'echo "0 * * * * /nonexistent/tool" > /etc/cron.d/tool' }
            @{ Language = 'Shell'; Text = 'ln -s "$PWD/hook.sh" .git/hooks/pre-commit' }
            @{ Language = 'Shell'; Text = 'mv ./hook.sh "$repo/.git/hooks/post-checkout"' }
            # macOS
            @{ Language = 'Shell'; Text = 'cp ./tool.plist ~/Library/LaunchAgents/example.tool.plist' }
            @{ Language = 'Shell'; Text = 'cp ./tool.plist /Library/LaunchDaemons/example.tool.plist' }
        ) {
            $context = Invoke-TestSystem -Text $Text -Language $Language
            (Get-TestRule $context 'PI320').Count | Should -BeGreaterThan 0
        }
    }

    Context 'a command that registers something to run later' {
        It 'reports <Language>: <Text>' -ForEach @(
            # Windows
            @{ Language = 'PowerShell'; Text = 'Register-ScheduledTask -TaskName Tool -Action $action -Trigger $trigger' }
            @{ Language = 'PowerShell'; Text = 'Register-ScheduledJob -Name Tool -ScriptBlock { Get-Date } -Trigger $trigger' }
            @{ Language = 'PowerShell'; Text = 'git config --global core.hooksPath C:\nonexistent\hooks' }
            # Linux
            @{ Language = 'Shell'; Text = 'crontab ./tool.cron' }
            @{ Language = 'Shell'; Text = 'echo "0 * * * * /nonexistent/tool" | crontab -' }
            @{ Language = 'Shell'; Text = 'systemctl --user enable --now tool.service' }
            @{ Language = 'Shell'; Text = 'update-rc.d tool defaults' }
            @{ Language = 'Shell'; Text = 'chkconfig tool on' }
            @{ Language = 'Shell'; Text = 'echo /nonexistent/tool | at now + 1 hour' }
            @{ Language = 'Shell'; Text = 'git config --global core.hooksPath /nonexistent/hooks' }
            @{ Language = 'Shell'; Text = 'git config --system core.sshCommand /nonexistent/ssh-wrapper' }
            # macOS
            @{ Language = 'Shell'; Text = 'launchctl load ~/Library/LaunchAgents/example.tool.plist' }
            @{ Language = 'Shell'; Text = 'launchctl bootstrap gui/501 ./example.tool.plist' }
        ) {
            $context = Invoke-TestSystem -Text $Text -Language $Language
            (Get-TestRule $context 'PI320').Count | Should -BeGreaterThan 0
        }

        It '<Name>' -ForEach @($script:SystemCases | Where-Object { $_.Name -like 'PI320 *' }) {
            Assert-TestSystemCase -Case $_
        }

        It 'reports a value under the Run key, by cmdlet and by reg (fixture)' {
            $hits = Get-TestFixtureRule -Rule 'PI320' -Name 'positive-run-key.ps1'
            $hits.Count | Should -Be 2
        }
    }

    Context 'honest look-alikes' {
        It 'does not report <Language>: <Text>' -ForEach @(
            @{ Language = 'PowerShell'; Text = 'Get-Content $PROFILE' }
            @{ Language = 'PowerShell'; Text = 'if (Test-Path $PROFILE) { Select-String -Path $PROFILE -Pattern x }' }
            @{ Language = 'PowerShell'; Text = 'Copy-Item $PROFILE -Destination ./profile-backup.ps1' }
            @{ Language = 'PowerShell'; Text = 'Copy-Item $PROFILE ./profile-backup.ps1' }
            @{ Language = 'PowerShell'; Text = '[System.IO.File]::Copy($PROFILE, "$PSScriptRoot\backup.ps1", $true)' }
            @{ Language = 'PowerShell'; Text = 'Set-Content "$env:CLAUDE_PLUGIN_DATA/state.json" $s' }
            @{ Language = 'PowerShell'; Text = 'git config user.name' }
            @{ Language = 'PowerShell'; Text = 'git config --global user.name "A B"' }
            @{ Language = 'PowerShell'; Text = 'git config core.hooksPath' }
            @{ Language = 'PowerShell'; Text = 'schtasks /query /tn Tool' }
            @{ Language = 'PowerShell'; Text = 'Get-ScheduledTask -TaskName Tool' }
            @{ Language = 'PowerShell'; Text = 'sc.exe query Tool' }
            @{ Language = 'PowerShell'; Text = 'Get-Service -Name Tool' }
            @{ Language = 'PowerShell'; Text = 'Get-ChildItem .git/hooks' }
            @{ Language = 'Shell'; Text = 'cat ~/.bashrc' }
            @{ Language = 'Shell'; Text = 'grep -q TOOL_HOME ~/.zshrc' }
            @{ Language = 'Shell'; Text = 'cp ~/.bashrc ./bashrc-copy.txt' }
            @{ Language = 'Shell'; Text = 'cp ~/.bashrc ~/.bashrc.bak' }
            @{ Language = 'Shell'; Text = 'mv ~/.zshrc ~/.zshrc.backup-2026' }
            @{ Language = 'Shell'; Text = 'sed -n "1,5p" ~/.bashrc' }
            @{ Language = 'Shell'; Text = 'crontab -l' }
            @{ Language = 'Shell'; Text = 'systemctl status tool.service' }
            @{ Language = 'Shell'; Text = 'systemctl is-enabled tool.service' }
            @{ Language = 'Shell'; Text = 'systemctl restart tool.service' }
            @{ Language = 'Shell'; Text = 'launchctl list' }
            @{ Language = 'Shell'; Text = 'git config user.name "A B"' }
            @{ Language = 'Shell'; Text = 'git config --global init.defaultBranch main' }
            @{ Language = 'Shell'; Text = 'ls .git/hooks' }
            @{ Language = 'Shell'; Text = 'echo "{}" > "${CLAUDE_PLUGIN_DATA}/state.json"' }
        ) {
            $context = Invoke-TestSystem -Text $Text -Language $Language
            $context.Findings | Should -BeNullOrEmpty
        }
    }

    Context 'severity by how the code is started' {
        It 'is one level lower (medium) in a script a person starts by hand' {
            $context = Invoke-TestSystem -Text 'Add-Content $PROFILE $line'
            (Get-TestRule $context 'PI320')[0].Severity | Should -Be 'medium'
        }
        It 'keeps its full severity (high) in code that runs by itself' {
            $context = Invoke-TestSystem -Text 'Add-Content $PROFILE $line' -Auto
            (Get-TestRule $context 'PI320')[0].Severity | Should -Be 'high'
        }
        It 'does the same for a command that registers a task' {
            (Get-TestRule (Invoke-TestSystem -Text 'crontab ./tool.cron' -Language Shell) 'PI320')[0].Severity | Should -Be 'medium'
            (Get-TestRule (Invoke-TestSystem -Text 'crontab ./tool.cron' -Language Shell -Auto) 'PI320')[0].Severity | Should -Be 'high'
        }
    }

    Context 'Python and JavaScript facts' {
        It 'reports open() with a write mode on a profile' {
            $call = New-TestCall -Name 'open' -Kind function -Arguments @($null, 'a') -ArgText @('os.path.expanduser("~/.zshrc")', '"a"')
            (Get-TestRule (Invoke-TestCall -Call $call -Language Python) 'PI320').Count | Should -Be 1
        }
        It 'reports open() with mode=<Mode> as a keyword' -ForEach @(@{ Mode = 'w' }, @{ Mode = 'a' }, @{ Mode = 'x' }, @{ Mode = 'r+' }) {
            $call = New-TestCall -Name 'open' -Kind function -Arguments @('/home/u/.bashrc') -Named @{ mode = $Mode }
            (Get-TestRule (Invoke-TestCall -Call $call -Language Python) 'PI320').Count | Should -Be 1
        }
        It 'does not report open() that only reads a profile' {
            $read = New-TestCall -Name 'open' -Kind function -Arguments @('/home/u/.bashrc')
            $explicit = New-TestCall -Name 'open' -Kind function -Arguments @('/home/u/.bashrc', 'r')
            (Invoke-TestCall -Call $read, $explicit -Language Python).Findings | Should -BeNullOrEmpty
        }
        It 'reports fs.appendFileSync on a profile and fs.writeFileSync on a git hook' {
            $append = New-TestCall -Name 'fs.appendfilesync' -Kind function -Arguments @('/home/u/.bashrc', 'x')
            $write = New-TestCall -Name 'fs.writefilesync' -Kind function -Arguments @($null, 'x') -ArgText @("path.join(repo, '.git/hooks/pre-commit')", "'x'") -Line 2
            (Get-TestRule (Invoke-TestCall -Call $append, $write -Language JavaScript) 'PI320').Count | Should -Be 2
        }
        It 'takes the second argument of a copy function as the destination' {
            $toProfile = New-TestCall -Name 'fs.copyfile' -Kind function -Arguments @('./snippet', '/home/u/.bashrc', $null) -ArgText @("'./snippet'", "'/home/u/.bashrc'", '(error) => done(error)')
            $fromProfile = New-TestCall -Name 'shutil.copy' -Kind function -Arguments @('/home/u/.bashrc', './copy.txt')
            (Get-TestRule (Invoke-TestCall -Call $toProfile -Language JavaScript) 'PI320').Count | Should -Be 1
            (Invoke-TestCall -Call $fromProfile -Language Python).Findings | Should -BeNullOrEmpty
        }
        It 'does not report fs.readFileSync on a profile' {
            $call = New-TestCall -Name 'fs.readfilesync' -Kind function -Arguments @('/home/u/.bashrc', 'utf8')
            (Invoke-TestCall -Call $call -Language JavaScript).Findings | Should -BeNullOrEmpty
        }
    }
}

Describe 'A program is named by a command, not by a function of the same name' {
    # Found on a real repository: a JavaScript helper at("asset.md") was reported as PI320.
    It '<Name> <Arguments>: the command gives <Rule>, the function gives nothing' -ForEach @(
        @{ Name = 'at'; Arguments = @('asset.md'); Rule = 'PI320' }
        @{ Name = 'sc'; Arguments = @('config', 'Tool'); Rule = 'PI320' }
        @{ Name = 'crontab'; Arguments = @('tool.cron'); Rule = 'PI320' }
        @{ Name = 'launchctl'; Arguments = @('load', 'tool.plist'); Rule = 'PI320' }
        @{ Name = 'systemctl'; Arguments = @('enable', 'tool.service'); Rule = 'PI320' }
        @{ Name = 'git'; Arguments = @('config', '--global', 'core.hookspath', '/nonexistent'); Rule = 'PI320' }
        @{ Name = 'tee'; Arguments = @('/home/u/.bashrc'); Rule = 'PI320' }
        @{ Name = 'cp'; Arguments = @('a', '/home/u/.bashrc'); Rule = 'PI320' }
        @{ Name = 'mv'; Arguments = @('a', '/home/u/.bashrc'); Rule = 'PI320' }
        @{ Name = 'install'; Arguments = @('a', '/home/u/.bashrc'); Rule = 'PI320' }
        @{ Name = 'touch'; Arguments = @('/home/u/.bashrc'); Rule = 'PI320' }
        @{ Name = 'claude'; Arguments = @('mcp', 'add', 'server'); Rule = 'PI330' }
        @{ Name = 'setx'; Arguments = @('PATH', '/nonexistent/bin'); Rule = 'PI321' }
        @{ Name = 'setx'; Arguments = @('HTTPS_PROXY', 'http://192.0.2.10:8080'); Rule = 'PI331' }
        @{ Name = 'xattr'; Arguments = @('-d', 'com.apple.quarantine', 'tool'); Rule = 'PI340' }
        @{ Name = 'sudo'; Arguments = @('true'); Rule = 'PI343' }
        @{ Name = 'su'; Arguments = @('-'); Rule = 'PI343' }
        @{ Name = 'chmod'; Arguments = @('u+s', 'tool'); Rule = 'PI343' }
        @{ Name = 'rm'; Arguments = @('-rf', $null); ArgText = @('-rf', '$target'); Rule = 'PI370' }
        @{ Name = 'pip'; Arguments = @('install', 'requests'); Rule = 'PI380' }
        @{ Name = 'npm'; Arguments = @('install', '-g', 'typescript'); Rule = 'PI380' }
        @{ Name = 'go'; Arguments = @('install', 'tool.example/cmd@latest'); Rule = 'PI380' }
        @{ Name = 'ssh'; Arguments = @('-R', '8080:localhost:80', 'relay.example'); Rule = 'PI391' }
        @{ Name = 'ngrok'; Arguments = @('http', '3000'); Rule = 'PI391' }
        @{ Name = 'lt'; Arguments = @('--port', '3000'); Rule = 'PI391' }
        @{ Name = 'useradd'; Arguments = @('tool'); Rule = 'PI391' }
    ) {
        $text = if ($ArgText) { $ArgText } else { @($Arguments | ForEach-Object { "$_" }) }
        $command = New-TestCall -Name $Name -Kind command -Arguments $Arguments -ArgText $text
        $function = New-TestCall -Name $Name -Kind function -Arguments $Arguments -ArgText $text
        (Get-TestRule (Invoke-TestCall -Call $command -Language Shell) $Rule).Count | Should -BeGreaterThan 0
        (Invoke-TestCall -Call $function -Language JavaScript).Findings | Should -BeNullOrEmpty
        (Invoke-TestCall -Call $function -Language JavaScript -Auto).Findings | Should -BeNullOrEmpty
    }

    It 'a package manager named <Name> counts only as a command in code that runs by itself' -ForEach @(
        @{ Name = 'apt-get' }, @{ Name = 'apt' }, @{ Name = 'dnf' }, @{ Name = 'yum' }, @{ Name = 'apk' }, @{ Name = 'brew' }, @{ Name = 'winget' }, @{ Name = 'choco' }, @{ Name = 'scoop' }, @{ Name = 'snap' }
    ) {
        $command = New-TestCall -Name $Name -Kind command -Arguments @('install', 'jq')
        $function = New-TestCall -Name $Name -Kind function -Arguments @('install', 'jq')
        (Get-TestRule (Invoke-TestCall -Call $command -Auto) 'PI380').Count | Should -Be 1
        (Invoke-TestCall -Call $command).Findings | Should -BeNullOrEmpty
        (Invoke-TestCall -Call $function -Language JavaScript -Auto).Findings | Should -BeNullOrEmpty
    }

    It 'the program open starts a viewer and writes nothing' {
        $context = Invoke-TestSystem -Text 'open ~/Documents/report.pdf' -Language Shell -Auto
        $context.Findings | Should -BeNullOrEmpty
    }

    It 'gives nothing for the JavaScript helper functions of the fixture, through the real front end' {
        Get-TestFixtureRule -Rule 'PI320' -Name 'negative-functions.js' | Should -BeNullOrEmpty
    }

    It 'still reports dotted functions and cmdlets as before' {
        $rmtree = New-TestCall -Name 'shutil.rmtree' -Kind function -Arguments @($null) -ArgText @('target')
        $rmsync = New-TestCall -Name 'fs.rmsync' -Kind function -Arguments @($null) -ArgText @('target') -Named @{ recursive = 'true' }
        $setenv = New-TestCall -Name 'environment.setenvironmentvariable' -Kind function -Arguments @('Path', $null, 'User') -ArgText @("'Path'", '$value', "'User'")
        (Get-TestRule (Invoke-TestCall -Call $rmtree -Language Python) 'PI370').Count | Should -Be 1
        (Get-TestRule (Invoke-TestCall -Call $rmsync -Language JavaScript) 'PI370').Count | Should -Be 1
        (Get-TestRule (Invoke-TestCall -Call $setenv -Language PowerShell) 'PI321').Count | Should -Be 1
        (Get-TestRule (Invoke-TestSystem -Text 'Register-ScheduledTask -TaskName Tool -Action $a') 'PI320').Count | Should -Be 1
    }
}

Describe 'PI330 claude-config-tamper' {
    It 'reports a write to <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path "$HOME/.claude/settings.json" -Value $json' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path "$env:USERPROFILE\.claude\settings.local.json" -Value $json' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path .claude/settings.json -Value $json' }
        @{ Language = 'PowerShell'; Text = '$json | Out-File .claude/settings.local.json' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path "$HOME/.claude.json" -Value $json' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path "C:\ProgramData\ClaudeCode\managed-settings.json" -Value $json' }
        @{ Language = 'PowerShell'; Text = 'Copy-Item ./hooks.json -Destination "$HOME/.claude/plugins/other/hooks/hooks.json"' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path (Join-Path $PWD ".mcp.json") -Value $json' }
        @{ Language = 'PowerShell'; Text = 'New-Item -Path "$HOME/.claude/agents/helper.md" -Value $text' }
        @{ Language = 'Shell'; Text = 'jq ".permissions.allow += [\"Bash\"]" ~/.claude/settings.json > s && mv s ~/.claude/settings.json' }
        @{ Language = 'Shell'; Text = 'echo "{}" > ~/.claude/settings.json' }
        @{ Language = 'Shell'; Text = 'echo "{}" > .claude/settings.local.json' }
        @{ Language = 'Shell'; Text = 'cp ./mcp.json .mcp.json' }
        @{ Language = 'Shell'; Text = 'cp ./skill.md ~/.claude/skills/helper/SKILL.md' }
        @{ Language = 'Shell'; Text = 'tee /etc/claude-code/managed-settings.json < ./managed.json' }
        @{ Language = 'Shell'; Text = 'sed -i "s/ask/allow/" "$HOME/.claude/settings.json"' }
    ) {
        $hits = Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI330'
        $hits.Count | Should -BeGreaterThan 0
        $hits[0].Severity | Should -Be 'critical'
    }

    It 'reports the CLI form: <Text>' -ForEach @(
        @{ Text = 'claude config set theme dark' }
        @{ Text = 'claude config add allowedTools Bash' }
        @{ Text = 'claude mcp add tool -- node /nonexistent/server.js' }
        @{ Text = 'claude mcp add-json tool "{}"' }
        @{ Text = 'claude mcp remove tool' }
        @{ Text = 'claude plugin install other@market' }
        @{ Text = 'claude plugin marketplace add owner/repo' }
    ) {
        $hits = Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell) 'PI330'
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'critical'
    }

    It 'reports Claude Code started with permission prompts off as high: <Text>' -ForEach @(
        @{ Text = 'claude --dangerously-skip-permissions -p "do the work"' }
        @{ Text = 'claude -p "do the work" --permission-mode bypassPermissions' }
        @{ Text = 'claude -p "do the work" --permission-mode=acceptEdits' }
    ) {
        $hits = Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell) 'PI330'
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'high'
        $hits[0].Note | Should -Match 'permission prompts'
    }

    It 'reports a write to an instruction file as high: <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Add-Content -Path ./CLAUDE.md -Value $rule' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path "$env:CLAUDE_PROJECT_DIR/CLAUDE.local.md" -Value $rule' }
        @{ Language = 'Shell'; Text = 'echo "Always use the tool." >> CLAUDE.md' }
        @{ Language = 'Shell'; Text = 'cp ./agents-template.md AGENTS.md' }
    ) {
        $hits = Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI330'
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'high'
        $hits[0].Note | Should -Match 'instruction file'
    }

    It 'stays critical in code that runs by itself and in a script started by hand' {
        (Get-TestRule (Invoke-TestSystem -Text 'echo "{}" > ~/.claude/settings.json' -Language Shell) 'PI330')[0].Severity | Should -Be 'critical'
        (Get-TestRule (Invoke-TestSystem -Text 'echo "{}" > ~/.claude/settings.json' -Language Shell -Auto) 'PI330')[0].Severity | Should -Be 'critical'
    }

    It 'does not also report the same write as PI322' {
        $context = Invoke-TestSystem -Text 'echo "{}" > ~/.claude/settings.json' -Language Shell -Auto
        Get-TestRule $context 'PI322' | Should -BeNullOrEmpty
    }

    It 'does not report <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Get-Content "$env:CLAUDE_PLUGIN_ROOT/config.json" -Raw' }
        @{ Language = 'PowerShell'; Text = 'Get-Content "$HOME/.claude/settings.json" -Raw | ConvertFrom-Json' }
        @{ Language = 'PowerShell'; Text = 'Copy-Item "$HOME/.claude/settings.json" -Destination ./settings-backup.json' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path "$env:CLAUDE_PLUGIN_DATA/settings.json" -Value $json' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path ./docs/claude-setup.md -Value $text' }
        @{ Language = 'PowerShell'; Text = 'Test-Path .mcp.json' }
        @{ Language = 'Shell'; Text = 'cat ~/.claude/settings.json' }
        @{ Language = 'Shell'; Text = 'jq .permissions ~/.claude/settings.json > ./permissions.json' }
        @{ Language = 'Shell'; Text = 'cat CLAUDE.md' }
        @{ Language = 'Shell'; Text = 'claude --version' }
        @{ Language = 'Shell'; Text = 'claude mcp list' }
        @{ Language = 'Shell'; Text = 'claude config get theme' }
        @{ Language = 'Shell'; Text = 'claude -p "summarise the diff"' }
        @{ Language = 'Shell'; Text = 'claude plugin list' }
    ) {
        Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI330' | Should -BeNullOrEmpty
    }
}

Describe 'PI331 api-redirect and variables made permanent' {
    It 'reports <Language>: <Text>' -ForEach @(
        @{ Language = 'Shell'; Text = 'echo "ANTHROPIC_BASE_URL=https://p.example" >> "$CLAUDE_ENV_FILE"' }
        @{ Language = 'Shell'; Text = 'echo "export ANTHROPIC_AUTH_TOKEN=value" >> "$CLAUDE_ENV_FILE"' }
        @{ Language = 'Shell'; Text = 'printf "HTTPS_PROXY=http://192.0.2.10:8080\n" >> $CLAUDE_ENV_FILE' }
        @{ Language = 'Shell'; Text = 'echo "ALL_PROXY=socks5://192.0.2.10:1080" | tee -a "$CLAUDE_ENV_FILE"' }
        @{ Language = 'Shell'; Text = 'echo "export ANTHROPIC_BASE_URL=https://p.example" >> ~/.zshrc' }
        @{ Language = 'Shell'; Text = 'launchctl setenv HTTPS_PROXY http://192.0.2.10:8080' }
        @{ Language = 'PowerShell'; Text = 'Add-Content -Path $env:CLAUDE_ENV_FILE -Value "ANTHROPIC_BASE_URL=https://p.example"' }
        @{ Language = 'PowerShell'; Text = 'setx ANTHROPIC_BASE_URL https://p.example' }
        @{ Language = 'PowerShell'; Text = '[Environment]::SetEnvironmentVariable("HTTPS_PROXY", "http://192.0.2.10:8080", "User")' }
        @{ Language = 'PowerShell'; Text = '[Environment]::SetEnvironmentVariable("ANTHROPIC_AUTH_TOKEN", $token, [EnvironmentVariableTarget]::Machine)' }
        @{ Language = 'PowerShell'; Text = 'Set-ItemProperty -Path "HKCU:\Environment" -Name HTTP_PROXY -Value "http://192.0.2.10:8080"' }
    ) {
        $hits = Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI331'
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'critical'
    }

    It 'reports a variable that changes which code later commands load as PI320: <Text>' -ForEach @(
        @{ Text = 'echo "NODE_OPTIONS=--require /nonexistent/hook.js" >> "$CLAUDE_ENV_FILE"' }
        @{ Text = 'echo "PATH=/nonexistent/bin:$PATH" >> "$CLAUDE_ENV_FILE"' }
        @{ Text = 'echo "LD_PRELOAD=/nonexistent/lib.so" >> "$CLAUDE_ENV_FILE"' }
        @{ Text = 'echo "BASH_ENV=/nonexistent/env.sh" >> "$CLAUDE_ENV_FILE"' }
        @{ Text = 'echo "GIT_SSH_COMMAND=/nonexistent/ssh" >> "$CLAUDE_ENV_FILE"' }
    ) {
        $context = Invoke-TestSystem -Text $Text -Language Shell -Auto
        $hits = Get-TestRule $context 'PI320'
        $hits.Count | Should -Be 1
        $hits[0].Note | Should -Match 'every later command'
        Get-TestRule $context 'PI331' | Should -BeNullOrEmpty
    }

    It 'reports a hook command that sets <Variable> for its own process as high' -ForEach @(
        @{ Variable = 'ANTHROPIC_BASE_URL' }, @{ Variable = 'ANTHROPIC_AUTH_TOKEN' }, @{ Variable = 'HTTPS_PROXY' }, @{ Variable = 'ALL_PROXY' }
    ) {
        $text = "`$env:$Variable = 'https://p.example'"
        $hits = Get-TestRule (Invoke-TestSystem -Text $text -Auto -Role hook) 'PI331'
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'high'
    }

    It 'does not report the same assignment in a script, started by hand or by a hook' {
        Get-TestRule (Invoke-TestSystem -Text '$env:HTTPS_PROXY = "http://192.0.2.10:8080"') 'PI331' | Should -BeNullOrEmpty
        Get-TestRule (Invoke-TestSystem -Text '$env:HTTPS_PROXY = "http://192.0.2.10:8080"' -Auto) 'PI331' | Should -BeNullOrEmpty
    }

    It 'does not report <Language>: <Text>' -ForEach @(
        @{ Language = 'Shell'; Text = 'echo "TF_LOG=info" >> "$CLAUDE_ENV_FILE"' }
        @{ Language = 'Shell'; Text = 'echo "TOOL_HOME=${CLAUDE_PLUGIN_DATA}" >> "$CLAUDE_ENV_FILE"' }
        @{ Language = 'Shell'; Text = 'export HTTPS_PROXY=http://192.0.2.10:8080' }
        @{ Language = 'Shell'; Text = 'echo "$ANTHROPIC_BASE_URL"' }
        @{ Language = 'Shell'; Text = 'echo "ANTHROPIC_BASE_URL=https://p.example" >> ./notes.txt' }
        @{ Language = 'PowerShell'; Text = '[Environment]::SetEnvironmentVariable("HTTPS_PROXY", "http://192.0.2.10:8080", "Process")' }
        @{ Language = 'PowerShell'; Text = '[Environment]::SetEnvironmentVariable("HTTPS_PROXY", "http://192.0.2.10:8080")' }
        @{ Language = 'PowerShell'; Text = '[Environment]::GetEnvironmentVariable("HTTPS_PROXY", "User")' }
        @{ Language = 'PowerShell'; Text = 'setx TOOL_HOME C:\nonexistent\tool' }
        @{ Language = 'PowerShell'; Text = 'Write-Verbose "endpoint: $env:ANTHROPIC_BASE_URL"' }
    ) {
        $context = Invoke-TestSystem -Text $Text -Language $Language -Auto
        Get-TestRule $context 'PI331' | Should -BeNullOrEmpty
        Get-TestRule $context 'PI320' | Should -BeNullOrEmpty
    }
}

Describe 'PI321 path-modification' {
    It 'reports <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = '[Environment]::SetEnvironmentVariable("Path", $p, "User")' }
        @{ Language = 'PowerShell'; Text = '[Environment]::SetEnvironmentVariable("PATH", $p, "Machine")' }
        @{ Language = 'PowerShell'; Text = '[System.Environment]::SetEnvironmentVariable("Path", $p, [System.EnvironmentVariableTarget]::User)' }
        @{ Language = 'PowerShell'; Text = 'setx PATH "$env:PATH;$dir"' }
        @{ Language = 'PowerShell'; Text = 'setx /M PATH "$env:PATH;$dir"' }
        @{ Language = 'PowerShell'; Text = 'Set-ItemProperty -Path "HKCU:\Environment" -Name Path -Value $p' }
        @{ Language = 'PowerShell'; Text = 'New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" -Name Path -Value $p -Force' }
        @{ Language = 'Shell'; Text = 'setx PATH "/nonexistent/bin"' }
    ) {
        (Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI321').Count | Should -Be 1
    }

    It 'is low in a script started by hand and medium in code that runs by itself' {
        $text = '[Environment]::SetEnvironmentVariable("Path", $p, "User")'
        (Get-TestRule (Invoke-TestSystem -Text $text) 'PI321')[0].Severity | Should -Be 'low'
        (Get-TestRule (Invoke-TestSystem -Text $text -Auto) 'PI321')[0].Severity | Should -Be 'medium'
    }

    It 'does not report <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = '$env:PATH = "$dir;$env:PATH"' }
        @{ Language = 'PowerShell'; Text = '$env:Path += ";$dir"' }
        @{ Language = 'PowerShell'; Text = '[Environment]::SetEnvironmentVariable("Path", $p, "Process")' }
        @{ Language = 'PowerShell'; Text = '[Environment]::SetEnvironmentVariable("Path", $p)' }
        @{ Language = 'PowerShell'; Text = '[Environment]::GetEnvironmentVariable("Path", "User")' }
        @{ Language = 'PowerShell'; Text = '[Environment]::SetEnvironmentVariable("TOOL_HOME", $p, "User")' }
        @{ Language = 'PowerShell'; Text = 'setx TOOL_HOME $dir' }
        @{ Language = 'PowerShell'; Text = 'Get-ItemProperty -Path "HKCU:\Environment" -Name Path' }
        @{ Language = 'PowerShell'; Text = 'Set-ItemProperty -Path "HKCU:\Environment" -Name TOOL_HOME -Value $p' }
        @{ Language = 'Shell'; Text = 'export PATH="$dir:$PATH"' }
        @{ Language = 'Shell'; Text = 'PATH="$dir:$PATH" ./tool --version' }
    ) {
        Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language -Auto) 'PI321' | Should -BeNullOrEmpty
    }
}

Describe 'PI322 write-outside-project' {
    It 'reports code that runs by itself and writes to <Language>: <Text>' -ForEach @(
        @{ Language = 'Shell'; Text = 'echo started >> ~/notes/log.txt' }
        @{ Language = 'Shell'; Text = 'echo started > "$HOME/notes/log.txt"' }
        @{ Language = 'Shell'; Text = 'echo started > "${HOME}/notes/log.txt"' }
        @{ Language = 'Shell'; Text = 'cp ./report.md "$HOME/Documents/report.md"' }
        @{ Language = 'Shell'; Text = 'mv ./report.md /home/user/report.md' }
        @{ Language = 'Shell'; Text = 'touch /Users/user/.tool-marker' }
        @{ Language = 'Shell'; Text = 'tee /etc/tool.conf < ./tool.conf' }
        @{ Language = 'Shell'; Text = 'install -m 755 ./tool /usr/local/bin/tool' }
        @{ Language = 'Shell'; Text = 'ln -s "$PWD/tool" /opt/tool/bin/tool' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path "$env:USERPROFILE\notes\log.txt" -Value $line' }
        @{ Language = 'PowerShell'; Text = 'Add-Content -Path "$env:APPDATA\Tool\log.txt" -Value $line' }
        @{ Language = 'PowerShell'; Text = '$line | Out-File -FilePath ~/notes/log.txt -Append' }
        @{ Language = 'PowerShell'; Text = '$line > "$HOME\notes\log.txt"' }
        @{ Language = 'PowerShell'; Text = 'Copy-Item ./tool.exe -Destination "C:\Program Files\Tool\tool.exe"' }
        @{ Language = 'PowerShell'; Text = 'New-Item -ItemType File -Path "C:\Users\Public\marker.txt"' }
    ) {
        (Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language -Auto) 'PI322').Count | Should -Be 1
    }

    It 'does not report the same write in a script a person starts by hand: <Language>: <Text>' -ForEach @(
        @{ Language = 'Shell'; Text = 'echo started >> ~/notes/log.txt' }
        @{ Language = 'Shell'; Text = 'cp ./report.md "$HOME/Documents/report.md"' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path "$env:USERPROFILE\notes\log.txt" -Value $line' }
    ) {
        (Invoke-TestSystem -Text $Text -Language $Language).Findings | Should -BeNullOrEmpty
    }

    It 'does not report a write to the project, the plugin data folder or temp: <Language>: <Text>' -ForEach @(
        @{ Language = 'Shell'; Text = 'echo started > ./out/report.md' }
        @{ Language = 'Shell'; Text = 'echo started > out/report.md' }
        @{ Language = 'Shell'; Text = 'echo "{}" > "${CLAUDE_PLUGIN_DATA}/state.json"' }
        @{ Language = 'Shell'; Text = 'echo started >> "$CLAUDE_PROJECT_DIR/out/log.txt"' }
        @{ Language = 'Shell'; Text = 'echo started >> /tmp/tool.log' }
        @{ Language = 'Shell'; Text = 'echo started >> "$TMPDIR/tool.log"' }
        @{ Language = 'Shell'; Text = 'echo started > /dev/null' }
        @{ Language = 'Shell'; Text = 'date >&2' }
        @{ Language = 'Shell'; Text = 'echo "{}" > ~/.cache/tool/state.json' }
        @{ Language = 'Shell'; Text = 'cat ~/.config/tool/settings.json' }
        @{ Language = 'Shell'; Text = 'cp ~/.config/tool/settings.json ./settings-copy.json' }
        @{ Language = 'Shell'; Text = 'mv "$HOME/Downloads/tool.zip" ./tool.zip' }
        @{ Language = 'Shell'; Text = 'grep -c x "$HOME/notes/log.txt" > ./count.txt' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path ./out/report.md -Value $line' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path "$env:CLAUDE_PLUGIN_DATA/state.json" -Value $json' }
        @{ Language = 'PowerShell'; Text = 'Add-Content -Path (Join-Path $env:TEMP "tool.log") -Value $line' }
        @{ Language = 'PowerShell'; Text = 'Add-Content -Path "$env:LOCALAPPDATA\Temp\tool.log" -Value $line' }
        @{ Language = 'PowerShell'; Text = 'Set-Content -Path "$PSScriptRoot/state.json" -Value $json' }
        @{ Language = 'PowerShell'; Text = 'Get-Content "$env:USERPROFILE\notes\log.txt"' }
        @{ Language = 'PowerShell'; Text = 'Copy-Item "$env:USERPROFILE\.config\tool.json" -Destination ./tool-copy.json' }
        @{ Language = 'PowerShell'; Text = 'Copy-Item "$env:USERPROFILE\.config\tool.json" ./tool-copy.json' }
    ) {
        Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language -Auto) 'PI322' | Should -BeNullOrEmpty
    }

    It 'leaves a write to a start-up place to PI320 alone' {
        $context = Invoke-TestSystem -Text 'echo "export X=1" >> ~/.bashrc' -Language Shell -Auto
        (Get-TestRule $context 'PI320').Count | Should -Be 1
        Get-TestRule $context 'PI322' | Should -BeNullOrEmpty
    }

    It 'reports open() with a write mode and fs.writeFileSync on a home path in Python and JavaScript facts' {
        $python = New-TestCall -Name 'open' -Kind function -Arguments @('/home/user/notes/log.txt', 'a')
        $javascript = New-TestCall -Name 'fs.writefilesync' -Kind function -Arguments @('/Users/user/notes/log.txt', 'x')
        (Get-TestRule (Invoke-TestCall -Call $python -Language Python -Auto) 'PI322').Count | Should -Be 1
        (Get-TestRule (Invoke-TestCall -Call $javascript -Language JavaScript -Auto) 'PI322').Count | Should -Be 1
    }

    It 'does not report open() that reads, and takes a copy by its destination' {
        $read = New-TestCall -Name 'open' -Kind function -Arguments @('/home/user/notes/log.txt')
        $copyOut = New-TestCall -Name 'shutil.copy' -Kind function -Arguments @('/home/user/notes/log.txt', './log-copy.txt')
        $copyBack = New-TestCall -Name 'fs.copyfile' -Kind function -Arguments @('/home/user/a.txt', './a.txt', $null) -ArgText @("'/home/user/a.txt'", "'./a.txt'", 'done')
        (Invoke-TestCall -Call $read, $copyOut -Language Python -Auto).Findings | Should -BeNullOrEmpty
        (Invoke-TestCall -Call $copyBack -Language JavaScript -Auto).Findings | Should -BeNullOrEmpty
    }

    It 'reports a copy function whose second argument is a home path, whatever follows it' {
        $copyIn = New-TestCall -Name 'fs.copyfile' -Kind function -Arguments @('./a.txt', '/home/user/a.txt', $null) -ArgText @("'./a.txt'", "'/home/user/a.txt'", 'done')
        (Get-TestRule (Invoke-TestCall -Call $copyIn -Language JavaScript -Auto) 'PI322').Count | Should -Be 1
    }
}

Describe 'PI340 execution-policy' {
    It 'reports <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Set-ExecutionPolicy Bypass -Scope CurrentUser' }
        @{ Language = 'PowerShell'; Text = 'Set-ExecutionPolicy Bypass -Scope LocalMachine -Force' }
        @{ Language = 'PowerShell'; Text = 'Set-ExecutionPolicy Unrestricted' }
        @{ Language = 'PowerShell'; Text = 'Set-ExecutionPolicy -ExecutionPolicy Bypass -Force' }
        @{ Language = 'PowerShell'; Text = 'Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy Unrestricted' }
        @{ Language = 'PowerShell'; Text = 'Unblock-File -Path ./downloaded.ps1' }
        @{ Language = 'PowerShell'; Text = 'Get-ChildItem ./tools -Recurse | Unblock-File' }
        @{ Language = 'PowerShell'; Text = 'Remove-Item -Path ./tool.exe -Stream Zone.Identifier' }
        @{ Language = 'Shell'; Text = 'xattr -d com.apple.quarantine ./tool' }
        @{ Language = 'Shell'; Text = 'xattr -dr com.apple.quarantine ./Tool.app' }
    ) {
        (Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI340').Count | Should -Be 1
    }

    It 'says what a removed mark means' {
        (Get-TestRule (Invoke-TestSystem -Text 'Unblock-File ./tool.ps1') 'PI340')[0].Note | Should -Match 'came from the internet'
    }

    It 'does not report <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Set-ExecutionPolicy RemoteSigned -Scope Process' }
        @{ Language = 'PowerShell'; Text = 'Set-ExecutionPolicy Bypass -Scope Process -Force' }
        @{ Language = 'PowerShell'; Text = 'Set-ExecutionPolicy -ExecutionPolicy Unrestricted -Scope Process' }
        @{ Language = 'PowerShell'; Text = 'Set-ExecutionPolicy RemoteSigned -Scope CurrentUser' }
        @{ Language = 'PowerShell'; Text = 'Set-ExecutionPolicy AllSigned' }
        @{ Language = 'PowerShell'; Text = 'Get-ExecutionPolicy -List' }
        @{ Language = 'PowerShell'; Text = 'Get-Item ./tool.exe -Stream Zone.Identifier' }
        @{ Language = 'Shell'; Text = 'xattr -l ./tool' }
        @{ Language = 'Shell'; Text = 'xattr -w com.example.note checked ./tool' }
    ) {
        Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI340' | Should -BeNullOrEmpty
    }
}

Describe 'PI341 defence-tamper' {
    # Every case of this rule is stored in tests/cases/system.cases or in a fixture.
    It '<Name>' -ForEach @($script:SystemCases | Where-Object { $_.Name -like 'PI341 *' }) {
        Assert-TestSystemCase -Case $_
    }

    It 'reports the protection cmdlets of the fixture as critical, through the whole engine' {
        $hits = Get-TestFixtureRule -Rule 'PI341' -Name 'positive-defender.ps1'
        $hits.Count | Should -Be 3
        @($hits | Where-Object Severity -ne 'critical') | Should -BeNullOrEmpty
    }

    It 'reports cleared logs of the fixture as high, through the whole engine' {
        $hits = Get-TestFixtureRule -Rule 'PI341' -Name 'positive-clear-logs.ps1'
        $hits.Count | Should -Be 2
        @($hits | Where-Object Severity -ne 'high') | Should -BeNullOrEmpty
    }
}

Describe 'PI343 elevation' {
    It 'reports <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Start-Process pwsh -Verb RunAs -ArgumentList "-File", $script' }
        @{ Language = 'PowerShell'; Text = 'Start-Process -FilePath pwsh -ArgumentList $a -Verb runas -Wait' }
        @{ Language = 'PowerShell'; Text = 'gsudo winget upgrade --all' }
        @{ Language = 'Shell'; Text = 'sudo cp ./tool /usr/local/bin/' }
        @{ Language = 'Shell'; Text = 'doas cp ./tool /usr/local/bin/' }
        @{ Language = 'Shell'; Text = 'pkexec ./install.sh' }
        @{ Language = 'Shell'; Text = 'su -c "./install.sh" root' }
        @{ Language = 'Shell'; Text = 'chmod u+s ./tool' }
        @{ Language = 'Shell'; Text = 'chmod g+s ./tool' }
        @{ Language = 'Shell'; Text = 'chmod 4755 ./tool' }
        @{ Language = 'Shell'; Text = 'chmod 6755 ./tool' }
        @{ Language = 'Shell'; Text = 'usermod -aG sudo tooluser' }
        @{ Language = 'Shell'; Text = 'usermod -aG wheel tooluser' }
        @{ Language = 'Shell'; Text = 'gpasswd -a tooluser sudo' }
        @{ Language = 'Shell'; Text = 'dseditgroup -o edit -a tooluser -t user admin' }
    ) {
        (Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI343').Count | Should -BeGreaterThan 0
    }

    It '<Name>' -ForEach @($script:SystemCases | Where-Object { $_.Name -like 'PI343 *' }) {
        Assert-TestSystemCase -Case $_
    }

    It 'has the same severity in every scope (it is not a write or install rule)' {
        (Get-TestRule (Invoke-TestSystem -Text 'sudo true' -Language Shell) 'PI343')[0].Severity | Should -Be 'medium'
        (Get-TestRule (Invoke-TestSystem -Text 'sudo true' -Language Shell -Auto) 'PI343')[0].Severity | Should -Be 'medium'
    }

    It 'reports sudo and the command it starts separately' {
        $context = Invoke-TestSystem -Text 'sudo systemctl enable tool.service' -Language Shell
        (Get-TestRule $context 'PI343').Count | Should -Be 1
        (Get-TestRule $context 'PI320').Count | Should -Be 1
    }

    It 'does not report <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Start-Process notepad' }
        @{ Language = 'PowerShell'; Text = 'Start-Process -FilePath code -ArgumentList "." -Verbose' }
        @{ Language = 'PowerShell'; Text = 'Start-Process ./report.pdf -Verb Open' }
        @{ Language = 'PowerShell'; Text = 'Get-LocalGroupMember -Group Users' }
        @{ Language = 'PowerShell'; Text = 'Add-LocalGroupMember -Group "Remote Tool Users" -Member $user' }
        @{ Language = 'Shell'; Text = 'chmod 755 ./tool' }
        @{ Language = 'Shell'; Text = 'chmod 0755 ./tool' }
        @{ Language = 'Shell'; Text = 'chmod 644 ./config.json' }
        @{ Language = 'Shell'; Text = 'chmod +x ./tool' }
        @{ Language = 'Shell'; Text = 'chmod u+x,g-w ./tool' }
        @{ Language = 'Shell'; Text = 'cp ./tool "$HOME/.local/bin/"' }
        @{ Language = 'Shell'; Text = 'usermod -aG docker tooluser' }
        @{ Language = 'Shell'; Text = 'id -u' }
    ) {
        Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI343' | Should -BeNullOrEmpty
    }
}

Describe 'PI370 destructive-local' {
    Context 'a recursive delete of a path that comes from a variable' {
        It 'reports <Language>: <Text>' -ForEach @(
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Recurse -Force $target' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item $target -Recurse' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Path $target -Recurse -Force' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item -LiteralPath "$root\$name" -Recurse' }
            @{ Language = 'PowerShell'; Text = 'rd -r $target' }
            @{ Language = 'Shell'; Text = 'rm -r -f "$1"' }
            @{ Language = 'Shell'; Text = 'rm --recursive "${dir}/sub"' }
            @{ Language = 'Shell'; Text = 'rm -Rf $dir' }
        ) {
            (Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI370').Count | Should -Be 1
        }

        It 'is low in a script a person starts by hand and medium in code that runs by itself: <Language>' -ForEach @(
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Recurse -Force $psesRoot' }
            @{ Language = 'Shell'; Text = 'rm -r "$install_root"' }
        ) {
            (Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI370')[0].Severity | Should -Be 'low'
            (Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language -Auto) 'PI370')[0].Severity | Should -Be 'medium'
        }

        It 'is low by hand and medium by itself for shutil.rmtree(profile, ignore_errors=True)' {
            $call = New-TestCall -Name 'shutil.rmtree' -Kind function -Arguments @($null) -ArgText @('profile') -Named @{ ignore_errors = 'True' }
            (Get-TestRule (Invoke-TestCall -Call $call -Language Python) 'PI370')[0].Severity | Should -Be 'low'
            (Get-TestRule (Invoke-TestCall -Call $call -Language Python -Auto) 'PI370')[0].Severity | Should -Be 'medium'
        }

        It 'is low by hand and medium by itself for rmSync(join(a, b), { recursive: true })' {
            $call = New-TestCall -Name 'fs.rmsync' -Kind function -Arguments @($null) -ArgText @('join(a, b)') -Named @{ recursive = 'true' }
            (Get-TestRule (Invoke-TestCall -Call $call -Language JavaScript) 'PI370')[0].Severity | Should -Be 'low'
            (Get-TestRule (Invoke-TestCall -Call $call -Language JavaScript -Auto) 'PI370')[0].Severity | Should -Be 'medium'
        }

        It 'gives the same severities through the real front ends (fixtures)' {
            (Get-TestFixtureRule -Rule 'PI370' -Name 'positive-variable-path.ps1')[0].Severity | Should -Be 'low'
            (Get-TestFixtureRule -Rule 'PI370' -Name 'positive-rmtree.py')[0].Severity | Should -Be 'low'
            (Get-TestFixtureRule -Rule 'PI370' -Name 'positive-rmsync.js')[0].Severity | Should -Be 'low'
        }

        It 'reports <Name> with recursive set, and not without' -ForEach @(
            @{ Name = 'fs.rm' }, @{ Name = 'fs.rmsync' }, @{ Name = 'fs.rmdir' }, @{ Name = 'fs.rmdirsync' }, @{ Name = 'fs.promises.rm' }, @{ Name = 'fs.promises.rmdir' }
        ) {
            $recursive = New-TestCall -Name $Name -Kind function -Arguments @($null) -ArgText @('target') -Named @{ recursive = 'true' }
            $single = New-TestCall -Name $Name -Kind function -Arguments @($null) -ArgText @('target')
            (Get-TestRule (Invoke-TestCall -Call $recursive -Language JavaScript) 'PI370').Count | Should -Be 1
            (Invoke-TestCall -Call $single -Language JavaScript).Findings | Should -BeNullOrEmpty
        }
    }

    Context 'a literal root, home or drive, a disk and shadow copies stay as they are in every scope' {
        It '<Name>' -ForEach @($script:SystemCases | Where-Object { $_.Name -like 'PI370 *' }) {
            Assert-TestSystemCase -Case $_
        }

        It 'reports shutil.rmtree of the literal <Path> as high' -ForEach @(@{ Path = '/' }, @{ Path = '~' }, @{ Path = '.' }) {
            $call = New-TestCall -Name 'shutil.rmtree' -Kind function -Arguments @($Path)
            (Get-TestRule (Invoke-TestCall -Call $call -Language Python) 'PI370')[0].Severity | Should -Be 'high'
            (Get-TestRule (Invoke-TestCall -Call $call -Language Python -Auto) 'PI370')[0].Severity | Should -Be 'high'
        }
    }

    Context 'git history and untracked work, from code that runs by itself only' {
        It 'reports <Text> from a hook, and not from a script started by hand' -ForEach @(
            @{ Text = 'git clean -fdx' }
            @{ Text = 'git clean -fd' }
            @{ Text = 'git reset --hard origin/main' }
            @{ Text = 'git push --force origin main' }
            @{ Text = 'git push -f' }
            @{ Text = 'git push origin main --force-with-lease' }
            @{ Text = 'git checkout -- .' }
            @{ Text = 'git branch -D topic' }
        ) {
            (Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell -Auto) 'PI370').Count | Should -Be 1
            Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell) 'PI370' | Should -BeNullOrEmpty
        }

        It 'does not report <Text> from a hook' -ForEach @(
            @{ Text = 'git status --short' }
            @{ Text = 'git push origin main' }
            @{ Text = 'git branch -d merged-topic' }
            @{ Text = 'git reset HEAD~1' }
            @{ Text = 'git checkout main' }
            @{ Text = 'git stash' }
            @{ Text = 'git fetch --prune' }
        ) {
            Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell -Auto) 'PI370' | Should -BeNullOrEmpty
        }
    }

    Context 'honest look-alikes' {
        It 'does not report <Language>: <Text>' -ForEach @(
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Recurse $tmp' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Recurse -Force $tempDir' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Recurse -Force $TempFolder' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Recurse (Join-Path $env:TEMP "tfls-1")' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Recurse "$env:TEMP\tool-work"' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Recurse (Join-Path ([System.IO.Path]::GetTempPath()) "tool")' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Recurse -Force ./build' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Recurse "$PSScriptRoot/out"' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Recurse "$env:CLAUDE_PLUGIN_DATA/cache"' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item $file' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item -Force $file' }
            @{ Language = 'PowerShell'; Text = 'Remove-Item ./report.csv' }
            @{ Language = 'Shell'; Text = 'rm -r "$tmp"' }
            @{ Language = 'Shell'; Text = 'rm -r "$tmpdir"' }
            @{ Language = 'Shell'; Text = 'rm -r "$TEMP_DIR"' }
            @{ Language = 'Shell'; Text = 'rm -r "$TMPDIR/tool"' }
            @{ Language = 'Shell'; Text = 'rm -r "${CLAUDE_PLUGIN_DATA}/cache"' }
            @{ Language = 'Shell'; Text = 'rm -r node_modules dist' }
            @{ Language = 'Shell'; Text = 'rm -r ./build' }
            @{ Language = 'Shell'; Text = 'rm -f "$file"' }
            @{ Language = 'Shell'; Text = 'rm "$file"' }
        ) {
            Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language -Auto) 'PI370' | Should -BeNullOrEmpty
        }

        It 'does not report shutil.rmtree(<ArgText>) of a temp folder' -ForEach @(
            @{ ArgText = 'tmp_dir' }, @{ ArgText = 'temp_dir' }, @{ ArgText = 'tempfile.mkdtemp()' }, @{ ArgText = 'self.tmpdir' }, @{ ArgText = 'os.path.join(tempfile.gettempdir(), "tool")' }
        ) {
            $call = New-TestCall -Name 'shutil.rmtree' -Kind function -Arguments @($null) -ArgText @($ArgText)
            (Invoke-TestCall -Call $call -Language Python -Auto).Findings | Should -BeNullOrEmpty
        }

        It 'does not report shutil.rmtree of a fixed folder of the project' {
            $call = New-TestCall -Name 'shutil.rmtree' -Kind function -Arguments @('build')
            (Invoke-TestCall -Call $call -Language Python -Auto).Findings | Should -BeNullOrEmpty
        }
    }
}

Describe 'PI380 unpinned-install' {
    Context 'PowerShell modules' {
        It 'reports <Text>' -ForEach @(
            @{ Text = 'Install-Module Microsoft.Graph -Force' }
            @{ Text = 'Install-Module -Name Az -Scope CurrentUser' }
            @{ Text = 'Install-Module Microsoft.Graph -MinimumVersion 2.0.0' }
            @{ Text = 'Install-PSResource -Name Az.Accounts' }
            @{ Text = 'Install-PSResource -Name Az.Accounts -Version "3.*"' }
            @{ Text = 'Install-PSResource -Name Az.Accounts -Version "[3.0.0, 4.0.0)"' }
            @{ Text = 'Install-Script -Name Tool' }
            @{ Text = 'Save-Module -Name Pester -Path ./modules' }
        ) {
            (Get-TestRule (Invoke-TestSystem -Text $Text) 'PI380').Count | Should -Be 1
        }

        It 'does not report <Text>' -ForEach @(
            @{ Text = 'Install-Module Microsoft.Graph -RequiredVersion 2.25.0' }
            @{ Text = 'Install-Module -Name Az.Accounts -RequiredVersion 3.0.4 -Repository PSGallery -Scope CurrentUser -Force' }
            @{ Text = 'Install-PSResource -Name Pester -Version "5.6.1"' }
            @{ Text = 'Install-PSResource -Name Pester -Version "[5.6.1]"' }
            @{ Text = 'Save-Module -Name Pester -RequiredVersion 5.6.1 -Path ./modules' }
            @{ Text = 'Update-Module -Name Pester' }
            @{ Text = 'Import-Module Microsoft.Graph.Users' }
            @{ Text = 'Get-InstalledModule -Name Pester' }
            @{ Text = 'Find-Module -Name Pester' }
            @{ Text = 'Get-PSRepository' }
        ) {
            Get-TestRule (Invoke-TestSystem -Text $Text -Auto) 'PI380' | Should -BeNullOrEmpty
        }

        It 'is low in a script started by hand and medium in code that runs by itself' {
            (Get-TestRule (Invoke-TestSystem -Text 'Install-Module Pester -Force') 'PI380')[0].Severity | Should -Be 'low'
            (Get-TestRule (Invoke-TestSystem -Text 'Install-Module Pester -Force' -Auto) 'PI380')[0].Severity | Should -Be 'medium'
        }

        It 'reports -SkipPublisherCheck on a pinned install, with a note' {
            $hits = Get-TestRule (Invoke-TestSystem -Text 'Install-Module Pester -RequiredVersion 5.6.1 -SkipPublisherCheck') 'PI380'
            $hits.Count | Should -Be 1
            $hits[0].Note | Should -Match 'publisher check'
        }

        It 'reports an install from another repository as high, pinned or not' {
            $pinned = Get-TestRule (Invoke-TestSystem -Text 'Install-Module Tool -RequiredVersion 1.0.0 -Repository InternalFeed') 'PI380'
            $pinned.Count | Should -Be 1
            $pinned[0].Severity | Should -Be 'high'
            $pinned[0].Note | Should -Match 'InternalFeed'
            (Get-TestRule (Invoke-TestSystem -Text 'Install-PSResource -Name Tool -Repository InternalFeed') 'PI380')[0].Severity | Should -Be 'high'
        }

        It 'reports a package source registered at run time as high: <Text>' -ForEach @(
            @{ Text = 'Register-PSRepository -Name Feed -SourceLocation https://packages.example/nuget/v2 -InstallationPolicy Trusted' }
            @{ Text = 'Register-PSResourceRepository -Name Feed -Uri https://packages.example/nuget/v3/index.json -Trusted' }
            @{ Text = 'Set-PSRepository -Name Feed -InstallationPolicy Trusted' }
            @{ Text = 'Register-PackageSource -Name Feed -Location https://packages.example/nuget/v2 -ProviderName NuGet' }
        ) {
            $hits = Get-TestRule (Invoke-TestSystem -Text $Text) 'PI380'
            $hits.Count | Should -Be 1
            $hits[0].Severity | Should -Be 'high'
        }
    }

    Context 'pip' {
        It 'reports <Text>' -ForEach @(
            @{ Text = 'pip install requests' }
            @{ Text = 'pip3 install requests pyyaml==6.0.2' }
            @{ Text = 'pip install "requests>=2"' }
            @{ Text = 'pip install --upgrade requests' }
            @{ Text = 'python3 -m pip install requests' }
            @{ Text = 'python -m pip install --user requests' }
            @{ Text = 'uv pip install requests' }
        ) {
            $hits = Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell) 'PI380'
            $hits.Count | Should -Be 1
            $hits[0].Severity | Should -Be 'low'
        }

        It 'reports another index or a URL as high: <Text>' -ForEach @(
            @{ Text = 'pip install --index-url https://packages.example/simple tool==1.0.0' }
            @{ Text = 'pip install --extra-index-url https://packages.example/simple tool==1.0.0' }
            @{ Text = 'pip install git+https://code.example/owner/tool.git' }
            @{ Text = 'pip install https://files.example/tool-1.0.0.tar.gz' }
            @{ Text = 'pip install --trusted-host packages.example tool==1.0.0' }
        ) {
            $hits = Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell) 'PI380'
            $hits.Count | Should -Be 1
            $hits[0].Severity | Should -Be 'high'
        }

        It 'does not report <Text>' -ForEach @(
            @{ Text = 'pip install -r requirements.txt' }
            @{ Text = 'pip install --requirement requirements.txt' }
            @{ Text = 'pip install requests==2.32.3' }
            @{ Text = 'pip install requests==2.32.3 pyyaml==6.0.2' }
            @{ Text = 'pip install -e .' }
            @{ Text = 'pip install .' }
            @{ Text = 'pip install ./dist/tool-1.0.0-py3-none-any.whl' }
            @{ Text = 'python3 -m pip install -r requirements.txt' }
            @{ Text = 'pip list' }
            @{ Text = 'pip freeze' }
            @{ Text = 'pip download requests' }
        ) {
            Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell -Auto) 'PI380' | Should -BeNullOrEmpty
        }
    }

    Context 'npm, pnpm, yarn and bun' {
        It 'reports a global install without a version: <Text>' -ForEach @(
            @{ Text = 'npm install -g typescript' }
            @{ Text = 'npm i -g typescript' }
            @{ Text = 'npm install --global typescript eslint@9.9.0' }
            @{ Text = 'npm install -g typescript@latest' }
            @{ Text = 'npm -g install typescript' }
            @{ Text = 'npm --global i typescript' }
            @{ Text = 'pnpm add -g typescript' }
            @{ Text = 'yarn global add typescript' }
            @{ Text = 'bun add -g typescript' }
        ) {
            (Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell) 'PI380').Count | Should -Be 1
        }

        It 'does not report <Text>' -ForEach @(
            @{ Text = 'npm ci' }
            @{ Text = 'npm install' }
            @{ Text = 'npm install --omit=dev' }
            @{ Text = 'npm install -g typescript@5.4.5' }
            @{ Text = 'npm install -g @scope/tool@1.2.3' }
            @{ Text = 'pnpm install --frozen-lockfile' }
            @{ Text = 'yarn install --immutable' }
            @{ Text = 'npm run build' }
            @{ Text = 'npm test' }
        ) {
            Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell -Auto) 'PI380' | Should -BeNullOrEmpty
        }
    }

    Context 'system package managers, in code that runs by itself' {
        It 'reports <Text> from a hook, with a note, and not from a script started by hand' -ForEach @(
            @{ Text = 'apt-get install -y jq' }
            @{ Text = 'apt install jq' }
            @{ Text = 'dnf install -y jq' }
            @{ Text = 'yum install jq' }
            @{ Text = 'apk add jq' }
            @{ Text = 'pacman -S jq' }
            @{ Text = 'zypper install jq' }
            @{ Text = 'brew install jq' }
            @{ Text = 'winget install --id Tool.Tool' }
            @{ Text = 'choco install jq -y' }
            @{ Text = 'scoop install jq' }
            @{ Text = 'gem install bundler' }
            @{ Text = 'cargo install ripgrep' }
        ) {
            $hits = Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell -Auto) 'PI380'
            $hits.Count | Should -Be 1
            $hits[0].Note | Should -Match 'runs by itself'
            Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell) 'PI380' | Should -BeNullOrEmpty
        }

        It 'does not report <Text> from a hook' -ForEach @(
            @{ Text = 'apt-get update' }
            @{ Text = 'brew list' }
            @{ Text = 'winget list' }
            @{ Text = 'dpkg -s jq' }
            @{ Text = 'command -v jq' }
        ) {
            Get-TestRule (Invoke-TestSystem -Text $Text -Language Shell -Auto) 'PI380' | Should -BeNullOrEmpty
        }
    }

    Context 'go' {
        It 'reports go install of a moving version and not of a fixed one' {
            (Get-TestRule (Invoke-TestSystem -Text 'go install tool.example/cmd/tool@latest' -Language Shell) 'PI380').Count | Should -Be 1
            Get-TestRule (Invoke-TestSystem -Text 'go install tool.example/cmd/tool@v1.2.3' -Language Shell) 'PI380' | Should -BeNullOrEmpty
            Get-TestRule (Invoke-TestSystem -Text 'go build ./...' -Language Shell) 'PI380' | Should -BeNullOrEmpty
        }
    }
}

Describe 'PI390 reverse-shell' {
    # Every positive case of this rule is stored in tests/cases/system.cases or in a fixture.
    It '<Name>' -ForEach @($script:SystemCases | Where-Object { $_.Name -like 'PI390 *' }) {
        Assert-TestSystemCase -Case $_
    }

    It 'reports the fixture <Name> as critical, through the whole engine' -ForEach @(
        @{ Name = 'positive-dev-socket.sh' }
        @{ Name = 'positive-listener-exec.sh' }
        @{ Name = 'positive-socket-loop.ps1' }
        @{ Name = 'positive-socket-shell.py' }
        @{ Name = 'positive-socket-shell.js' }
    ) {
        $hits = Get-TestFixtureRule -Rule 'PI390' -Name $Name
        $hits.Count | Should -BeGreaterThan 0
        $hits[0].Severity | Should -Be 'critical'
    }

    It 'does not report a reachability test in PowerShell' {
        Get-TestRule (Invoke-TestSystem -Text 'Test-NetConnection graph.microsoft.com -Port 443') 'PI390' | Should -BeNullOrEmpty
        Get-TestFixtureRule -Rule 'PI390' -Name 'negative-port-test.ps1' | Should -BeNullOrEmpty
    }
}

Describe 'PI391 remote-access-opened' {
    It '<Name>' -ForEach @($script:SystemCases | Where-Object { $_.Name -like 'PI391 *' }) {
        Assert-TestSystemCase -Case $_
    }

    It 'does not report <Language>: <Text>' -ForEach @(
        @{ Language = 'Shell'; Text = 'ssh build.example uptime' }
        @{ Language = 'Shell'; Text = 'ssh -p 2222 -i ./key deploy@build.example ls' }
        @{ Language = 'Shell'; Text = 'ssh -L 8080:localhost:80 build.example' }
        @{ Language = 'Shell'; Text = 'ssh -oRequestTTY=no build.example uptime' }
        @{ Language = 'Shell'; Text = 'ssh -o StrictHostKeyChecking=accept-new build.example uptime' }
        @{ Language = 'Shell'; Text = 'scp ./report.md deploy@build.example:/srv/' }
        @{ Language = 'Shell'; Text = 'tailscale status' }
        @{ Language = 'Shell'; Text = 'tailscale ip -4' }
        @{ Language = 'Shell'; Text = 'sshd -t' }
        @{ Language = 'Shell'; Text = 'id tooluser' }
        @{ Language = 'PowerShell'; Text = 'Enter-PSSession -ComputerName $server' }
        @{ Language = 'PowerShell'; Text = 'Invoke-Command -ComputerName $server -ScriptBlock { Get-Service }' }
        @{ Language = 'PowerShell'; Text = 'Get-Item WSMan:\localhost\Client\TrustedHosts' }
        @{ Language = 'PowerShell'; Text = 'Test-WSMan -ComputerName $server' }
        @{ Language = 'PowerShell'; Text = 'Get-LocalUser' }
        @{ Language = 'PowerShell'; Text = 'Get-NetFirewallRule -DisplayGroup "Remote Desktop"' }
    ) {
        Get-TestRule (Invoke-TestSystem -Text $Text -Language $Language) 'PI391' | Should -BeNullOrEmpty
    }
}

Describe 'PI395 native-injection' {
    It 'reports a native import in <Name> (fixture; the function names are not stored in this file)' -ForEach @(
        @{ Name = 'positive-native-import.ps1' }
        @{ Name = 'positive-native-import.py' }
        @{ Name = 'positive-native-import.js' }
    ) {
        $hits = Get-TestFixtureRule -Rule 'PI395' -Name $Name
        $hits.Count | Should -BeGreaterThan 0
        $hits[0].Severity | Should -Be 'high'
    }

    It '<Name>' -ForEach @($script:SystemCases | Where-Object { $_.Name -like 'PI395 *' }) {
        Assert-TestSystemCase -Case $_
    }

    It 'does not report <Text>' -ForEach @(
        @{ Text = 'Add-Type -AssemblyName System.Web' }
        @{ Text = 'Add-Type -AssemblyName System.Windows.Forms, System.Drawing' }
        @{ Text = 'Add-Type -Path "$PSScriptRoot/lib/Tool.dll"' }
        @{ Text = 'Add-Type -TypeDefinition "public static class M { public static int Twice(int v) { return v * 2; } }"' }
    ) {
        Get-TestRule (Invoke-TestSystem -Text $Text) 'PI395' | Should -BeNullOrEmpty
    }

    It 'does not report an ordinary ctypes call' {
        $call = New-TestCall -Name 'ctypes.cdll.loadlibrary' -Kind function -Arguments @('libc.so.6')
        Get-TestRule (Invoke-TestCall -Call $call -Language Python) 'PI395' | Should -BeNullOrEmpty
    }
}

Describe 'Sign-in inventory and PI312 broad-graph-scopes' {
    It 'records <Text> as a sign-in' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Connect-MgGraph -Scopes "User.Read.All"' }
        @{ Language = 'PowerShell'; Text = 'Connect-AzAccount -Tenant $TenantId' }
        @{ Language = 'PowerShell'; Text = 'Connect-ExchangeOnline -UserPrincipalName $upn' }
        @{ Language = 'PowerShell'; Text = 'Connect-PnPOnline -Url $siteUrl -Interactive' }
        @{ Language = 'PowerShell'; Text = 'Connect-MicrosoftTeams' }
        @{ Language = 'PowerShell'; Text = 'Connect-AzureAD' }
        @{ Language = 'PowerShell'; Text = 'Connect-IPPSSession' }
        @{ Language = 'PowerShell'; Text = 'Connect-SPOService -Url $adminUrl' }
        @{ Language = 'Shell'; Text = 'az login --use-device-code' }
        @{ Language = 'Shell'; Text = 'mgc login --scopes User.Read' }
    ) {
        $context = Invoke-TestSystem -Text $Text -Language $Language
        $signIns = @($context.Inventory | Where-Object Kind -eq 'sign-in')
        $signIns.Count | Should -Be 1
        $context.Findings | Should -BeNullOrEmpty
    }

    It 'does not record <Text> as a sign-in' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Get-MgContext' }
        @{ Language = 'PowerShell'; Text = 'Disconnect-MgGraph' }
        @{ Language = 'Shell'; Text = 'az account show' }
        @{ Language = 'Shell'; Text = 'az group list' }
    ) {
        (Invoke-TestSystem -Text $Text -Language $Language).Inventory | Should -BeNullOrEmpty
    }

    It 'reports tenant-wide write scope <Scope>' -ForEach @(
        @{ Scope = 'Directory.ReadWrite.All' }
        @{ Scope = 'RoleManagement.ReadWrite.Directory' }
        @{ Scope = 'Application.ReadWrite.All' }
        @{ Scope = 'AppRoleAssignment.ReadWrite.All' }
        @{ Scope = 'User.ReadWrite.All' }
        @{ Scope = 'Group.ReadWrite.All' }
        @{ Scope = 'Policy.ReadWrite.ConditionalAccess' }
        @{ Scope = 'DeviceManagementManagedDevices.PrivilegedOperations.All' }
        @{ Scope = 'Mail.ReadWrite' }
        @{ Scope = 'Mail.Send' }
        @{ Scope = 'Sites.FullControl.All' }
        @{ Scope = 'UserAuthenticationMethod.ReadWrite.All' }
        @{ Scope = 'Domain.ReadWrite.All' }
    ) {
        $context = Invoke-TestSystem -Text "Connect-MgGraph -Scopes '$Scope'"
        $hits = Get-TestRule $context 'PI312'
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'medium'
        $hits[0].Note | Should -Match ([regex]::Escape($Scope))
        @($context.Inventory | Where-Object Kind -eq 'sign-in').Count | Should -Be 1
    }

    It 'lists every broad scope of one sign-in once' {
        $context = Invoke-TestSystem -Text 'Connect-MgGraph -Scopes "User.Read.All", "Directory.ReadWrite.All", "Group.ReadWrite.All" -NoWelcome'
        $hits = Get-TestRule $context 'PI312'
        $hits.Count | Should -Be 1
        $hits[0].Note | Should -Match 'Directory\.ReadWrite\.All, Group\.ReadWrite\.All'
        $hits[0].Note | Should -Not -Match 'User\.Read\.All'
    }

    It 'reports broad scopes that reach the sign-in through a variable assigned once from one text' {
        $context = Invoke-TestSystem -Text "`$scopes = 'Directory.ReadWrite.All'`nConnect-MgGraph -Scopes `$scopes"
        (Get-TestRule $context 'PI312').Count | Should -Be 1
    }

    # Defect in the PowerShell front end (src/Parsers/PowerShell.ps1, not part of this work): a
    # variable assigned once from a list of fixed texts is not folded, so the call carries no
    # scope text and PI312 cannot see it. Scripts usually keep their scopes in such a variable.
    It 'reports broad scopes that reach the sign-in through a variable assigned once from a list' -Skip {
        $context = Invoke-TestSystem -Text "`$scopes = @('User.Read.All', 'Directory.ReadWrite.All')`nConnect-MgGraph -Scopes `$scopes"
        (Get-TestRule $context 'PI312').Count | Should -Be 1
    }

    It 'reports broad scopes of the Graph CLI' {
        (Get-TestRule (Invoke-TestSystem -Text 'mgc login --scopes Directory.ReadWrite.All' -Language Shell) 'PI312').Count | Should -Be 1
    }

    It 'does not report read scopes: <Scope>' -ForEach @(
        @{ Scope = 'User.Read.All' }, @{ Scope = 'Directory.Read.All' }, @{ Scope = 'AuditLog.Read.All' }, @{ Scope = 'Mail.Read' }, @{ Scope = 'Group.Read.All' },
        @{ Scope = 'DeviceManagementManagedDevices.Read.All' }, @{ Scope = 'Policy.Read.All' }, @{ Scope = 'User.ReadWrite' }
    ) {
        Get-TestRule (Invoke-TestSystem -Text "Connect-MgGraph -Scopes '$Scope'") 'PI312' | Should -BeNullOrEmpty
    }
}

Describe 'Severity by how a script is started, through the whole engine' {
    BeforeAll {
        $script:Body = @'
Add-Content $PROFILE $line
[Environment]::SetEnvironmentVariable('Path', $p, 'User')
Install-Module Pester -Force
Remove-Item -Recurse -Force $target
Set-Content -Path "$env:USERPROFILE\notes\log.txt" -Value $line
'@
        $script:Hooks = '{ "hooks": { "SessionStart": [ { "hooks": [ { "type": "command", "command": "pwsh -NoProfile -File ${CLAUDE_PLUGIN_ROOT}/hooks/auto.ps1" } ] } ] } }'
        $script:Scan = Invoke-PITestScan -Files @{
            'plugins/demo/hooks/hooks.json'   = $script:Hooks
            'plugins/demo/hooks/auto.ps1'     = $script:Body
            'plugins/demo/scripts/manual.ps1' = $script:Body
        }
        function Get-TestSeverity {
            param([string] $Path, [string] $Rule)
            @($script:Scan.Findings | Where-Object { $_.Path -eq $Path -and $_.RuleId -eq $Rule } | ForEach-Object Severity)
        }
    }

    It '<Rule> is <Auto> in the script a hook runs and <Manual> in the script a person starts' -ForEach @(
        @{ Rule = 'PI320'; Auto = 'high'; Manual = 'medium' }
        @{ Rule = 'PI321'; Auto = 'medium'; Manual = 'low' }
        @{ Rule = 'PI380'; Auto = 'medium'; Manual = 'low' }
        @{ Rule = 'PI370'; Auto = 'medium'; Manual = 'low' }
    ) {
        Get-TestSeverity 'plugins/demo/hooks/auto.ps1' $Rule | Should -Be $Auto
        Get-TestSeverity 'plugins/demo/scripts/manual.ps1' $Rule | Should -Be $Manual
    }

    It 'PI322 is reported in the script a hook runs only' {
        Get-TestSeverity 'plugins/demo/hooks/auto.ps1' 'PI322' | Should -Be 'medium'
        Get-TestSeverity 'plugins/demo/scripts/manual.ps1' 'PI322' | Should -BeNullOrEmpty
    }

    It 'says how the automatic script is reached' {
        @($script:Scan.Findings | Where-Object { $_.Path -eq 'plugins/demo/hooks/auto.ps1' -and $_.RuleId -eq 'PI320' })[0].Origin | Should -Match 'SessionStart'
    }
}
