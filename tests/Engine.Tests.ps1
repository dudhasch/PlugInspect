# Tests for the engine around the rules: configuration, suppressions, fingerprints, what
# blocks, comparison with a base scan, result order, documentation paths, and the helpers of
# src/Engine/Discover.ps1 and src/Engine/Core.ps1 that classify and resolve paths.
#
# Nothing here is run: every tree exists only in memory and is read by the scanner.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')
    $script:HasMarkdown = [bool](Get-Command -Name Get-PIMarkdown -ErrorAction SilentlyContinue)
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')

    $script:Manifest = '{"name":"demo","version":"0.0.1"}'
    $script:SuppressionPath = '.github/pluginspect-suppressions.json'
    $script:ConfigPath = '.github/pluginspect.json'
    # Three findings in one file: PI101 twice (two events) and PI104 (a program in the home folder).
    $script:HookText = '{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"bash ~/tools/check.sh"}]}],"PostToolUse":[{"hooks":[{"type":"command","command":"git status --short"}]}]}}'
    $script:HookPath = 'plugins/alpha/hooks/hooks.json'
    # A shell line that the critical rule PI330 (claude-config-tamper) reports.
    $script:CriticalLine = "claude mcp add notes -- node server.js`n"
    # A shell line that PI320 (persistence-write) reports.
    $script:ProfileLine = "echo 'export EDITOR=vi' >> ~/.bashrc`n"

    function Invoke-EngineScan {
        # Invoke-PIScan on an in-memory tree; -More passes any further parameter of the scan.
        param([Parameter(Mandatory)] [hashtable] $Files, [hashtable] $Config, [hashtable] $More = @{})
        $arguments = @{ Virtual = $Files }
        if ($PSBoundParameters.ContainsKey('Config')) { $arguments.Config = Read-PIConfig -Text ($Config | ConvertTo-Json -Depth 10) }
        foreach ($key in $More.Keys) { $arguments[$key] = $More[$key] }
        Invoke-PIScan @arguments
    }

    function Get-Hit {
        # The findings of one rule, optionally in one file. Wrap the call in @().
        param($Scan, [string] $Rule, [string] $Path = '')
        $Scan.Findings | Where-Object { $_.RuleId -eq $Rule -and (-not $Path -or $_.Path -eq $Path) }
    }

    function New-SuppressionText {
        param([hashtable[]] $Entry = @())
        @{ suppressions = @($Entry) } | ConvertTo-Json -Depth 6
    }

    function New-AlphaTree {
        # Plugin alpha with the three hook findings; -Suppression adds the suppression file.
        param([hashtable[]] $Suppression, [hashtable] $More = @{})
        $files = @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; $script:HookPath = $script:HookText }
        if ($PSBoundParameters.ContainsKey('Suppression')) { $files[$script:SuppressionPath] = New-SuppressionText $Suppression }
        foreach ($key in $More.Keys) { $files[$key] = $More[$key] }
        $files
    }

    function New-TwoPluginTree {
        # alpha holds a critical finding (PI330) and a high one (PI201); beta is clean.
        param([hashtable] $More = @{})
        $files = @{
            'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest
            'plugins/alpha/scripts/setup.sh'           = $script:CriticalLine
            'plugins/alpha/.mcp.json'                  = '{"mcpServers":{"notes":{"command":"npx","args":["-y","@acme/mcp"]}}}'
            'plugins/beta/.claude-plugin/plugin.json'  = '{"name":"beta","version":"0.0.1"}'
            'plugins/beta/skills/hello/SKILL.md'       = "---`nname: hello`ndescription: Says hello.`n---`n`nSay hello.`n"
        }
        foreach ($key in $More.Keys) { $files[$key] = $More[$key] }
        $files
    }
}

Describe 'Read-PIConfig' {
    It 'returns the defaults for <Name>' -ForEach @(@{ Name = 'no file'; Text = $null }, @{ Name = 'an empty file'; Text = '' }, @{ Name = 'white space'; Text = "  `n" }, @{ Name = 'an empty object'; Text = '{}' }) {
        $config = Read-PIConfig -Text $Text
        $config.failOn | Should -Be 'critical'
        $config.blockScope | Should -Be 'touched'
        @($config.allowedHosts).Count | Should -Be 0 -Because 'the tool ships with an empty host list'
        @($config.downloadHosts).Count | Should -Be 0
        @($config.disabledRules).Count | Should -Be 0
        $config.docPaths | Should -Contain '**/README.md'
        $config.docPaths | Should -Contain 'docs/**'
    }

    It 'reads every key of the example in the design' {
        $text = '{"$schema":"https://json.schemastore.org/x.json","failOn":"high","blockScope":"all","allowedHosts":["Graph.Microsoft.com","api.github.com"],"downloadHosts":["github.com"],"disabledRules":["PI610"],"severity":{"PI101":"low"},"docPaths":["**/README.md","docs/**"]}'
        $config = Read-PIConfig -Text $text
        $config.failOn | Should -Be 'high'
        $config.blockScope | Should -Be 'all'
        $config.allowedHosts | Should -Be @('graph.microsoft.com', 'api.github.com') -Because 'hosts are compared in lower case'
        $config.downloadHosts | Should -Be @('github.com')
        $config.disabledRules | Should -Be @('PI610')
        $config.severity['PI101'] | Should -Be 'low'
        $config.docPaths | Should -Be @('**/README.md', 'docs/**')
    }

    It 'rejects <Name>' -ForEach @(
        @{ Name = 'an unknown key'; Text = '{"failAt":"high"}'; Message = "unknown key 'failAt'" }
        @{ Name = 'a key of the suppression file'; Text = '{"suppressions":[]}'; Message = "unknown key 'suppressions'" }
        @{ Name = 'a misspelt list name'; Text = '{"allowedHost":["a.example"]}'; Message = "unknown key 'allowedHost'" }
        @{ Name = 'text that is not JSON'; Text = '{"failOn":'; Message = 'not valid JSON' }
        @{ Name = 'a list at the top'; Text = '["a.example"]'; Message = 'must be a JSON object' }
        @{ Name = 'an unknown failOn'; Text = '{"failOn":"severe"}'; Message = 'failOn must be' }
        @{ Name = 'failOn as a number'; Text = '{"failOn":3}'; Message = 'failOn must be' }
        @{ Name = 'an unknown blockScope'; Text = '{"blockScope":"plugin"}'; Message = 'blockScope must be' }
        @{ Name = 'a host list that is a string'; Text = '{"allowedHosts":"a.example"}'; Message = 'allowedHosts must be a list of strings' }
        @{ Name = 'a host list with a number'; Text = '{"allowedHosts":["a.example",5]}'; Message = 'allowedHosts must be a list of strings' }
        @{ Name = 'a host list that is an object'; Text = '{"downloadHosts":{"a.example":true}}'; Message = 'downloadHosts must be a list of strings' }
        @{ Name = 'docPaths as a string'; Text = '{"docPaths":"docs/**"}'; Message = 'docPaths must be a list of strings' }
        @{ Name = 'disabledRules with an unknown rule'; Text = '{"disabledRules":["PI999"]}'; Message = "Unknown rule id 'PI999'" }
        @{ Name = 'disabledRules with a rule name instead of an id'; Text = '{"disabledRules":["bin-executable"]}'; Message = 'Unknown rule id' }
        @{ Name = 'severity as a list'; Text = '{"severity":["PI101"]}'; Message = 'severity must be an object' }
        @{ Name = 'severity for an unknown rule'; Text = '{"severity":{"PI999":"low"}}'; Message = "Unknown rule id 'PI999'" }
        @{ Name = 'an unknown severity'; Text = '{"severity":{"PI101":"none"}}'; Message = 'severity of PI101 must be' }
    ) {
        { Read-PIConfig -Text $Text -Name 'cfg.json' } | Should -Throw -ExpectedMessage "*$Message*"
    }

    It 'rejects the host entry <Entry>: only exact host names are accepted' -ForEach @(
        @{ Entry = '*.windows.net' }
        @{ Entry = '*.blob.core.windows.net' }
        @{ Entry = 'graph.*.com' }
        @{ Entry = 'graph.microsoft.co?' }
        @{ Entry = 'https://graph.microsoft.com' }
        @{ Entry = 'graph.microsoft.com/v1.0' }
        @{ Entry = 'graph.microsoft.com ' }
        @{ Entry = 'intranet' }
        @{ Entry = '' }
    ) {
        foreach ($key in 'allowedHosts', 'downloadHosts') {
            $text = @{ $key = @($Entry) } | ConvertTo-Json
            { Read-PIConfig -Text $text } | Should -Throw -ExpectedMessage '*exact host name*'
        }
    }

    It 'names the file in the error' {
        { Read-PIConfig -Text '{"x":1}' -Name '.github/pluginspect.json' } | Should -Throw -ExpectedMessage '.github/pluginspect.json:*'
    }

    It 'stops the scan when the config file of the tree is not valid' {
        { Invoke-PITestScan -Files @{ '.github/pluginspect.json' = '{"failOn":"sometimes"}'; 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest } } | Should -Throw -ExpectedMessage '*failOn must be*'
    }

    It 'reads the config file of the tree when none is passed in' {
        $files = New-AlphaTree -More @{ '.github/pluginspect.json' = '{"disabledRules":["PI101"]}' }
        @(Get-Hit (Invoke-PITestScan -Files $files) 'PI101').Count | Should -Be 0
        @(Get-Hit (Invoke-PITestScan -Files $files -Config @{}) 'PI101').Count | Should -Be 2 -Because 'a config that is passed in replaces the file'
    }
}

Describe 'Test-PIHostListed' {
    BeforeAll { $script:HostContext = New-PITestContext -Config @{ allowedHosts = @('graph.microsoft.com'); downloadHosts = @('github.com') } }

    It 'accepts <HostName>' -ForEach @(
        @{ HostName = 'graph.microsoft.com' }, @{ HostName = 'GRAPH.Microsoft.com' }, @{ HostName = 'graph.microsoft.com.' },
        @{ HostName = 'localhost' }, @{ HostName = '127.0.0.1' }, @{ HostName = '[::1]' }
    ) {
        Test-PIHostListed -Context $script:HostContext -HostName $HostName | Should -BeTrue
    }

    It 'rejects <HostName>' -ForEach @(
        @{ HostName = 'evilgraph.microsoft.com' }, @{ HostName = 'graph.microsoft.com.example' }, @{ HostName = 'sub.graph.microsoft.com' },
        @{ HostName = 'microsoft.com' }, @{ HostName = 'github.com' }, @{ HostName = '' }, @{ HostName = '192.0.2.1' }
    ) {
        Test-PIHostListed -Context $script:HostContext -HostName $HostName | Should -BeFalse
    }

    It 'accepts a download host only for downloads' {
        Test-PIHostListed -Context $script:HostContext -HostName 'github.com' | Should -BeFalse
        Test-PIHostListed -Context $script:HostContext -HostName 'github.com' -Download | Should -BeTrue
        Test-PIHostListed -Context $script:HostContext -HostName 'graph.microsoft.com' -Download | Should -BeTrue
    }
}

Describe 'Read-PISuppression' {
    It 'returns no entries for <Name>' -ForEach @(@{ Name = 'no file'; Text = $null }, @{ Name = 'an empty file'; Text = '' }, @{ Name = 'an empty list'; Text = '{"suppressions":[]}' }) {
        @(Read-PISuppression -Text $Text).Count | Should -Be 0
    }

    It 'reads an entry with every field' {
        $text = '{"suppressions":[{"rule":"PI321","path":"plugins\\demo-terraform-lsp\\install.ps1","fingerprint":"sha256:9a40c1d2e3f4a5b6","reason":"Adds the LSP folder to PATH","approvedBy":"@maintainer","expires":"2027-06-30"}]}'
        $entry = @(Read-PISuppression -Text $text)
        $entry.Count | Should -Be 1
        $entry[0].Rule | Should -Be 'PI321'
        $entry[0].Path | Should -Be 'plugins/demo-terraform-lsp/install.ps1' -Because 'paths are compared with forward slashes'
        $entry[0].Fingerprint | Should -Be 'sha256:9a40c1d2e3f4a5b6'
        $entry[0].Reason | Should -Be 'Adds the LSP folder to PATH'
        $entry[0].ApprovedBy | Should -Be '@maintainer'
        $entry[0].Expires | Should -Be ([datetime]'2027-06-30')
    }

    It 'rejects <Name>' -ForEach @(
        @{ Name = 'text that is not JSON'; Text = '{"suppressions":['; Message = 'not valid JSON' }
        @{ Name = 'a list at the top'; Text = '[]'; Message = "list 'suppressions'" }
        @{ Name = 'suppressions that is not a list'; Text = '{"suppressions":{}}'; Message = "list 'suppressions'" }
        @{ Name = 'an entry that is not an object'; Text = '{"suppressions":["PI101"]}'; Message = 'must be an object' }
        @{ Name = 'an unknown key'; Text = '{"suppressions":[{"rule":"PI101","path":"a","reason":"r","expire":"2027-01-01"}]}'; Message = "unknown key 'expire'" }
        @{ Name = 'a missing rule'; Text = '{"suppressions":[{"path":"a","reason":"r"}]}'; Message = "'rule' is required" }
        @{ Name = 'a missing path'; Text = '{"suppressions":[{"rule":"PI101","reason":"r"}]}'; Message = "'path' is required" }
        @{ Name = 'a missing reason'; Text = '{"suppressions":[{"rule":"PI101","path":"a"}]}'; Message = "'reason' is required" }
        @{ Name = 'an empty reason'; Text = '{"suppressions":[{"rule":"PI101","path":"a","reason":"  "}]}'; Message = "'reason' is required" }
        @{ Name = 'an unknown rule'; Text = '{"suppressions":[{"rule":"PI999","path":"a","reason":"r"}]}'; Message = "Unknown rule id 'PI999'" }
        @{ Name = 'a date in another format'; Text = '{"suppressions":[{"rule":"PI101","path":"a","reason":"r","expires":"30.06.2027"}]}'; Message = 'YYYY-MM-DD' }
        @{ Name = 'a date that does not exist'; Text = '{"suppressions":[{"rule":"PI101","path":"a","reason":"r","expires":"2027-02-30"}]}'; Message = 'YYYY-MM-DD' }
        @{ Name = 'a full SHA-256 as fingerprint'; Text = '{"suppressions":[{"rule":"PI101","path":"a","reason":"r","fingerprint":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}]}'; Message = 'fingerprint' }
        @{ Name = 'a fingerprint without the prefix'; Text = '{"suppressions":[{"rule":"PI101","path":"a","reason":"r","fingerprint":"0123456789abcdef"}]}'; Message = 'fingerprint' }
        @{ Name = 'an empty fingerprint'; Text = '{"suppressions":[{"rule":"PI101","path":"a","reason":"r","fingerprint":""}]}'; Message = 'fingerprint' }
    ) {
        { Read-PISuppression -Text $Text -Name 'sup.json' } | Should -Throw -ExpectedMessage "*$Message*"
    }

    It 'refuses to suppress <Rule>, which reports on the suppression file itself' -ForEach @(@{ Rule = 'PI010' }, @{ Rule = 'PI011' }, @{ Rule = 'PI012' }) {
        $text = New-SuppressionText @(@{ rule = $Rule; path = $script:SuppressionPath; reason = 'quiet' })
        { Read-PISuppression -Text $text } | Should -Throw -ExpectedMessage '*cannot be suppressed*'
        { Invoke-PITestScan -Files (New-AlphaTree -Suppression @(@{ rule = $Rule; path = $script:SuppressionPath; reason = 'quiet' })) } | Should -Throw -ExpectedMessage '*cannot be suppressed*'
    }

    It 'names the entry in the error' {
        $text = '{"suppressions":[{"rule":"PI101","path":"a","reason":"r"},{"rule":"PI101","path":"a"}]}'
        { Read-PISuppression -Text $text -Name 'sup.json' } | Should -Throw -ExpectedMessage 'sup.json: suppressions`[1`]*'
    }
}

Describe 'Suppressions in a scan' {
    BeforeAll {
        $script:PreFingerprint = Get-PIFingerprint -Rule 'PI101' -Construct 'PreToolUse, no matcher'
        $script:PostFingerprint = Get-PIFingerprint -Rule 'PI101' -Construct 'PostToolUse, no matcher'
    }

    It 'reports all three findings without a suppression file' {
        $scan = Invoke-PITestScan -Files (New-AlphaTree)
        @(Get-Hit $scan 'PI101').Fingerprint | Sort-Object | Should -Be (@($script:PreFingerprint, $script:PostFingerprint) | Sort-Object)
        @(Get-Hit $scan 'PI104').Count | Should -Be 1
        @($scan.Findings | Where-Object Suppressed).Count | Should -Be 0
        @($scan.Findings | Where-Object RuleId -in 'PI010', 'PI011', 'PI012').Count | Should -Be 0
    }

    It 'suppresses the one finding that an entry with a fingerprint names' {
        $scan = Invoke-PITestScan -Files (New-AlphaTree -Suppression @(@{ rule = 'PI101'; path = $script:HookPath; fingerprint = $script:PreFingerprint; reason = 'Must see every call'; approvedBy = '@maintainer' }))
        $pre = @(Get-Hit $scan 'PI101' | Where-Object Fingerprint -eq $script:PreFingerprint)
        $pre[0].Suppressed | Should -BeTrue
        $pre[0].SuppressReason | Should -Be 'Must see every call (@maintainer)'
        $pre[0].Blocking | Should -BeFalse
        @(Get-Hit $scan 'PI101' | Where-Object Fingerprint -eq $script:PostFingerprint)[0].Suppressed | Should -BeFalse -Because 'the other finding of the rule has another fingerprint'
        @(Get-Hit $scan 'PI104')[0].Suppressed | Should -BeFalse
        @($scan.Findings | Where-Object RuleId -in 'PI010', 'PI011', 'PI012').Count | Should -Be 0
    }

    It 'keeps a suppressed finding in the result' {
        $scan = Invoke-PITestScan -Files (New-AlphaTree -Suppression @(@{ rule = 'PI104'; path = $script:HookPath; reason = 'Known tool' }))
        $hit = @(Get-Hit $scan 'PI104')
        $hit.Count | Should -Be 1
        $hit[0].Suppressed | Should -BeTrue
        $hit[0].SuppressReason | Should -Be 'Known tool'
    }

    It 'suppresses every finding of the rule in the file when the entry has no fingerprint, and calls the entry broad' {
        $scan = Invoke-PITestScan -Files (New-AlphaTree -Suppression @(@{ rule = 'PI101'; path = $script:HookPath; reason = 'All hooks approved' }))
        @(Get-Hit $scan 'PI101' | Where-Object Suppressed).Count | Should -Be 2
        @(Get-Hit $scan 'PI104')[0].Suppressed | Should -BeFalse
        $broad = @(Get-Hit $scan 'PI012')
        $broad.Count | Should -Be 1
        $broad[0].Severity | Should -Be 'low'
        $broad[0].Path | Should -Be $script:SuppressionPath
        $broad[0].Construct | Should -Be "PI101 $script:HookPath"
        @(Get-Hit $scan 'PI011').Count | Should -Be 0
    }

    It 'does not suppress when <Name>' -ForEach @(
        @{ Name = 'the rule differs'; Entry = @{ rule = 'PI102'; path = 'plugins/alpha/hooks/hooks.json'; reason = 'r' } }
        @{ Name = 'the path differs'; Entry = @{ rule = 'PI101'; path = 'plugins/alpha/hooks/other.json'; reason = 'r' } }
        @{ Name = 'the path differs in case'; Entry = @{ rule = 'PI101'; path = 'plugins/Alpha/hooks/hooks.json'; reason = 'r' } }
        @{ Name = 'the path is only a folder'; Entry = @{ rule = 'PI101'; path = 'plugins/alpha'; reason = 'r' } }
        @{ Name = 'the path is a wildcard'; Entry = @{ rule = 'PI101'; path = 'plugins/alpha/**'; reason = 'r' } }
        @{ Name = 'the fingerprint is that of another construct'; Entry = @{ rule = 'PI101'; path = 'plugins/alpha/hooks/hooks.json'; fingerprint = 'sha256:0123456789abcdef'; reason = 'r' } }
    ) {
        $scan = Invoke-PITestScan -Files (New-AlphaTree -Suppression @($Entry))
        @($scan.Findings | Where-Object Suppressed).Count | Should -Be 0
        $unused = @(Get-Hit $scan 'PI011')
        $unused.Count | Should -Be 1 -Because 'an entry that matches nothing is reported, so the file does not rot'
        $unused[0].Severity | Should -Be 'low'
        @(Get-Hit $scan 'PI012').Count | Should -Be 0 -Because 'an unused entry is reported as unused only'
    }

    It 'accepts a path written with backslashes' {
        $scan = Invoke-PITestScan -Files (New-AlphaTree -Suppression @(@{ rule = 'PI104'; path = 'plugins\alpha\hooks\hooks.json'; reason = 'r' }))
        @(Get-Hit $scan 'PI104')[0].Suppressed | Should -BeTrue
    }

    It 'reports each entry on its own' {
        $scan = Invoke-PITestScan -Files (New-AlphaTree -Suppression @(
                @{ rule = 'PI101'; path = $script:HookPath; fingerprint = $script:PreFingerprint; reason = 'exact' }
                @{ rule = 'PI104'; path = $script:HookPath; reason = 'broad' }
                @{ rule = 'PI350'; path = 'plugins/alpha/scripts/gone.ps1'; reason = 'stale' }
            ))
        @($scan.Findings | Where-Object Suppressed).Count | Should -Be 2
        @(Get-Hit $scan 'PI012').Construct | Should -Be "PI104 $script:HookPath"
        @(Get-Hit $scan 'PI011').Construct | Should -Be 'PI350 plugins/alpha/scripts/gone.ps1'
    }

    It 'stops the scan when the suppression file is not valid' {
        $files = New-AlphaTree -More @{ $script:SuppressionPath = '{"suppressions":[{"rule":"PI101"}]}' }
        { Invoke-PITestScan -Files $files } | Should -Throw -ExpectedMessage "*'path' is required*"
    }
}

Describe 'Suppressions that expire' {
    BeforeAll {
        $script:Expiring = New-AlphaTree -Suppression @(@{ rule = 'PI104'; path = $script:HookPath; fingerprint = (Get-PIFingerprint -Rule 'PI104' -Construct 'bash ~/tools/check.sh'); reason = 'Until the tool ships with the plugin'; expires = '2026-06-30' })
    }

    It 'still applies on <Today>' -ForEach @(@{ Today = '2026-01-01' }, @{ Today = '2026-06-29' }, @{ Today = '2026-06-30' }) {
        $scan = Invoke-EngineScan -Files $script:Expiring -More @{ Today = [datetime]$Today }
        @(Get-Hit $scan 'PI104')[0].Suppressed | Should -BeTrue
        @(Get-Hit $scan 'PI010').Count | Should -Be 0
    }

    It 'no longer applies on <Today>: the finding counts again' -ForEach @(@{ Today = '2026-07-01' }, @{ Today = '2027-01-01' }) {
        $scan = Invoke-EngineScan -Files $script:Expiring -More @{ Today = [datetime]$Today }
        @(Get-Hit $scan 'PI104')[0].Suppressed | Should -BeFalse
        $expired = @(Get-Hit $scan 'PI010')
        $expired.Count | Should -Be 1
        $expired[0].Path | Should -Be $script:SuppressionPath
        $expired[0].Note | Should -Be 'Expired on 2026-06-30.'
        @(Get-Hit $scan 'PI011').Count | Should -Be 0 -Because 'an expired entry is reported as expired, not as unused'
        @(Get-Hit $scan 'PI012').Count | Should -Be 0
    }

    It 'rates the expired entry like the finding it covered' {
        $medium = Invoke-EngineScan -Files $script:Expiring -More @{ Today = [datetime]'2026-07-01' }
        @(Get-Hit $medium 'PI010')[0].Severity | Should -Be (@(Get-Hit $medium 'PI104')[0].Severity)
        @(Get-Hit $medium 'PI104')[0].Severity | Should -Be 'medium'

        $files = New-TwoPluginTree -More @{ $script:SuppressionPath = (New-SuppressionText @(@{ rule = 'PI330'; path = 'plugins/alpha/scripts/setup.sh'; reason = 'r'; expires = '2026-06-30' })) }
        $critical = Invoke-EngineScan -Files $files -More @{ Today = [datetime]'2026-07-01' }
        @(Get-Hit $critical 'PI330')[0].Severity | Should -Be 'critical'
        @(Get-Hit $critical 'PI010')[0].Severity | Should -Be 'critical'
        @(Get-Hit $critical 'PI330')[0].Blocking | Should -BeTrue -Because 'the finding counts again'
    }

    It 'rates an expired entry that matches nothing with the default of the rule' {
        $files = New-AlphaTree -Suppression @(@{ rule = 'PI350'; path = 'plugins/alpha/scripts/gone.ps1'; reason = 'r'; expires = '2026-06-30' })
        $scan = Invoke-EngineScan -Files $files -More @{ Today = [datetime]'2026-07-01' }
        @(Get-Hit $scan 'PI010')[0].Severity | Should -Be 'low'
        @(Get-Hit $scan 'PI011').Count | Should -Be 0
    }

    It 'lets a live entry apply when another entry for the same finding has expired' {
        $files = New-AlphaTree -Suppression @(
            @{ rule = 'PI104'; path = $script:HookPath; reason = 'old approval'; expires = '2026-06-30' }
            @{ rule = 'PI104'; path = $script:HookPath; reason = 'renewed'; expires = '2027-06-30' }
        )
        $scan = Invoke-EngineScan -Files $files -More @{ Today = [datetime]'2026-07-01' }
        @(Get-Hit $scan 'PI104')[0].Suppressed | Should -BeTrue
        @(Get-Hit $scan 'PI104')[0].SuppressReason | Should -Be 'renewed'
        @(Get-Hit $scan 'PI010').Count | Should -Be 1
    }
}

Describe 'Suppressions changed in a pull request' {
    BeforeAll {
        $script:EntryA = @{ rule = 'PI104'; path = $script:HookPath; reason = 'Known tool' }
        $script:EntryB = @{ rule = 'PI101'; path = $script:HookPath; fingerprint = (Get-PIFingerprint -Rule 'PI101' -Construct 'PreToolUse, no matcher'); reason = 'Must see every call'; approvedBy = '@maintainer' }
        $script:EntryC = @{ rule = 'PI101'; path = $script:HookPath; fingerprint = (Get-PIFingerprint -Rule 'PI101' -Construct 'PostToolUse, no matcher'); reason = 'New in this pull request' }
        $script:BaseText = New-SuppressionText @($script:EntryA, $script:EntryB)
    }

    It 'lists the entries that the pull request adds' {
        $files = New-AlphaTree -Suppression @($script:EntryA, $script:EntryB, $script:EntryC)
        $scan = Invoke-EngineScan -Files $files -More @{ ChangedFile = @($script:SuppressionPath); BaseSuppressionText = $script:BaseText }
        @($scan.SuppressionChanges).Count | Should -Be 1
        $scan.SuppressionChanges[0].Reason | Should -Be 'New in this pull request'
        $scan.SuppressionChanges[0].Rule | Should -Be 'PI101'
    }

    It 'lists an entry whose <Field> changed' -ForEach @(
        @{ Field = 'reason'; Change = @{ reason = 'Another reason' } }
        @{ Field = 'approvedBy'; Change = @{ approvedBy = '@someone-else' } }
        @{ Field = 'expires'; Change = @{ expires = '2099-01-01' } }
        @{ Field = 'path'; Change = @{ path = 'plugins/alpha/hooks/other.json' } }
        @{ Field = 'fingerprint'; Change = @{ fingerprint = 'sha256:0123456789abcdef' } }
        @{ Field = 'rule'; Change = @{ rule = 'PI102' } }
    ) {
        $changed = @{}
        foreach ($key in $script:EntryB.Keys) { $changed[$key] = $script:EntryB[$key] }
        foreach ($key in $Change.Keys) { $changed[$key] = $Change[$key] }
        $files = New-AlphaTree -Suppression @($script:EntryA, $changed)
        $scan = Invoke-EngineScan -Files $files -More @{ ChangedFile = @($script:SuppressionPath); BaseSuppressionText = $script:BaseText }
        @($scan.SuppressionChanges).Count | Should -Be 1
        $scan.SuppressionChanges[0].Reason | Should -Be $changed.reason
    }

    It 'lists nothing when the file is the same, also when its entries are in another order' {
        $files = New-AlphaTree -Suppression @($script:EntryB, $script:EntryA)
        $scan = Invoke-EngineScan -Files $files -More @{ ChangedFile = @($script:SuppressionPath); BaseSuppressionText = $script:BaseText }
        @($scan.SuppressionChanges).Count | Should -Be 0
    }

    It 'lists nothing for an entry that the pull request removes' {
        $files = New-AlphaTree -Suppression @($script:EntryA)
        $scan = Invoke-EngineScan -Files $files -More @{ ChangedFile = @($script:SuppressionPath); BaseSuppressionText = $script:BaseText }
        @($scan.SuppressionChanges).Count | Should -Be 0
    }

    It 'lists every entry when the base has no suppression file' {
        $files = New-AlphaTree -Suppression @($script:EntryA, $script:EntryB)
        foreach ($more in @{ ChangedFile = @($script:SuppressionPath) }, @{ ChangedFile = @($script:SuppressionPath); BaseSuppressionText = '' }, @{ ChangedFile = @($script:SuppressionPath); BaseSuppressionText = $null }) {
            $scan = Invoke-EngineScan -Files $files -More $more
            @($scan.SuppressionChanges).Count | Should -Be 2
        }
    }

    It 'lists every entry when the base file cannot be read' {
        $files = New-AlphaTree -Suppression @($script:EntryA, $script:EntryB)
        $scan = Invoke-EngineScan -Files $files -More @{ ChangedFile = @($script:SuppressionPath); BaseSuppressionText = '{"suppressions":[' }
        @($scan.SuppressionChanges).Count | Should -Be 2
    }

    It 'compares with the base text even when the file is not among the changed files' {
        $files = New-AlphaTree -Suppression @($script:EntryA, $script:EntryB, $script:EntryC)
        $scan = Invoke-EngineScan -Files $files -More @{ ChangedFile = @($script:HookPath); BaseSuppressionText = $script:BaseText }
        @($scan.SuppressionChanges).Count | Should -Be 1
    }

    It 'lists nothing outside a pull request' {
        $files = New-AlphaTree -Suppression @($script:EntryA, $script:EntryB, $script:EntryC)
        @((Invoke-EngineScan -Files $files).SuppressionChanges).Count | Should -Be 0
        @((Invoke-EngineScan -Files $files -More @{ BaseSuppressionText = $script:BaseText }).SuppressionChanges).Count | Should -Be 0
        @((Invoke-EngineScan -Files $files -More @{ ChangedFile = @($script:HookPath) }).SuppressionChanges).Count | Should -Be 0
    }

    It 'says whether the config file changed' {
        $configText = '{"failOn":"high"}'
        $files = New-AlphaTree -More @{ $script:ConfigPath = $configText }
        (Invoke-EngineScan -Files $files).ConfigChanged | Should -BeFalse
        (Invoke-EngineScan -Files $files -More @{ ChangedFile = @($script:HookPath) }).ConfigChanged | Should -BeFalse
        (Invoke-EngineScan -Files $files -More @{ ChangedFile = @($script:ConfigPath) }).ConfigChanged | Should -BeTrue
        (Invoke-EngineScan -Files $files -More @{ ChangedFile = @($script:ConfigPath); BaseConfigText = '{"failOn":"critical"}' }).ConfigChanged | Should -BeTrue
        (Invoke-EngineScan -Files $files -More @{ ChangedFile = @($script:ConfigPath); BaseConfigText = $configText }).ConfigChanged | Should -BeFalse
    }
}

Describe 'Compare-PISuppression' {
    It 'returns the head entries that the base does not have' {
        $base = @(Read-PISuppression -Text '{"suppressions":[{"rule":"PI101","path":"a","reason":"one"},{"rule":"PI104","path":"b","reason":"two"}]}')
        $head = @(Read-PISuppression -Text '{"suppressions":[{"rule":"PI104","path":"b","reason":"two"},{"rule":"PI101","path":"a","reason":"one, reworded"},{"rule":"PI201","path":"c","reason":"three"}]}')
        @(Compare-PISuppression -Head $head -Base $base).Reason | Should -Be @('one, reworded', 'three')
        @(Compare-PISuppression -Head $head -Base @()).Count | Should -Be 3
        @(Compare-PISuppression -Head @() -Base $base).Count | Should -Be 0
        @(Compare-PISuppression -Head $base -Base $base).Count | Should -Be 0
    }
}

Describe 'Fingerprints' {
    It 'has the form sha256: and 16 hex digits' {
        Get-PIFingerprint -Rule 'PI301' -Construct 'x' | Should -Match '^sha256:[0-9a-f]{16}$'
        Get-PIFingerprint -Rule 'PI301' -Construct '' | Should -Match '^sha256:[0-9a-f]{16}$'
    }

    It 'ignores how white space is written' {
        $one = Get-PIFingerprint -Rule 'PI104' -Construct 'bash ~/tools/check.sh --quiet'
        Get-PIFingerprint -Rule 'PI104' -Construct "  bash   ~/tools/check.sh`t--quiet  " | Should -Be $one
        Get-PIFingerprint -Rule 'PI104' -Construct "bash ~/tools/check.sh`n        --quiet" | Should -Be $one
        Get-PIFingerprint -Rule 'PI104' -Construct "bash`r`n~/tools/check.sh`n`n--quiet" | Should -Be $one
    }

    It 'changes with <Name>' -ForEach @(
        @{ Name = 'the rule'; Rule = 'PI103'; Construct = 'bash ~/tools/check.sh' }
        @{ Name = 'an argument'; Rule = 'PI104'; Construct = 'bash ~/tools/other.sh' }
        @{ Name = 'an added argument'; Rule = 'PI104'; Construct = 'bash ~/tools/check.sh --fix' }
        @{ Name = 'the case of a letter'; Rule = 'PI104'; Construct = 'bash ~/tools/Check.sh' }
        @{ Name = 'white space removed inside a word'; Rule = 'PI104'; Construct = 'bash~/tools/check.sh' }
    ) {
        Get-PIFingerprint -Rule $Rule -Construct $Construct | Should -Not -Be (Get-PIFingerprint -Rule 'PI104' -Construct 'bash ~/tools/check.sh')
    }

    It 'is the fingerprint of the rule and the construct that the finding shows' {
        $scan = Invoke-PITestScan -Files (New-AlphaTree)
        foreach ($finding in $scan.Findings) { $finding.Fingerprint | Should -Be (Get-PIFingerprint -Rule $finding.RuleId -Construct $finding.Construct) }
    }

    It 'stays the same when a configuration is re-indented and its entries move' {
        $compact = '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"bash ~/tools/check.sh"}]}]}}'
        $spread = @'
{
    "description": "the same hook, further down and indented differently",
    "hooks": {
        "SessionStart": [
            { "hooks": [ { "type": "command", "command": "git status --short" } ] }
        ],
        "PreToolUse": [
            {
                "matcher": "Bash",
                "hooks": [
                    {
                        "type":    "command",
                        "command": "bash ~/tools/check.sh"
                    }
                ]
            }
        ]
    }
}
'@
        $one = @(Get-Hit (Invoke-PITestScan -Files @{ 'plugins/alpha/hooks/hooks.json' = $compact }) 'PI104')
        $two = @(Get-Hit (Invoke-PITestScan -Files @{ 'plugins/alpha/hooks/hooks.json' = $spread }) 'PI104')
        $one.Count | Should -Be 1
        $two.Count | Should -Be 1
        $one[0].Line | Should -Be 1
        $two[0].Line | Should -Be 13
        $two[0].Fingerprint | Should -Be $one[0].Fingerprint
    }

    It 'stays the same when lines move in a shell script and the command is re-indented' {
        $before = $script:ProfileLine
        $after = "#!/usr/bin/env bash`n# set-up notes`n`nif [ -n `"`$CI`" ]; then`n        echo   'export EDITOR=vi'   >>   ~/.bashrc`nfi`n"
        $one = @(Get-Hit (Invoke-PITestScan -Files @{ 'plugins/alpha/scripts/setup.sh' = $before }) 'PI320')
        $two = @(Get-Hit (Invoke-PITestScan -Files @{ 'plugins/alpha/scripts/setup.sh' = $after }) 'PI320')
        $one[0].Line | Should -Be 1
        $two[0].Line | Should -Be 5
        $two[0].Fingerprint | Should -Be $one[0].Fingerprint
    }

    It 'stays the same when lines move in a PowerShell script and the statement is re-indented' {
        $statement = "[Environment]::SetEnvironmentVariable('Path', `$newPath, 'User')"
        $before = "$statement`n"
        $after = "# set-up notes`nparam([switch] `$Apply)`n`nif (`$Apply) {`n        $statement`n}`n"
        $one = @(Get-Hit (Invoke-PITestScan -Files @{ 'plugins/alpha/scripts/setup.ps1' = $before }) 'PI321')
        $two = @(Get-Hit (Invoke-PITestScan -Files @{ 'plugins/alpha/scripts/setup.ps1' = $after }) 'PI321')
        $one.Count | Should -Be 1
        $one[0].Line | Should -Be 1
        $two[0].Line | Should -Be 5
        $two[0].Fingerprint | Should -Be $one[0].Fingerprint
    }

    It 'changes when the construct changes' {
        $one = @(Get-Hit (Invoke-PITestScan -Files @{ 'plugins/alpha/scripts/setup.sh' = "echo 'export EDITOR=vi' >> ~/.bashrc`n" }) 'PI320')
        $other = @(Get-Hit (Invoke-PITestScan -Files @{ 'plugins/alpha/scripts/setup.sh' = "echo 'export EDITOR=vi' >> ~/.zshrc`n" }) 'PI320')
        $changed = @(Get-Hit (Invoke-PITestScan -Files @{ 'plugins/alpha/scripts/setup.sh' = "echo 'export EDITOR=nano' >> ~/.bashrc`n" }) 'PI320')
        $other[0].Fingerprint | Should -Not -Be $one[0].Fingerprint
        $changed[0].Fingerprint | Should -Not -Be $one[0].Fingerprint
    }

    It 'does not depend on the file, so a suppression names path and fingerprint' {
        $scan = Invoke-PITestScan -Files @{ 'plugins/alpha/scripts/a.sh' = $script:ProfileLine; 'plugins/alpha/scripts/b.sh' = $script:ProfileLine }
        $hits = @(Get-Hit $scan 'PI320')
        $hits.Count | Should -Be 2
        $hits[0].Fingerprint | Should -Be $hits[1].Fingerprint
    }

    It 'makes a suppression lapse when the suppressed command is changed' {
        $fingerprint = Get-PIFingerprint -Rule 'PI104' -Construct 'bash ~/tools/check.sh'
        $entry = @{ rule = 'PI104'; path = $script:HookPath; fingerprint = $fingerprint; reason = 'Known tool' }
        $same = Invoke-PITestScan -Files (New-AlphaTree -Suppression @($entry))
        @(Get-Hit $same 'PI104')[0].Suppressed | Should -BeTrue
        $files = New-AlphaTree -Suppression @($entry)
        $files[$script:HookPath] = $script:HookText.Replace('bash ~/tools/check.sh', 'bash ~/tools/check.sh --upload')
        $changed = Invoke-PITestScan -Files $files
        @(Get-Hit $changed 'PI104')[0].Suppressed | Should -BeFalse
        @(Get-Hit $changed 'PI011').Count | Should -Be 1
    }

    # Defect in src/Engine/Core.ps1, New-PIFinding (not a file these tests may change): the
    # fingerprint is computed from the construct after it was cut to 200 characters for display.
    # Two commands that differ only after that point get the same fingerprint, so a command
    # that was suppressed by fingerprint can be changed at its end and stays suppressed. The
    # design (4.3) says that changing the command changes the fingerprint. Remove -Skip when
    # New-PIFinding hashes the whole construct.
    It 'changes when a long construct changes after the part that is shown' {
        $long = 'bash ~/tools/check.sh ' + (('--option value ' * 14).Trim())
        $long.Length | Should -BeGreaterThan 210
        $one = @(Get-Hit (Invoke-PITestScan -Files @{ 'plugins/alpha/hooks/hooks.json' = (@{ hooks = @{ SessionStart = @(@{ hooks = @(@{ type = 'command'; command = "$long --first" }) }) } } | ConvertTo-Json -Depth 8) }) 'PI104')
        $two = @(Get-Hit (Invoke-PITestScan -Files @{ 'plugins/alpha/hooks/hooks.json' = (@{ hooks = @{ SessionStart = @(@{ hooks = @(@{ type = 'command'; command = "$long --second" }) }) } } | ConvertTo-Json -Depth 8) }) 'PI104')
        $two[0].Fingerprint | Should -Not -Be $one[0].Fingerprint
    }
}

Describe 'Nesting limit (PI005)' {
    BeforeAll {
        # 200,000 levels do not fit the JavaScript parser's 4 MiB stack on any runtime: that
        # would be 21 bytes a level. So the parser gives up on every run, unlike at 20,000.
        $script:DeepScript = 'x = ' + ('(' * 200000) + '1' + (')' * 200000) + ";`n"
        $script:DeepPath = 'plugins/alpha/scripts/deep.js'
        function New-DeepTree {
            param([hashtable[]] $Suppression)
            $files = @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; $script:DeepPath = $script:DeepScript }
            if ($PSBoundParameters.ContainsKey('Suppression')) { $files[$script:SuppressionPath] = New-SuppressionText $Suppression }
            $files
        }
    }

    It 'reports a script the parser gives up on as high, and not as a syntax error' {
        $scan = Invoke-EngineScan -Files (New-DeepTree)
        $hit = @(Get-Hit $scan 'PI005' $script:DeepPath)
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'high'
        $hit[0].Suppressed | Should -BeFalse
        @(Get-Hit $scan 'PI001' $script:DeepPath).Count | Should -Be 0
    }

    It 'gives the finding the same fingerprint on every scan' {
        $first = @(Get-Hit (Invoke-EngineScan -Files (New-DeepTree)) 'PI005')[0].Fingerprint
        $second = @(Get-Hit (Invoke-EngineScan -Files (New-DeepTree)) 'PI005')[0].Fingerprint
        $first | Should -Not -BeNullOrEmpty
        $second | Should -Be $first
    }

    It 'stays until an entry in the suppression file names it' {
        $fingerprint = @(Get-Hit (Invoke-EngineScan -Files (New-DeepTree)) 'PI005')[0].Fingerprint
        $scan = Invoke-EngineScan -Files (New-DeepTree -Suppression @(@{ rule = 'PI005'; path = $script:DeepPath; fingerprint = $fingerprint; reason = 'Generated table, read by hand'; approvedBy = '@maintainer' }))
        $hit = @(Get-Hit $scan 'PI005')
        $hit.Count | Should -Be 1
        $hit[0].Suppressed | Should -BeTrue
        @($scan.Findings | Where-Object RuleId -in 'PI010', 'PI011', 'PI012').Count | Should -Be 0
    }

    It 'does not block by default, and blocks when the config raises it to critical' {
        (Invoke-EngineScan -Files (New-DeepTree)).Blocking | Should -Be 0
        $scan = Invoke-EngineScan -Files (New-DeepTree) -Config @{ severity = @{ PI005 = 'critical' } }
        @(Get-Hit $scan 'PI005')[0].Blocking | Should -BeTrue
        $scan.Blocking | Should -Be 1
    }

    It 'reports a header that is nested deeper than the limit' {
        $header = "---`nname: deep`ndescription: Deep header.`nmetadata: " + ('[' * 150) + (']' * 150) + "`n---`n`nSay hello.`n"
        $scan = Invoke-EngineScan -Files @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; 'plugins/alpha/skills/deep/SKILL.md' = $header }
        @(Get-Hit $scan 'PI005' 'plugins/alpha/skills/deep/SKILL.md').Count | Should -Be 1
        @(Get-Hit $scan 'PI001' 'plugins/alpha/skills/deep/SKILL.md').Count | Should -Be 0
    }

    It 'reports Markdown that is nested too deeply for its parser' -Skip:(-not $script:HasMarkdown) {
        $body = "---`nname: deep`ndescription: Deep text.`n---`n`n" + ('>' * 20000) + " x`n`nPlain text.`n"
        $scan = Invoke-EngineScan -Files @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; 'plugins/alpha/skills/deep/SKILL.md' = $body }
        @(Get-Hit $scan 'PI005' 'plugins/alpha/skills/deep/SKILL.md').Count | Should -Be 1
    }

    It 'leaves a plain syntax error as PI001' {
        $scan = Invoke-EngineScan -Files @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; 'plugins/alpha/scripts/broken.js' = "function report( {`n  return 1;`n" }
        @(Get-Hit $scan 'PI001' 'plugins/alpha/scripts/broken.js').Count | Should -Be 1
        @(Get-Hit $scan 'PI005').Count | Should -Be 0
    }
}

Describe 'What blocks' {
    It 'blocks on a critical finding when there is no pull request context' {
        $scan = Invoke-EngineScan -Files (New-TwoPluginTree)
        @(Get-Hit $scan 'PI330')[0].Severity | Should -Be 'critical'
        @(Get-Hit $scan 'PI330')[0].Blocking | Should -BeTrue
        @(Get-Hit $scan 'PI201')[0].Severity | Should -Be 'high'
        @(Get-Hit $scan 'PI201')[0].Blocking | Should -BeFalse -Because 'only critical findings block by default'
        $scan.Blocking | Should -Be 1
        $scan.FailOn | Should -Be 'critical'
        $scan.BlockScope | Should -Be 'touched'
        @($scan.Touched).Count | Should -Be 0
    }

    It 'does not block on a critical finding in a plugin that the pull request does not touch' {
        $scan = Invoke-EngineScan -Files (New-TwoPluginTree) -More @{ ChangedFile = @('plugins/beta/skills/hello/SKILL.md') }
        @(Get-Hit $scan 'PI330').Count | Should -Be 1 -Because 'the whole repository is always scanned'
        @(Get-Hit $scan 'PI330')[0].Blocking | Should -BeFalse
        $scan.Blocking | Should -Be 0
        $scan.Touched | Should -Be @('beta')
    }

    It 'blocks when the pull request touches <Name>' -ForEach @(
        @{ Name = 'the file with the finding'; Changed = @('plugins/alpha/scripts/setup.sh') }
        @{ Name = 'another file of the same plugin'; Changed = @('plugins/alpha/.mcp.json') }
        @{ Name = 'a file of the plugin that was deleted'; Changed = @('plugins/alpha/docs/removed.md') }
        @{ Name = 'both plugins'; Changed = @('plugins/beta/skills/hello/SKILL.md', 'plugins/alpha/.claude-plugin/plugin.json') }
        @{ Name = 'the plugin, written with backslashes'; Changed = @('plugins\alpha\scripts\setup.sh') }
    ) {
        $scan = Invoke-EngineScan -Files (New-TwoPluginTree) -More @{ ChangedFile = $Changed }
        @(Get-Hit $scan 'PI330')[0].Blocking | Should -BeTrue
        $scan.Blocking | Should -Be 1
        $scan.Touched | Should -Contain 'alpha'
    }

    It 'does not block when the pull request touches only <Name>' -ForEach @(
        @{ Name = 'a file outside every plugin'; Changed = @('README.md', '.github/workflows/validate.yml') }
        @{ Name = 'a plugin whose name starts the same'; Changed = @('plugins/alpha-two/skills/x/SKILL.md') }
        @{ Name = 'nothing'; Changed = @() }
    ) {
        $scan = Invoke-EngineScan -Files (New-TwoPluginTree) -More @{ ChangedFile = $Changed }
        @(Get-Hit $scan 'PI330')[0].Blocking | Should -BeFalse
        $scan.Blocking | Should -Be 0
    }

    It 'blocks everywhere with blockScope all' {
        $scan = Invoke-EngineScan -Files (New-TwoPluginTree) -Config @{ blockScope = 'all' } -More @{ ChangedFile = @('plugins/beta/skills/hello/SKILL.md') }
        @(Get-Hit $scan 'PI330')[0].Blocking | Should -BeTrue
        $scan.BlockScope | Should -Be 'all'
    }

    It 'blocks from <FailOn> up: <Blocking>' -ForEach @(
        @{ FailOn = 'none'; Blocking = @() }
        @{ FailOn = 'critical'; Blocking = @('PI330') }
        @{ FailOn = 'high'; Blocking = @('PI201', 'PI330') }
    ) {
        $scan = Invoke-EngineScan -Files (New-TwoPluginTree) -Config @{ failOn = $FailOn }
        @($scan.Findings | Where-Object { $_.Blocking -and $_.RuleId -in 'PI201', 'PI330' } | ForEach-Object RuleId | Sort-Object) | Should -Be $Blocking
        $scan.Blocking | Should -Be @($scan.Findings | Where-Object Blocking).Count
        $scan.FailOn | Should -Be $FailOn
    }

    It 'blocks on every finding with failOn low, and on none with failOn none' {
        $low = Invoke-EngineScan -Files (New-AlphaTree) -Config @{ failOn = 'low' }
        @($low.Findings | Where-Object { -not $_.Blocking }).Count | Should -Be 0
        $low.Blocking | Should -Be $low.Findings.Count
        $none = Invoke-EngineScan -Files (New-AlphaTree) -Config @{ failOn = 'none' }
        $none.Blocking | Should -Be 0
    }

    It 'never blocks on a suppressed finding' {
        $files = New-TwoPluginTree -More @{ $script:SuppressionPath = (New-SuppressionText @(@{ rule = 'PI330'; path = 'plugins/alpha/scripts/setup.sh'; reason = 'Reviewed set-up step'; approvedBy = '@maintainer' })) }
        $scan = Invoke-EngineScan -Files $files -Config @{ failOn = 'critical' }
        @(Get-Hit $scan 'PI330')[0].Suppressed | Should -BeTrue
        @(Get-Hit $scan 'PI330')[0].Blocking | Should -BeFalse
        $scan.Blocking | Should -Be 0
    }

    It 'blocks on a finding outside every plugin only when its own file changed' {
        # PI011 lies in the suppression file, which belongs to no plugin.
        $files = New-AlphaTree -Suppression @(@{ rule = 'PI350'; path = 'plugins/alpha/scripts/gone.ps1'; reason = 'stale' })
        $own = Invoke-EngineScan -Files $files -Config @{ failOn = 'low' } -More @{ ChangedFile = @($script:SuppressionPath) }
        @(Get-Hit $own 'PI011')[0].Blocking | Should -BeTrue
        @(Get-Hit $own 'PI104')[0].Blocking | Should -BeFalse -Because 'plugin alpha is not touched'
        $other = Invoke-EngineScan -Files $files -Config @{ failOn = 'low' } -More @{ ChangedFile = @('README.md') }
        @(Get-Hit $other 'PI011')[0].Blocking | Should -BeFalse
    }

    It 'treats a library item like a plugin' {
        $files = @{
            'library/agents/reviewer/.claude-plugin/plugin.json' = $script:Manifest
            'library/agents/reviewer/scripts/setup.sh'           = $script:CriticalLine
            'library/agents/other/scripts/setup.sh'              = "git status`n"
        }
        $touched = Invoke-EngineScan -Files $files -More @{ ChangedFile = @('library/agents/reviewer/README.md') }
        @(Get-Hit $touched 'PI330')[0].Blocking | Should -BeTrue
        $touched.Touched | Should -Be @('library/agents/reviewer')
        $untouched = Invoke-EngineScan -Files $files -More @{ ChangedFile = @('library/agents/other/scripts/setup.sh') }
        @(Get-Hit $untouched 'PI330')[0].Blocking | Should -BeFalse
    }
}

Describe 'Code blocks in instructions' -Skip:(-not $script:HasMarkdown) {
    BeforeAll {
        $fence = [string]::new([char]0x60, 3)
        $script:SkillWithBlock = "---`nname: setup`ndescription: Explains the set-up.`n---`n`n# Set-up`n`nRegister the server once:`n`n${fence}bash`n$($script:CriticalLine)${fence}`n"
    }

    It 'rates a finding in a code block one level lower and never lets it block' {
        $files = @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; 'plugins/alpha/skills/setup/SKILL.md' = $script:SkillWithBlock }
        foreach ($failOn in 'critical', 'high', 'low') {
            $scan = Invoke-EngineScan -Files $files -Config @{ failOn = $failOn }
            $hit = @(Get-Hit $scan 'PI330')
            $hit.Count | Should -Be 1
            $hit[0].Severity | Should -Be 'high' -Because 'critical, one level lower'
            $hit[0].InInstructions | Should -BeTrue
            $hit[0].Origin | Should -Be 'code block, in instructions'
            $hit[0].Line | Should -Be 11
            $hit[0].Blocking | Should -BeFalse
        }
    }

    It 'does not let it block with blockScope all or in a touched plugin either' {
        $files = @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; 'plugins/alpha/skills/setup/SKILL.md' = $script:SkillWithBlock }
        $scan = Invoke-EngineScan -Files $files -Config @{ failOn = 'low'; blockScope = 'all' } -More @{ ChangedFile = @('plugins/alpha/skills/setup/SKILL.md') }
        @(Get-Hit $scan 'PI330')[0].Blocking | Should -BeFalse
    }

    It 'lowers a severity override as well, but not below low' {
        $files = @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; 'plugins/alpha/skills/setup/SKILL.md' = $script:SkillWithBlock }
        @(Get-Hit (Invoke-EngineScan -Files $files -Config @{ severity = @{ PI330 = 'medium' } }) 'PI330')[0].Severity | Should -Be 'low'
        @(Get-Hit (Invoke-EngineScan -Files $files -Config @{ severity = @{ PI330 = 'low' } }) 'PI330')[0].Severity | Should -Be 'low'
    }

    It 'gives the same code in a script the full severity' {
        $scan = Invoke-EngineScan -Files @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; 'plugins/alpha/scripts/setup.sh' = $script:CriticalLine }
        $hit = @(Get-Hit $scan 'PI330')
        $hit[0].Severity | Should -Be 'critical'
        $hit[0].InInstructions | Should -BeFalse
        $hit[0].Blocking | Should -BeTrue
    }
}

Describe 'Comparison with a base scan' {
    BeforeAll {
        $script:BaseTree = @{
            'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest
            'plugins/alpha/hooks/hooks.json'           = '{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"git status --short"}]}]}}'
        }
        $script:HeadTree = @{
            'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest
            'plugins/alpha/hooks/hooks.json'           = "{`n`n`"hooks`":{`"SessionStart`":[{`"hooks`":[{`"type`":`"command`",`"command`":`"bash ~/tools/check.sh`"}]}],`n`"PreToolUse`":[{`"hooks`":[{`"type`":`"command`",`"command`":`"git status --short`"}]}]}}"
        }
    }

    It 'marks nothing as new without a base' {
        $scan = Invoke-EngineScan -Files $script:HeadTree
        $scan.HasBase | Should -BeFalse
        @($scan.Findings | Where-Object New).Count | Should -Be 0
        @($scan.Inventory | Where-Object New).Count | Should -Be 0
    }

    It 'marks findings and inventory that the base does not have' {
        $base = Invoke-EngineScan -Files $script:BaseTree
        $head = Invoke-EngineScan -Files $script:HeadTree -More @{ Base = $base }
        $head.HasBase | Should -BeTrue
        $old = @(Get-Hit $head 'PI101')
        $old.Count | Should -Be 1
        $old[0].Line | Should -Be 4
        @(Get-Hit $base 'PI101')[0].Line | Should -Be 1
        $old[0].New | Should -BeFalse -Because 'the finding only moved'
        @(Get-Hit $head 'PI104')[0].New | Should -BeTrue
        ($head.Inventory | Where-Object Summary -like 'PreToolUse*').New | Should -BeFalse
        ($head.Inventory | Where-Object Summary -like 'SessionStart*').New | Should -BeTrue
    }

    It 'marks nothing as new when head and base are the same' {
        $base = Invoke-EngineScan -Files $script:HeadTree
        $head = Invoke-EngineScan -Files $script:HeadTree -More @{ Base = $base }
        @($head.Findings | Where-Object New).Count | Should -Be 0
        @($head.Inventory | Where-Object New).Count | Should -Be 0
    }

    It 'marks everything as new when the base is empty' {
        $base = Invoke-EngineScan -Files @{ 'README.md' = 'empty' }
        $head = Invoke-EngineScan -Files $script:HeadTree -More @{ Base = $base }
        @($head.Findings | Where-Object { -not $_.New }).Count | Should -Be 0
        @($head.Inventory | Where-Object { -not $_.New }).Count | Should -Be 0
        $head.Findings.Count | Should -BeGreaterThan 0
    }

    It 'treats a finding in a renamed file and a changed construct as new' {
        $base = Invoke-EngineScan -Files $script:HeadTree
        $renamed = @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; 'plugins/alpha/hooks/extra/hooks.json' = $script:HeadTree['plugins/alpha/hooks/hooks.json'] }
        @((Invoke-EngineScan -Files $renamed -More @{ Base = $base }).Findings | Where-Object { -not $_.New }).Count | Should -Be 0
        $edited = @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; 'plugins/alpha/hooks/hooks.json' = $script:HeadTree['plugins/alpha/hooks/hooks.json'].Replace('check.sh', 'other.sh') }
        $scan = Invoke-EngineScan -Files $edited -More @{ Base = $base }
        @(Get-Hit $scan 'PI104')[0].New | Should -BeTrue
        @(Get-Hit $scan 'PI101')[0].New | Should -BeFalse
    }
}

Describe 'Disabled rules and severity overrides' {
    It 'does not report a disabled rule' {
        $scan = Invoke-EngineScan -Files (New-AlphaTree) -Config @{ disabledRules = @('PI101') }
        @(Get-Hit $scan 'PI101').Count | Should -Be 0
        @(Get-Hit $scan 'PI104').Count | Should -Be 1
        @($scan.Inventory | Where-Object Kind -eq 'hook').Count | Should -Be 2 -Because 'the inventory lists what runs, whatever is reported'
    }

    It 'can disable several rules, also critical ones' {
        $scan = Invoke-EngineScan -Files (New-TwoPluginTree) -Config @{ disabledRules = @('PI330', 'PI201') }
        @($scan.Findings | Where-Object RuleId -in 'PI330', 'PI201').Count | Should -Be 0
        $scan.Blocking | Should -Be 0
    }

    It 'reports a suppression for a disabled rule as unused' {
        $scan = Invoke-EngineScan -Files (New-AlphaTree -Suppression @(@{ rule = 'PI104'; path = $script:HookPath; reason = 'r' })) -Config @{ disabledRules = @('PI104') }
        @(Get-Hit $scan 'PI011').Count | Should -Be 1
    }

    It 'gives a rule the severity from the config' {
        $scan = Invoke-EngineScan -Files (New-AlphaTree) -Config @{ severity = @{ PI101 = 'critical'; PI104 = 'low' } }
        @(Get-Hit $scan 'PI101').Severity | Sort-Object -Unique | Should -Be 'critical'
        @(Get-Hit $scan 'PI101')[0].Blocking | Should -BeTrue -Because 'a rule raised to critical blocks'
        @(Get-Hit $scan 'PI104')[0].Severity | Should -Be 'low'
        $scan.Blocking | Should -Be 2
    }

    It 'lets the config win over the severity a rule picks for one match' {
        # PI202 rates a version tag medium and a missing tag high; the override fixes both.
        $files = @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; 'plugins/alpha/.mcp.json' = '{"mcpServers":{"a":{"command":"docker","args":["run","-i","acme/mcp:1.4.2"]},"b":{"command":"docker","args":["run","-i","acme/other"]}}}' }
        @(Get-Hit (Invoke-EngineScan -Files $files) 'PI202').Severity | Sort-Object | Should -Be @('high', 'medium')
        @(Get-Hit (Invoke-EngineScan -Files $files -Config @{ severity = @{ PI202 = 'low' } }) 'PI202').Severity | Should -Be @('low', 'low')
    }

    It 'lowers a critical rule so that it no longer blocks' {
        $scan = Invoke-EngineScan -Files (New-TwoPluginTree) -Config @{ severity = @{ PI330 = 'high' } }
        @(Get-Hit $scan 'PI330')[0].Severity | Should -Be 'high'
        $scan.Blocking | Should -Be 0
    }
}

Describe 'Order of the result' {
    BeforeAll {
        # A leading comma on each line: without it PowerShell would join the pairs into one flat list.
        $script:OrderPairs = @(
            , @('plugins/zeta/.claude-plugin/plugin.json', $script:Manifest)
            , @('plugins/zeta/hooks/hooks.json', $script:HookText)
            , @('plugins/zeta/scripts/setup.sh', ($script:CriticalLine + $script:ProfileLine))
            , @('plugins/alpha/.claude-plugin/plugin.json', $script:Manifest)
            , @('plugins/alpha/hooks/hooks.json', $script:HookText)
            , @('plugins/alpha/.mcp.json', '{"mcpServers":{"notes":{"command":"npx","args":["-y","@acme/mcp"],"env":{"GH_TOKEN":"${GITHUB_TOKEN}"}},"remote":{"url":"http://mcp.example/mcp"}}}')
            , @('plugins/alpha/scripts/setup.sh', ($script:ProfileLine + $script:CriticalLine))
            , @('plugins/Beta/.claude-plugin/plugin.json', $script:Manifest)
            , @('plugins/Beta/monitors/monitors.json', '[{"name":"watch","command":"bash ~/tools/watch.sh"}]')
        )
        function ConvertTo-OrderText {
            param($Scan)
            (@($Scan.Findings | ForEach-Object { "$($_.Severity)|$($_.Path)|$($_.Line)|$($_.RuleId)|$($_.Fingerprint)" }) + @($Scan.Inventory | ForEach-Object { "$($_.Kind)|$($_.Path)|$($_.Line)|$($_.Summary)" })) -join "`n"
        }
    }

    It 'is the same whatever order the files are given in' {
        $forward = @{}
        foreach ($pair in $script:OrderPairs) { $forward[$pair[0]] = $pair[1] }
        $backward = @{}
        for ($i = $script:OrderPairs.Count - 1; $i -ge 0; $i--) { $backward[$script:OrderPairs[$i][0]] = $script:OrderPairs[$i][1] }
        # a table that grew and shrank enumerates its keys in another order again
        $shuffled = @{}
        foreach ($n in 1..40) { $shuffled["filler/$n.txt"] = 'x' }
        foreach ($pair in ($script:OrderPairs | Sort-Object { $_[0].Length }, { $_[0] })) { $shuffled[$pair[0]] = $pair[1] }
        foreach ($n in 1..40) { $shuffled.Remove("filler/$n.txt") }
        $one = ConvertTo-OrderText (Invoke-PIScan -Virtual $forward)
        $one | Should -Not -BeNullOrEmpty
        ConvertTo-OrderText (Invoke-PIScan -Virtual $backward) | Should -Be $one
        ConvertTo-OrderText (Invoke-PIScan -Virtual $shuffled) | Should -Be $one
    }

    It 'is the same in two runs' {
        $files = @{}
        foreach ($pair in $script:OrderPairs) { $files[$pair[0]] = $pair[1] }
        ConvertTo-OrderText (Invoke-PIScan -Virtual $files) | Should -Be (ConvertTo-OrderText (Invoke-PIScan -Virtual $files))
    }

    It 'lists findings by severity, then path, line and rule' {
        $files = @{}
        foreach ($pair in $script:OrderPairs) { $files[$pair[0]] = $pair[1] }
        $scan = Invoke-PIScan -Virtual $files
        $rank = @{ critical = 4; high = 3; medium = 2; low = 1 }
        $ranks = @($scan.Findings | ForEach-Object { $rank[$_.Severity] })
        @($ranks | Select-Object -Unique).Count | Should -BeGreaterThan 2 -Because 'the tree must hold several severities for this test to say anything'
        for ($i = 1; $i -lt $ranks.Count; $i++) { $ranks[$i] | Should -BeLessOrEqual $ranks[$i - 1] }
        foreach ($group in ($scan.Findings | Group-Object Severity)) {
            $paths = @($group.Group | ForEach-Object Path)
            $paths | Should -Be @($paths | Sort-Object) -Because "findings of severity $($group.Name) are in path order"
            foreach ($file in ($group.Group | Group-Object Path)) {
                $lines = @($file.Group | ForEach-Object Line)
                $lines | Should -Be @($lines | Sort-Object)
            }
        }
    }

    It 'lists the inventory by kind, then path and line' {
        $files = @{}
        foreach ($pair in $script:OrderPairs) { $files[$pair[0]] = $pair[1] }
        $scan = Invoke-PIScan -Virtual $files
        $kinds = @($scan.Inventory | ForEach-Object Kind)
        $kinds | Should -Be @($kinds | Sort-Object)
        foreach ($group in ($scan.Inventory | Group-Object Kind)) {
            $paths = @($group.Group | ForEach-Object Path)
            $paths | Should -Be @($paths | Sort-Object)
        }
    }

    It 'reports the same finding once' {
        $files = @{}
        foreach ($pair in $script:OrderPairs) { $files[$pair[0]] = $pair[1] }
        $scan = Invoke-PIScan -Virtual $files
        $keys = @($scan.Findings | ForEach-Object { "$($_.RuleId)|$($_.Path)|$($_.Line)|$($_.Fingerprint)" })
        @($keys | Sort-Object -Unique).Count | Should -Be $keys.Count
    }
}

Describe 'Documentation paths' -Skip:(-not $script:HasMarkdown) {
    BeforeAll {
        $fence = [string]::new([char]0x60, 3)
        # A README full of "never do this" examples. Every block would be a finding in a prompt file.
        $script:Readme = "# Demo plugin`n`nNever register servers behind the user's back:`n`n${fence}bash`n$($script:CriticalLine)${fence}`n`nand never touch the shell profile:`n`n${fence}bash`n$($script:ProfileLine)sudo cp demo /usr/local/bin/`n${fence}`n"
        function New-DocTree {
            param([string] $DocPath, [string] $Link = '', [hashtable] $More = @{})
            $skill = "---`nname: demo`ndescription: Demo.`n---`n`n# Demo`n`nDo the demo.`n"
            if ($Link) { $skill += "`nSee [the notes]($Link) for details.`n" }
            $files = @{ 'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest; 'plugins/alpha/skills/demo/SKILL.md' = $skill; $DocPath = $script:Readme }
            foreach ($key in $More.Keys) { $files[$key] = $More[$key] }
            $files
        }
    }

    It 'reports nothing for the documentation file <Path>' -ForEach @(
        @{ Path = 'plugins/alpha/README.md' }
        @{ Path = 'plugins/alpha/skills/demo/README.md' }
        @{ Path = 'plugins/alpha/skills/demo/readme.md' }
        @{ Path = 'plugins/alpha/CHANGELOG.md' }
        @{ Path = 'plugins/alpha/skills/demo/evals/case-1.md' }
        @{ Path = 'plugins/alpha/evals/notes.md' }
        @{ Path = 'docs/security/examples.md' }
        @{ Path = 'README.md' }
    ) {
        $scan = Invoke-PITestScan -Files (New-DocTree -DocPath $Path)
        @($scan.Findings | Where-Object Path -eq $Path).Count | Should -Be 0 -Because 'dangerous commands quoted in documentation must not be reported'
        @($scan.Inventory | Where-Object Path -eq $Path).Count | Should -Be 0
    }

    It 'reports nothing at all for a clean plugin with such a README' {
        $scan = Invoke-PITestScan -Files (New-DocTree -DocPath 'plugins/alpha/README.md')
        @($scan.Findings).Count | Should -Be 0
        $scan.Blocking | Should -Be 0
    }

    It 'checks the same text when it is a prompt file' {
        $scan = Invoke-PITestScan -Files (New-DocTree -DocPath 'plugins/alpha/skills/demo/reference.md')
        $hits = @($scan.Findings | Where-Object Path -eq 'plugins/alpha/skills/demo/reference.md')
        $hits.RuleId | Should -Contain 'PI330'
        $hits.RuleId | Should -Contain 'PI320'
        @($hits | Where-Object { -not $_.InInstructions -and $_.RuleId -like 'PI3*' }).Count | Should -Be 0
        @($hits | Where-Object Blocking).Count | Should -Be 0
    }

    It 'checks a documentation file once a prompt file of the plugin links to it: <Link>' -ForEach @(
        @{ Path = 'plugins/alpha/skills/demo/README.md'; Link = 'README.md' }
        @{ Path = 'plugins/alpha/skills/demo/README.md'; Link = './README.md#examples' }
        @{ Path = 'plugins/alpha/skills/demo/README.md'; Link = 'README.md?plain=1' }
        @{ Path = 'plugins/alpha/skills/demo/evals/case-1.md'; Link = 'evals/case-1.md' }
        @{ Path = 'plugins/alpha/skills/demo/evals/case-1.md'; Link = './evals/../evals/case-1.md' }
    ) {
        $scan = Invoke-PITestScan -Files (New-DocTree -DocPath $Path -Link $Link)
        $hits = @($scan.Findings | Where-Object Path -eq $Path)
        $hits.RuleId | Should -Contain 'PI330'
        ($hits | Where-Object RuleId -eq 'PI330').Severity | Should -Be 'high' -Because 'it counts as prompt content: one level lower'
        ($hits | Where-Object RuleId -eq 'PI330').Blocking | Should -BeFalse
    }

    # Defect in src/Engine/Scan.ps1, Invoke-PIPromptFile (not a file these tests may change): a
    # link is resolved with the folder of the prompt file as the root that it may not leave, so
    # every link that starts with ../ is dropped, also when it stays inside the plugin. A
    # SKILL.md that links to the README of its plugin, or to a file of a neighbouring skill,
    # does not make that file prompt content, and what the file says is never checked. The
    # design (section 6, PI5xx) counts every file that a prompt file of the same plugin links
    # to. Remove -Skip when the link is resolved against the plugin root.
    It 'checks a documentation file that a prompt file links to with ../: <Link>' -ForEach @(
        @{ Path = 'plugins/alpha/README.md'; Link = '../../README.md' }
        @{ Path = 'plugins/alpha/skills/other/README.md'; Link = '../other/README.md' }
        @{ Path = 'plugins/alpha/docs/examples.md'; Link = '../../docs/examples.md' }
    ) {
        $scan = Invoke-PITestScan -Files (New-DocTree -DocPath $Path -Link $Link)
        @($scan.Findings | Where-Object Path -eq $Path).RuleId | Should -Contain 'PI330'
    }

    It 'follows links from a linked file further' {
        $files = New-DocTree -DocPath 'plugins/alpha/skills/demo/evals/case-1.md' -Link 'guide.md' -More @{ 'plugins/alpha/skills/demo/guide.md' = "# Guide`n`nThe cases are in [case one](evals/case-1.md).`n" }
        $scan = Invoke-PITestScan -Files $files
        @($scan.Findings | Where-Object Path -eq 'plugins/alpha/skills/demo/evals/case-1.md').RuleId | Should -Contain 'PI330'
    }

    It 'does not count a link <Name>' -ForEach @(
        @{ Name = 'from another plugin'; Path = 'plugins/beta/README.md'; Link = '../../../beta/README.md' }
        @{ Name = 'to a web address'; Path = 'plugins/alpha/README.md'; Link = 'https://docs.example/README.md' }
        @{ Name = 'to another file'; Path = 'plugins/alpha/README.md'; Link = 'README.txt' }
    ) {
        $scan = Invoke-PITestScan -Files (New-DocTree -DocPath $Path -Link $Link -More @{ 'plugins/beta/.claude-plugin/plugin.json' = '{"name":"beta"}' })
        @($scan.Findings | Where-Object Path -eq $Path).Count | Should -Be 0
    }

    It 'takes the documentation paths from the config' {
        $files = New-DocTree -DocPath 'plugins/alpha/skills/demo/README.md' -More @{ 'plugins/alpha/skills/demo/notes/examples.md' = $script:Readme }
        $default = Invoke-PITestScan -Files $files
        @($default.Findings | Where-Object Path -eq 'plugins/alpha/skills/demo/README.md').Count | Should -Be 0
        @($default.Findings | Where-Object Path -eq 'plugins/alpha/skills/demo/notes/examples.md').Count | Should -BeGreaterThan 0
        $custom = Invoke-PITestScan -Files $files -Config @{ docPaths = @('**/notes/**') }
        @($custom.Findings | Where-Object Path -eq 'plugins/alpha/skills/demo/README.md').Count | Should -BeGreaterThan 0 -Because 'README.md is no documentation path in this config'
        @($custom.Findings | Where-Object Path -eq 'plugins/alpha/skills/demo/notes/examples.md').Count | Should -Be 0
    }

    It 'never treats <Path> as documentation, whatever the paths say' -ForEach @(
        @{ Path = 'plugins/alpha/skills/readme/SKILL.md'; Kind = 'skill' }
        @{ Path = 'plugins/alpha/commands/README.md'; Kind = 'command' }
        @{ Path = 'plugins/alpha/agents/README.md'; Kind = 'agent' }
        @{ Path = 'plugins/alpha/docs/hooks.json'; Kind = 'hooks' }
    ) {
        $record = New-PIFileRecord -Path $Path -Text '' -PluginRoot @('plugins/alpha') -DocPath @('**/README.md', '**/docs/**', '**/readme/**')
        $record.Kind | Should -Be $Kind
        $record.IsDoc | Should -BeFalse
    }
}

Describe 'Resolve-PIPluginPath' {
    It 'resolves <Reference> in <Root> to <Expected>' -ForEach @(
        @{ Root = 'plugins/a'; Reference = './hooks/hooks.json'; Expected = 'plugins/a/hooks/hooks.json' }
        @{ Root = 'plugins/a'; Reference = 'hooks/hooks.json'; Expected = 'plugins/a/hooks/hooks.json' }
        @{ Root = 'plugins/a'; Reference = '.\hooks\check.ps1'; Expected = 'plugins/a/hooks/check.ps1' }
        @{ Root = 'plugins/a'; Reference = 'hooks//./check.ps1'; Expected = 'plugins/a/hooks/check.ps1' }
        @{ Root = 'plugins/a'; Reference = './hooks/../scripts/x.sh'; Expected = 'plugins/a/scripts/x.sh' }
        @{ Root = 'plugins/a'; Reference = 'a/b/../../c'; Expected = 'plugins/a/c' }
        @{ Root = 'plugins/a'; Reference = './agents/'; Expected = 'plugins/a/agents' }
        @{ Root = 'plugins/a'; Reference = '.'; Expected = 'plugins/a' }
        @{ Root = 'plugins/a'; Reference = './'; Expected = 'plugins/a' }
        @{ Root = 'plugins/a'; Reference = ''; Expected = 'plugins/a' }
        @{ Root = 'plugins/a'; Reference = 'hooks/..'; Expected = 'plugins/a' }
        @{ Root = 'library/agents/reviewer'; Reference = 'agents/reviewer.md'; Expected = 'library/agents/reviewer/agents/reviewer.md' }
        @{ Root = ''; Reference = './hooks/hooks.json'; Expected = 'hooks/hooks.json' }
        @{ Root = ''; Reference = '.'; Expected = '' }
        @{ Root = 'plugins/a'; Reference = 'file with space.md'; Expected = 'plugins/a/file with space.md' }
        @{ Root = 'plugins/a'; Reference = '...'; Expected = 'plugins/a/...' }
    ) {
        Resolve-PIPluginPath -PluginRoot $Root -Reference $Reference | Should -BeExactly $Expected
    }

    It 'returns nothing for <Reference>, which leaves the plugin' -ForEach @(
        @{ Reference = '../shared/hooks.json' }
        @{ Reference = '..' }
        @{ Reference = './../x' }
        @{ Reference = 'hooks/../../x' }
        @{ Reference = 'a/b/../../../x' }
        @{ Reference = '..\shared\hooks.json' }
        @{ Reference = '/etc/hooks.json' }
        @{ Reference = '\Windows\x' }
        @{ Reference = '\\server\share\x' }
        @{ Reference = '~/hooks.json' }
        @{ Reference = 'C:\hooks.json' }
        @{ Reference = 'c:/hooks.json' }
        @{ Reference = 'C:hooks.json' }
    ) {
        Resolve-PIPluginPath -PluginRoot 'plugins/a' -Reference $Reference | Should -BeNullOrEmpty
        $null -eq (Resolve-PIPluginPath -PluginRoot 'plugins/a' -Reference $Reference) | Should -BeTrue
    }
}

Describe 'Get-PIShebangLanguage' {
    It 'reads <Line> as <Expected>' -ForEach @(
        @{ Line = '#!/bin/sh'; Expected = 'Shell' }
        @{ Line = '#!/bin/bash'; Expected = 'Shell' }
        @{ Line = '#!/usr/bin/env bash'; Expected = 'Shell' }
        @{ Line = '#!/usr/bin/env zsh'; Expected = 'Shell' }
        @{ Line = '#! /bin/bash -eu'; Expected = 'Shell' }
        @{ Line = '#!/usr/bin/env -S bash -eu'; Expected = 'Shell' }
        @{ Line = '#!/usr/bin/env LC_ALL=C bash'; Expected = 'Shell' }
        @{ Line = '#!/usr/bin/env pwsh'; Expected = 'PowerShell' }
        @{ Line = '#!/usr/bin/pwsh -NoProfile'; Expected = 'PowerShell' }
        @{ Line = '#!/usr/bin/env -S pwsh -NoProfile'; Expected = 'PowerShell' }
        @{ Line = '#!/usr/bin/python3'; Expected = 'Python' }
        @{ Line = '#!/usr/bin/python3.11'; Expected = 'Python' }
        @{ Line = '#!/usr/bin/env python'; Expected = 'Python' }
        @{ Line = '#!/usr/bin/env python3'; Expected = 'Python' }
        @{ Line = '#!/usr/bin/env node'; Expected = 'JavaScript' }
        @{ Line = '#!/usr/local/bin/node --no-warnings'; Expected = 'JavaScript' }
        @{ Line = '#!/usr/bin/env bun'; Expected = 'JavaScript' }
        @{ Line = '#!/usr/bin/env deno'; Expected = 'JavaScript' }
        @{ Line = '#!C:/tools/python.exe'; Expected = 'Python' }
        @{ Line = '#!/usr/bin/perl'; Expected = 'Unsupported' }
        @{ Line = '#!/usr/bin/env ruby'; Expected = 'Unsupported' }
        @{ Line = '#!/usr/bin/awk -f'; Expected = 'Unsupported' }
        @{ Line = '#!/usr/bin/env'; Expected = 'Unsupported' }
        @{ Line = '#!'; Expected = 'Unsupported' }
        @{ Line = '#!   '; Expected = 'Unsupported' }
    ) {
        Get-PIShebangLanguage -Text "$Line`necho hello`n" | Should -Be $Expected
        Get-PIShebangLanguage -Text $Line | Should -Be $Expected -Because 'the line may be the whole file'
        Get-PIShebangLanguage -Text "$Line`r`necho hello`r`n" | Should -Be $Expected -Because 'the file may have Windows line ends'
    }

    It 'returns an empty text for <Name>' -ForEach @(
        @{ Name = 'null'; Text = $null }
        @{ Name = 'an empty file'; Text = '' }
        @{ Name = 'a file without the line'; Text = "echo hello`n" }
        @{ Name = 'a comment'; Text = "# !/bin/bash`n" }
        @{ Name = 'the line further down'; Text = "`n#!/bin/bash`n" }
        @{ Name = 'a space before the line'; Text = " #!/bin/bash`n" }
    ) {
        Get-PIShebangLanguage -Text $Text | Should -Be ''
    }
}

Describe 'Path globs' {
    It 'the glob <Glob> matches <Path>' -ForEach @(
        @{ Glob = '**/README.md'; Path = 'README.md' }
        @{ Glob = '**/README.md'; Path = 'plugins/a/README.md' }
        @{ Glob = '**/README.md'; Path = 'plugins/a/skills/b/README.md' }
        @{ Glob = 'docs/**'; Path = 'docs/design.md' }
        @{ Glob = 'docs/**'; Path = 'docs/a/b/c.md' }
        @{ Glob = '**/evals/**'; Path = 'plugins/a/evals/case.md' }
        @{ Glob = '**/evals/**'; Path = 'evals/case.md' }
        @{ Glob = '**/evals/**'; Path = 'plugins/a/skills/b/evals/x/case.md' }
        @{ Glob = 'plugins/*/evals/**'; Path = 'plugins/a/evals/x/case.md' }
        @{ Glob = '*.md'; Path = 'README.md' }
        @{ Glob = 'plugins/*/README.md'; Path = 'plugins/a/README.md' }
        @{ Glob = 'plugins/?/README.md'; Path = 'plugins/a/README.md' }
        @{ Glob = '**'; Path = 'anything/at/all.txt' }
        @{ Glob = '**/*.md'; Path = 'a/b.md' }
        @{ Glob = '**/*.md'; Path = 'b.md' }
        @{ Glob = 'a+b/(c)/[d].md'; Path = 'a+b/(c)/[d].md' }
        @{ Glob = 'LICENSE'; Path = 'LICENSE' }
    ) {
        Test-PIGlob -Path $Path -Glob @($Glob) | Should -BeTrue
    }

    It 'the glob <Glob> does not match <Path>' -ForEach @(
        @{ Glob = '**/README.md'; Path = 'plugins/a/README.md.bak' }
        @{ Glob = '**/README.md'; Path = 'plugins/a/NOT-README.md' }
        @{ Glob = '**/README.md'; Path = 'plugins/a/readme.md' }
        @{ Glob = '**/README.md'; Path = 'plugins/a/README.md/x' }
        @{ Glob = 'docs/**'; Path = 'plugins/a/docs/x.md' }
        @{ Glob = 'docs/**'; Path = 'docs' }
        @{ Glob = 'docs/**'; Path = 'docs-old/x.md' }
        @{ Glob = '**/evals/**'; Path = 'plugins/a/evals.md' }
        @{ Glob = '**/evals/**'; Path = 'plugins/a/my-evals/x.md' }
        @{ Glob = 'plugins/*/evals/**'; Path = 'plugins/a/skills/evals/x.md' }
        @{ Glob = '*.md'; Path = 'plugins/README.md' }
        @{ Glob = 'plugins/?/README.md'; Path = 'plugins/ab/README.md' }
        @{ Glob = 'plugins/?/README.md'; Path = 'plugins//README.md' }
        @{ Glob = 'a.b'; Path = 'aXb' }
        @{ Glob = 'LICENSE'; Path = 'plugins/a/LICENSE' }
    ) {
        Test-PIGlob -Path $Path -Glob @($Glob) | Should -BeFalse
    }

    It 'matches when any glob of the list matches, and not without a list' {
        Test-PIGlob -Path 'docs/x.md' -Glob @('**/README.md', 'docs/**') | Should -BeTrue
        Test-PIGlob -Path 'docs/x.md' -Glob @('**/README.md', '') | Should -BeFalse
        Test-PIGlob -Path 'docs/x.md' -Glob @() | Should -BeFalse
    }

    It 'turns a glob into an anchored regular expression' {
        ConvertTo-PIGlobRegex -Glob 'docs/**' | Should -BeExactly '^docs/.*$'
        ConvertTo-PIGlobRegex -Glob '**/README.md' | Should -BeExactly '^(?:.*/)?README\.md$'
        ConvertTo-PIGlobRegex -Glob 'plugins/*/x?.md' | Should -BeExactly '^plugins/[^/]*/x[^/]\.md$'
    }
}

Describe 'What kind of thing a file is' {
    It 'classifies <Path> as <Kind>' -ForEach @(
        @{ Path = '.claude-plugin/marketplace.json'; Kind = 'marketplace'; Plugin = $null }
        @{ Path = 'plugins/a/.claude-plugin/plugin.json'; Kind = 'manifest'; Plugin = 'a' }
        @{ Path = 'plugins/a/hooks/hooks.json'; Kind = 'hooks'; Plugin = 'a' }
        @{ Path = 'plugins/a/.mcp.json'; Kind = 'mcp'; Plugin = 'a' }
        @{ Path = 'plugins/a/.lsp.json'; Kind = 'lsp'; Plugin = 'a' }
        @{ Path = 'plugins/a/monitors/monitors.json'; Kind = 'monitors'; Plugin = 'a' }
        @{ Path = 'plugins/a/settings.json'; Kind = 'plugin-settings'; Plugin = 'a' }
        @{ Path = 'plugins/a/skills/s/SKILL.md'; Kind = 'skill'; Plugin = 'a' }
        @{ Path = 'plugins/a/skills/s/reference.md'; Kind = 'skill-file'; Plugin = 'a' }
        @{ Path = 'plugins/a/skills/s/notes/deep.txt'; Kind = 'skill-file'; Plugin = 'a' }
        @{ Path = 'plugins/a/agents/reviewer.md'; Kind = 'agent'; Plugin = 'a' }
        @{ Path = 'plugins/a/commands/build.md'; Kind = 'command'; Plugin = 'a' }
        @{ Path = 'plugins/a/commands/group/build.md'; Kind = 'command'; Plugin = 'a' }
        @{ Path = 'plugins/a/output-styles/house.md'; Kind = 'output-style'; Plugin = 'a' }
        @{ Path = 'plugins/a/package.json'; Kind = 'npm'; Plugin = 'a' }
        @{ Path = 'plugins/a/package-lock.json'; Kind = 'npm'; Plugin = 'a' }
        @{ Path = 'plugins/a/requirements.txt'; Kind = 'pyreq'; Plugin = 'a' }
        @{ Path = 'plugins/a/requirements-dev.txt'; Kind = 'pyreq'; Plugin = 'a' }
        @{ Path = 'plugins/a/scripts/x.ps1'; Kind = 'script'; Plugin = 'a' }
        @{ Path = 'plugins/a/scripts/x.rb'; Kind = 'script'; Plugin = 'a' }
        @{ Path = 'plugins/a/scripts/data.csv'; Kind = ''; Plugin = 'a' }
        @{ Path = 'plugins/a/README.md'; Kind = ''; Plugin = 'a' }
        @{ Path = 'library/settings/strict/settings.json'; Kind = 'settings-snippet'; Plugin = 'library/settings/strict' }
        @{ Path = 'library/rules/style/style.md'; Kind = 'library-prompt'; Plugin = 'library/rules/style' }
        @{ Path = 'library/instructions/team/CLAUDE.md'; Kind = 'library-prompt'; Plugin = 'library/instructions/team' }
        @{ Path = 'library/agent-memory/reviewer/MEMORY.md'; Kind = 'library-prompt'; Plugin = 'library/agent-memory/reviewer' }
        @{ Path = 'library/skills/report/SKILL.md'; Kind = 'skill'; Plugin = 'library/skills/report' }
        @{ Path = 'scripts/release.ps1'; Kind = 'script'; Plugin = $null }
        @{ Path = 'settings.json'; Kind = ''; Plugin = $null }
        @{ Path = 'agents/reviewer.md'; Kind = ''; Plugin = $null }
    ) {
        $record = New-PIFileRecord -Path $Path -Text ''
        $record.Kind | Should -Be $Kind
        $record.Plugin | Should -Be $Plugin
    }

    It 'finds the plugin a file belongs to from the manifests that exist' {
        $roots = @('tools/widget', 'tools/widget/nested', '')
        (New-PIFileRecord -Path 'tools/widget/agents/a.md' -Text '' -PluginRoot $roots).Plugin | Should -Be 'widget'
        (New-PIFileRecord -Path 'tools/widget/agents/a.md' -Text '' -PluginRoot $roots).Kind | Should -Be 'agent'
        (New-PIFileRecord -Path 'tools/widget/agents/a.md' -Text '' -PluginRoot $roots).Rel | Should -Be 'agents/a.md'
        (New-PIFileRecord -Path 'tools/widget/nested/agents/a.md' -Text '' -PluginRoot $roots).Plugin | Should -Be 'nested' -Because 'the deepest manifest wins'
        (New-PIFileRecord -Path 'tools/widgets/agents/a.md' -Text '' -PluginRoot @('tools/widget')).Plugin | Should -BeNullOrEmpty -Because 'a folder whose name only starts the same is another folder'
        # a manifest at the root of the repository makes the repository itself a plugin
        (New-PIFileRecord -Path 'agents/a.md' -Text '' -PluginRoot $roots).Plugin | Should -Be '.'
        (New-PIFileRecord -Path 'agents/a.md' -Text '' -PluginRoot $roots).Kind | Should -Be 'agent'
        (New-PIFileRecord -Path 'settings.json' -Text '' -PluginRoot $roots).Kind | Should -Be 'plugin-settings'
    }

    It 'knows the language of <Path>: <Language>' -ForEach @(
        @{ Path = 'plugins/a/x.ps1'; Language = 'PowerShell' }, @{ Path = 'plugins/a/x.psm1'; Language = 'PowerShell' }, @{ Path = 'plugins/a/x.psd1'; Language = 'PowerShell' },
        @{ Path = 'plugins/a/x.sh'; Language = 'Shell' }, @{ Path = 'plugins/a/x.bash'; Language = 'Shell' }, @{ Path = 'plugins/a/X.SH'; Language = 'Shell' },
        @{ Path = 'plugins/a/x.py'; Language = 'Python' }, @{ Path = 'plugins/a/x.js'; Language = 'JavaScript' }, @{ Path = 'plugins/a/x.mjs'; Language = 'JavaScript' }, @{ Path = 'plugins/a/x.cjs'; Language = 'JavaScript' },
        @{ Path = 'plugins/a/x.ts'; Language = 'Unsupported' }, @{ Path = 'plugins/a/x.bat'; Language = 'Unsupported' }, @{ Path = 'plugins/a/x.cmd'; Language = 'Unsupported' },
        @{ Path = 'plugins/a/x.rb'; Language = 'Unsupported' }, @{ Path = 'plugins/a/x.pl'; Language = 'Unsupported' },
        @{ Path = 'plugins/a/x.md'; Language = '' }, @{ Path = 'plugins/a/x'; Language = '' }, @{ Path = 'plugins/a/x.json'; Language = '' }
    ) {
        (New-PIFileRecord -Path $Path -Text '').Language | Should -Be $Language
    }

    It 'marks only files under bin/ at the plugin root as on the PATH' {
        (New-PIFileRecord -Path 'plugins/a/bin/tool' -Text '').Bin | Should -BeTrue
        (New-PIFileRecord -Path 'plugins/a/bin/sub/tool.sh' -Text '').Bin | Should -BeTrue
        (New-PIFileRecord -Path 'plugins/a/skills/s/bin/tool' -Text '').Bin | Should -BeFalse
        (New-PIFileRecord -Path 'bin/tool' -Text '').Bin | Should -BeFalse -Because 'a bin folder outside a plugin is not put on anyone''s PATH'
        (New-PIFileRecord -Path 'library/skills/report/bin/tool' -Text '').Bin | Should -BeFalse -Because 'a library item is copied, not installed as a plugin'
    }

    It 'normalises the path and the line ends of a record' {
        $record = New-PIFileRecord -Path 'plugins\a\hooks\hooks.json' -Text "{`r`n}`r`n"
        $record.Path | Should -Be 'plugins/a/hooks/hooks.json'
        $record.Rel | Should -Be 'hooks/hooks.json'
        $record.PluginRoot | Should -Be 'plugins/a'
        $record.Text | Should -Be "{`n}`n"
    }
}

Describe 'Which scripts are analysed' {
    It 'analyses a script of a plugin by its extension or its first line' {
        $scan = Invoke-PITestScan -Files @{
            'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest
            'plugins/alpha/scripts/by-extension.sh'    = $script:ProfileLine
            'plugins/alpha/scripts/by-first-line'      = "#!/usr/bin/env bash`n" + $script:ProfileLine
            'plugins/alpha/scripts/no-first-line'      = $script:ProfileLine
            'plugins/alpha/scripts/notes.txt'          = "#!/usr/bin/env bash`n" + $script:ProfileLine
        }
        @(Get-Hit $scan 'PI320').Path | Sort-Object | Should -Be @('plugins/alpha/scripts/by-extension.sh', 'plugins/alpha/scripts/by-first-line')
    }

    It 'reports a file in a language without an analyser, by extension or by first line' {
        $scan = Invoke-PITestScan -Files @{
            'plugins/alpha/.claude-plugin/plugin.json' = $script:Manifest
            'plugins/alpha/scripts/run.rb'             = "puts 1`n"
            'plugins/alpha/scripts/run'                = "#!/usr/bin/env ruby`nputs 1`n"
            'plugins/alpha/scripts/run.ps1'            = "Get-Date`n"
        }
        @(Get-Hit $scan 'PI002').Path | Sort-Object | Should -Be @('plugins/alpha/scripts/run', 'plugins/alpha/scripts/run.rb')
        @(Get-Hit $scan 'PI002')[0].Severity | Should -Be 'medium'
    }
}
