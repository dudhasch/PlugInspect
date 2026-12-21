# Runs every fixture under tests/fixtures/ through the whole engine, and checks that every
# rule has at least one positive and one negative fixture. See docs/internals.md.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')
    $script:Fixtures = @(Get-PIFixture)
    $script:RuleCases = @(Get-PIRule | ForEach-Object {
            $id = $_.Id
            @{
                Id        = $id
                Name      = $_.Name
                Positives = @($script:Fixtures | Where-Object { $_.Rule -eq $id -and $_.Positive }).Count
                Negatives = @($script:Fixtures | Where-Object { $_.Rule -eq $id -and -not $_.Positive }).Count
            }
        })
    $script:FixtureCases = @($script:Fixtures | ForEach-Object { @{ Rule = $_.Rule; Name = $_.Name; Positive = $_.Positive; Files = $_.Files } })
}

Describe 'Rule registry' {
    It 'every rule has complete metadata' {
        foreach ($rule in Get-PIRule) {
            $rule.Id | Should -Match '^PI\d{3}$'
            $rule.Name | Should -Match '^[a-z][a-z0-9-]+$'
            $rule.Severity | Should -BeIn 'low', 'medium', 'high', 'critical'
            $rule.Why | Should -Not -BeNullOrEmpty
            $rule.Fix | Should -Not -BeNullOrEmpty
        }
    }
    It 'rule names are unique' {
        $names = @(Get-PIRule | ForEach-Object Name)
        ($names | Sort-Object -Unique).Count | Should -Be $names.Count
    }
    It '<Id> <Name> has a positive and a negative fixture' -ForEach $script:RuleCases {
        $Positives | Should -BeGreaterThan 0 -Because "tests/fixtures/$Id needs a positive-*.fixture"
        $Negatives | Should -BeGreaterThan 0 -Because "tests/fixtures/$Id needs a negative-*.fixture"
    }
    It 'every fixture folder is named after a rule' {
        $known = @(Get-PIRule | ForEach-Object Id)
        foreach ($folder in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'fixtures') -Directory) { $folder.Name | Should -BeIn $known }
    }
}

Describe 'Fixture <Rule>/<Name>' -ForEach $script:FixtureCases {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'Helpers.ps1')
        $script:Scan = Invoke-PITestScan -Files $Files
        $script:Hits = @($script:Scan.Findings | Where-Object RuleId -eq $Rule)
    }
    It 'gives the expected result for its rule' {
        if ($Positive) { $script:Hits.Count | Should -BeGreaterThan 0 -Because "a positive fixture must be reported by $Rule" }
        else { $script:Hits.Count | Should -Be 0 -Because "a negative fixture must not be reported by $Rule, but got: $(($script:Hits | ForEach-Object { "$($_.Path):$($_.Line) $($_.Construct)" }) -join ' || ')" }
    }
    It 'is marked as inert test data' {
        ($Files.Values -join "`n") | Should -Match 'PLUGINSPECT TEST FIXTURE: INERT, DO NOT RUN'
    }
    It 'uses placeholder hosts only' {
        $hosts = @([regex]::Matches(($Files.Values -join "`n"), '(?i)\bhttps?://([a-z0-9.-]+)') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant().TrimEnd('.') } | Sort-Object -Unique)
        $real = @($hosts | Where-Object {
                $_ -notmatch '\.(example|invalid|test|localhost)$' -and $_ -notmatch '^(localhost|127\.0\.0\.1|192\.0\.2\.\d+|198\.51\.100\.\d+|203\.0\.113\.\d+)$' -and
                $_ -notin 'graph.microsoft.com', 'login.microsoftonline.com', 'management.azure.com', 'github.com', 'api.github.com', 'raw.githubusercontent.com',
                'registry.npmjs.org', 'pypi.org', 'files.pythonhosted.org', 'www.powershellgallery.com', 'learn.microsoft.com', 'json.schemastore.org',
                'webhook.site', 'bit.ly', 'pastebin.com', 'hooks.slack.com', 'discord.com', 'tinyurl.com', 't.co', 'transfer.sh', 'ngrok.io'
            })
        $real | Should -BeNullOrEmpty -Because 'fixtures name placeholder hosts, the allowed service hosts, or the collection endpoints a rule looks for'
    }
}
