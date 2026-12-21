# The runner as CI uses it: exit codes, output files, scanning a git revision, pull request context.

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')
    # Inside GitHub Actions the runner writes annotations by default. The findings of these
    # test scans are not findings about this repository, so that is switched off here.
    $script:SavedActionsFlag = $env:GITHUB_ACTIONS
    $env:GITHUB_ACTIONS = $null
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:Runner = Join-Path $script:RepoRoot 'src/Invoke-PlugInspect.ps1'

    function New-TestRepository {
        # A git repository with one clean plugin on main.
        param([string] $Root)
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $Root 'plugins/a/.claude-plugin'), (Join-Path $Root 'plugins/a/scripts'), (Join-Path $Root 'plugins/b/.claude-plugin'), (Join-Path $Root 'plugins/b/scripts')
        Set-Content -LiteralPath (Join-Path $Root 'plugins/a/.claude-plugin/plugin.json') -Value '{"name":"a","version":"0.0.1"}'
        Set-Content -LiteralPath (Join-Path $Root 'plugins/b/.claude-plugin/plugin.json') -Value '{"name":"b","version":"0.0.1"}'
        Set-Content -LiteralPath (Join-Path $Root 'plugins/a/scripts/a.ps1') -Value 'Get-Date'
        # an old finding in plugin b, present on the base branch
        Set-Content -LiteralPath (Join-Path $Root 'plugins/b/scripts/b.sh') -Value "#!/bin/sh`nexit 0`neval `"`$1`"`n"
        # GetNewClosure: the block is called after this function has returned and must keep $Root
        $git = { param([string[]] $GitArguments) & git -C $Root -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false -c core.autocrlf=false @GitArguments 2>&1 | Out-Null }.GetNewClosure()
        & $git @('init', '-q', '-b', 'main')
        & $git @('add', '-A')
        & $git @('commit', '-q', '-m', 'base')
        $git
    }
}

Describe 'Invoke-PlugInspect.ps1' {
    It 'ends with exit code 0 and writes the reports for the demo when nothing may block' {
        $out = Join-Path $TestDrive 'out0'
        & pwsh -NoProfile -File $script:Runner -Path (Join-Path $script:RepoRoot 'demo') -Config pluginspect.json -Suppressions pluginspect-suppressions.json -FailOn none -Quiet `
            -ReportPath (Join-Path $out 'report.md') -SarifPath (Join-Path $out 'r.sarif') -JsonPath (Join-Path $out 'r.json') | Out-Null
        $LASTEXITCODE | Should -Be 0
        (Get-Content -LiteralPath (Join-Path $out 'report.md') -TotalCount 1) | Should -Be '<!-- pluginspect-report -->'
        (Get-Content -LiteralPath (Join-Path $out 'r.sarif') -Raw | ConvertFrom-Json).version | Should -Be '2.1.0'
        @((Get-Content -LiteralPath (Join-Path $out 'r.json') -Raw | ConvertFrom-Json).findings).Count | Should -BeGreaterThan 10
    }

    It 'ends with exit code 1 when a finding blocks' {
        & pwsh -NoProfile -File $script:Runner -Path (Join-Path $script:RepoRoot 'demo') -Config pluginspect.json -Suppressions pluginspect-suppressions.json -Quiet | Out-Null
        $LASTEXITCODE | Should -Be 1
    }

    It 'ends with exit code 2 when the configuration is not valid' {
        $root = Join-Path $TestDrive 'badconfig'
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $root '.github')
        Set-Content -LiteralPath (Join-Path $root '.github/pluginspect.json') -Value '{"allowedHosts":["*.example.com"]}'
        & pwsh -NoProfile -File $script:Runner -Path $root -Quiet | Out-Null
        $LASTEXITCODE | Should -Be 2
    }

    It 'ends with exit code 2 when the suppression file has an unknown key' {
        $root = Join-Path $TestDrive 'badsuppress'
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $root '.github')
        Set-Content -LiteralPath (Join-Path $root '.github/pluginspect-suppressions.json') -Value '{"suppressions":[{"rule":"PI301","path":"x","reason":"r","until":"2099-01-01"}]}'
        & pwsh -NoProfile -File $script:Runner -Path $root -Quiet | Out-Null
        $LASTEXITCODE | Should -Be 2
    }
}

Describe 'Pull request context' {
    BeforeAll {
        $script:Repo = Join-Path $TestDrive 'repo'
        $git = New-TestRepository -Root $script:Repo
        & $git @('switch', '-q', '-c', 'feature')
        # the pull request touches plugin a only and adds a finding there
        Set-Content -LiteralPath (Join-Path $script:Repo 'plugins/a/scripts/a.ps1') -Value "Get-Date`nInvoke-Expression `$args[0]`n"
        & $git @('add', '-A')
        & $git @('commit', '-q', '-m', 'change a')
        $script:Result = & $script:Runner -Path $script:Repo -Ref HEAD -BaseRef main -FailOn high -Quiet -PassThru
    }

    It 'scans the committed revision' {
        $script:Result.FilesScanned | Should -Be 4
    }
    It 'knows which plugin the pull request touches' {
        $script:Result.Touched | Should -Be @('a')
        $script:Result.HasBase | Should -BeTrue
    }
    It 'marks the new finding as new and the old one as not new' {
        ($script:Result.Findings | Where-Object Path -like '*a.ps1').New | Should -BeTrue
        ($script:Result.Findings | Where-Object Path -like '*b.sh').New | Should -BeFalse
    }
    It 'blocks on the finding in the touched plugin only' {
        ($script:Result.Findings | Where-Object Path -like '*a.ps1').Blocking | Should -BeTrue
        ($script:Result.Findings | Where-Object Path -like '*b.sh').Blocking | Should -BeFalse
        $script:Result.Blocking | Should -Be 1
    }
    It 'blocks everywhere without pull request context' {
        $all = & $script:Runner -Path $script:Repo -Ref HEAD -FailOn high -Quiet -PassThru
        $all.Blocking | Should -Be 2
    }
    It 'reads working-tree files that are not committed yet' {
        Set-Content -LiteralPath (Join-Path $script:Repo 'plugins/a/scripts/new.sh') -Value "#!/bin/sh`nexit 0`neval `"`$2`"`n"
        try {
            $tree = & $script:Runner -Path $script:Repo -FailOn none -Quiet -PassThru
            @($tree.Findings | Where-Object Path -like '*new.sh').Count | Should -Be 1
        }
        finally { Remove-Item -LiteralPath (Join-Path $script:Repo 'plugins/a/scripts/new.sh') -Force }
    }
}

Describe 'The demo marketplace' {
    BeforeAll {
        $script:Demo = & $script:Runner -Path (Join-Path $script:RepoRoot 'demo') -Config pluginspect.json -Suppressions pluginspect-suppressions.json -Quiet -PassThru
    }
    It 'blocks on the hook that downloads and runs, and on the hidden instruction' {
        ($script:Demo.Findings | Where-Object Blocking | ForEach-Object RuleId | Sort-Object) -join ',' | Should -Be 'PI301,PI510'
    }
    It 'shows a finding of every rule family' {
        $families = $script:Demo.Findings | ForEach-Object { $_.RuleId.Substring(0, 3) } | Sort-Object -Unique
        $families -join ',' | Should -Be 'PI0,PI1,PI2,PI3,PI4,PI5,PI6'
    }
    It 'keeps the suppressed finding in the result' {
        @($script:Demo.Findings | Where-Object { $_.RuleId -eq 'PI614' -and $_.Suppressed }).Count | Should -Be 1
    }
}

AfterAll {
    $env:GITHUB_ACTIONS = $script:SavedActionsFlag
}
