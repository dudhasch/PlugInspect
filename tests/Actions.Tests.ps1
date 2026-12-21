# The repository's own action and workflow files must load. A YAML error in an action file is
# only seen when a workflow uses that action, so these tests parse every one of them.

BeforeDiscovery {
    $root = Split-Path -Parent $PSScriptRoot
    $script:YamlFiles = @(
        Get-ChildItem -LiteralPath $root -Filter 'action.yml' -Recurse -File |
            Where-Object { $_.FullName -notmatch '[\\/](tests|demo)[\\/]' }
        Get-ChildItem -LiteralPath (Join-Path $root '.github/workflows') -Filter '*.yml' -File
    ) | ForEach-Object {
        @{ Path = $_.FullName; Name = [System.IO.Path]::GetRelativePath($root, $_.FullName).Replace('\', '/') }
    }
    $script:ActionFiles = @($script:YamlFiles | Where-Object { $_.Name -like '*action.yml' })
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')
}

Describe 'Action and workflow files' {
    It 'finds the action files' -TestCases @{ Count = $script:ActionFiles.Count } {
        param($Count)
        $Count | Should -BeGreaterOrEqual 2
    }

    It '<Name> is valid YAML' -TestCases $script:YamlFiles {
        param($Path, $Name)
        $parsed = ConvertFrom-PIYaml -Text ([System.IO.File]::ReadAllText($Path))
        $parsed.Error | Should -BeNullOrEmpty -Because "$Name must load before any step can run"
        $parsed.Root | Should -Not -BeNullOrEmpty
    }

    It '<Name> has a name, a description, runs and a string description for every input' -TestCases $script:ActionFiles {
        param($Path, $Name)
        $root = (ConvertFrom-PIYaml -Text ([System.IO.File]::ReadAllText($Path))).Root
        $keys = @($root.Members.Keys)
        $keys | Should -Contain 'name'
        $keys | Should -Contain 'description'
        $keys | Should -Contain 'runs'
        $inputs = $root.Members['inputs']
        if ($inputs) {
            foreach ($inputName in @($inputs.Members.Keys)) {
                $inputs.Members[$inputName].Members['description'].Type | Should -Be 'string' -Because "input $inputName needs a plain text description"
            }
        }
    }
}
