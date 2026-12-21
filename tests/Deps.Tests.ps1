# Tests for src/Rules/Deps.ps1: npm files (PI701, PI702, PI002 for bun.lock), Python
# requirements (PI703) and PowerShell module requirements (PI704). The functions are called
# directly; nothing is installed, resolved or run.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')
    $script:DepsFixtures = @(foreach ($rule in 'PI701', 'PI702', 'PI703', 'PI704') {
            foreach ($fixture in @(Get-PIFixture -Rule $rule)) { @{ Rule = $fixture.Rule; Name = $fixture.Name; Positive = $fixture.Positive; Files = $fixture.Files } }
        })
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')

    # See Settings.Tests.ps1: a stand-in while the command analysis is not loaded.
    $script:StandIn = $false
    if (-not (Get-Command -Name 'Invoke-PICommandAnalysis' -ErrorAction SilentlyContinue)) {
        function global:Invoke-PICommandAnalysis { param([hashtable] $Context, [hashtable] $Scope, [string] $Text) }
        $script:StandIn = $true
    }
    $global:PIDepsTestCalls = [System.Collections.Generic.List[object]]::new()

    function Invoke-TestNpm {
        # -Lock adds a lockfile beside the package.json, so that only the spec is judged.
        param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text, [string] $Path = 'plugins/demo/package.json', [string[]] $Lock = @())
        $context = New-PITestContext
        $file = New-PITestFile -Path $Path -Text $Text
        $context.Files[$file.Path] = $file
        foreach ($other in $Lock) {
            $record = New-PITestFile -Path $other -Text '{}'
            $context.Files[$record.Path] = $record
        }
        Invoke-PINpmRules -Context $context -File $file
        $context
    }

    function Invoke-TestRequirements {
        param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)
        $context = New-PITestContext
        $file = New-PITestFile -Path 'plugins/demo/requirements.txt' -Text $Text
        Invoke-PIPythonRequirementRules -Context $context -File $file
        $context
    }

    function Invoke-TestModules {
        param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text, [string] $Path = 'plugins/demo/scripts/a.ps1')
        $context = New-PITestContext
        $file = New-PITestFile -Path $Path -Text $Text
        Invoke-PIModuleRequirementRules -Context $context -Scope (New-PIScope -File $file) -Text $Text
        $context
    }

    $script:Integrity = 'sha512-' + ('A' * 86) + '=='
}

AfterAll {
    if ($script:StandIn) { Remove-Item -Path 'Function:\Invoke-PICommandAnalysis' -ErrorAction SilentlyContinue }
    Remove-Variable -Name PIDepsTestCalls -Scope Global -ErrorAction SilentlyContinue
}

Describe 'Invoke-PINpmRules: package.json scripts (PI701)' {
    BeforeAll {
        Mock -ModuleName PlugInspect Invoke-PICommandAnalysis {
            $global:PIDepsTestCalls.Add([pscustomobject]@{ Text = $Text; Scope = $Scope })
        }
    }
    BeforeEach { $global:PIDepsTestCalls.Clear() }

    It 'reports the lifecycle script <Name>' -ForEach @(
        @{ Name = 'preinstall' }
        @{ Name = 'install' }
        @{ Name = 'postinstall' }
        @{ Name = 'prepare' }
        @{ Name = 'prepublish' }
        @{ Name = 'preuninstall' }
        @{ Name = 'postuninstall' }
    ) {
        $context = Invoke-TestNpm -Text ('{"name":"demo","scripts":{"' + $Name + '":"node setup.js"}}')
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].RuleId | Should -Be 'PI701'
        $context.Findings[0].Severity | Should -Be 'high'
        $context.Findings[0].Construct | Should -BeExactly "scripts.$Name = node setup.js"
        $global:PIDepsTestCalls.Count | Should -Be 1
        $global:PIDepsTestCalls[0].Scope.Auto | Should -BeTrue
    }

    It 'reports nothing for the script <Name>' -ForEach @(
        @{ Name = 'test' }
        @{ Name = 'build' }
        @{ Name = 'start' }
        @{ Name = 'pretest' }
        @{ Name = 'postbuild' }
        @{ Name = 'PostInstall' }
    ) {
        $context = Invoke-TestNpm -Text ('{"name":"demo","scripts":{"' + $Name + '":"node --test"}}')
        $context.Findings.Count | Should -Be 0
    }

    It 'hands every script to the command analysis, the lifecycle ones as running by themselves' {
        $text = @'
{
  "name": "demo",
  "scripts": {
    "test": "node --test",
    "postinstall": "node setup.js",
    "lint": "eslint ."
  }
}
'@
        $context = Invoke-TestNpm -Text $text
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].Line | Should -Be 5
        $context.Findings[0].Path | Should -Be 'plugins/demo/package.json'
        $global:PIDepsTestCalls.Count | Should -Be 3
        foreach ($call in $global:PIDepsTestCalls) { $call.Scope.Role | Should -Be 'npm-script' }
        $test = $global:PIDepsTestCalls | Where-Object Text -eq 'node --test'
        $test.Scope.Auto | Should -BeFalse
        $test.Scope.LineOffset | Should -Be 3
        $install = $global:PIDepsTestCalls | Where-Object Text -eq 'node setup.js'
        $install.Scope.Auto | Should -BeTrue
        $install.Scope.LineOffset | Should -Be 4
        ($global:PIDepsTestCalls | Where-Object Text -eq 'eslint .').Scope.Auto | Should -BeFalse
    }

    It 'skips script values that are not text' {
        $context = Invoke-TestNpm -Text '{"scripts":{"postinstall":null,"install":["a"],"prepare":{"x":1}}}'
        $context.Findings.Count | Should -Be 0
        $global:PIDepsTestCalls.Count | Should -Be 0
    }
}

Describe 'Invoke-PINpmRules: package.json dependencies (PI702)' {
    BeforeAll { Mock -ModuleName PlugInspect Invoke-PICommandAnalysis { } }

    It 'reports the spec <Spec>' -ForEach @(
        @{ Spec = 'github:acme/x' }
        @{ Spec = 'gitlab:acme/x' }
        @{ Spec = 'bitbucket:acme/x' }
        @{ Spec = 'acme/x' }
        @{ Spec = 'acme/x#v1.0.0' }
        @{ Spec = 'https://files.example/x-1.0.0.tgz' }
        @{ Spec = 'http://files.example/x-1.0.0.tgz' }
        @{ Spec = 'git://git.example/acme/x.git' }
        @{ Spec = 'git+ssh://git@git.example/acme/x.git' }
        @{ Spec = 'git+https://git.example/acme/x.git#main' }
        @{ Spec = 'ssh://git@git.example/acme/x.git' }
        @{ Spec = 'git@git.example:acme/x.git' }
        @{ Spec = 'file:../x' }
        @{ Spec = 'link:../x' }
        @{ Spec = 'workspace:*' }
        @{ Spec = 'portal:../x' }
        @{ Spec = 'npm:other-package@1.0.0' }
        @{ Spec = './local/x' }
        @{ Spec = '../x' }
        @{ Spec = '/nonexistent/x' }
        @{ Spec = '~/x' }
    ) {
        $context = Invoke-TestNpm -Text ('{"dependencies":{"x":"' + $Spec + '"}}') -Lock 'plugins/demo/package-lock.json'
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].RuleId | Should -Be 'PI702'
        $context.Findings[0].Severity | Should -Be 'high'
        $context.Findings[0].Construct | Should -BeExactly "dependencies.x = $Spec"
    }

    It 'accepts the spec <Spec> when a lockfile exists' -ForEach @(
        @{ Spec = '1.4.2' }
        @{ Spec = '^1.2.3' }
        @{ Spec = '~1' }
        @{ Spec = '*' }
        @{ Spec = 'latest' }
        @{ Spec = 'x' }
        @{ Spec = '1.x' }
        @{ Spec = '>=1.0.0 <2.0.0' }
        @{ Spec = '1.2.3 - 2.3.4' }
        @{ Spec = '1.x || 2.x' }
        @{ Spec = '1.0.0-beta.1' }
        @{ Spec = '' }
    ) {
        $context = Invoke-TestNpm -Text ('{"dependencies":{"x":"' + $Spec + '"}}') -Lock 'plugins/demo/package-lock.json'
        $context.Findings.Count | Should -Be 0
    }

    It 'checks the section <Section>' -ForEach @(
        @{ Section = 'dependencies' }
        @{ Section = 'devDependencies' }
        @{ Section = 'optionalDependencies' }
        @{ Section = 'peerDependencies' }
        @{ Section = 'bundledDependencies' }
    ) {
        $context = Invoke-TestNpm -Text ('{"' + $Section + '":{"x":"github:acme/x","y":"1.0.0"}}') -Lock 'plugins/demo/package-lock.json'
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].Construct | Should -BeExactly "$Section.x = github:acme/x"
    }

    It 'ignores bundledDependencies written as a list of names' {
        $context = Invoke-TestNpm -Text '{"bundledDependencies":["x","y"]}'
        $context.Findings.Count | Should -Be 0
    }

    It 'accepts the lockfile <Lock>' -ForEach @(
        @{ Lock = 'plugins/demo/package-lock.json' }
        @{ Lock = 'plugins/demo/npm-shrinkwrap.json' }
        @{ Lock = 'plugins/demo/bun.lock' }
    ) {
        $context = Invoke-TestNpm -Text '{"dependencies":{"x":"^1.4.2"}}' -Lock $Lock
        $context.Findings.Count | Should -Be 0
    }

    It 'reports dependencies without a lockfile once, as medium' {
        $text = @'
{
  "name": "demo",
  "dependencies": {
    "x": "^1.4.2",
    "y": "2.0.0"
  },
  "devDependencies": {
    "z": "latest"
  }
}
'@
        $context = Invoke-TestNpm -Text $text
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].RuleId | Should -Be 'PI702'
        $context.Findings[0].Severity | Should -Be 'medium'
        $context.Findings[0].Construct | Should -BeExactly 'dependencies without a lockfile'
        $context.Findings[0].Line | Should -Be 3
    }

    It 'does not count a lockfile of another folder' {
        $context = Invoke-TestNpm -Text '{"dependencies":{"x":"1.4.2"}}' -Lock 'plugins/other/package-lock.json', 'package-lock.json'
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].Construct | Should -Be 'dependencies without a lockfile'
    }

    It 'finds the lockfile beside a package.json at the root' {
        $context = Invoke-TestNpm -Text '{"dependencies":{"x":"1.4.2"}}' -Path 'package.json' -Lock 'package-lock.json'
        $context.Findings.Count | Should -Be 0
    }

    It 'reports nothing about lockfiles when there is no dependency' {
        (Invoke-TestNpm -Text '{"name":"demo","version":"1.0.0"}').Findings.Count | Should -Be 0
        (Invoke-TestNpm -Text '{"name":"demo","dependencies":{}}').Findings.Count | Should -Be 0
    }

    It 'reports both the source and the missing lockfile' {
        $context = Invoke-TestNpm -Text "{`n  `"dependencies`": {`n    `"a`": `"1.0.0`",`n    `"x`": `"github:acme/x`"`n  }`n}"
        $context.Findings.Count | Should -Be 2
        $source = $context.Findings | Where-Object Construct -eq 'dependencies.x = github:acme/x'
        $source.Severity | Should -Be 'high'
        $source.Line | Should -Be 4
        ($context.Findings | Where-Object Construct -eq 'dependencies without a lockfile').Severity | Should -Be 'medium'
    }

    It 'takes <Text> without an error and without a finding' -ForEach @(
        @{ Text = '' }
        @{ Text = '{"dependencies":{"x":' }
        @{ Text = 'not json' }
        @{ Text = '[]' }
        @{ Text = '{"scripts":"x","dependencies":"y"}' }
        @{ Text = '{"scripts":[],"dependencies":[]}' }
    ) {
        { $script:result = Invoke-TestNpm -Text $Text } | Should -Not -Throw
        $script:result.Findings.Count | Should -Be 0
    }
}

Describe 'Invoke-PINpmRules: lockfiles (PI702)' {
    It 'accepts registry entries with an integrity hash' {
        $text = '{"name":"demo","lockfileVersion":3,"packages":{"":{"name":"demo","dependencies":{"x":"1.4.2"}},' +
            '"node_modules/x":{"version":"1.4.2","resolved":"https://registry.npmjs.org/x/-/x-1.4.2.tgz","integrity":"' + $script:Integrity + '"},' +
            '"node_modules/@acme/y":{"version":"2.0.0","resolved":"https://registry.npmjs.org/@acme/y/-/y-2.0.0.tgz","integrity":"' + $script:Integrity + '"},' +
            '"packages/local":{"name":"local","version":"1.0.0"}}}'
        (Invoke-TestNpm -Text $text -Path 'plugins/demo/package-lock.json').Findings.Count | Should -Be 0
    }

    It 'reports an entry resolved from <Resolved>' -ForEach @(
        @{ Resolved = 'https://npm.example/x/-/x-1.4.2.tgz' }
        @{ Resolved = 'https://registry.npmjs.org.evil.example/x/-/x-1.4.2.tgz' }
        @{ Resolved = 'https://registry.npmjs.org@evil.example/x/-/x-1.4.2.tgz' }
        @{ Resolved = 'http://registry.npmjs.org/x/-/x-1.4.2.tgz' }
        @{ Resolved = 'git+ssh://git@git.example/acme/x.git#0123456789abcdef0123456789abcdef01234567' }
        @{ Resolved = 'file:../x' }
    ) {
        $text = '{"lockfileVersion":3,"packages":{"":{"name":"demo"},"node_modules/x":{"version":"1.4.2","resolved":"' + $Resolved + '","integrity":"' + $script:Integrity + '"}}}'
        $context = Invoke-TestNpm -Text $text -Path 'plugins/demo/package-lock.json'
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].RuleId | Should -Be 'PI702'
        $context.Findings[0].Severity | Should -Be 'high'
        $context.Findings[0].Line | Should -Be 1
        $context.Findings[0].Construct | Should -BeExactly "node_modules/x: resolved $Resolved"
    }

    It 'reports a registry entry without integrity' {
        $text = '{"lockfileVersion":3,"packages":{"":{"name":"demo"},"node_modules/x":{"version":"1.4.2","resolved":"https://registry.npmjs.org/x/-/x-1.4.2.tgz"}}}'
        $context = Invoke-TestNpm -Text $text -Path 'plugins/demo/package-lock.json'
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].Severity | Should -Be 'high'
        $context.Findings[0].Construct | Should -BeExactly 'node_modules/x: resolved https://registry.npmjs.org/x/-/x-1.4.2.tgz without integrity'
    }

    It 'reports a foreign entry without integrity once' {
        $text = '{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.4.2","resolved":"https://npm.example/x.tgz"}}}'
        $context = Invoke-TestNpm -Text $text -Path 'plugins/demo/package-lock.json'
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].Note | Should -Match 'integrity'
    }

    It 'reports a link entry and ignores the root entry' {
        $text = '{"lockfileVersion":3,"packages":{"":{"name":"demo","resolved":"https://npm.example/root.tgz"},"node_modules/local":{"resolved":"packages/local","link":true}}}'
        $context = Invoke-TestNpm -Text $text -Path 'plugins/demo/package-lock.json'
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].RuleId | Should -Be 'PI702'
        $context.Findings[0].Construct | Should -BeExactly 'node_modules/local: link packages/local'
    }

    It 'reads npm-shrinkwrap.json the same way' {
        $text = '{"lockfileVersion":3,"packages":{"node_modules/x":{"version":"1.4.2","resolved":"https://npm.example/x.tgz","integrity":"' + $script:Integrity + '"}}}'
        (Invoke-TestNpm -Text $text -Path 'plugins/demo/npm-shrinkwrap.json').Findings.Count | Should -Be 1
    }

    It 'walks the nested dependencies of lockfileVersion 1' {
        $good = '"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"' + $script:Integrity + '"'
        $text = '{"lockfileVersion":1,"dependencies":{' +
            '"a":{' + $good + ',"dependencies":{"b":{"version":"1.0.0","resolved":"https://npm.example/b.tgz","integrity":"' + $script:Integrity + '",' +
            '"dependencies":{"c":{"version":"1.0.0","resolved":"https://registry.npmjs.org/c/-/c-1.0.0.tgz"}}}}},' +
            '"d":{"version":"github:acme/d#0123456"},' +
            '"e":{"version":"1.0.0","bundled":true},' +
            '"f":{' + $good + '}}}'
        $context = Invoke-TestNpm -Text $text -Path 'plugins/demo/package-lock.json'
        $constructs = @($context.Findings | ForEach-Object Construct | Sort-Object)
        $constructs.Count | Should -Be 3
        $constructs | Should -Contain 'a > b: resolved https://npm.example/b.tgz'
        $constructs | Should -Contain 'a > b > c: resolved https://registry.npmjs.org/c/-/c-1.0.0.tgz without integrity'
        $constructs | Should -Contain 'd: version github:acme/d#0123456'
    }

    It 'stops at 50 findings and adds one summary' {
        $entries = foreach ($n in 1..60) { '"node_modules/p' + $n + '":{"version":"1.0.0","resolved":"https://npm.example/p' + $n + '.tgz","integrity":"' + $script:Integrity + '"}' }
        $text = '{"lockfileVersion":3,"packages":{' + ($entries -join ',') + '}}'
        $context = Invoke-TestNpm -Text $text -Path 'plugins/demo/package-lock.json'
        $context.Findings.Count | Should -Be 51
        $summary = @($context.Findings | Where-Object Construct -eq 'further lockfile entries')
        $summary.Count | Should -Be 1
        $summary[0].Note | Should -Match '^10 more'
    }

    It 'adds no summary for exactly 50 findings' {
        $entries = foreach ($n in 1..50) { '"node_modules/p' + $n + '":{"version":"1.0.0","resolved":"https://npm.example/p' + $n + '.tgz","integrity":"' + $script:Integrity + '"}' }
        $context = Invoke-TestNpm -Text ('{"lockfileVersion":3,"packages":{' + ($entries -join ',') + '}}') -Path 'plugins/demo/package-lock.json'
        $context.Findings.Count | Should -Be 50
    }

    It 'takes <Text> without an error and without a finding' -ForEach @(
        @{ Text = '' }
        @{ Text = '{"packages":{"node_modules/x":' }
        @{ Text = 'not json' }
        @{ Text = '[1,2]' }
        @{ Text = '"text"' }
        @{ Text = '{"packages":[],"dependencies":"x"}' }
        @{ Text = '{"packages":{"node_modules/x":"text","node_modules/y":null,"node_modules/z":[1]}}' }
        @{ Text = '{"lockfileVersion":3}' }
    ) {
        { $script:result = Invoke-TestNpm -Text $Text -Path 'plugins/demo/package-lock.json' } | Should -Not -Throw
        $script:result.Findings.Count | Should -Be 0
    }

    It 'reads a lockfile of 5 MB within 30 seconds' {
        $builder = [System.Text.StringBuilder]::new(6MB)
        $null = $builder.Append('{"name":"demo","lockfileVersion":3,"requires":true,"packages":{"":{"name":"demo","version":"1.0.0"}')
        $n = 0
        while ($builder.Length -lt 5MB) {
            $n++
            $null = $builder.Append(',"node_modules/package-').Append($n).Append('":{"version":"1.').Append($n).Append('.0","resolved":"https://registry.npmjs.org/package-').Append($n).Append('/-/package-').Append($n).Append('-1.').Append($n).Append('.0.tgz","integrity":"').Append($script:Integrity).Append('","dependencies":{"other":"^1.0.0"},"engines":{"node":">=18"}}')
        }
        $null = $builder.Append(',"node_modules/odd-one":{"version":"1.0.0","resolved":"https://npm.example/odd-one.tgz","integrity":"').Append($script:Integrity).Append('"}}}')
        $text = $builder.ToString()
        $text.Length | Should -BeGreaterThan 5MB

        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $context = Invoke-TestNpm -Text $text -Path 'plugins/demo/package-lock.json'
        $watch.Stop()
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 30
        $n | Should -BeGreaterThan 10000
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].Construct | Should -BeExactly 'node_modules/odd-one: resolved https://npm.example/odd-one.tgz'
    }

    It 'reports bun.lock once as not analysed' {
        $context = Invoke-TestNpm -Text "{`n  `"lockfileVersion`": 1,`n  `"packages`": {}`n}" -Path 'plugins/demo/bun.lock'
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].RuleId | Should -Be 'PI002'
        $context.Findings[0].Line | Should -Be 1
    }
}

Describe 'Invoke-PIPythonRequirementRules (PI703)' {
    It 'reports <Line> as not pinned' -ForEach @(
        @{ Line = 'requests>=2' }
        @{ Line = 'flask' }
        @{ Line = 'numpy~=1.26' }
        @{ Line = 'django==4.*' }
        @{ Line = 'uvicorn[standard]>=0.30' }
        @{ Line = 'urllib3<3,>=1.26' }
        @{ Line = 'idna!=3.0' }
        @{ Line = 'pyyaml >= 6' }
    ) {
        $context = Invoke-TestRequirements -Text $Line
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].RuleId | Should -Be 'PI703'
        $context.Findings[0].Severity | Should -Be 'medium'
        $context.Findings[0].Construct | Should -BeExactly $Line
    }

    It 'reports <Line> as high' -ForEach @(
        @{ Line = 'git+https://git.example/acme/x.git@main' }
        @{ Line = 'git+ssh://git@git.example/acme/x.git@0123456789abcdef0123456789abcdef01234567#egg=x' }
        @{ Line = 'https://files.example/x-1.0.0-py3-none-any.whl' }
        @{ Line = 'x @ https://files.example/x-1.0.0.tar.gz' }
        @{ Line = 'x @ file:///nonexistent/x' }
        @{ Line = './vendor/x' }
        @{ Line = '../x' }
        @{ Line = 'vendor/x-1.0.0.tar.gz' }
        @{ Line = 'x-1.0.0-py3-none-any.whl' }
        @{ Line = '-e .' }
        @{ Line = '--editable git+https://git.example/acme/x.git#egg=x' }
        @{ Line = '--index-url https://pypi.example/simple' }
        @{ Line = '-i https://pypi.example/simple' }
        @{ Line = '--extra-index-url=https://pypi.example/simple' }
        @{ Line = '--extra-index-url https://user:secret@pypi.example/simple' }
        @{ Line = '--find-links https://files.example/wheels' }
        @{ Line = '--find-links ./wheels' }
        @{ Line = '--trusted-host pypi.example' }
        @{ Line = '--trusted-host pypi.example:8080' }
        @{ Line = '-r https://files.example/requirements.txt' }
    ) {
        $context = Invoke-TestRequirements -Text $Line
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].RuleId | Should -Be 'PI703'
        $context.Findings[0].Severity | Should -Be 'high'
    }

    It 'reports nothing for <Line>' -ForEach @(
        @{ Line = 'requests==2.32.3' }
        @{ Line = 'requests === 2.32.3' }
        @{ Line = 'requests == 2.32.3' }
        @{ Line = 'uvicorn[standard]==0.30.1' }
        @{ Line = 'requests==2.32.3 ; python_version < "3.13"' }
        @{ Line = 'requests==2.32.3  # pinned on purpose, >= would float' }
        @{ Line = 'requests==2.32.3 --hash=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef' }
        @{ Line = '# requests>=2' }
        @{ Line = '   ' }
        @{ Line = '' }
        @{ Line = '-r base.txt' }
        @{ Line = '--requirement base.txt' }
        @{ Line = '-c constraints.txt' }
        @{ Line = '--index-url https://pypi.org/simple' }
        @{ Line = '--index-url=https://pypi.org/simple/' }
        @{ Line = '--extra-index-url https://files.pythonhosted.org/simple' }
        @{ Line = '--trusted-host pypi.org' }
        @{ Line = '--trusted-host files.pythonhosted.org' }
        @{ Line = '--require-hashes' }
        @{ Line = '--no-binary :all:' }
        @{ Line = '--only-binary :all:' }
        @{ Line = '--pre' }
    ) {
        (Invoke-TestRequirements -Text $Line).Findings.Count | Should -Be 0
    }

    It 'reads --hash continuation lines as part of the requirement and keeps line numbers' {
        $text = @'
# PLUGINSPECT TEST FIXTURE: INERT, DO NOT RUN
--index-url https://pypi.org/simple

requests==2.32.3 \
    --hash=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
    --hash=sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
flask>=3 \
    --hash=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    --hash=sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
click
'@
        $context = Invoke-TestRequirements -Text $text
        $context.Findings.Count | Should -Be 2
        $context.Findings[0].Construct | Should -BeExactly 'flask>=3'
        $context.Findings[0].Line | Should -Be 7
        $context.Findings[0].Path | Should -Be 'plugins/demo/requirements.txt'
        $context.Findings[1].Construct | Should -BeExactly 'click'
        $context.Findings[1].Line | Should -Be 10
    }

    It 'reads lines that end in a carriage return' {
        $context = New-PITestContext
        $file = New-PITestFile -Path 'plugins/demo/requirements.txt' -Text ''
        $file.Text = "requests==2.32.3`r`nflask`r`n"
        Invoke-PIPythonRequirementRules -Context $context -File $file
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].Construct | Should -BeExactly 'flask'
        $context.Findings[0].Line | Should -Be 2
    }
}

Describe 'Invoke-PIModuleRequirementRules (PI704)' {
    It 'reports #Requires -Modules without a version' {
        $context = Invoke-TestModules -Text "# a script`n#Requires -Modules Microsoft.Graph`nGet-Date"
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].RuleId | Should -Be 'PI704'
        $context.Findings[0].Severity | Should -Be 'low'
        $context.Findings[0].Construct | Should -BeExactly '#Requires -Modules Microsoft.Graph'
        $context.Findings[0].Line | Should -Be 2
        $context.Findings[0].Path | Should -Be 'plugins/demo/scripts/a.ps1'
    }

    It 'accepts #Requires -Modules with RequiredVersion' {
        (Invoke-TestModules -Text "#Requires -Modules @{ModuleName='Microsoft.Graph'; RequiredVersion='2.25.0'}`nGet-Date").Findings.Count | Should -Be 0
    }

    It 'reports <Key> alone: a range does not pin' -ForEach @(
        @{ Key = 'ModuleVersion' }
        @{ Key = 'MaximumVersion' }
    ) {
        $context = Invoke-TestModules -Text "#Requires -Modules @{ModuleName='Az.Accounts'; $Key='2.0.0'}`nGet-Date"
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].Construct | Should -BeExactly '#Requires -Modules Az.Accounts'
        $context.Findings[0].Note | Should -Match 'range'
    }

    It 'judges every module of a list by itself' {
        $text = "#Requires -Version 7.4`n#Requires -Modules Az.Accounts, @{ModuleName='Az.Storage'; RequiredVersion='7.1.0'}`n`n#Requires -Modules Pester`nGet-Date"
        $context = Invoke-TestModules -Text $text
        $context.Findings.Count | Should -Be 2
        ($context.Findings | Where-Object Construct -eq '#Requires -Modules Az.Accounts').Line | Should -Be 2
        ($context.Findings | Where-Object Construct -eq '#Requires -Modules Pester').Line | Should -Be 4
    }

    It 'adds the line offset of the scope' {
        $context = New-PITestContext
        $file = New-PITestFile -Path 'plugins/demo/skills/x/SKILL.md' -Text ''
        Invoke-PIModuleRequirementRules -Context $context -Scope (New-PIScope -File $file -LineOffset 10) -Text "#Requires -Modules Pester`nGet-Date"
        $context.Findings[0].Line | Should -Be 11
    }

    It 'reports nothing for <Text>' -ForEach @(
        @{ Text = 'Get-Date' }
        @{ Text = "#Requires -Version 7.4`nGet-Date" }
        @{ Text = "#Requires -RunAsAdministrator`nGet-Date" }
        @{ Text = "# Requires -Modules Microsoft.Graph is what the readme says`nGet-Date" }
        @{ Text = "`$text = '#Requires -Modules Microsoft.Graph'" }
        @{ Text = "Import-Module Microsoft.Graph" }
        @{ Text = '' }
    ) {
        (Invoke-TestModules -Text $Text).Findings.Count | Should -Be 0
    }

    It 'reports RequiredModules of a manifest without RequiredVersion' {
        $text = @'
# PLUGINSPECT TEST FIXTURE: INERT, DO NOT RUN
@{
    RootModule        = 'Demo.psm1'
    ModuleVersion     = '1.0.0'
    RequiredModules   = @(
        'Az.Accounts'
        @{ ModuleName = 'Az.Storage'; ModuleVersion = '7.0.0' }
        @{ ModuleName = 'Az.Resources'; RequiredVersion = '7.1.0' }
        @{ ModuleName = 'Az.KeyVault'; MaximumVersion = '6.0.0'; GUID = '00000000-0000-0000-0000-000000000000' }
    )
    FunctionsToExport = @('Get-Demo')
}
'@
        $context = Invoke-TestModules -Text $text -Path 'plugins/demo/Demo.psd1'
        $context.Findings.Count | Should -Be 3
        $context.Findings | ForEach-Object { $_.RuleId | Should -Be 'PI704'; $_.Severity | Should -Be 'low' }
        $context.Findings[0].Construct | Should -BeExactly "RequiredModules = 'Az.Accounts'"
        $context.Findings[0].Line | Should -Be 6
        $context.Findings[1].Construct | Should -BeExactly "RequiredModules = @{ ModuleName = 'Az.Storage'; ModuleVersion = '7.0.0' }"
        $context.Findings[1].Line | Should -Be 7
        $context.Findings[1].Note | Should -Match 'range'
        $context.Findings[2].Line | Should -Be 9
    }

    It 'reads RequiredModules written as <Value>' -ForEach @(
        @{ Value = "'Az.Accounts'"; Count = 1 }
        @{ Value = "'Az.Accounts', 'Az.Storage'"; Count = 2 }
        @{ Value = "@('Az.Accounts', 'Az.Storage')"; Count = 2 }
        @{ Value = "@{ ModuleName = 'Az.Accounts'; ModuleVersion = '2.0.0' }"; Count = 1 }
        @{ Value = "(@{ ModuleName = 'Az.Accounts' }), 'Az.Storage'"; Count = 2 }
        @{ Value = "@{ ModuleName = 'Az.Accounts'; RequiredVersion = '2.0.0' }"; Count = 0 }
        @{ Value = "@(@{ ModuleName = 'Az.Accounts'; requiredversion = '2.0.0' })"; Count = 0 }
        @{ Value = '@()'; Count = 0 }
    ) {
        $context = Invoke-TestModules -Text "@{`n    ModuleVersion = '1.0.0'`n    RequiredModules = $Value`n}" -Path 'plugins/demo/Demo.psd1'
        $context.Findings.Count | Should -Be $Count
    }

    It 'reports nothing for a manifest without RequiredModules, or for the same text outside a .psd1' {
        (Invoke-TestModules -Text "@{`n    ModuleVersion = '1.0.0'`n    NestedModules = @('Az.Accounts')`n}" -Path 'plugins/demo/Demo.psd1').Findings.Count | Should -Be 0
        (Invoke-TestModules -Text "@{`n    RequiredModules = @('Az.Accounts')`n}" -Path 'plugins/demo/scripts/data.ps1').Findings.Count | Should -Be 0
        (Invoke-TestModules -Text "`$x = @{ RequiredModules = @('Az.Accounts') }" -Path 'plugins/demo/Demo.psd1').Findings.Count | Should -Be 0
    }

    It 'does not open the file a using line names, and still reads the requirements' {
        $text = "using module /nonexistent/pluginspect/Missing.psm1`nusing assembly /nonexistent/pluginspect/Missing.dll`nusing namespace System.Text`n#Requires -Modules Pester`nGet-Date"
        { $script:result = Invoke-TestModules -Text $text } | Should -Not -Throw
        $script:result.Findings.Count | Should -Be 1
        $script:result.Findings[0].Line | Should -Be 4
        # Had the parser looked for the module, it would report that it cannot find it.
        @((ConvertTo-PIDepsPowerShellAst -Text $text).Errors).Count | Should -Be 0
    }

    It 'parses by itself, with the using lines blanked, when the shared front end is not loaded' {
        Mock -ModuleName PlugInspect Get-Command { $null } -ParameterFilter { $Name -eq 'ConvertTo-PIPowerShellAst' }
        $text = "using module /nonexistent/pluginspect/Missing.psm1; using assembly /nonexistent/pluginspect/Missing.dll`n  USING   Module Missing.Other`nusing namespace System.Text`n#Requires -Modules Pester`nGet-Date"
        $parsed = ConvertTo-PIDepsPowerShellAst -Text $text
        Should -Invoke -ModuleName PlugInspect Get-Command -Times 1 -Exactly
        @($parsed.Errors).Count | Should -Be 0
        $parsed.Ast.UsingStatements.Count | Should -Be 1
        $parsed.Ast.UsingStatements[0].UsingStatementKind | Should -Be 'Namespace'
        $context = Invoke-TestModules -Text $text
        $context.Findings.Count | Should -Be 1
        $context.Findings[0].Line | Should -Be 4
        $manifest = Invoke-TestModules -Text "@{`n    RequiredModules = @('Az.Accounts')`n}" -Path 'plugins/demo/Demo.psd1'
        $manifest.Findings.Count | Should -Be 1
        $manifest.Findings[0].Line | Should -Be 2
    }

    It 'takes text that does not parse without an error' {
        { $script:result = Invoke-TestModules -Text "#Requires -Modules Pester`nfunction {{{ ((( 'unterminated" } | Should -Not -Throw
        { Invoke-TestModules -Text "@{ RequiredModules = @( 'Az.Accounts', @{ ModuleName = " -Path 'plugins/demo/Demo.psd1' } | Should -Not -Throw
        { Invoke-TestModules -Text '#Requires -Modules' } | Should -Not -Throw
    }
}

Describe 'Fixtures of PI701 to PI704, through the rule functions' {
    # tests/Fixtures.Tests.ps1 runs the same fixtures through the whole engine; this only makes
    # sure each one says what its name promises when the rule functions see it.
    It '<Rule> <Name>' -ForEach $script:DepsFixtures {
        $context = New-PITestContext
        $records = foreach ($path in ($Files.Keys | Sort-Object)) {
            $record = New-PITestFile -Path $path -Text $Files[$path]
            $context.Files[$record.Path] = $record
            $record
        }
        foreach ($record in $records) {
            if ($record.Kind -eq 'npm') { Invoke-PINpmRules -Context $context -File $record }
            elseif ($record.Kind -eq 'pyreq') { Invoke-PIPythonRequirementRules -Context $context -File $record }
            elseif ($record.Language -eq 'PowerShell') {
                Invoke-PIModuleRequirementRules -Context $context -Scope (New-PIScope -File $record) -Text $record.Text
            }
        }
        $hits = @($context.Findings | Where-Object RuleId -eq $Rule)
        if ($Positive) { $hits.Count | Should -BeGreaterThan 0 } else { $hits.Count | Should -Be 0 }
    }

    It 'has a positive and a negative fixture for <_>' -ForEach 'PI701', 'PI702', 'PI703', 'PI704' {
        $fixtures = @(Get-PIFixture -Rule $_)
        @($fixtures | Where-Object Positive).Count | Should -BeGreaterThan 0
        @($fixtures | Where-Object { -not $_.Positive }).Count | Should -BeGreaterThan 0
    }
}
