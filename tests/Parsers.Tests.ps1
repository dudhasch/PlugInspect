# The JSON reader and the YAML header reader: values, line numbers, duplicate keys, limits.

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')
}

Describe 'ConvertFrom-PIJson' {
    It 'reads every kind of value' {
        $parsed = ConvertFrom-PIJson -Text '{"s":"aA\n","n":-1.5e3,"t":true,"f":false,"z":null,"a":[1,[2]],"o":{}}'
        $parsed.Error | Should -BeNullOrEmpty
        (Get-PINode $parsed.Root 's').Value | Should -Be "aA`n"
        (Get-PINode $parsed.Root 'n').Type | Should -Be 'number'
        (Get-PINode $parsed.Root 't').Value | Should -Be 'true'
        (Get-PINode $parsed.Root 'f').Type | Should -Be 'bool'
        (Get-PINode $parsed.Root 'z').Type | Should -Be 'null'
        (Get-PINode $parsed.Root 'a').Items.Count | Should -Be 2
        (Get-PINode $parsed.Root 'o').Members.Count | Should -Be 0
    }
    It 'keeps the line of every key and value' {
        $parsed = ConvertFrom-PIJson -Text "{`n  `"a`": 1,`n`n  `"b`": {`n    `"c`": `"x`"`n  }`n}"
        (Get-PINode $parsed.Root 'a').Line | Should -Be 2
        (Get-PINode $parsed.Root 'b', 'c').Line | Should -Be 5
        ($parsed.Root.Keys | Where-Object Name -eq 'b').Line | Should -Be 4
    }
    It 'reports a key that appears twice and keeps the last value' {
        $parsed = ConvertFrom-PIJson -Text "{`"command`": `"a`",`n `"command`": `"b`"}"
        $parsed.Duplicates.Count | Should -Be 1
        $parsed.Duplicates[0].Line | Should -Be 2
        (Get-PINode $parsed.Root 'command').Value | Should -Be 'b'
    }
    It 'rejects <Name>' -ForEach @(
        @{ Name = 'a trailing comma'; Text = '{"a":1,}' }
        @{ Name = 'a comment'; Text = '{"a":1} // x' }
        @{ Name = 'single quotes'; Text = "{'a':1}" }
        @{ Name = 'an unclosed string'; Text = '{"a":"x' }
        @{ Name = 'a bare word'; Text = '{"a":yes}' }
        @{ Name = 'text after the value'; Text = '{} {}' }
        @{ Name = 'an empty text'; Text = '' }
        @{ Name = 'a line break in a string'; Text = "{`"a`":`"x`ny`"}" }
    ) {
        $parsed = ConvertFrom-PIJson -Text $Text
        $parsed.Root | Should -BeNullOrEmpty
        $parsed.Error | Should -Not -BeNullOrEmpty
    }
    It 'stops at the nesting limit' {
        (ConvertFrom-PIJson -Text (('[' * 150) + (']' * 150))).Error | Should -Match 'nested deeper'
    }
    It 'gives plain values with ConvertFrom-PINode and every string with Get-PINodeString' {
        $parsed = ConvertFrom-PIJson -Text '{"a":["x","y"],"b":{"c":"z"},"n":1}'
        $plain = ConvertFrom-PINode -Node $parsed.Root
        $plain['a'][1] | Should -Be 'y'
        $plain['b']['c'] | Should -Be 'z'
        (Get-PINodeString -Node $parsed.Root | ForEach-Object Value) -join ',' | Should -Be 'x,y,z'
    }
}

Describe 'Get-PIFrontmatter' {
    It 'splits header and body and keeps file line numbers' {
        $text = "---`nname: demo`nallowed-tools: Bash, Read`nhooks:`n  PreToolUse:`n    - matcher: `"Write`"`n      hooks:`n        - type: command`n          command: echo hi`n---`n`n# Body`n"
        $front = Get-PIFrontmatter -Text $text
        $front.Present | Should -BeTrue
        $front.Error | Should -BeNullOrEmpty
        $front.BodyLine | Should -Be 11
        $front.Body | Should -Be "`n# Body`n"
        (Get-PINode $front.Data 'allowed-tools').Line | Should -Be 3
        $command = (Get-PINode $front.Data 'hooks', 'PreToolUse').Items[0].Members['hooks'].Items[0].Members['command']
        $command.Value | Should -Be 'echo hi'
        $command.Line | Should -Be 9
    }
    It 'treats a text without header as body only' {
        $front = Get-PIFrontmatter -Text "# Title`n---`nnot a header`n"
        $front.Present | Should -BeFalse
        $front.BodyLine | Should -Be 1
    }
    It 'reports a header without a closing line' {
        (Get-PIFrontmatter -Text "---`nname: x`n# Title`n").Error | Should -Match 'no closing'
    }
    It 'keeps every scalar as text and ignores tags' {
        $front = Get-PIFrontmatter -Text "---`nwhen: 2026-02-30`ntagged: !!python/object:os.system x`nflag: yes`nreal: true`nempty:`n---`n"
        $front.Error | Should -BeNullOrEmpty
        (Get-PINode $front.Data 'when').Value | Should -Be '2026-02-30'
        (Get-PINode $front.Data 'tagged').Type | Should -Be 'string'
        (Get-PINode $front.Data 'flag').Value | Should -Be 'yes'
        (Get-PINode $front.Data 'real').Type | Should -Be 'bool'
        (Get-PINode $front.Data 'empty').Type | Should -Be 'null'
    }
    It 'refuses <Name>' -ForEach @(
        @{ Name = 'an anchor and alias'; Header = "a: &x 1`nb: *x" }
        @{ Name = 'invalid YAML'; Header = "a: [1, 2" }
        @{ Name = 'a mapping as key'; Header = "? {a: 1}`n: x" }
    ) {
        $front = Get-PIFrontmatter -Text "---`n$Header`n---`nbody`n"
        $front.Error | Should -Not -BeNullOrEmpty
        $front.Data | Should -BeNullOrEmpty
    }
    It 'refuses a header larger than 64 KiB' {
        $front = Get-PIFrontmatter -Text ("---`nd: " + ('x' * 70000) + "`n---`n")
        $front.Error | Should -Match '64 KiB'
    }
    It 'reads CRLF text after normalisation and a list as an array' {
        $file = New-PITestFile -Path 'plugins/p/skills/s/SKILL.md' -Text "---`r`ntools:`r`n  - Read`r`n  - Grep`r`n---`r`nbody`r`n"
        $front = Get-PIFrontmatter -Text $file.Text
        (Get-PINode $front.Data 'tools').Items.Count | Should -Be 2
    }
}
