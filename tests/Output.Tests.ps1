# Tests for the output layer: escaping, Markdown report, JSON report, annotations, SARIF, console.
#
# The samples below are text an author of a pull request might plant in a file name, a matched
# construct or a suppression reason. They are data for the escape functions and are never run.
# Markup that scanners match by signature is put together from pieces.

BeforeDiscovery {
    $tick = [string][char]96
    $open = '<' + 'script>'
    $close = '</' + 'script>'
    $hostile = @(
        @{ Name = 'workflow command'; Text = '::error::x' }
        @{ Name = 'encoded line feed'; Text = 'a%0A::error::x' }
        @{ Name = 'line breaks and a forged heading'; Text = "a`r`n## Forged section`n::warning::b`rc" }
        @{ Name = 'one backtick'; Text = 'a' + $tick + 'b' }
        @{ Name = 'two backticks'; Text = 'a' + ($tick * 2) + 'b' }
        @{ Name = 'three backticks'; Text = ($tick * 3) + 'a' }
        @{ Name = 'backtick runs of several lengths'; Text = 'a' + $tick + 'b' + ($tick * 4) + 'c' + ($tick * 2) + 'd' + ($tick * 5) }
        @{ Name = 'closing details'; Text = 'x </details> <details open> y' }
        @{ Name = 'script element'; Text = 'x ' + $open + 'alert(1)' + $close + ' y' }
        @{ Name = 'mentions'; Text = '@org/team and @user, mail someone@example.com' }
        @{ Name = 'link and image'; Text = '[x](javascript:alert(1)) ![i](https://tracker.example/p.png)' }
        @{ Name = 'table pipes'; Text = 'a | b | c \| d |---|---|' }
        @{ Name = 'emphasis and backslash'; Text = '**bold** _em_ ~~strike~~ back\slash' }
        @{ Name = 'bare addresses'; Text = 'see https://evil.example/x http://a.example and www.evil.example' }
        @{ Name = 'heading'; Text = '# heading' }
        @{ Name = 'bullet'; Text = '- item' }
        @{ Name = 'numbered item'; Text = '1. item' }
        @{ Name = 'quote'; Text = '> quote' }
        @{ Name = 'rule'; Text = '---' }
        @{ Name = 'character references'; Text = '&#64;user &lt;b&gt; &amp;' }
        @{ Name = 'issue references'; Text = 'see #123, GH-45 and owner/repo#7' }
        @{ Name = 'formula'; Text = 'cost $x$ and $$y$$' }
        @{ Name = 'comment'; Text = 'a <!-- hidden --> b' }
        @{ Name = 'file name with comma, colon and line break'; Text = "dir/a,b:c`nd.ps1" }
    )
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')

    $script:Tick = [string][char]96
    $script:ScriptOpen = '<' + 'script>'
    $script:ScriptClose = '</' + 'script>'

    function New-OutFinding {
        # A finding as New-PIFinding makes it, built by hand so that every field can be hostile.
        param(
            [string] $Rule = 'PI321', [string] $Severity = '', [string] $Path = 'plugins/demo-example/scripts/a.ps1',
            [int] $Line = 3, [int] $Column = 0, [string] $Construct = 'Set-Thing -Name demo', [string] $Plugin = 'demo-example',
            [string] $Note = '', [string] $Origin = 'hook SessionStart', [string] $Reason = '',
            [switch] $New, [switch] $Suppressed, [switch] $Blocking
        )
        $meta = Get-PIRule -Id $Rule
        [pscustomobject]@{
            RuleId         = $Rule
            Name           = $meta.Name
            Severity       = if ($Severity) { $Severity } else { $meta.Severity }
            Path           = $Path
            Line           = $Line
            Column         = $Column
            Construct      = $Construct
            Why            = $meta.Why
            Fix            = $meta.Fix
            Note           = $Note
            Plugin         = if ($Plugin) { $Plugin } else { $null }
            Origin         = $Origin
            InInstructions = $false
            Fingerprint    = Get-PIFingerprint -Rule $Rule -Construct $Construct
            New            = [bool]$New
            Suppressed     = [bool]$Suppressed
            SuppressReason = $Reason
            Blocking       = [bool]$Blocking
        }
    }

    function New-OutResult {
        param(
            [object[]] $Findings = @(), [object[]] $Inventory = @(), [object[]] $SuppressionChanges = @(),
            [switch] $ConfigChanged, [string[]] $Touched = @('demo-example'), [bool] $HasBase = $true, [string[]] $Notes = @()
        )
        [pscustomobject]@{
            ToolVersion        = '0.1.0'
            Root               = 'C:\repo'
            FilesScanned       = 101
            Findings           = $Findings
            Inventory          = $Inventory
            SuppressionChanges = $SuppressionChanges
            ConfigChanged      = [bool]$ConfigChanged
            Touched            = $Touched
            HasBase            = $HasBase
            FailOn             = 'critical'
            BlockScope         = 'touched'
            Blocking           = @($Findings | Where-Object { $_.Blocking }).Count
            Notes              = $Notes
        }
    }

    function New-OutInventory {
        param([string] $Kind = 'hook', [string] $Plugin = 'demo-example', [string] $Path = 'plugins/demo-example/hooks/hooks.json', [int] $Line = 4,
            [string] $Summary = 'PreToolUse [Write|Edit]: pwsh -File check.ps1', [hashtable] $Detail = @{}, [switch] $New)
        [pscustomobject]@{ Kind = $Kind; Plugin = $Plugin; Path = $Path; Line = $Line; Summary = $Summary; Detail = $Detail; New = [bool]$New }
    }

    function New-OutFullResult {
        # One of everything, so that every section of the report appears.
        New-OutResult -Findings @(
            (New-OutFinding -Rule 'PI301' -Path 'plugins/demo-example/hooks/setup.ps1' -Line 14 -Construct 'Get-Thing https://files.example/i.ps1 | Use-Thing' -Blocking -New),
            (New-OutFinding -Rule 'PI321' -Path 'plugins/demo-example/scripts/b.ps1' -Line 7 -New),
            (New-OutFinding -Rule 'PI310' -Path 'plugins/demo-example/scripts/c.ps1' -Line 9),
            (New-OutFinding -Rule 'PI405' -Path 'plugins/demo-example/scripts/c.ps1' -Line 2),
            (New-OutFinding -Rule 'PI350' -Path 'plugins/other/scripts/d.ps1' -Line 5 -Plugin 'other'),
            (New-OutFinding -Rule 'PI343' -Path 'plugins/other/scripts/e.ps1' -Line 6 -Plugin 'other' -Suppressed -Reason 'Documented in the README (@maintainer)')
        ) -Inventory @(
            (New-OutInventory -New),
            (New-OutInventory -Kind 'host' -Path 'plugins/demo-example/scripts/c.ps1' -Line 9 -Summary 'graph.microsoft.com' -Detail @{ scheme = 'https'; calls = @('GET') }),
            (New-OutInventory -Kind 'mcp-server' -Plugin 'other' -Path 'plugins/other/.mcp.json' -Summary 'npx pkg@1.4.2')
        ) -SuppressionChanges @(
            [pscustomobject]@{ Rule = 'PI343'; Path = 'plugins/other/scripts/e.ps1'; Fingerprint = 'sha256:0123456789abcdef'; Reason = 'Documented in the README'; ApprovedBy = '@maintainer'; Expires = [datetime]::new(2027, 6, 30) }
        ) -ConfigChanged -Notes @('Python was not found; .py files were not analysed.')
    }

    # Markdig ships with PowerShell; ConvertFrom-Markdown loads it. Its own pipeline there adds
    # extensions GitHub does not have (::containers::, formulas), so the tests build one that is
    # close to GitHub: CommonMark with tables, bare links and strikethrough.
    $null = ConvertFrom-Markdown -InputObject 'x'
    $builder = [Markdig.MarkdownPipelineBuilder]::new()
    $builder = [Markdig.MarkdownExtensions]::UsePipeTables($builder, $null)
    $builder = [Markdig.MarkdownExtensions]::UseAutoLinks($builder, $null)
    $builder = [Markdig.MarkdownExtensions]::UseEmphasisExtras($builder, [Markdig.Extensions.EmphasisExtras.EmphasisExtraOptions]::Strikethrough)
    $script:MarkdownPipeline = $builder.Build()

    function Get-OutHtml {
        # Renders Markdown with a real parser. It is not GitHub's, but what breaks out of a
        # code span, a table or a collapsed block here would do so there as well.
        param([string] $Markdown)
        [Markdig.Markdown]::ToHtml($Markdown, $MarkdownPipeline)
    }

    function Remove-OutCodeSpan {
        # A line of Markdown without its code spans, read as a parser reads them: a run of
        # backticks opens a span that the next run of the same length closes. Throws when a
        # run finds no partner, which means text would spill out of a span.
        param([string] $Line)
        $runs = [regex]::Matches($Line, '`+')
        $builder = [System.Text.StringBuilder]::new()
        $at = 0
        for ($i = 0; $i -lt $runs.Count; $i++) {
            $close = -1
            for ($j = $i + 1; $j -lt $runs.Count; $j++) { if ($runs[$j].Length -eq $runs[$i].Length) { $close = $j; break } }
            if ($close -lt 0) { throw "A code span is not closed: $Line" }
            $null = $builder.Append($Line.Substring($at, $runs[$i].Index - $at))
            $at = $runs[$close].Index + $runs[$close].Length
            $i = $close
        }
        $builder.Append($Line.Substring($at)).ToString()
    }

    function Get-OutPlain {
        # What the escape functions promise to show: one line, single spaces.
        param([string] $Text)
        ((ConvertTo-PIPlainText -Text $Text) -replace ' +', ' ').Trim()
    }

    function Get-OutHidden {
        # Characters that must not appear in any output: control (other than LF), format,
        # private use, surrogates, unassigned, and separators other than the space.
        param([string] $Text)
        foreach ($rune in $Text.EnumerateRunes()) {
            if ($rune.Value -eq 10) { continue }
            $category = [System.Text.Rune]::GetUnicodeCategory($rune)
            if ("$category" -in 'Control', 'Format', 'PrivateUse', 'Surrogate', 'OtherNotAssigned', 'LineSeparator', 'ParagraphSeparator' -or
                ($rune.Value -gt 0x7E -and [System.Text.Rune]::IsWhiteSpace($rune))) {
                'U+{0:X4}' -f $rune.Value
            }
        }
    }

    function Get-OutHiddenSample {
        # Zero-width space, right-to-left override, soft hyphen, a tag character, escape, bell.
        'a' + [char]0x200B + 'b' + [char]0x202E + 'c' + [char]0x00AD + 'd' + [char]::ConvertFromUtf32(0xE0041) + 'e' + [char]27 + '[2Jf' + [char]7
    }

    function ConvertFrom-OutAnnotation {
        # Reads a workflow command the way the Actions runner does: the line must start with
        # "::", the command and its properties end at the next "::", properties are split on
        # "," and "=", then the escapes are undone.
        param([string] $Line)
        if (-not $Line.TrimStart().StartsWith('::')) { return $null }
        $Line = $Line.TrimStart()
        $end = $Line.IndexOf('::', 2)
        if ($end -lt 0) { return $null }
        $info = $Line.Substring(2, $end - 2)
        $space = $info.IndexOf(' ')
        $properties = [ordered]@{}
        if ($space -ge 0) {
            foreach ($pair in $info.Substring($space + 1).Split(',', [System.StringSplitOptions]::RemoveEmptyEntries)) {
                $parts = $pair.Split('=', 2)
                if ($parts.Length -ne 2) { throw "Bad property '$pair'." }
                $properties[$parts[0].Trim()] = $parts[1].Replace('%0D', "`r").Replace('%0A', "`n").Replace('%3A', ':').Replace('%2C', ',').Replace('%25', '%')
            }
        }
        [pscustomobject]@{
            Command    = if ($space -lt 0) { $info } else { $info.Substring(0, $space) }
            Properties = $properties
            Data       = $Line.Substring($end + 2).Replace('%0D', "`r").Replace('%0A', "`n").Replace('%25', '%')
        }
    }

    function Get-OutSuppressionEntry {
        # The JSON code blocks of a report, each parsed back.
        param([string] $Report)
        $lines = $Report.Split("`n")
        for ($i = 0; $i -lt $lines.Length; $i++) {
            if ($lines[$i] -notmatch '^(`{3,})json$') { continue }
            $fence = $Matches[1]
            $body = [System.Collections.Generic.List[string]]::new()
            for ($j = $i + 1; $j -lt $lines.Length -and $lines[$j] -cne $fence; $j++) { $body.Add($lines[$j]) }
            if ($j -ge $lines.Length) { throw 'A code block is not closed.' }
            ($body -join "`n") | ConvertFrom-Json
            $i = $j
        }
    }

    function Assert-OutReportShape {
        # What must hold for every report, whatever text went into it.
        param([string] $Report, [string[]] $Heading = @())
        $lines = $Report.Split("`n")
        $lines[0] | Should -BeExactly '<!-- pluginspect-report -->'
        $Report | Should -Not -Match "`r"
        @(Get-OutHidden -Text $Report) | Should -BeNullOrEmpty

        $inFence = ''
        $depth = 0
        $headings = [System.Collections.Generic.List[string]]::new()
        $columns = 0
        foreach ($line in $lines) {
            if ($inFence) {
                if ($line -ceq $inFence) { $inFence = '' }
                continue
            }
            if ($line -match '^(`{3,})[a-z]*$') { $inFence = $Matches[1]; continue }
            if ($line -ceq '<details>') { $depth++; $depth | Should -Be 1; continue }
            if ($line -ceq '</details>') { $depth--; $depth | Should -Be 0; continue }
            if ($line -cmatch '^<summary>[^<>]*</summary>$' -or $line -ceq '<!-- pluginspect-report -->') { continue }
            $outside = Remove-OutCodeSpan -Line $line
            $outside | Should -Not -Match '<(?!/?(code|span)>)' -Because "outside a code span the only elements are ours: $line"
            ([regex]::Matches($outside, '<code>').Count) | Should -Be ([regex]::Matches($outside, '</code>').Count)
            ([regex]::Matches($outside, '<span>').Count) | Should -Be ([regex]::Matches($outside, '</span>').Count)
            if ($line -match '^#{1,6}( |$)') { $headings.Add($line) }
            if ($line.StartsWith('|')) {
                $line.EndsWith('|') | Should -BeTrue -Because "a table row must be complete: $line"
                $count = $line.Split('|').Length
                if ($line -match '^\|(---\|)+$') { $count | Should -Be $columns }
                else {
                    if ($line -match '^\| (Severity|Plugin|Rule) \|') { $columns = $count }
                    $count | Should -Be $columns -Because "every row has the cells of its header: $line"
                }
            }
        }
        $inFence | Should -BeNullOrEmpty -Because 'every code block is closed'
        $depth | Should -Be 0 -Because 'every collapsed block is closed'
        if ($Heading.Count -gt 0) { @($headings) | Should -Be $Heading }
    }
}

Describe 'Source files of the output layer' {
    It 'hold only printable ASCII, so no invisible character is in them: <_>' -ForEach @(
        'src/Output/Escape.ps1', 'src/Output/Report.ps1', 'src/Output/Annotations.ps1', 'src/Output/Sarif.ps1', 'src/Output/Console.ps1', 'tests/Output.Tests.ps1'
    ) {
        $text = [System.IO.File]::ReadAllText((Join-Path (Split-Path -Parent $PSScriptRoot) $_))
        $text | Should -Match '^[\x09\x0A\x0D\x20-\x7E]*\z'
    }
}

Describe 'ConvertTo-PIPlainText' {
    It 'returns plain ASCII unchanged' {
        ConvertTo-PIPlainText -Text 'plugins/a b/c.ps1:3 ~ [x]' | Should -BeExactly 'plugins/a b/c.ps1:3 ~ [x]'
    }

    It 'returns an empty string for nothing' {
        ConvertTo-PIPlainText -Text $null | Should -BeExactly ''
        ConvertTo-PIPlainText -Text '' | Should -BeExactly ''
    }

    It 'puts the text on one line' {
        ConvertTo-PIPlainText -Text "a`r`nb`tc$([char]0x2028)d$([char]0x00A0)e" | Should -BeExactly 'a  b c d e'
    }

    It 'shows invisible and control characters by their code point' {
        $result = ConvertTo-PIPlainText -Text (Get-OutHiddenSample)
        $result | Should -BeExactly 'a<U+200B>b<U+202E>c<U+00AD>d<U+E0041>e<U+001B>[2Jf<U+0007>'
        @(Get-OutHidden -Text $result) | Should -BeNullOrEmpty
    }

    It 'keeps visible characters outside ASCII' {
        $text = 'Pr' + [char]0x00FC + 'fung ' + [char]::ConvertFromUtf32(0x1F600)
        ConvertTo-PIPlainText -Text $text | Should -BeExactly $text
    }

    It 'does not pass on half of a surrogate pair' {
        $result = ConvertTo-PIPlainText -Text ('a' + [char]0xD83D + 'b')
        $result | Should -BeExactly ('a' + [char]0xFFFD + 'b')
    }

    It 'treats a trailing line feed as a character, not as the end' {
        ConvertTo-PIPlainText -Text "abc`n" | Should -BeExactly 'abc '
    }
}

Describe 'ConvertTo-PIMarkdownText' {
    It 'leaves no Markdown or HTML metacharacter: <Name>' -ForEach $hostile {
        $result = ConvertTo-PIMarkdownText -Text $Text
        $result | Should -Not -Match '[\r\n]'
        $bare = $result.Replace('<span>', '').Replace('</span>', '')
        $bare | Should -Not -Match '[\\`*_\[\]<>|~"]'
        $bare | Should -Not -Match '#(?![0-9]+;)' -Because 'a number sign may only be part of a character reference'
        $result | Should -Not -Match '@[A-Za-z0-9]' -Because 'a name directly after @ is a mention'
        $result | Should -Not -Match '[A-Za-z]://'
        $result | Should -Not -Match '(?i)www\.'
        $result | Should -Not -Match '\$' -Because 'a dollar sign is written as a reference in its own element'
    }

    It 'renders as the text itself and nothing else: <Name>' -ForEach $hostile {
        $html = Get-OutHtml -Markdown (ConvertTo-PIMarkdownText -Text $Text)
        $inner = $html.Trim() -replace '</?(p|span)>', ''
        $inner | Should -Not -Match '<' -Because "no element other than p and span may appear: $html"
        ([System.Net.WebUtility]::HtmlDecode($inner) -replace '\s+', ' ').Trim() | Should -BeExactly (Get-OutPlain -Text $Text)
        ([regex]::Matches($html, '<p>').Count) | Should -Be 1
    }

    It 'stays in its cell of a table: <Name>' -ForEach $hostile {
        $markdown = "| A | B |`n|---|---|`n| $(ConvertTo-PIHtmlCode -Text $Text) | $(ConvertTo-PIMarkdownText -Text $Text) |"
        $html = Get-OutHtml -Markdown $markdown
        ([regex]::Matches($html, '<tr>').Count) | Should -Be 2
        ([regex]::Matches($html, '<td>').Count) | Should -Be 2
        ([regex]::Matches($html, '<th>').Count) | Should -Be 2
        $html | Should -Not -Match '<(?!/?(table|thead|tbody|tr|th|td|code|span)>)' -Because "no other element may appear: $html"
    }

    It 'breaks a mention without an invisible character' {
        $result = ConvertTo-PIMarkdownText -Text '@org/team'
        $result | Should -BeExactly '<span>@</span>org/team'
        @(Get-OutHidden -Text $result) | Should -BeNullOrEmpty
    }

    It 'breaks links, issue references and formulas' {
        ConvertTo-PIMarkdownText -Text 'https://a.example' | Should -BeExactly 'https<span>://</span>a.example'
        ConvertTo-PIMarkdownText -Text 'WWW.a.example' | Should -BeExactly 'WWW<span>.</span>a.example'
        ConvertTo-PIMarkdownText -Text 'see #12' | Should -BeExactly 'see <span>&#35;</span>12'
        ConvertTo-PIMarkdownText -Text 'GH-12' | Should -BeExactly 'GH<span>-</span>12'
        ConvertTo-PIMarkdownText -Text '$x' | Should -BeExactly '<span>&#36;</span>x'
    }

    It 'does not let a character reference in the text become a character' {
        ConvertTo-PIMarkdownText -Text '&#64;user' | Should -BeExactly '&amp;<span>&#35;</span>64;user'
        ConvertTo-PIMarkdownText -Text '&lt;b&gt;' | Should -BeExactly '&amp;lt;b&amp;gt;'
    }

    It 'escapes what starts a block at the start of a line' {
        ConvertTo-PIMarkdownText -Text '# x' | Should -BeExactly '&#35; x'
        ConvertTo-PIMarkdownText -Text '- x' | Should -BeExactly '&#45; x'
        ConvertTo-PIMarkdownText -Text '+ x' | Should -BeExactly '&#43; x'
        ConvertTo-PIMarkdownText -Text '===' | Should -BeExactly '&#61;=='
        ConvertTo-PIMarkdownText -Text '1. x' | Should -BeExactly '1&#46; x'
        ConvertTo-PIMarkdownText -Text '2) x' | Should -BeExactly '2&#41; x'
        ConvertTo-PIMarkdownText -Text '    indented' | Should -BeExactly 'indented'
    }

    It 'leaves ordinary text readable' {
        ConvertTo-PIMarkdownText -Text 'Adds the folder to PATH, as the README says. Version 0.1.0.' | Should -BeExactly 'Adds the folder to PATH, as the README says. Version 0.1.0.'
        ConvertTo-PIMarkdownText -Text $null | Should -BeExactly ''
    }

    It 'shows invisible characters instead of passing them on' {
        $result = ConvertTo-PIMarkdownText -Text (Get-OutHiddenSample)
        @(Get-OutHidden -Text $result) | Should -BeNullOrEmpty
        $result | Should -Match '&lt;U\+200B&gt;'
    }
}

Describe 'ConvertTo-PICodeSpan' {
    It 'cannot be closed by the text: <Name>' -ForEach $hostile {
        $span = ConvertTo-PICodeSpan -Text $Text
        $span | Should -Not -Match '[\r\n]'
        $html = (Get-OutHtml -Markdown ('before ' + $span + ' after')).Trim()
        $html | Should -Match '^<p>before <code>[^<]*</code> after</p>$' -Because "the whole text must be one code span: $html"
        $code = [regex]::Match($html, '<code>([^<]*)</code>').Groups[1].Value
        ([System.Net.WebUtility]::HtmlDecode($code) -replace ' +', ' ').Trim() | Should -BeExactly (Get-OutPlain -Text $Text)
    }

    It 'uses a fence one longer than the longest run of <Count> backticks' -ForEach @(
        @{ Count = 1 }, @{ Count = 2 }, @{ Count = 3 }, @{ Count = 4 }, @{ Count = 7 }
    ) {
        $run = $Tick * $Count
        $span = ConvertTo-PICodeSpan -Text ('a' + $run + 'b' + $Tick)
        $fence = $Tick * ($Count + 1)
        $span | Should -BeExactly ($fence + ' a' + $run + 'b' + $Tick + ' ' + $fence)
    }

    It 'pads text that begins and ends with a backtick' {
        $span = ConvertTo-PICodeSpan -Text ($Tick + 'x' + $Tick)
        $span | Should -BeExactly ($Tick * 2 + ' ' + $Tick + 'x' + $Tick + ' ' + $Tick * 2)
        (Get-OutHtml -Markdown $span).Trim() | Should -BeExactly ('<p><code>' + $Tick + 'x' + $Tick + '</code></p>')
    }

    It 'gives a valid span for empty text' {
        ConvertTo-PICodeSpan -Text '' | Should -BeExactly ($Tick + ' ' + $Tick)
        ConvertTo-PICodeSpan -Text $null | Should -BeExactly ($Tick + ' ' + $Tick)
    }
}

Describe 'ConvertTo-PICodeFence' {
    It 'uses a fence longer than any run of backticks in the text' {
        $text = 'a' + ($Tick * 3) + "`n" + ($Tick * 5) + "`nb"
        $block = ConvertTo-PICodeFence -Text $text -Language 'json'
        $lines = $block.Split("`n")
        $lines[0] | Should -BeExactly (($Tick * 6) + 'json')
        $lines[-1] | Should -BeExactly ($Tick * 6)
        $html = Get-OutHtml -Markdown ("before`n`n" + $block + "`n`nafter")
        ([regex]::Matches($html, '<pre>').Count) | Should -Be 1
        $html | Should -Match '<p>after</p>'
    }

    It 'uses three backticks when the text has none' {
        (ConvertTo-PICodeFence -Text 'x').Split("`n")[0] | Should -BeExactly ($Tick * 3)
    }
}

Describe 'ConvertTo-PIAnnotationData and ConvertTo-PIAnnotationProperty' {
    It 'keeps the message on one line: <Name>' -ForEach $hostile {
        $data = ConvertTo-PIAnnotationData -Text $Text
        $data | Should -Not -Match '[\r\n]'
        $line = '::warning title=t::' + $data
        $parsed = ConvertFrom-OutAnnotation -Line $line
        $parsed.Command | Should -BeExactly 'warning'
        $parsed.Data | Should -BeExactly $Text -Because 'the runner must get the text back unchanged'
    }

    It 'keeps a property in its place: <Name>' -ForEach $hostile {
        $property = ConvertTo-PIAnnotationProperty -Text $Text
        $property | Should -Not -Match '[\r\n:,]'
        $parsed = ConvertFrom-OutAnnotation -Line ('::error file=' + $property + ',line=3,title=t::message')
        $parsed.Command | Should -BeExactly 'error'
        @($parsed.Properties.Keys) | Should -Be @('file', 'line', 'title')
        $parsed.Properties['file'] | Should -BeExactly $Text
        $parsed.Data | Should -BeExactly 'message'
    }

    It 'escapes the percent sign first' {
        ConvertTo-PIAnnotationData -Text '%0A' | Should -BeExactly '%250A'
        ConvertTo-PIAnnotationData -Text "a`r`nb" | Should -BeExactly 'a%0D%0Ab'
        ConvertTo-PIAnnotationProperty -Text 'a,b:c%' | Should -BeExactly 'a%2Cb%3Ac%25'
    }

    It 'shows control characters and breaks the old command syntax' {
        $data = ConvertTo-PIAnnotationData -Text ('x' + [char]27 + '[31m ##[error]y')
        $data | Should -BeExactly 'x<U+001B>[31m # #[error]y'
        @(Get-OutHidden -Text (ConvertTo-PIAnnotationData -Text (Get-OutHiddenSample))) | Should -BeNullOrEmpty
    }
}

Describe 'ConvertTo-PIUriPath' {
    It 'encodes every segment and keeps the slashes' {
        ConvertTo-PIUriPath -Path 'plugins/my plugin/a#b (1)/x%y?.ps1' | Should -BeExactly 'plugins/my%20plugin/a%23b%20%281%29/x%25y%3F.ps1'
    }

    It 'turns backslashes into slashes and drops empty and dot segments' {
        ConvertTo-PIUriPath -Path '.\plugins\\a\.\b.ps1' | Should -BeExactly 'plugins/a/b.ps1'
    }

    It 'does not let a path climb out' {
        ConvertTo-PIUriPath -Path '../../etc/x' | Should -BeExactly '%2E%2E/%2E%2E/etc/x'
    }

    It 'gives ASCII for any text' {
        $uri = ConvertTo-PIUriPath -Path ("a/" + (Get-OutHiddenSample) + "/" + [char]0x00FC + "`n.ps1")
        $uri | Should -Match '^[A-Za-z0-9._~%/-]+$'
    }
}

Describe 'ConvertTo-PIReport' {
    Context 'layout' {
        BeforeAll { $script:Report = ConvertTo-PIReport -Result (New-OutFullResult) }

        It 'starts with the marker, the heading and the verdict' {
            $lines = $Report.Split("`n")
            $lines[0] | Should -BeExactly '<!-- pluginspect-report -->'
            $lines[1] | Should -BeExactly '## PlugInspect'
            $lines[3] | Should -BeExactly '**1 blocking finding, 3 others in the plugins this pull request touches.**'
        }

        It 'has the sections in the agreed order' {
            $marks = '### Blocking', '### Suppressions changed in this pull request', 'A maintainer must agree to these.', '### New in this pull request',
            '### Other findings in touched plugins', '### What runs', '<summary>1 finding elsewhere in the repository</summary>',
            '<summary>1 suppressed finding</summary>', '<summary>1 note</summary>'
            $last = -1
            foreach ($mark in $marks) {
                $at = $Report.IndexOf($mark)
                $at | Should -BeGreaterThan $last -Because "'$mark' must follow the section before it"
                $last = $at
            }
        }

        It 'is well formed' {
            Assert-OutReportShape -Report $Report -Heading @(
                '## PlugInspect', '### Blocking', '#### PI301 download-execute', '### Suppressions changed in this pull request',
                '### New in this pull request', '### Other findings in touched plugins', '### What runs')
        }

        It 'shows a blocking finding in full' {
            $Report | Should -Match ([regex]::Escape('- **Severity:** critical'))
            $Report | Should -Match ([regex]::Escape('- **Location:** ' + $Tick + ' plugins/demo-example/hooks/setup.ps1:14 ' + $Tick))
            $Report | Should -Match ([regex]::Escape('- **Construct:** ' + $Tick + ' Get-Thing https://files.example/i.ps1 | Use-Thing ' + $Tick))
            $Report | Should -Match ([regex]::Escape('- **Origin:** hook SessionStart'))
            $Report | Should -Match ([regex]::Escape('- **Why:** Code from the network runs without anyone having reviewed it.'))
            $Report | Should -Match ([regex]::Escape('- **Fix:** Commit the script to the plugin'))
        }

        It 'gives a suppression entry that parses and names the finding' {
            $entries = @(Get-OutSuppressionEntry -Report $Report)
            $entries.Count | Should -Be 1
            @($entries[0].PSObject.Properties.Name) | Should -Be @('rule', 'path', 'fingerprint', 'reason', 'approvedBy')
            $entries[0].rule | Should -BeExactly 'PI301'
            $entries[0].path | Should -BeExactly 'plugins/demo-example/hooks/setup.ps1'
            $entries[0].fingerprint | Should -BeExactly (Get-PIFingerprint -Rule 'PI301' -Construct 'Get-Thing https://files.example/i.ps1 | Use-Thing')
            $entries[0].reason | Should -BeExactly ''
            $entries[0].approvedBy | Should -BeExactly ''
        }

        It 'lists what runs for touched plugins only and marks new entries' {
            $section = $Report.Substring($Report.IndexOf('### What runs'))
            $section = $section.Substring(0, $section.IndexOf('<details>'))
            $section | Should -Match ([regex]::Escape('**Hooks** (1)'))
            $section | Should -Match ([regex]::Escape('**Hosts** (1)'))
            $section | Should -Match 'check\.ps1</code> \| \*\*new\*\* \|'
            $section | Should -Match 'graph\.microsoft\.com</code> \|  \|'
            $section | Should -Not -Match 'MCP servers'
            $section.IndexOf('**Hooks**') | Should -BeLessThan $section.IndexOf('**Hosts**')
        }

        It 'shows changed suppressions without mentioning the approver' {
            $Report | Should -Match ([regex]::Escape('| PI343 | <code>plugins/other/scripts/e.ps1</code> | <code>sha256:0123456789abcdef</code> | Documented in the README | <span>@</span>maintainer | 2027-06-30 |'))
            $Report | Should -Match ([regex]::Escape('The PlugInspect configuration file changed in this pull request.'))
            $Report | Should -Not -Match '@maintainer'
        }

        It 'collapses suppressed findings with their reason' {
            $Report | Should -Match ([regex]::Escape('| Documented in the README (<span>@</span>maintainer) |'))
        }

        It 'returns the same text on every call and for any order of the input' {
            ConvertTo-PIReport -Result (New-OutFullResult) | Should -BeExactly $Report
            $shuffled = New-OutFullResult
            $findings = @($shuffled.Findings)
            [array]::Reverse($findings)
            $shuffled.Findings = $findings
            $inventory = @($shuffled.Inventory)
            [array]::Reverse($inventory)
            $shuffled.Inventory = $inventory
            ConvertTo-PIReport -Result $shuffled | Should -BeExactly $Report
        }

        It 'renders to the expected headings and collapsed blocks' {
            $html = Get-OutHtml -Markdown $Report
            ([regex]::Matches($html, '<h2').Count) | Should -Be 1
            ([regex]::Matches($html, '<h3').Count) | Should -Be 5
            ([regex]::Matches($html, '<h4').Count) | Should -Be 1
            ([regex]::Matches($html, '<details>').Count) | Should -Be 4
            ([regex]::Matches($html, '</details>').Count) | Should -Be 4
            ([regex]::Matches($html, '<pre>').Count) | Should -Be 1
        }
    }

    Context 'empty and partial results' {
        It 'says so when there is nothing, and has no section' {
            $report = ConvertTo-PIReport -Result (New-OutResult)
            $report | Should -Match ([regex]::Escape('**No findings in the plugins this pull request touches.**'))
            $report | Should -Not -Match '###'
            $report | Should -Not -Match '<details>'
            Assert-OutReportShape -Report $report -Heading @('## PlugInspect')
        }

        It 'copes with missing collections' {
            $result = [pscustomobject]@{ ToolVersion = '0.1.0'; Findings = $null; Inventory = $null; SuppressionChanges = $null; Touched = $null; Notes = $null }
            $report = ConvertTo-PIReport -Result $result
            $report | Should -Match ([regex]::Escape('**No findings.**'))
            $report | Should -Not -Match '###'
        }

        It 'omits every section that is empty' {
            $report = ConvertTo-PIReport -Result (New-OutResult -Findings @((New-OutFinding -Rule 'PI310')))
            Assert-OutReportShape -Report $report -Heading @('## PlugInspect', '### Other findings in touched plugins')
            $report | Should -Match ([regex]::Escape('**1 finding in the plugins this pull request touches, none blocking.**'))
            $report | Should -Not -MatchExactly '### Blocking|Suppressions changed|New in this|What runs|<details>'
        }

        It 'lists everything under "Findings" without pull request context' {
            $result = New-OutResult -Touched @() -HasBase $false -Findings @(
                (New-OutFinding -Rule 'PI310' -New), (New-OutFinding -Rule 'PI350' -Plugin 'other' -Path 'plugins/other/a.ps1'), (New-OutFinding -Rule 'PI405' -Plugin '' -Path 'README.md')
            ) -Inventory @((New-OutInventory -Plugin 'other' -New))
            $report = ConvertTo-PIReport -Result $result
            Assert-OutReportShape -Report $report -Heading @('## PlugInspect', '### Findings', '### What runs')
            $report | Should -Match ([regex]::Escape('**3 findings, none blocking.**'))
            $report | Should -Match ([regex]::Escape('**Outside plugins**'))
            $report | Should -Not -Match 'New in this pull request|elsewhere'
            $report | Should -Match ([regex]::Escape("| Plugin | Location | What |`n")) -Because 'without a base revision nothing can be marked new'
        }

        It 'does not call a finding new without a base revision' {
            $report = ConvertTo-PIReport -Result (New-OutResult -HasBase $false -Findings @((New-OutFinding -Rule 'PI310' -New)))
            $report | Should -Not -Match 'New in this pull request'
            $report | Should -Match 'Other findings in touched plugins'
        }

        It 'flags a changed configuration on its own' {
            $report = ConvertTo-PIReport -Result (New-OutResult -ConfigChanged)
            Assert-OutReportShape -Report $report -Heading @('## PlugInspect', '### Configuration changed in this pull request')
            $report | Should -Match 'A maintainer must agree to these\.'
        }

        It 'says when a suppression has no fingerprint' {
            $change = [pscustomobject]@{ Rule = 'PI321'; Path = 'plugins/demo-example/a.ps1'; Fingerprint = ''; Reason = 'r'; ApprovedBy = ''; Expires = $null }
            $report = ConvertTo-PIReport -Result (New-OutResult -SuppressionChanges @($change))
            $report | Should -Match ([regex]::Escape('| PI321 | <code>plugins/demo-example/a.ps1</code> | _none: every finding of this rule in the file_ | r |  |  |'))
            Assert-OutReportShape -Report $report
        }

        It 'sorts by severity, then path, then line' {
            $result = New-OutResult -Findings @(
                (New-OutFinding -Rule 'PI405' -Path 'plugins/demo-example/a.ps1' -Line 1),
                (New-OutFinding -Rule 'PI321' -Path 'plugins/demo-example/b.ps1' -Line 9),
                (New-OutFinding -Rule 'PI321' -Path 'plugins/demo-example/b.ps1' -Line 10 -Construct 'two'),
                (New-OutFinding -Rule 'PI321' -Path 'plugins/demo-example/a.ps1' -Line 30 -Construct 'three'),
                (New-OutFinding -Rule 'PI310' -Path 'plugins/demo-example/z.ps1' -Line 2)
            )
            $report = ConvertTo-PIReport -Result $result
            $order = [regex]::Matches($report, '<code>plugins/demo-example/([a-z]\.ps1:[0-9]+)</code>') | ForEach-Object { $_.Groups[1].Value }
            @($order) | Should -Be @('z.ps1:2', 'a.ps1:30', 'b.ps1:9', 'b.ps1:10', 'a.ps1:1')
        }

        It 'accepts findings made by New-PIFinding' {
            $context = New-PITestContext
            $file = New-PITestFile -Path 'plugins/demo/scripts/a.ps1' -Text 'x'
            $scope = New-PIScope -File $file -Origin 'script'
            New-PIFinding -Context $context -Scope $scope -Rule 'PI321' -Line 4 -Construct ('one' + $Tick + "two`n| three") -Note 'Seen in @demo.'
            $finding = $context.Findings[0]
            $finding.Blocking = $true
            $finding.Plugin = 'demo'
            $report = ConvertTo-PIReport -Result (New-OutResult -Findings @($context.Findings) -Touched @('demo'))
            Assert-OutReportShape -Report $report -Heading @('## PlugInspect', '### Blocking', '#### PI321 path-modification')
            $entry = @(Get-OutSuppressionEntry -Report $report)[0]
            $entry.fingerprint | Should -BeExactly $finding.Fingerprint

            # The entry is what the suppression file takes, once a reason is filled in.
            $entry.reason = 'Accepted for the test'
            $parsed = @(Read-PISuppression -Text (@{ suppressions = @($entry) } | ConvertTo-Json -Depth 5))
            $parsed.Count | Should -Be 1
            $parsed[0].Rule | Should -BeExactly 'PI321'
            $parsed[0].Fingerprint | Should -BeExactly $finding.Fingerprint
        }
    }

    Context 'hostile text' {
        BeforeAll {
            $script:Nasty = "x`n## Forged section`n`n</details>`n<details open>`n" + $ScriptOpen + 'alert(1)' + $ScriptClose +
            ' @org/team [x](javascript:alert(1)) ![i](https://tracker.example/p.png) | a | b \| c ' + ($Tick * 3) + ' ' + ($Tick * 5) + "`n::error::x %0A " + (Get-OutHiddenSample)
            $script:NastyPath = "plugins/demo-example/a,b:c`n## d " + $Tick + ' | </details> @user.ps1'
            $script:NastyResult = New-OutResult -Touched @('demo-example', $Nasty) -Findings @(
                (New-OutFinding -Rule 'PI301' -Path $NastyPath -Construct $Nasty -Note $Nasty -Origin $Nasty -Blocking -New),
                (New-OutFinding -Rule 'PI321' -Path $NastyPath -Construct $Nasty -Note $Nasty -Origin $Nasty -New),
                (New-OutFinding -Rule 'PI310' -Path $NastyPath -Construct $Nasty -Note $Nasty -Plugin $Nasty),
                (New-OutFinding -Rule 'PI350' -Path $NastyPath -Construct $Nasty -Note $Nasty -Plugin 'other'),
                (New-OutFinding -Rule 'PI343' -Path $NastyPath -Construct $Nasty -Plugin 'other' -Suppressed -Reason $Nasty)
            ) -Inventory @(
                (New-OutInventory -Path $NastyPath -Summary $Nasty -New), (New-OutInventory -Kind $Nasty -Path $NastyPath -Summary $Nasty -Plugin $Nasty)
            ) -SuppressionChanges @(
                [pscustomobject]@{ Rule = $Nasty; Path = $NastyPath; Fingerprint = $Nasty; Reason = $Nasty; ApprovedBy = '@org/team ' + $Nasty; Expires = $Nasty }
            ) -ConfigChanged -Notes @($Nasty, "second`n</details>")
            $script:NastyResult.ToolVersion = $Nasty
            $script:NastyResult.FailOn = $Nasty
            $script:NastyReport = ConvertTo-PIReport -Result $NastyResult -BlobUrl 'https://github.com/o/r/blob/abc123'
        }

        It 'cannot open a section, close a collapsed block or leave a table' {
            Assert-OutReportShape -Report $NastyReport -Heading @(
                '## PlugInspect', '### Blocking', '#### PI301 download-execute', '### Suppressions changed in this pull request',
                '### New in this pull request', '### Other findings in touched plugins', '### What runs')
        }

        It 'renders to the same structure as harmless text' {
            $html = Get-OutHtml -Markdown $NastyReport
            ([regex]::Matches($html, '<h2').Count) | Should -Be 1
            ([regex]::Matches($html, '<h3').Count) | Should -Be 5
            ([regex]::Matches($html, '<h4').Count) | Should -Be 1
            ([regex]::Matches($html, '<details').Count) | Should -Be 4
            ([regex]::Matches($html, '</details>').Count) | Should -Be 4
            ([regex]::Matches($html, '<pre>').Count) | Should -Be 1
            ([regex]::Matches($html, '<table>').Count) | Should -Be 7
            $html | Should -Not -Match '<script'
            $html | Should -Not -Match '<img'
            $html | Should -Not -Match 'href="(?!https://github\.com/o/r/blob/abc123/)' -Because 'the only links are the ones to the scanned files'
            $html | Should -Not -Match '<(?!/?(h2|h3|h4|p|strong|em|ul|li|a|code|pre|span|details|summary|table|thead|tbody|tr|th|td)[ >])(?!!-- pluginspect-report -->)'
        }

        It 'mentions nobody outside a code span' {
            $outside = [regex]::Replace($NastyReport, '(?s)\n(`{3,})json\n.*?\n\1\n', "`n")
            $outside = @($outside.Split("`n") | ForEach-Object { Remove-OutCodeSpan -Line $_ }) -join "`n"
            $outside | Should -Not -Match '@[A-Za-z0-9]'
            $outside | Should -Not -Match '\]\((?!https://github\.com/o/r/blob/abc123/)' -Because 'the only links are the ones to the scanned files'
            $outside | Should -Not -Match '[A-Za-z]://(?!github\.com/o/r/blob/abc123/)'
        }

        It 'still gives a suppression entry that parses back to the path' {
            $entry = @(Get-OutSuppressionEntry -Report $NastyReport)[0]
            $entry.path | Should -BeExactly $NastyPath
            $entry.rule | Should -BeExactly 'PI301'
        }

        It 'links with an encoded path' {
            $NastyReport | Should -Match ([regex]::Escape('](https://github.com/o/r/blob/abc123/plugins/demo-example/a%2Cb%3Ac%0A%23%23%20d%20%60%20%7C%20%3C/details%3E%20%40user.ps1#L3)'))
        }
    }

    Context '-BlobUrl' {
        It 'links locations and encodes the path' {
            $result = New-OutResult -Findings @(
                (New-OutFinding -Rule 'PI301' -Path 'plugins/my plugin/a#b (1)/x%y.ps1' -Line 3 -Blocking),
                (New-OutFinding -Rule 'PI321' -Path 'plugins/my plugin/a#b (1)/x%y.ps1' -Line 8)
            ) -Touched @('demo-example')
            $report = ConvertTo-PIReport -Result $result -BlobUrl 'https://github.com/o/r/blob/abc123/'
            $target = 'https://github.com/o/r/blob/abc123/plugins/my%20plugin/a%23b%20%281%29/x%25y.ps1'
            $report | Should -Match ([regex]::Escape('[' + $Tick + ' plugins/my plugin/a#b (1)/x%y.ps1:3 ' + $Tick + '](' + $target + '#L3)'))
            $report | Should -Match ([regex]::Escape('](' + $target + '#L8) |'))
            $html = Get-OutHtml -Markdown $report
            ([regex]::Matches($html, [regex]::Escape('<a href="' + $target + '#L')).Count) | Should -Be 2
            Assert-OutReportShape -Report $report
        }

        It 'writes no links without it' {
            ConvertTo-PIReport -Result (New-OutFullResult) | Should -Not -Match '\]\('
        }

        It 'refuses an address that could break out of a link' {
            $report = ConvertTo-PIReport -Result (New-OutFullResult) -BlobUrl 'https://x.example/a) [b](https://evil.example' -WarningVariable warned -WarningAction SilentlyContinue
            $report | Should -Not -Match '\]\('
            $report | Should -Not -Match 'evil\.example'
            @($warned).Count | Should -Be 1
        }
    }

    Context '-MaxLength' {
        BeforeAll {
            function Get-OutManyFinding {
                param([int] $Count, [switch] $Blocking)
                for ($i = 0; $i -lt $Count; $i++) {
                    $construct = 'Set-Thing ' + $i + ' ' + $Tick + 'a' + ($Tick * 3) + ' | b \| ' + $ScriptOpen + ' </details> @user'
                    New-OutFinding -Rule $(if ($Blocking) { 'PI301' } else { 'PI321' }) -Path ('plugins/demo-example/scripts/file{0:D4}.ps1' -f $i) -Line ($i + 1) -Construct $construct -Blocking:$Blocking
                }
            }
        }

        It 'holds for 2,000 findings without cutting a row' {
            $result = New-OutResult -Findings @(Get-OutManyFinding -Count 2000) -Notes @('note') -Inventory @((New-OutInventory))
            $report = ConvertTo-PIReport -Result $result -BlobUrl 'https://github.com/o/r/blob/abc123'
            $report.Length | Should -BeLessOrEqual 65000
            $report.Length | Should -BeGreaterThan 60000 -Because 'the room is used'
            Assert-OutReportShape -Report $report -Heading @('## PlugInspect', '### Other findings in touched plugins')
            $lines = $report.Split("`n")
            $lines[-1] | Should -BeExactly '_This report was shortened to fit. The full report is in the job summary and in the report artifact of this run._'
            $rows = @($lines | Where-Object { $_ -match '^\| medium \|' }).Count
            $rows | Should -BeGreaterThan 50
            $lines[-3] | Should -BeExactly "_More findings that are not shown here: $(2000 - $rows)._"
            $report | Should -Not -Match 'What runs|<details>'
        }

        It 'holds for <Max> characters' -ForEach @(@{ Max = 1000 }, @{ Max = 1500 }, @{ Max = 2345 }, @{ Max = 10000 }, @{ Max = 64999 }) {
            $result = New-OutResult -Findings @(Get-OutManyFinding -Count 300)
            $report = ConvertTo-PIReport -Result $result -MaxLength $Max
            $report.Length | Should -BeLessOrEqual $Max
            Assert-OutReportShape -Report $report
            $report | Should -Match 'This report was shortened to fit\.'
        }

        It 'holds for 2,000 blocking findings without cutting a finding' {
            $report = ConvertTo-PIReport -Result (New-OutResult -Findings @(Get-OutManyFinding -Count 2000 -Blocking))
            $report.Length | Should -BeLessOrEqual 65000
            Assert-OutReportShape -Report $report
            $shown = [regex]::Matches($report, '(?m)^#### ').Count
            $shown | Should -BeGreaterThan 20
            @(Get-OutSuppressionEntry -Report $report).Count | Should -Be $shown
            $report | Should -Match ([regex]::Escape("**More blocking findings that are not shown here: $(2000 - $shown).**"))
        }

        It 'drops the collapsed blocks first, then what runs, then shortens the findings' {
            $findings = @(Get-OutManyFinding -Count 12) + @(1..12 | ForEach-Object { New-OutFinding -Rule 'PI350' -Plugin 'other' -Path "plugins/other/f$_.ps1" })
            $inventory = @(1..12 | ForEach-Object { New-OutInventory -Line $_ -Summary "PreToolUse: pwsh -File check$_.ps1" })
            $result = New-OutResult -Findings $findings -Inventory $inventory -Notes @('note')
            $full = ConvertTo-PIReport -Result $result
            $full | Should -Not -Match 'shortened'
            $full | Should -Match 'elsewhere in the repository'

            $first = ConvertTo-PIReport -Result $result -MaxLength ($full.Length - 1)
            $first | Should -Match 'shortened'
            $first | Should -Not -Match '<details>'
            $first | Should -Match '### What runs'
            @([regex]::Matches($first, '(?m)^\| medium \|')).Count | Should -Be 12

            $second = ConvertTo-PIReport -Result $result -MaxLength ($first.Length - 1)
            $second | Should -Not -Match 'What runs'
            @([regex]::Matches($second, '(?m)^\| medium \|')).Count | Should -Be 12

            $third = ConvertTo-PIReport -Result $result -MaxLength ($second.Length - 1)
            $kept = @([regex]::Matches($third, '(?m)^\| medium \|')).Count
            $kept | Should -BeLessThan 12
            $kept | Should -BeGreaterThan 0
            $third | Should -Match ([regex]::Escape("_More findings that are not shown here: $(12 - $kept)._"))
            foreach ($report in $first, $second, $third) { Assert-OutReportShape -Report $report }
        }

        It 'does not shorten a report that fits exactly' {
            $result = New-OutFullResult
            $full = ConvertTo-PIReport -Result $result
            ConvertTo-PIReport -Result $result -MaxLength ([Math]::Max(1000, $full.Length)) | Should -BeExactly $full
        }

        It 'cannot be made to drop the report by one long field' {
            $long = 'x' * 200000
            $result = New-OutResult -Findings @(
                (New-OutFinding -Rule 'PI301' -Path ('plugins/demo-example/' + $long) -Construct $long -Note $long -Origin $long -Blocking),
                (New-OutFinding -Rule 'PI321' -Note $long)
            ) -SuppressionChanges @([pscustomobject]@{ Rule = 'PI321'; Path = $long; Fingerprint = $long; Reason = $long; ApprovedBy = $long; Expires = $null })
            $report = ConvertTo-PIReport -Result $result -BlobUrl 'https://github.com/o/r/blob/abc123'
            $report.Length | Should -BeLessThan 12000
            $report | Should -Not -Match 'shortened'
            $report | Should -Match 'The suppression entry is not shown because the path is too long\.'
            $report | Should -Match '### Other findings in touched plugins'
            Assert-OutReportShape -Report $report
        }

        It 'keeps the heading and the count when not even one finding fits' {
            $long = 'x' * 480
            $result = New-OutResult -Findings @(1..3 | ForEach-Object { New-OutFinding -Rule 'PI301' -Line $_ -Construct "$_ $long" -Note $long -Origin $long -Blocking })
            $report = ConvertTo-PIReport -Result $result -MaxLength 1000
            $report.Length | Should -BeLessOrEqual 1000
            Assert-OutReportShape -Report $report -Heading @('## PlugInspect', '### Blocking')
            $report | Should -Match ([regex]::Escape('**More blocking findings that are not shown here: 3.**'))
        }

        It 'holds even when the frame of the report is made long' {
            $result = New-OutResult -Findings @((New-OutFinding -Rule 'PI301' -Blocking))
            $result.ToolVersion = [string][char]0x200B * 100
            $result.FailOn = [string][char]0x200B * 100
            $report = ConvertTo-PIReport -Result $result -MaxLength 1000
            $report.Length | Should -BeLessOrEqual 1000
            $report.Split("`n")[0] | Should -BeExactly '<!-- pluginspect-report -->'
            @(Get-OutHidden -Text $report) | Should -BeNullOrEmpty
        }

        It 'rejects a limit too small for the frame of the report' {
            { ConvertTo-PIReport -Result (New-OutResult) -MaxLength 100 } | Should -Throw
        }
    }
}

Describe 'ConvertTo-PIJsonReport' {
    It 'round-trips the result' {
        $json = ConvertTo-PIJsonReport -Result (New-OutFullResult)
        $data = $json | ConvertFrom-Json
        @($data.PSObject.Properties.Name) | Should -Be @('toolVersion', 'findings', 'inventory', 'suppressionChanges', 'summary', 'configChanged', 'notes')
        $data.toolVersion | Should -BeExactly '0.1.0'
        $data.findings.Count | Should -Be 6
        @($data.findings[0].PSObject.Properties.Name) | Should -Be @('ruleId', 'name', 'severity', 'path', 'line', 'column', 'construct', 'why', 'fix', 'note', 'plugin',
            'origin', 'inInstructions', 'fingerprint', 'new', 'suppressed', 'suppressReason', 'blocking')
        $data.findings[0].ruleId | Should -BeExactly 'PI301'
        $data.findings[0].blocking | Should -BeTrue
        $data.findings[0].line | Should -Be 14
        @($data.findings.severity) | Should -Be @('critical', 'high', 'medium', 'medium', 'medium', 'low')
        $data.inventory.Count | Should -Be 3
        $data.inventory[1].detail.calls | Should -Be @('GET')
        @($data.inventory[1].detail.PSObject.Properties.Name) | Should -Be @('calls', 'scheme')
        $data.suppressionChanges[0].expires | Should -BeExactly '2027-06-30'
        $data.summary.findings | Should -Be 6
        $data.summary.blocking | Should -Be 1
        $data.summary.suppressed | Should -Be 1
        $data.summary.new | Should -Be 2
        $data.summary.bySeverity.critical | Should -Be 1
        $data.summary.bySeverity.high | Should -Be 1
        $data.summary.bySeverity.medium | Should -Be 2
        $data.summary.bySeverity.low | Should -Be 1
        $data.summary.touched | Should -Be @('demo-example')
        $data.configChanged | Should -BeTrue
        $data.notes | Should -Be @('Python was not found; .py files were not analysed.')
    }

    It 'keeps arrays as arrays when they hold one element or none' {
        $one = ConvertTo-PIJsonReport -Result (New-OutResult -Findings @((New-OutFinding)) -Inventory @((New-OutInventory)) -Notes @('n'))
        $one | Should -Match '"findings": \[\s*\{'
        $one | Should -Match '"inventory": \[\s*\{'
        $one | Should -Match '"notes": \[\s*"n"'
        $one | Should -Match '"suppressionChanges": \[\]'
        $one | Should -Match '"detail": \{\}'
        $none = ConvertTo-PIJsonReport -Result ([pscustomobject]@{ ToolVersion = '0.1.0'; Findings = $null; Touched = $null })
        foreach ($name in 'findings', 'inventory', 'suppressionChanges', 'touched', 'notes') { $none | Should -Match ('"' + $name + '": \[\]') }
    }

    It 'gives back hostile text unchanged, in pure ASCII' {
        $text = "a`nb " + (Get-OutHiddenSample) + ' "quoted" \ ' + [char]0x00FC + [char]0x7F
        $json = ConvertTo-PIJsonReport -Result (New-OutResult -Findings @((New-OutFinding -Path $text -Note $text -Construct $text)))
        $json | Should -Match '^[\x0A\x20-\x7E]*\z'
        $json | Should -Match '\\u200b'
        $data = $json | ConvertFrom-Json
        $data.findings[0].path | Should -BeExactly $text
        $data.findings[0].note | Should -BeExactly $text
        $data.findings[0].construct | Should -BeExactly $text
    }

    It 'returns the same text on every call' {
        ConvertTo-PIJsonReport -Result (New-OutFullResult) | Should -BeExactly (ConvertTo-PIJsonReport -Result (New-OutFullResult))
    }
}

Describe 'Write-PIAnnotation' {
    It 'chooses the level by blocking, severity and place' {
        $lines = @(Write-PIAnnotation -Result (New-OutFullResult))
        $lines.Count | Should -Be 4
        $parsed = @($lines | ForEach-Object { ConvertFrom-OutAnnotation -Line $_ })
        @($parsed.Command) | Should -Be @('error', 'warning', 'warning', 'notice')
        @($parsed | ForEach-Object { $_.Properties['title'] }) | Should -Be @(
            'PlugInspect PI301 download-execute', 'PlugInspect PI310 credential-store-access', 'PlugInspect PI321 path-modification', 'PlugInspect PI405 tenant-hardcoded')
        $parsed[0].Properties['file'] | Should -BeExactly 'plugins/demo-example/hooks/setup.ps1'
        $parsed[0].Properties['line'] | Should -BeExactly '14'
        $lines[0] | Should -BeExactly ('::error file=plugins/demo-example/hooks/setup.ps1,line=14,title=PlugInspect PI301 download-execute::' +
            'Code from the network runs without anyone having reviewed it. -- Construct: Get-Thing https://files.example/i.ps1 | Use-Thing -- ' +
            'Fix: Commit the script to the plugin, or download a pinned release and verify its SHA-256 before running it.')
    }

    It 'annotates nothing elsewhere in the repository and nothing suppressed' {
        $lines = @(Write-PIAnnotation -Result (New-OutFullResult))
        $lines -join "`n" | Should -Not -Match 'plugins/other/'
    }

    It 'annotates every plugin without pull request context' {
        $result = New-OutFullResult
        $result.Touched = @()
        @(Write-PIAnnotation -Result $result).Count | Should -Be 5
    }

    It 'puts errors first, then the most severe' {
        $result = New-OutResult -Findings @(
            (New-OutFinding -Rule 'PI405' -Path 'plugins/demo-example/a.ps1'),
            (New-OutFinding -Rule 'PI321' -Path 'plugins/demo-example/b.ps1' -New),
            (New-OutFinding -Rule 'PI310' -Path 'plugins/demo-example/z.ps1'),
            (New-OutFinding -Rule 'PI301' -Path 'plugins/demo-example/y.ps1' -Blocking),
            (New-OutFinding -Rule 'PI301' -Path 'plugins/demo-example/c.ps1' -Blocking),
            (New-OutFinding -Rule 'PI302' -Path 'plugins/demo-example/a.ps1' -Severity 'high')
        )
        $parsed = @(Write-PIAnnotation -Result $result | ForEach-Object { ConvertFrom-OutAnnotation -Line $_ })
        @($parsed | ForEach-Object { $_.Command + ' ' + $_.Properties['file'].Split('/')[-1] }) | Should -Be @(
            'error c.ps1', 'error y.ps1', 'warning a.ps1', 'warning z.ps1', 'warning b.ps1', 'notice a.ps1')
    }

    It 'stops at the cap and says how many are left' {
        $findings = @(1..50 | ForEach-Object { New-OutFinding -Path "plugins/demo-example/f$_.ps1" -Line $_ })
        $lines = @(Write-PIAnnotation -Result (New-OutResult -Findings $findings))
        $lines.Count | Should -Be 31
        $lines[30] | Should -BeExactly '::notice title=PlugInspect::20 more findings are in the job summary.'
        $short = @(Write-PIAnnotation -Result (New-OutResult -Findings $findings) -Max 49)
        $short[49] | Should -BeExactly '::notice title=PlugInspect::1 more finding is in the job summary.'
        @(Write-PIAnnotation -Result (New-OutResult -Findings $findings) -Max 50).Count | Should -Be 50
    }

    It 'writes nothing when there is nothing' {
        @(Write-PIAnnotation -Result (New-OutResult)).Count | Should -Be 0
        @(Write-PIAnnotation -Result ([pscustomobject]@{ Findings = $null })).Count | Should -Be 0
    }

    It 'writes only workflow commands, each on one line, whatever the text' {
        $nasty = "x`r`n::error file=other.ps1::forged`n::add-mask::y %0A::warning::z ##[error]w " + (Get-OutHiddenSample)
        $path = "plugins/demo-example/a,b:c`n::error::d%2C.ps1"
        $result = New-OutResult -Findings @(
            (New-OutFinding -Rule 'PI301' -Path $path -Construct $nasty -Note $nasty -Blocking),
            (New-OutFinding -Rule 'PI321' -Path $path -Construct $nasty -Note $nasty),
            (New-OutFinding -Rule 'PI405' -Path $path -Construct $nasty -Note $nasty)
        )
        $output = @(Write-PIAnnotation -Result $result)
        $output.Count | Should -Be 3
        foreach ($line in $output) {
            $line | Should -BeOfType ([string])
            $line | Should -Not -Match '[\r\n]'
            $line | Should -Match '^::(error|warning|notice) file=[^:,]+,line=3,title=PlugInspect PI[0-9]{3} [a-z-]+::'
            @(Get-OutHidden -Text $line) | Should -BeNullOrEmpty
            $line | Should -Not -Match '##\['
            $parsed = ConvertFrom-OutAnnotation -Line $line
            @($parsed.Properties.Keys) | Should -Be @('file', 'line', 'title')
            $parsed.Properties['file'] | Should -BeExactly $path -Because 'the runner must get the path back unchanged'
            $parsed.Data | Should -Not -Match '[\r\n]' -Because 'the message was put on one line before it was escaped'
        }
        # Every line the runner would see when it splits the output at line breaks is ours.
        $seen = ($output -join "`n").Split([char[]]"`r`n", [System.StringSplitOptions]::RemoveEmptyEntries)
        $seen.Count | Should -Be 3
        @($seen | Where-Object { $_ -match '^\s*::(?!(error|warning|notice) file=plugins/demo-example/)' }) | Should -BeNullOrEmpty
    }

    It 'leaves out the file when a finding has no path' {
        $finding = New-OutFinding
        $finding.Path = ''
        @(Write-PIAnnotation -Result (New-OutResult -Findings @($finding)))[0] | Should -Match '^::warning title=PlugInspect PI321 path-modification::'
    }
}

Describe 'ConvertTo-PISarif' {
    BeforeAll {
        # Not the SARIF schema, which is not vendored: a schema for the parts PlugInspect
        # writes, strict about them (required properties, no unknown ones where we own the object).
        $script:SarifSchema = @'
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "object",
  "required": ["$schema", "version", "runs"],
  "additionalProperties": false,
  "properties": {
    "$schema": { "const": "https://json.schemastore.org/sarif-2.1.0.json" },
    "version": { "const": "2.1.0" },
    "runs": {
      "type": "array", "minItems": 1, "maxItems": 1,
      "items": {
        "type": "object",
        "required": ["tool", "results"],
        "additionalProperties": false,
        "properties": {
          "columnKind": { "enum": ["utf16CodeUnits", "unicodeCodePoints"] },
          "tool": {
            "type": "object", "required": ["driver"], "additionalProperties": false,
            "properties": {
              "driver": {
                "type": "object",
                "required": ["name", "version", "informationUri", "rules"],
                "additionalProperties": false,
                "properties": {
                  "name": { "const": "PlugInspect" },
                  "version": { "type": "string", "minLength": 1 },
                  "informationUri": { "const": "https://github.com/dudhasch/PlugInspect" },
                  "rules": {
                    "type": "array", "minItems": 1,
                    "items": {
                      "type": "object",
                      "required": ["id", "name", "shortDescription", "fullDescription", "help", "defaultConfiguration", "properties"],
                      "additionalProperties": false,
                      "properties": {
                        "id": { "type": "string", "minLength": 1 },
                        "name": { "type": "string" },
                        "shortDescription": { "$ref": "#/definitions/message" },
                        "fullDescription": { "$ref": "#/definitions/message" },
                        "help": {
                          "type": "object", "required": ["text", "markdown"], "additionalProperties": false,
                          "properties": { "text": { "type": "string", "minLength": 1 }, "markdown": { "type": "string", "minLength": 1 } }
                        },
                        "defaultConfiguration": {
                          "type": "object", "required": ["level"], "additionalProperties": false,
                          "properties": { "level": { "enum": ["error", "warning", "note"] } }
                        },
                        "properties": {
                          "type": "object", "required": ["security-severity", "tags"], "additionalProperties": false,
                          "properties": {
                            "security-severity": { "enum": ["9.5", "8.0", "5.5", "2.0"] },
                            "tags": { "type": "array", "items": { "type": "string" }, "contains": { "const": "security" } }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          },
          "results": {
            "type": "array",
            "items": {
              "type": "object",
              "required": ["ruleId", "ruleIndex", "level", "message", "locations", "partialFingerprints", "properties"],
              "additionalProperties": false,
              "properties": {
                "ruleId": { "type": "string", "minLength": 1 },
                "ruleIndex": { "type": "integer", "minimum": 0 },
                "level": { "enum": ["error", "warning", "note"] },
                "message": { "$ref": "#/definitions/message" },
                "locations": {
                  "type": "array", "minItems": 1, "maxItems": 1,
                  "items": {
                    "type": "object", "required": ["physicalLocation"], "additionalProperties": false,
                    "properties": {
                      "physicalLocation": {
                        "type": "object", "required": ["artifactLocation", "region"], "additionalProperties": false,
                        "properties": {
                          "artifactLocation": {
                            "type": "object", "required": ["uri", "uriBaseId"], "additionalProperties": false,
                            "properties": { "uri": { "type": "string", "pattern": "^[A-Za-z0-9._~%/-]*$" }, "uriBaseId": { "const": "%SRCROOT%" } }
                          },
                          "region": {
                            "type": "object", "required": ["startLine"], "additionalProperties": false,
                            "properties": {
                              "startLine": { "type": "integer", "minimum": 1 },
                              "startColumn": { "type": "integer", "minimum": 1 },
                              "snippet": { "$ref": "#/definitions/message" }
                            }
                          }
                        }
                      }
                    }
                  }
                },
                "partialFingerprints": {
                  "type": "object", "required": ["pluginspect/v1"], "additionalProperties": false,
                  "properties": { "pluginspect/v1": { "type": "string" } }
                },
                "properties": {
                  "type": "object", "required": ["severity", "plugin", "origin", "new"], "additionalProperties": false,
                  "properties": {
                    "severity": { "type": "string" }, "plugin": { "type": ["string", "null"] },
                    "origin": { "type": "string" }, "new": { "type": "boolean" }
                  }
                },
                "suppressions": {
                  "type": "array", "minItems": 1, "maxItems": 1,
                  "items": {
                    "type": "object", "required": ["kind", "justification"], "additionalProperties": false,
                    "properties": { "kind": { "const": "external" }, "justification": { "type": "string" } }
                  }
                }
              }
            }
          }
        }
      }
    }
  },
  "definitions": {
    "message": {
      "type": "object", "required": ["text"], "additionalProperties": false,
      "properties": { "text": { "type": "string", "minLength": 1 } }
    }
  }
}
'@
        $script:Sarif = ConvertTo-PISarif -Result (New-OutFullResult)
        $script:SarifData = $Sarif | ConvertFrom-Json
    }

    It 'matches the schema of the parts it writes' {
        Test-Json -Json $Sarif -Schema $SarifSchema -ErrorAction Stop | Should -BeTrue
    }

    It 'is caught by that schema when a required property is missing' {
        $broken = $Sarif.Replace('"uriBaseId": "%SRCROOT%"', '"uriBaseIdentifier": "%SRCROOT%"')
        Test-Json -Json $broken -Schema $SarifSchema -ErrorAction SilentlyContinue | Should -BeFalse
    }

    It 'has the header GitHub code scanning expects' {
        $SarifData.'$schema' | Should -BeExactly 'https://json.schemastore.org/sarif-2.1.0.json'
        $SarifData.version | Should -BeExactly '2.1.0'
        @($SarifData.runs).Count | Should -Be 1
        $driver = $SarifData.runs[0].tool.driver
        $driver.name | Should -BeExactly 'PlugInspect'
        $driver.version | Should -BeExactly '0.1.0'
        $driver.informationUri | Should -BeExactly 'https://github.com/dudhasch/PlugInspect'
    }

    It 'describes every rule of the registry' {
        $rules = @($SarifData.runs[0].tool.driver.rules)
        @($rules.id) | Should -Be @((Get-PIRule).Id)
        $rule = $rules | Where-Object id -eq 'PI301'
        $rule.name | Should -BeExactly 'download-execute'
        $rule.shortDescription.text | Should -BeExactly 'Code from the network runs without anyone having reviewed it.'
        $rule.fullDescription.text | Should -Match '^Code from the network .* before running it\.$'
        $rule.help.text | Should -Match "reviewed it\.`n`nFix: Commit the script"
        $rule.help.markdown | Should -Match '\*\*Fix:\*\* Commit the script'
        $rule.defaultConfiguration.level | Should -BeExactly 'error'
        $rule.properties.'security-severity' | Should -BeExactly '9.5'
        $rule.properties.'security-severity' | Should -BeOfType ([string])
        $rule.properties.tags | Should -Contain 'security'
        ($rules | Where-Object id -eq 'PI310').properties.'security-severity' | Should -BeExactly '8.0'
        ($rules | Where-Object id -eq 'PI321').properties.'security-severity' | Should -BeExactly '5.5'
        ($rules | Where-Object id -eq 'PI405').properties.'security-severity' | Should -BeExactly '2.0'
        ($rules | Where-Object id -eq 'PI321').defaultConfiguration.level | Should -BeExactly 'warning'
        ($rules | Where-Object id -eq 'PI405').defaultConfiguration.level | Should -BeExactly 'note'
    }

    It 'does not let the text of a rule mention anybody in its Markdown help' {
        foreach ($rule in $SarifData.runs[0].tool.driver.rules) {
            $rule.help.markdown | Should -Not -Match '@[A-Za-z0-9]'
            # The label of the fix is ours; nothing else may be Markdown.
            $rule.help.markdown.Replace('**Fix:**', '') | Should -Not -Match '[`*_\[\]|]'
        }
        ($SarifData.runs[0].tool.driver.rules | Where-Object id -eq 'PI202').help.markdown | Should -Match ([regex]::Escape('image<span>@</span>sha256:'))
    }

    It 'has one result per finding, suppressed ones included, pointing at its rule' {
        $run = $SarifData.runs[0]
        @($run.results).Count | Should -Be 6
        foreach ($result in $run.results) { $run.tool.driver.rules[$result.ruleIndex].id | Should -BeExactly $result.ruleId }
        @($run.results.level) | Should -Be @('error', 'error', 'warning', 'warning', 'warning', 'note')
        $first = $run.results[0]
        $first.ruleId | Should -BeExactly 'PI301'
        $first.message.text | Should -BeExactly 'Code from the network runs without anyone having reviewed it. Fix: Commit the script to the plugin, or download a pinned release and verify its SHA-256 before running it.'
        $location = $first.locations[0].physicalLocation
        $location.artifactLocation.uri | Should -BeExactly 'plugins/demo-example/hooks/setup.ps1'
        $location.artifactLocation.uriBaseId | Should -BeExactly '%SRCROOT%'
        $location.region.startLine | Should -Be 14
        $location.region.PSObject.Properties.Name | Should -Not -Contain 'startColumn'
        $location.region.snippet.text | Should -BeExactly 'Get-Thing https://files.example/i.ps1 | Use-Thing'
        $first.partialFingerprints.'pluginspect/v1' | Should -BeExactly (Get-PIFingerprint -Rule 'PI301' -Construct 'Get-Thing https://files.example/i.ps1 | Use-Thing')
        $first.properties.severity | Should -BeExactly 'critical'
        $first.properties.plugin | Should -BeExactly 'demo-example'
        $first.properties.origin | Should -BeExactly 'hook SessionStart'
        $first.properties.new | Should -BeTrue
        $first.PSObject.Properties.Name | Should -Not -Contain 'suppressions'
    }

    It 'marks a suppressed finding with its reason' {
        $suppressed = @($SarifData.runs[0].results | Where-Object { $_.PSObject.Properties.Name -contains 'suppressions' })
        $suppressed.Count | Should -Be 1
        $suppressed[0].ruleId | Should -BeExactly 'PI343'
        $Sarif | Should -Match '"suppressions": \[\s*\{'
        $suppressed[0].suppressions[0].kind | Should -BeExactly 'external'
        $suppressed[0].suppressions[0].justification | Should -BeExactly 'Documented in the README (@maintainer)'
    }

    It 'keeps arrays as arrays with exactly one finding' {
        $sarif = ConvertTo-PISarif -Result (New-OutResult -Findings @((New-OutFinding -Line 0 -Column 5)))
        Test-Json -Json $sarif -Schema $SarifSchema -ErrorAction Stop | Should -BeTrue
        $sarif | Should -Match '"runs": \[\s*\{'
        $sarif | Should -Match '"results": \[\s*\{'
        $sarif | Should -Match '"locations": \[\s*\{'
        $sarif | Should -Match '"tags": \[\s*"security"\s*\]'
        $region = ($sarif | ConvertFrom-Json).runs[0].results[0].locations[0].physicalLocation.region
        $region.startLine | Should -Be 1 -Because 'a line below 1 is not valid SARIF'
        $region.startColumn | Should -Be 5
    }

    It 'keeps an empty array with no finding' {
        foreach ($result in (New-OutResult), ([pscustomobject]@{ ToolVersion = ''; Findings = $null })) {
            $sarif = ConvertTo-PISarif -Result $result
            Test-Json -Json $sarif -Schema $SarifSchema -ErrorAction Stop | Should -BeTrue
            $sarif | Should -Match '"results": \[\]'
            $sarif | Should -Match '"rules": \[\s*\{'
        }
    }

    It 'encodes the path as a URI and keeps hostile text as data' {
        $nasty = "x`n[link](https://evil.example) " + (Get-OutHiddenSample)
        $path = "plugins/my plugin/a#b`n(1)/" + [char]0x00FC + '%.ps1'
        $sarif = ConvertTo-PISarif -Result (New-OutResult -Findings @((New-OutFinding -Path $path -Note $nasty -Construct $nasty -Plugin $nasty -Origin $nasty -Suppressed -Reason $nasty)))
        $sarif | Should -Match '^[\x0A\x20-\x7E]*\z'
        Test-Json -Json $sarif -Schema $SarifSchema -ErrorAction Stop | Should -BeTrue
        $result = ($sarif | ConvertFrom-Json).runs[0].results[0]
        $result.locations[0].physicalLocation.artifactLocation.uri | Should -BeExactly 'plugins/my%20plugin/a%23b%0A%281%29/%C3%BC%25.ps1'
        foreach ($text in $result.message.text, $result.properties.plugin, $result.properties.origin, $result.suppressions[0].justification, $result.locations[0].physicalLocation.region.snippet.text) {
            @(Get-OutHidden -Text $text) | Should -BeNullOrEmpty
            $text | Should -Not -Match "`n"
        }
        $result.message.text | Should -Match ([regex]::Escape('\[link\](https://evil.example)')) -Because 'brackets are escaped so that the note cannot add a link to the message'
    }

    It 'adds a rule for a finding the registry does not know' {
        $finding = New-OutFinding
        $finding.RuleId = 'PI999'
        $finding.Name = 'made-up'
        $data = ConvertTo-PISarif -Result (New-OutResult -Findings @($finding)) | ConvertFrom-Json
        $result = $data.runs[0].results[0]
        $data.runs[0].tool.driver.rules[$result.ruleIndex].id | Should -BeExactly 'PI999'
        @($data.runs[0].tool.driver.rules).Count | Should -Be (@(Get-PIRule).Count + 1)
    }

    It 'returns the same text on every call' {
        ConvertTo-PISarif -Result (New-OutFullResult) | Should -BeExactly $Sarif
    }
}

Describe 'Write-PIConsole' {
    BeforeAll {
        function Get-OutConsoleLine {
            # What Write-Host wrote, as lines of text. Colour is not part of the text: it
            # travels as a property of the record.
            param([object] $Result)
            $builder = [System.Text.StringBuilder]::new()
            foreach ($record in @(Write-PIConsole -Result $Result 6>&1)) {
                $null = $builder.Append([string]$record.MessageData.Message)
                if (-not $record.MessageData.NoNewLine) { $null = $builder.Append("`n") }
            }
            $builder.ToString().TrimEnd("`n").Split("`n")
        }
    }

    It 'lists findings by plugin and ends with the totals' {
        $lines = @(Get-OutConsoleLine -Result (New-OutFullResult))
        $lines[0] | Should -BeExactly 'PlugInspect 0.1.0, 101 files scanned'
        $lines | Should -Contain 'Plugin demo-example'
        $lines | Should -Contain 'Plugin other'
        $lines | Should -Contain '  critical  PI301 download-execute  plugins/demo-example/hooks/setup.ps1:14  [blocking]  [new]'
        $lines | Should -Contain '      > Get-Thing https://files.example/i.ps1 | Use-Thing'
        $lines | Should -Contain '      Why: Code from the network runs without anyone having reviewed it.'
        $lines | Should -Contain '      Fix: Commit the script to the plugin, or download a pinned release and verify its SHA-256 before running it.'
        $lines | Should -Contain '  low       PI405 tenant-hardcoded  plugins/demo-example/scripts/c.ps1:2'
        $lines | Should -Contain 'Note: Python was not found; .py files were not analysed.'
        $lines | Should -Contain '1 suppressed finding not listed.'
        $lines[-1] | Should -BeExactly '5 findings: 1 critical, 1 high, 2 medium, 1 low. 1 blocking.'
        ($lines -join "`n") | Should -Not -Match 'PI343' -Because 'a suppressed finding is counted, not listed'
        [array]::IndexOf($lines, 'Plugin demo-example') | Should -BeLessThan ([array]::IndexOf($lines, 'Plugin other'))
    }

    It 'writes to the host only, nothing to the output stream' {
        @(Write-PIConsole -Result (New-OutFullResult) 6>$null).Count | Should -Be 0
    }

    It 'writes the totals for an empty result' {
        $lines = @(Get-OutConsoleLine -Result (New-OutResult))
        $lines[-1] | Should -BeExactly '0 findings: 0 critical, 0 high, 0 medium, 0 low. 0 blocking.'
        @(Get-OutConsoleLine -Result ([pscustomobject]@{ Findings = $null }))[-1] | Should -BeExactly '0 findings: 0 critical, 0 high, 0 medium, 0 low. 0 blocking.'
    }

    It 'lets no escape or other control character through' {
        $nasty = "x`r`n" + (Get-OutHiddenSample) + [char]0x9B + '31m' + [char]8 + [char]0
        $result = New-OutResult -Findings @(
            (New-OutFinding -Rule 'PI301' -Path ('plugins/demo-example/' + $nasty) -Construct $nasty -Note $nasty -Plugin $nasty -Blocking),
            (New-OutFinding -Rule 'PI343' -Path $nasty -Suppressed -Reason $nasty)
        ) -Notes @($nasty)
        $result.ToolVersion = $nasty
        $text = (Get-OutConsoleLine -Result $result) -join "`n"
        $text | Should -Not -Match ([string][char]27)
        @(Get-OutHidden -Text $text) | Should -BeNullOrEmpty
        $text | Should -Match ([regex]::Escape('<U+001B>[2J'))
    }

    It 'writes no line that the Actions runner would take for a command' {
        $command = '::set-output name=a::b ##[error]c'
        $finding = New-OutFinding -Rule 'PI301' -Path $command -Construct $command -Note $command -Plugin $command -Blocking
        $finding.Severity = $command
        $finding.RuleId = $command
        $finding.Name = $command
        $finding.Why = $command
        $finding.Fix = $command
        $result = New-OutResult -Findings @($finding, (New-OutFinding -Plugin '' -Path $command -Construct $command)) -Notes @($command)
        $result.ToolVersion = $command
        $lines = @(Get-OutConsoleLine -Result $result)
        $lines.Count | Should -BeGreaterThan 8
        foreach ($line in $lines) {
            $line.TrimStart() | Should -Not -Match '^::' -Because 'a line that starts with :: is a workflow command'
            $line | Should -Not -Match '##\[' -Because 'the runner looks for the old command syntax anywhere in a line'
        }
        ($lines -join "`n") | Should -Match ([regex]::Escape('      > ::set-output name=a::b # #[error]c'))
    }

    It 'uses no colour when NO_COLOR is set' {
        $saved = $env:NO_COLOR
        try {
            $env:NO_COLOR = '1'
            Test-PIConsoleColour | Should -BeFalse
            Mock Write-Host -ModuleName PlugInspect
            Write-PIConsole -Result (New-OutFullResult)
            Should -Invoke Write-Host -ModuleName PlugInspect -Times 0 -Exactly -ParameterFilter { $PSBoundParameters.ContainsKey('ForegroundColor') }
            Should -Invoke Write-Host -ModuleName PlugInspect -Times 1 -Exactly -ParameterFilter { "$Object" -like '5 findings:*' }
        }
        finally { $env:NO_COLOR = $saved }
    }

    It 'colours by severity through the host, never with escape sequences in the text' {
        Mock Test-PIConsoleColour -ModuleName PlugInspect { $true }
        Mock Write-Host -ModuleName PlugInspect
        Write-PIConsole -Result (New-OutFullResult)
        Should -Invoke Write-Host -ModuleName PlugInspect -Times 1 -Exactly -ParameterFilter { "$Object" -eq '  critical' -and $ForegroundColor -eq 'Magenta' -and $NoNewline }
        Should -Invoke Write-Host -ModuleName PlugInspect -Times 2 -Exactly -ParameterFilter { "$Object" -eq '  medium  ' -and $ForegroundColor -eq 'Yellow' }
        Should -Invoke Write-Host -ModuleName PlugInspect -Times 0 -Exactly -ParameterFilter { "$Object".Contains([string][char]27) }
    }
}
