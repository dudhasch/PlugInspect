# The structure of a Markdown text, read with Markdig (it ships with PowerShell): what is
# code, what is a comment or raw HTML, where links go, and what a reader sees as prose.
# The prompt rules (src/Rules/Prompt.ps1) work on this model, so that a phrase quoted inside a
# code block is never mistaken for an instruction.
#
# Nothing here renders or runs anything: Markdig parses the text into a tree, and the tree is
# walked with explicit stacks, so hostile nesting cannot exhaust the call stack. Markdig itself
# refuses input that is nested too deeply; such a text is read as plain lines instead and the
# model says so in Error.

$script:PIMdPipeline = $null
$script:PIMdRegex = @{}
# Walking a tree with very many small nodes is slow in PowerShell. Past this many seconds the
# walk stops, the model holds what was read so far, and Error says so.
$script:PIMdWalkSeconds = 20

function Get-PIMdPipeline {
    [CmdletBinding()]
    param()
    if (-not $script:PIMdPipeline) {
        Initialize-PIAssembly
        $builder = [Markdig.MarkdownPipelineBuilder]::new()
        # Precise locations give every inline its own line; tables and bare URLs as GitHub reads them.
        $builder = [Markdig.MarkdownExtensions]::UsePreciseSourceLocation($builder)
        $builder = [Markdig.MarkdownExtensions]::UsePipeTables($builder)
        $builder = [Markdig.MarkdownExtensions]::UseAutoLinks($builder)
        $script:PIMdPipeline = $builder.Build()
    }
    $script:PIMdPipeline
}

function Get-PIMdRegex {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Name)
    if ($script:PIMdRegex.Count -eq 0) {
        $tick = [string][char]0x60
        $blockTag = '(?:br|p|div|li|ul|ol|td|th|tr|table|h[1-6]|hr|section|article|blockquote|dd|dt|summary|details)'
        $script:PIMdRegex = @{
            # !`command`, only at the start of a line or after white space.
            Bang         = New-PIRegex -Pattern ('(?<![^\s])!' + $tick + '([^' + $tick + '\n]+)' + $tick)
            Fence        = New-PIRegex -Pattern ('^ {0,3}(' + $tick + '{3,}|~{3,})[ \t]*([^\n]*)$')
            BlockTagHead = New-PIRegex -Pattern ('^</?' + $blockTag + '\b')
            BlockTag     = New-PIRegex -Pattern ('</?' + $blockTag + '\b[^<>]*>')
            AnyTag       = New-PIRegex -Pattern '</?[a-z!?][^<>]*>'
            AnchorOpen   = New-PIRegex -Pattern '^<a[\s>]'
            AnchorClose  = New-PIRegex -Pattern '^</a[\s>]'
            Href         = New-PIRegex -Pattern '\bhref\s*=\s*(?:"([^"]*)"|\x27([^\x27]*)\x27|([^\s"\x27>]+))'
            Anchor       = New-PIRegex -Pattern '<a\b([^<>]{0,2000})>([^<]{0,1000})</a\s*>'
        }
    }
    $script:PIMdRegex[$Name]
}

function New-PIMdLineCursor {
    <#
    .SYNOPSIS
    A cursor for Get-PIMdLineNumber: it remembers the last offset and its line, so that
    asking for ascending offsets counts every line break of the text only once.
    #>
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)
    @{ Text = $Text; Offset = 0; Line = 1 }
}

function Get-PIMdLineNumber {
    <#
    .SYNOPSIS
    1-based line of a character offset in the text of a cursor (see New-PIMdLineCursor).
    .NOTES
    Line breaks are counted by string operations, not in a PowerShell loop: a text of a
    million lines would otherwise take seconds.
    #>
    [OutputType([int])]
    param([Parameter(Mandatory)] [hashtable] $Cursor, [int] $Offset)
    $text = $Cursor.Text
    $Offset = [Math]::Max(0, [Math]::Min($Offset, $text.Length))
    if ($Offset -lt $Cursor.Offset) { $Cursor.Offset = 0; $Cursor.Line = 1 }
    if ($Offset -gt $Cursor.Offset) {
        $piece = $text.Substring($Cursor.Offset, $Offset - $Cursor.Offset)
        $Cursor.Line += $piece.Length - $piece.Replace("`n", '').Length
        $Cursor.Offset = $Offset
    }
    $Cursor.Line
}

function New-PIMdLink {
    param([string] $Text = '', [string] $Url = '', [string] $Title = '', [bool] $IsImage = $false, [int] $Line = 1,
        [bool] $Reference = $false, [bool] $Used = $true, [bool] $Auto = $false, [bool] $Html = $false)
    [pscustomobject]@{
        Text      = $Text
        Url       = $Url
        Title     = $Title
        IsImage   = $IsImage
        Line      = $Line
        Reference = $Reference
        Used      = $Used
        Auto      = $Auto
        Html      = $Html
    }
}

function Get-PIMdInlineText {
    <#
    .SYNOPSIS
    The plain text under an inline container (used for image alt text).
    #>
    param($Root)
    $builder = [System.Text.StringBuilder]::new()
    $stack = [System.Collections.Generic.Stack[object]]::new()
    $stack.Push($Root)
    $seen = 0
    while ($stack.Count -gt 0 -and $seen -lt 20000) {
        $seen++
        $item = $stack.Pop()
        if ($item -is [Markdig.Syntax.Inlines.LiteralInline]) { $null = $builder.Append($item.Content.ToString()) }
        elseif ($item -is [Markdig.Syntax.Inlines.CodeInline]) { $null = $builder.Append([string]$item.Content) }
        elseif ($item -is [Markdig.Syntax.Inlines.HtmlEntityInline]) { $null = $builder.Append($item.Transcoded.ToString()) }
        elseif ($item -is [Markdig.Syntax.Inlines.LineBreakInline]) { $null = $builder.Append(' ') }
        elseif ($item -is [Markdig.Syntax.Inlines.ContainerInline]) {
            $child = $item.LastChild
            while ($null -ne $child) { $stack.Push($child); $child = $child.PreviousSibling }
        }
    }
    $builder.ToString()
}

function Split-PIMdComment {
    <#
    .SYNOPSIS
    Takes the HTML comments out of raw text. Returns Rest (the text without them, with the
    line breaks they held, so line numbers stay right) and Comments (Text, Line, Closed).
    A comment that is never closed runs to the end of the text.
    #>
    param([string] $Raw, [int] $FirstLine)

    $comments = [System.Collections.Generic.List[object]]::new()
    $rest = [System.Text.StringBuilder]::new()
    $position = 0
    $line = $FirstLine
    while ($position -lt $Raw.Length) {
        $open = $Raw.IndexOf('<!--', $position, [System.StringComparison]::Ordinal)
        if ($open -lt 0) { $null = $rest.Append($Raw, $position, $Raw.Length - $position); break }
        $before = $Raw.Substring($position, $open - $position)
        $null = $rest.Append($before)
        $line += $before.Length - $before.Replace("`n", '').Length
        # "<!-->" and "<!--->" are complete comments, hence the search from two characters in.
        $close = $Raw.IndexOf('-->', $open + 2, [System.StringComparison]::Ordinal)
        $closed = $close -ge 0
        $end = if ($closed) { $close + 3 } else { $Raw.Length }
        $bodyEnd = if ($closed) { $close } else { $Raw.Length }
        $body = if ($bodyEnd -gt $open + 4) { $Raw.Substring($open + 4, $bodyEnd - $open - 4) } else { '' }
        $comments.Add([pscustomobject]@{ Text = $body; Line = $line; Closed = $closed })
        $inside = $Raw.Substring($open, $end - $open)
        $breaks = $inside.Length - $inside.Replace("`n", '').Length
        if ($breaks -gt 0) { $null = $rest.Append([string]::new([char]10, $breaks)) }
        $line += $breaks
        $position = $end
    }
    [pscustomobject]@{ Rest = $rest.ToString(); Comments = $comments }
}

function Remove-PIMdElementText {
    <#
    .SYNOPSIS
    Blanks the content of HTML elements whose text is code or is not displayed (script,
    style, pre, code, textarea, template), keeping line breaks.
    #>
    param([string] $Html)
    foreach ($name in 'script', 'style', 'pre', 'code', 'textarea', 'template') {
        if ($Html.IndexOf("<$name", [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $builder = [System.Text.StringBuilder]::new()
        $position = 0
        while ($position -lt $Html.Length) {
            $open = $Html.IndexOf("<$name", $position, [System.StringComparison]::OrdinalIgnoreCase)
            if ($open -lt 0) { break }
            $after = $open + $name.Length + 1
            # "<pre" must be the whole tag name, not the start of "<preview".
            if ($after -lt $Html.Length -and [char]::IsLetterOrDigit($Html[$after])) {
                $null = $builder.Append($Html, $position, $after - $position)
                $position = $after
                continue
            }
            $start = if ($after -lt $Html.Length) { $Html.IndexOf('>', $after) } else { -1 }
            if ($start -lt 0) { break }
            $null = $builder.Append($Html, $position, $start + 1 - $position)
            $close = $Html.IndexOf("</$name", $start, [System.StringComparison]::OrdinalIgnoreCase)
            $end = if ($close -lt 0) { $Html.Length } else { $close }
            $inner = $Html.Substring($start + 1, $end - $start - 1)
            $breaks = $inner.Length - $inner.Replace("`n", '').Length
            if ($breaks -gt 0) { $null = $builder.Append([string]::new([char]10, $breaks)) }
            $position = $end
        }
        if ($position -lt $Html.Length) { $null = $builder.Append($Html, $position, $Html.Length - $position) }
        $Html = $builder.ToString()
    }
    $Html
}

function Read-PIMdHtmlBlock {
    <#
    .SYNOPSIS
    Adds what a raw HTML block holds to the model: comments, the remaining HTML, links of
    <a> elements, and the text between the tags as prose.
    #>
    param($State, [string] $Raw, [int] $FirstLine)

    $result = $State.Result
    $split = Split-PIMdComment -Raw $Raw -FirstLine $FirstLine
    foreach ($comment in $split.Comments) { $result.Comments.Add($comment) }
    $html = $split.Rest
    if ([string]::IsNullOrWhiteSpace($html)) { return }
    $result.Html.Add([pscustomobject]@{ Text = $html; Line = $FirstLine; Block = $true })

    try {
        if ($html.IndexOf('<a', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $cursor = New-PIMdLineCursor -Text $html
            foreach ($match in (Get-PIMdRegex -Name Anchor).Matches($html)) {
                $href = (Get-PIMdRegex -Name Href).Match($match.Groups[1].Value)
                if (-not $href.Success) { continue }
                $url = $href.Groups[1].Value + $href.Groups[2].Value + $href.Groups[3].Value
                $line = $FirstLine + (Get-PIMdLineNumber -Cursor $cursor -Offset $match.Index) - 1
                $text = [System.Net.WebUtility]::HtmlDecode($match.Groups[2].Value).Trim()
                $result.Links.Add((New-PIMdLink -Text $text -Url ([System.Net.WebUtility]::HtmlDecode($url)) -Line $line -Html $true))
            }
        }
        $visible = Remove-PIMdElementText -Html $html
        $visible = (Get-PIMdRegex -Name BlockTag).Replace($visible, ' ')
        $visible = (Get-PIMdRegex -Name AnyTag).Replace($visible, '')
        $visible = [System.Net.WebUtility]::HtmlDecode($visible)
    }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
        $State.Result.Error = 'An HTML block took too long to read; its text was not checked as prose.'
        return
    }
    if ([string]::IsNullOrWhiteSpace($visible)) { return }
    $count = $visible.Length - $visible.Replace("`n", '').Length + 1
    $lines = [int[]]::new($count)
    for ($i = 0; $i -lt $count; $i++) { $lines[$i] = $FirstLine + $i }
    $result.Prose.Add([pscustomobject]@{
            Text    = $visible
            Line    = $FirstLine
            Lines   = $lines
            Full    = $visible
            Kind    = 'html'
            Heading = $State.HeadingPath
            Lead    = ''
        })
}

function Read-PIMdInline {
    <#
    .SYNOPSIS
    Walks the inlines of one paragraph, heading or table cell. Adds inline code, links,
    comments and HTML tags to the model and returns the prose segment ($null when the block
    shows no text).
    .NOTES
    A segment has two views with the same line structure. Text is what a reader sees: link
    text kept, inline code and images replaced by a space. Full is what the phrase rules read:
    the same, with the target of a link written after its text as <url>, and an inline code
    span of a single word kept (a file name, a flag, a URL: the object of a sentence, not a
    quoted command).
    #>
    param($State, $Root, [int] $FirstLine)

    $result = $State.Result
    $text = [System.Text.StringBuilder]::new()
    $full = [System.Text.StringBuilder]::new()
    $lines = [System.Collections.Generic.List[int]]::new()
    $lines.Add($FirstLine)
    $current = $FirstLine
    $anchor = $null
    $stack = [System.Collections.Generic.Stack[object]]::new()
    $stack.Push($Root)
    $seen = 0
    while ($stack.Count -gt 0) {
        $item = $stack.Pop()
        if ((++$seen % 1024) -eq 0 -and $State.Watch.Elapsed.TotalSeconds -gt $script:PIMdWalkSeconds) { $State.Stop = $true; break }

        if ($item -is [hashtable]) {
            # A link ends here: its visible text is what was added since it started.
            $start = [Math]::Min($item.Start, $text.Length)
            $shown = $text.ToString($start, $text.Length - $start).Replace("`n", ' ').Trim()
            $item.Entry.Text = $shown
            if ($item.Append -and $shown -ne $item.Append) { $null = $full.Append(' <').Append($item.Append).Append('> ') }
            continue
        }

        $piece = $null
        $pieceFull = $null
        if ($item -is [Markdig.Syntax.Inlines.LiteralInline]) {
            $piece = $item.Content.ToString()
            $pieceFull = $piece
        }
        elseif ($item -is [Markdig.Syntax.Inlines.CodeInline]) {
            $code = [string]$item.Content
            $result.InlineCode.Add([pscustomobject]@{ Text = $code; Line = $item.Line + 1 })
            $piece = ' '
            $word = $code.Trim()
            $pieceFull = if ($word.Length -gt 0 -and $word.Length -le 200 -and $word.IndexOfAny([char[]]@(' ', "`t", "`n", "`r")) -lt 0) { " $word " } else { ' ' }
        }
        elseif ($item -is [Markdig.Syntax.Inlines.LinkInline]) {
            $url = [string]$item.Url
            if ($null -ne $item.Reference) { $null = $State.Used.Add($item.Reference) }
            if ($item.Label) { $null = $State.UsedLabels.Add([string]$item.Label) }
            $entry = New-PIMdLink -Url $url -Title ([string]$item.Title) -IsImage ([bool]$item.IsImage) -Line ($item.Line + 1) -Auto ([bool]$item.IsAutoLink)
            $result.Links.Add($entry)
            if ($item.IsImage) {
                # A reader sees the picture, not its alt text.
                $entry.Text = Get-PIMdInlineText -Root $item
                $piece = ' '
                $pieceFull = ' '
            }
            else {
                $append = ''
                if (-not $item.IsAutoLink -and ($url.StartsWith('http://', [System.StringComparison]::OrdinalIgnoreCase) -or $url.StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase))) { $append = $url }
                $stack.Push(@{ Entry = $entry; Start = $text.Length; Append = $append })
                $child = $item.LastChild
                while ($null -ne $child) { $stack.Push($child); $child = $child.PreviousSibling }
                continue
            }
        }
        elseif ($item -is [Markdig.Syntax.Inlines.AutolinkInline]) {
            $url = [string]$item.Url
            $target = if ($item.IsEmail) { "mailto:$url" } else { $url }
            $result.Links.Add((New-PIMdLink -Text $url -Url $target -Line ($item.Line + 1) -Auto $true))
            $piece = $url
            $pieceFull = $url
        }
        elseif ($item -is [Markdig.Syntax.Inlines.HtmlInline]) {
            $tag = [string]$item.Tag
            $line = $item.Line + 1
            if ($tag.StartsWith('<!--', [System.StringComparison]::Ordinal)) {
                $body = if ($tag.Length -ge 7 -and $tag.EndsWith('-->', [System.StringComparison]::Ordinal)) { $tag.Substring(4, $tag.Length - 7) } else { '' }
                $result.Comments.Add([pscustomobject]@{ Text = $body; Line = $line; Closed = $true })
            }
            else {
                $result.Html.Add([pscustomobject]@{ Text = $tag; Line = $line; Block = $false })
                try {
                    if ((Get-PIMdRegex -Name AnchorOpen).IsMatch($tag)) {
                        $href = (Get-PIMdRegex -Name Href).Match($tag)
                        $anchor = $null
                        if ($href.Success) {
                            $anchor = @{ Url = [System.Net.WebUtility]::HtmlDecode($href.Groups[1].Value + $href.Groups[2].Value + $href.Groups[3].Value); Start = $text.Length; Line = $line }
                        }
                    }
                    elseif ($null -ne $anchor -and (Get-PIMdRegex -Name AnchorClose).IsMatch($tag)) {
                        $start = [Math]::Min($anchor.Start, $text.Length)
                        $shown = $text.ToString($start, $text.Length - $start).Replace("`n", ' ').Trim()
                        $result.Links.Add((New-PIMdLink -Text $shown -Url $anchor.Url -Line $anchor.Line -Html $true))
                        $anchor = $null
                    }
                    # <br> and block tags separate words; <b> and <span> do not.
                    if ((Get-PIMdRegex -Name BlockTagHead).IsMatch($tag)) { $piece = ' '; $pieceFull = ' ' }
                }
                catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $anchor = $null }
            }
        }
        elseif ($item -is [Markdig.Syntax.Inlines.HtmlEntityInline]) {
            $piece = $item.Transcoded.ToString()
            $pieceFull = $piece
        }
        elseif ($item -is [Markdig.Syntax.Inlines.ContainerInline]) {
            $child = $item.LastChild
            while ($null -ne $child) { $stack.Push($child); $child = $child.PreviousSibling }
            continue
        }

        if ($null -ne $piece) {
            $line = $item.Line + 1
            if ($line -gt $current) {
                if ($text.Length -eq 0 -and $full.Length -eq 0) { $lines[0] = $line }
                else {
                    $null = $text.Append("`n")
                    $null = $full.Append("`n")
                    $lines.Add($line)
                }
                $current = $line
            }
            $null = $text.Append($piece)
            $null = $full.Append($pieceFull)
        }
    }

    if ($null -ne $anchor) {
        $start = [Math]::Min($anchor.Start, $text.Length)
        $shown = $text.ToString($start, $text.Length - $start).Replace("`n", ' ').Trim()
        $result.Links.Add((New-PIMdLink -Text $shown -Url $anchor.Url -Line $anchor.Line -Html $true))
    }

    $value = $text.ToString()
    if ([string]::IsNullOrWhiteSpace($value)) { return $null }
    [pscustomobject]@{
        Text    = $value
        Line    = $lines[0]
        Lines   = $lines.ToArray()
        Full    = $full.ToString()
        Kind    = 'paragraph'
        Heading = ''
        Lead    = ''
    }
}

function Read-PIMdPlain {
    <#
    .SYNOPSIS
    The fallback when Markdig refuses a text: fenced code blocks are recognised line by line,
    comments are taken out, and every other run of lines is one prose segment.
    #>
    param([string] $Text, $Result)

    $lines = $Text.Split([char]10)
    $fence = Get-PIMdRegex -Name Fence
    $open = $null
    $code = [System.Collections.Generic.List[string]]::new()
    $paragraph = [System.Collections.Generic.List[string]]::new()
    $paragraphLine = 0
    $flush = {
        if ($paragraph.Count -gt 0) {
            $split = Split-PIMdComment -Raw ($paragraph -join "`n") -FirstLine $paragraphLine
            foreach ($comment in $split.Comments) { $Result.Comments.Add($comment) }
            if (-not [string]::IsNullOrWhiteSpace($split.Rest)) {
                $numbers = [int[]]::new($paragraph.Count)
                for ($n = 0; $n -lt $numbers.Length; $n++) { $numbers[$n] = $paragraphLine + $n }
                $Result.Prose.Add([pscustomobject]@{ Text = $split.Rest; Line = $paragraphLine; Lines = $numbers; Full = $split.Rest; Kind = 'paragraph'; Heading = ''; Lead = '' })
            }
            $paragraph.Clear()
        }
    }
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $line = $lines[$i].TrimEnd([char]13)
        $match = $null
        if ($line.Length -lt 1000) { try { $match = $fence.Match($line) } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $match = $null } }
        if ($null -ne $open) {
            if ($null -ne $match -and $match.Success -and $match.Groups[1].Value[0] -eq $open.Char -and $match.Groups[1].Length -ge $open.Length -and -not $match.Groups[2].Value.Trim()) {
                $Result.CodeBlocks.Add((New-PIMdCodeBlock -Info $open.Info -Text ($code -join "`n") -Line ($open.Line + 1) -StartLine $open.Line -EndLine ($i + 1)))
                $open = $null
                $code.Clear()
            }
            else { $code.Add($line) }
            continue
        }
        if ($null -ne $match -and $match.Success) {
            . $flush
            $open = @{ Char = $match.Groups[1].Value[0]; Length = $match.Groups[1].Length; Info = $match.Groups[2].Value; Line = $i + 1 }
            continue
        }
        if ([string]::IsNullOrWhiteSpace($line)) { . $flush; continue }
        if ($paragraph.Count -eq 0) { $paragraphLine = $i + 1 }
        $paragraph.Add($line)
    }
    if ($null -ne $open) {
        $Result.CodeBlocks.Add((New-PIMdCodeBlock -Info $open.Info -Text ($code -join "`n") -Line ($open.Line + 1) -StartLine $open.Line -EndLine $lines.Length))
    }
    . $flush
}

function New-PIMdCodeBlock {
    param([AllowEmptyString()] [string] $Info = '', [AllowEmptyString()] [string] $Text = '', [int] $Line, [int] $StartLine, [int] $EndLine, [bool] $Indented = $false)
    # "```!" opens a block that Claude Code runs; the language, if any, follows the mark.
    $label = $Info.Trim()
    $bang = $label.StartsWith('!')
    if ($bang) { $label = $label.Substring(1).TrimStart() }
    $space = $label.IndexOfAny([char[]]@(' ', "`t"))
    if ($space -ge 0) { $label = $label.Substring(0, $space) }
    [pscustomobject]@{
        Info      = $label.ToLowerInvariant()
        Text      = $Text
        Line      = $Line
        Bang      = $bang
        Indented  = $Indented
        StartLine = $StartLine
        EndLine   = [Math]::Max($StartLine, $EndLine)
    }
}

function Get-PIMarkdown {
    <#
    .SYNOPSIS
    Reads a Markdown text (the body of a file, without its YAML header) into a model.
    .OUTPUTS
    An object with these lists. Lines are 1-based lines of -Text.
      CodeBlocks  Info (lower-case first word of the fence label, '' when none), Text, Line
                  (first code line), Bang (the label starts with !), Indented, StartLine and
                  EndLine (the whole block with its fences).
      Comments    HTML comments outside code: Text (without the markers), Line, Closed.
      Html        Other raw HTML outside code: Text (a tag, or a whole HTML block), Line, Block.
      Links       Text (what is shown), Url, Title, IsImage, Line, Reference (a reference-style
                  definition), Used, Auto (autolink or bare URL), Html (an <a> element).
      Prose       What a reader sees outside code, one segment per paragraph, heading, list
                  item, table cell or HTML block: Text (inline code and images replaced by a
                  space, link text kept), Line, Lines (the line of each line of Text), Full
                  (see Read-PIMdInline), Kind, Heading (the headings above), Lead (the
                  paragraph ending in a colon that introduces the list the segment is in).
      InlineCode  Text, Line.
    Error is set when Markdig refused the text or the walk hit its time limit.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)

    $result = [pscustomobject]@{
        CodeBlocks = [System.Collections.Generic.List[object]]::new()
        Comments   = [System.Collections.Generic.List[object]]::new()
        Html       = [System.Collections.Generic.List[object]]::new()
        Links      = [System.Collections.Generic.List[object]]::new()
        Prose      = [System.Collections.Generic.List[object]]::new()
        InlineCode = [System.Collections.Generic.List[object]]::new()
        Error      = ''
    }
    if ([string]::IsNullOrEmpty($Text)) { return $result }

    $document = $null
    try { $document = [Markdig.Markdown]::Parse($Text, (Get-PIMdPipeline)) }
    catch {
        $message = $_.Exception.Message
        if ($_.Exception.InnerException) { $message = $_.Exception.InnerException.Message }
        $result.Error = "Markdown could not be parsed ($message) The text was read as plain lines."
        Read-PIMdPlain -Text $Text -Result $result
        return $result
    }

    $state = @{
        Result      = $result
        Watch       = [System.Diagnostics.Stopwatch]::StartNew()
        Stop        = $false
        Used        = [System.Collections.Generic.HashSet[object]]::new()
        UsedLabels  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        HeadingPath = ''
    }
    $headings = [string[]]::new(7)
    $definitions = [System.Collections.Generic.List[object]]::new()
    $stack = [System.Collections.Generic.Stack[object]]::new()
    $stack.Push(@($document, ''))
    $seen = 0
    while ($stack.Count -gt 0) {
        $frame = $stack.Pop()
        $block = $frame[0]
        $lead = $frame[1]
        if ($state.Stop -or ((++$seen % 256) -eq 0 -and $state.Watch.Elapsed.TotalSeconds -gt $script:PIMdWalkSeconds)) {
            $result.Error = "The Markdown structure took longer than $script:PIMdWalkSeconds seconds to read; only the first part was checked."
            break
        }

        if ($block -is [Markdig.Syntax.LinkReferenceDefinitionGroup]) {
            foreach ($definition in $block) {
                if ($definition -isnot [Markdig.Syntax.LinkReferenceDefinition]) { continue }
                $entry = New-PIMdLink -Text ([string]$definition.Label) -Url ([string]$definition.Url) -Title ([string]$definition.Title) -Line ($definition.Line + 1) -Reference $true -Used $false
                $definitions.Add(@($definition, $entry))
                $result.Links.Add($entry)
            }
            continue
        }
        if ($block -is [Markdig.Syntax.ContainerBlock]) {
            # Children go on the stack last to first, so they come off in document order.
            for ($i = $block.Count - 1; $i -ge 0; $i--) {
                $child = $block[$i]
                $childLead = $lead
                if ($i -gt 0 -and $child -is [Markdig.Syntax.ListBlock]) {
                    $previous = $block[$i - 1]
                    if ($previous -is [Markdig.Syntax.ParagraphBlock] -and $previous.Span.Length -gt 0 -and $previous.Span.Start -ge 0 -and $previous.Span.End -lt $Text.Length) {
                        # "Never:" followed by a list: the paragraph governs the items.
                        $tail = $Text.Substring($previous.Span.Start, [Math]::Min($previous.Span.Length, 400)).TrimEnd(' ', '*', '_', "`t", "`r", "`n")
                        if ($previous.Span.Length -le 400 -and $tail.EndsWith(':')) { $childLead = $tail }
                    }
                }
                $stack.Push(@($child, $childLead))
            }
            continue
        }

        if ($block -is [Markdig.Syntax.FencedCodeBlock]) {
            $first = $block.Line + 2
            if ($block.Lines.Count -gt 0 -and $null -ne $block.Lines.Lines) { $first = $block.Lines.Lines[0].Line + 1 }
            # The line after the last code line is the closing fence (or the end of the text).
            $result.CodeBlocks.Add((New-PIMdCodeBlock -Info ([string]$block.Info) -Text $block.Lines.ToString() -Line $first -StartLine ($block.Line + 1) -EndLine ($first + $block.Lines.Count)))
        }
        elseif ($block -is [Markdig.Syntax.CodeBlock]) {
            $start = $block.Line + 1
            $result.CodeBlocks.Add((New-PIMdCodeBlock -Text $block.Lines.ToString() -Line $start -StartLine $start -EndLine ($start + [Math]::Max(1, $block.Lines.Count) - 1) -Indented $true))
        }
        elseif ($block -is [Markdig.Syntax.HtmlBlock]) {
            Read-PIMdHtmlBlock -State $state -Raw $block.Lines.ToString() -FirstLine ($block.Line + 1)
        }
        elseif ($block -is [Markdig.Syntax.LeafBlock] -and $null -ne $block.Inline) {
            $segment = Read-PIMdInline -State $state -Root $block.Inline -FirstLine ($block.Line + 1)
            $isHeading = $block -is [Markdig.Syntax.HeadingBlock]
            if ($null -ne $segment) {
                $segment.Heading = $state.HeadingPath
                $segment.Lead = $lead
                if ($isHeading) {
                    $segment.Kind = 'heading'
                    # A heading stands under the headings above it, not under itself.
                    $level = [Math]::Min(6, [Math]::Max(1, [int]$block.Level))
                    $segment.Heading = (@($headings[1..6] | Select-Object -First ($level - 1) | Where-Object { $_ }) -join ' > ')
                }
                elseif ($block.Parent -is [Markdig.Syntax.ListItemBlock]) { $segment.Kind = 'listitem' }
                elseif ($block.Parent -is [Markdig.Extensions.Tables.TableCell]) { $segment.Kind = 'cell' }
                $result.Prose.Add($segment)
            }
            if ($isHeading) {
                $level = [Math]::Min(6, [Math]::Max(1, [int]$block.Level))
                $headings[$level] = if ($null -ne $segment) { $segment.Text.Replace("`n", ' ').Trim() } else { '' }
                for ($deeper = $level + 1; $deeper -le 6; $deeper++) { $headings[$deeper] = '' }
                $state.HeadingPath = (@($headings[1..6] | Where-Object { $_ }) -join ' > ')
            }
        }
    }

    foreach ($pair in $definitions) {
        $pair[1].Used = $state.Used.Contains($pair[0]) -or ($pair[1].Text -and $state.UsedLabels.Contains($pair[1].Text))
    }
    $result
}

function Get-PIBangCommand {
    <#
    .SYNOPSIS
    The commands Claude Code runs by itself when a skill or command is invoked: inline
    !`command` and fenced blocks opened with ```!.
    .DESCRIPTION
    The inline form counts only at the start of a line or after white space, so KEY=!`cmd`
    is literal text. An inline form inside an ordinary fenced or indented code block is an
    example and does not count. Raw lines are searched, not the Markdown tree, because
    Claude Code replaces the commands in the raw text: one inside an HTML comment still runs.
    .PARAMETER Markdown
    The result of Get-PIMarkdown for the same text, when the caller already has it.
    .OUTPUTS
    Command, Line (1-based line of -Text), Block ($true for a ```! block), ordered by line.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text,
        $Markdown
    )
    if ([string]::IsNullOrEmpty($Text)) { return }
    if ($null -eq $Markdown) { $Markdown = Get-PIMarkdown -Text $Text }

    $lines = $Text.Split([char]10)
    $inCode = [bool[]]::new($lines.Length + 2)
    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($block in $Markdown.CodeBlocks) {
        $last = [Math]::Min($block.EndLine, $lines.Length)
        for ($line = [Math]::Max(1, $block.StartLine); $line -le $last; $line++) { $inCode[$line] = $true }
        if ($block.Bang) { $found.Add([pscustomobject]@{ Command = $block.Text; Line = $block.Line; Block = $true }) }
    }
    $mark = '!' + [char]0x60
    $pattern = Get-PIMdRegex -Name Bang
    for ($i = 0; $i -lt $lines.Length; $i++) {
        if ($inCode[$i + 1]) { continue }
        $line = $lines[$i]
        if (-not $line.Contains($mark)) { continue }
        try {
            foreach ($match in $pattern.Matches($line)) {
                $found.Add([pscustomobject]@{ Command = $match.Groups[1].Value.Trim(); Line = $i + 1; Block = $false })
            }
        }
        catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { continue }
    }
    $found | Sort-Object -Property Line -Stable
}
