# Escaping for every output channel.
#
# Paths, matched constructs, plugin names, notes and the reasons in the suppression file are
# chosen by the author of a pull request. They are treated as hostile: nothing in them may
# start a workflow command, leave a code span, a table cell or a <details> block, mention a
# user, open a link, or reach a terminal as a control sequence.
#
# Rule for the report: a backtick code span (ConvertTo-PICodeSpan) is safe in running text and
# in list items, but not in a table cell, where GitHub splits on "|" before it looks at code
# spans. In a table cell use ConvertTo-PIHtmlCode.

# Plain printable ASCII needs no character-by-character check; most text is of this kind.
$script:PIPrintableAscii = New-PIRegex -Pattern '^[\x20-\x7E]*\z' -CaseSensitive
$script:PIAutolinkWww = New-PIRegex -Pattern '(www)\.'
$script:PIIssueNumber = New-PIRegex -Pattern '&#35;(?=[0-9])' -CaseSensitive
$script:PIIssuePrefix = New-PIRegex -Pattern '(gh)-(?=[0-9])'
# A number is a list marker only when a space or the end of the line follows.
$script:PIListNumber = New-PIRegex -Pattern '^([0-9]{1,9})([.)])(?= |\z)' -CaseSensitive

# Characters that are invisible or reorder text: shown as <U+XXXX> instead of being passed on.
$script:PIHiddenCategory = [System.Collections.Generic.HashSet[System.Globalization.UnicodeCategory]]::new(
    [System.Globalization.UnicodeCategory[]]@('Control', 'Format', 'LineSeparator', 'ParagraphSeparator', 'PrivateUse', 'Surrogate', 'OtherNotAssigned'))
# Invisible characters that Unicode files under letters, marks or symbols (fillers, blank
# Braille, variation selectors, the object replacement character).
$script:PIHiddenCodePoint = [System.Collections.Generic.HashSet[int]]::new(
    [int[]]@(0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F, 0x2800, 0x3164, 0xFFA0, 0xFFFC))

# Markdown and HTML metacharacters, written as character references. A reference is never
# markup: not in Markdown, and not in raw HTML such as a table cell or a <summary>.
# "&" and "#" are replaced before this list is applied, because every entry contains them.
$script:PIMarkdownEntity = @(
    @('\', '&#92;'), @('`', '&#96;'), @('*', '&#42;'), @('_', '&#95;'), @('[', '&#91;'), @(']', '&#93;'),
    @('<', '&lt;'), @('>', '&gt;'), @('|', '&#124;'), @('~', '&#126;'), @('"', '&quot;')
)

function ConvertTo-PIPlainText {
    <#
    .SYNOPSIS
    The text on one line with nothing invisible in it: every white space character (line
    breaks, tabs, no-break space) becomes a space, and control, format, private-use and
    unassigned characters are shown as <U+XXXX>. Every output channel starts from this.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    if ([string]::IsNullOrEmpty($Text)) { return '' }
    # Should the check ever run into the timeout, the text simply takes the long way.
    try { if ($script:PIPrintableAscii.IsMatch($Text)) { return $Text } }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { }

    $builder = [System.Text.StringBuilder]::new($Text.Length + 16)
    # By rune, not by char: the invisible tag characters lie outside the basic plane, and a
    # lone surrogate is read as U+FFFD instead of being passed on.
    foreach ($rune in $Text.EnumerateRunes()) {
        $value = $rune.Value
        if ($value -ge 0x20 -and $value -le 0x7E) { $null = $builder.Append([char]$value); continue }
        if ([System.Text.Rune]::IsWhiteSpace($rune)) { $null = $builder.Append(' '); continue }
        if ($script:PIHiddenCategory.Contains([System.Text.Rune]::GetUnicodeCategory($rune)) -or
            ($value -ge 0xFE00 -and $value -le 0xFE0F) -or ($value -ge 0xE0100 -and $value -le 0xE01EF) -or
            $script:PIHiddenCodePoint.Contains($value)) {
            $null = $builder.Append('<U+{0:X4}>' -f $value)
            continue
        }
        $null = $builder.Append($rune.ToString())
    }
    $builder.ToString()
}

function Limit-PIText {
    <#
    .SYNOPSIS
    Cuts a text to a maximum length. Call it before escaping, so that no escape sequence is
    cut in half, and so that one long reason or path cannot push the rest out of a report.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text, [ValidateRange(4, 100000)] [int] $MaxLength = 300)

    if ([string]::IsNullOrEmpty($Text)) { return '' }
    if ($Text.Length -le $MaxLength) { return $Text }
    $keep = $MaxLength - 3
    if ([char]::IsHighSurrogate($Text[$keep - 1])) { $keep-- }
    $Text.Substring(0, $keep) + '...'
}

function Measure-PIBacktickRun {
    <#
    .SYNOPSIS
    Length of the longest run of backticks in a text.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    if ([string]::IsNullOrEmpty($Text) -or $Text.IndexOf([char]96) -lt 0) { return 0 }
    $longest = 0
    $run = 0
    foreach ($ch in $Text.ToCharArray()) {
        if ($ch -eq [char]96) {
            $run++
            if ($run -gt $longest) { $longest = $run }
        }
        else { $run = 0 }
    }
    $longest
}

function ConvertTo-PIMarkdownText {
    <#
    .SYNOPSIS
    Text for prose and table cells of the Markdown report. The result renders as the text
    itself and as nothing else.
    .DESCRIPTION
    - One line, nothing invisible (ConvertTo-PIPlainText), trimmed.
    - Markdown and HTML metacharacters become character references.
    - What GitHub turns into a mention, a link, an issue reference or a formula after the
      Markdown is parsed cannot be stopped with a character reference, because the reference
      is decoded first. The triggering character is wrapped in <span></span> instead: the
      text renders unchanged, but "@" and the name after it are no longer one piece of text.
      This is the method GitHub documents for a literal "$". No invisible character is used.
    - A character that would start a list or a heading underline at the start of a line is
      written as a reference, so the result may be placed at the start of a line.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    $plain = (ConvertTo-PIPlainText -Text $Text).Trim()
    if ($plain.Length -eq 0) { return '' }

    $out = $plain.Replace('&', '&amp;').Replace('#', '&#35;')
    foreach ($pair in $script:PIMarkdownEntity) { $out = $out.Replace([string]$pair[0], [string]$pair[1]) }

    # Mentions (@user, @org/team, e-mail addresses), formulas ($...$) and links (scheme://, www.).
    # The dollar sign is written as a reference as well, for a parser that pairs them up in the source.
    $out = $out.Replace('@', '<span>@</span>').Replace('$', '<span>&#36;</span>').Replace('://', '<span>://</span>')
    $out = $script:PIAutolinkWww.Replace($out, '$1<span>.</span>')
    # Issue references (#12, GH-12) would leave a "mentioned this" entry on that issue.
    $out = $script:PIIssueNumber.Replace($out, '<span>&#35;</span>')
    $out = $script:PIIssuePrefix.Replace($out, '$1<span>-</span>')

    if ($out.StartsWith('-')) { $out = '&#45;' + $out.Substring(1) }
    elseif ($out.StartsWith('+')) { $out = '&#43;' + $out.Substring(1) }
    elseif ($out.StartsWith('=')) { $out = '&#61;' + $out.Substring(1) }
    else {
        $number = $script:PIListNumber.Match($out)
        if ($number.Success) {
            $mark = if ($number.Groups[2].Value -eq '.') { '&#46;' } else { '&#41;' }
            $out = $number.Groups[1].Value + $mark + $out.Substring($number.Length)
        }
    }
    $out
}

function ConvertTo-PICodeSpan {
    <#
    .SYNOPSIS
    An inline code span on one line that no run of backticks in the text can close: the fence
    is one backtick longer than the longest run, and the text is padded with a space on both
    sides. For running text and list items. Not for table cells: use ConvertTo-PIHtmlCode.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    $plain = (ConvertTo-PIPlainText -Text $Text).Trim()
    # A code span cannot be empty; one space is the smallest that still renders as one.
    if ($plain.Length -eq 0) { return '` `' }
    $fence = [string]::new([char]96, (Measure-PIBacktickRun -Text $plain) + 1)
    $fence + ' ' + $plain + ' ' + $fence
}

function ConvertTo-PIHtmlCode {
    <#
    .SYNOPSIS
    Code for a table cell: a <code> element around fully escaped text. A table row is split
    on "|" before code spans are read, and "\|" inside a backtick span ends the cell as well,
    so in a table nothing may depend on backticks. Here no "|", backtick or backslash is left.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    $escaped = ConvertTo-PIMarkdownText -Text $Text
    if ($escaped.Length -eq 0) { return '' }
    '<code>' + $escaped + '</code>'
}

function ConvertTo-PICodeFence {
    <#
    .SYNOPSIS
    A fenced code block. The fence is longer than any run of backticks in the text, so the
    text cannot close it; every line is made plain first.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $Text,
        [ValidatePattern('^[a-z0-9]*$')] [string] $Language = ''
    )

    $lines = foreach ($line in ([string]$Text).Replace("`r`n", "`n").Replace("`r", "`n").Split("`n")) { ConvertTo-PIPlainText -Text $line }
    $body = @($lines) -join "`n"
    $fence = [string]::new([char]96, [Math]::Max(3, (Measure-PIBacktickRun -Text $body) + 1))
    $fence + $Language + "`n" + $body + "`n" + $fence
}

function ConvertTo-PIAnnotationData {
    <#
    .SYNOPSIS
    Text for the message of a GitHub workflow command (the part after the second "::").
    .DESCRIPTION
    "%", CR and LF are written as %25, %0D and %0A, which is how the runner expects them. A
    message can therefore never continue on a new line, and only a line that starts with "::"
    is a command. Other control and invisible characters are shown as <U+XXXX>, because the
    line also goes to the job log, which interprets escape sequences. "##[" is broken up: it
    is the old command syntax, which the runner looks for anywhere in a line.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $out = $Text.Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A')
    (ConvertTo-PIPlainText -Text $out).Replace('##[', '# #[')
}

function ConvertTo-PIAnnotationProperty {
    <#
    .SYNOPSIS
    Text for a property of a workflow command (file=, title=): as ConvertTo-PIAnnotationData,
    and also ":" and ",", which end a property or the property list.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    (ConvertTo-PIAnnotationData -Text $Text).Replace(':', '%3A').Replace(',', '%2C')
}

function ConvertTo-PIConsoleText {
    <#
    .SYNOPSIS
    Text for the terminal: one line, no control or invisible character (an escape character
    could move the cursor and rewrite what is shown), and "##[" broken up, because in a
    workflow the console is the job log and the runner looks for that marker anywhere in a
    line. The caller must not let this text start a line: a line that starts with "::" is a
    workflow command.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    (ConvertTo-PIPlainText -Text $Text).Replace('##[', '# #[')
}

function ConvertTo-PIUriPath {
    <#
    .SYNOPSIS
    A relative path as the path of a URI: forward slashes, every segment percent-encoded. The
    result is ASCII and holds none of ( ) < > [ ] " or a space, so it can stand in a link.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Path)

    if ([string]::IsNullOrEmpty($Path)) { return '' }
    $segments = foreach ($segment in $Path.Replace('\', '/').Split('/')) {
        if ($segment.Length -eq 0 -or $segment -ceq '.') { continue }
        # ".." would let a path point outside the place it is appended to.
        if ($segment -ceq '..') { '%2E%2E'; continue }
        try { [uri]::EscapeDataString($segment) }
        catch {
            # Text that is not valid UTF-16: encode every byte of its UTF-8 form.
            -join ([System.Text.Encoding]::UTF8.GetBytes($segment) | ForEach-Object { '%{0:X2}' -f $_ })
        }
    }
    @($segments) -join '/'
}

function ConvertTo-PIJsonText {
    <#
    .SYNOPSIS
    JSON text that is pure ASCII and the same on every system: characters outside ASCII are
    written as \uXXXX (so invisible characters in a path or reason are neither lost nor
    passed on unseen), and lines end in LF.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowNull()] $InputObject, [int] $Depth = 20)

    # -InputObject, not the pipeline: the pipeline would unwrap an array with one element.
    $json = ConvertTo-Json -InputObject $InputObject -Depth $Depth -EscapeHandling EscapeNonAscii
    $json.Replace("`r`n", "`n").Replace([string][char]0x7F, '\u007f')
}
