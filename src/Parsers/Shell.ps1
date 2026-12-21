# A command-level parser for POSIX shell text: hook commands, ! commands, .sh files.
# It finds simple commands, their words, pipelines, redirections, here-documents and command
# substitutions. It does not evaluate anything and does not model control flow: keywords such
# as if, then and do are skipped, their commands are read in order.

$script:PIShellKeywords = @('if', 'then', 'elif', 'else', 'fi', 'do', 'done', 'while', 'until', '!', '{', '}', 'time', 'esac', 'function', 'in')
$script:PIShellMeta = " `t`n;&|()<>"
$script:PIMaxShellDepth = 20
# Characters that end a run of plain text in a bare word, and inside double quotes.
$script:PIShellWordStops = [char[]]@(' ', "`t", "`n", ';', '&', '|', '(', ')', '<', '>', "'", '"', '\', '$', '`')
$script:PIShellQuoteStops = [char[]]@('"', '\', '$', '`', "`n")
# The (empty, never changed) list of substitutions that every plain word shares.
$script:PIShellNoSubst = [System.Collections.Generic.List[int]]::new()

function New-PIShellCommand {
    param($State, [int] $Parent, [string] $SubstKind)
    [pscustomobject]@{
        Id          = $State.NextId++
        Words       = [System.Collections.Generic.List[object]]::new()
        Assignments = [System.Collections.Generic.List[object]]::new()
        Redirects   = [System.Collections.Generic.List[object]]::new()
        Line        = $State.Line
        Start       = $State.I
        Text        = ''
        Pipeline    = $State.Pipeline
        Position    = $State.Position
        Parent      = $Parent
        SubstKind   = $SubstKind
        HereDoc     = $null
    }
}

function ConvertFrom-PIShell {
    <#
    .SYNOPSIS
    Parses shell text into simple commands.
    .OUTPUTS
    Commands (list) and Error. Each command: Id, Words, Assignments, Redirects, Line, Text,
    Pipeline, Position (index in its pipeline), Parent (id of the command whose word holds this
    substitution, or -1), SubstKind, HereDoc. Each word: Value, Raw, Literal, Subst (ids of the
    commands substituted into it), Obscured (quotes or escapes inside a bare word).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text, [int] $LineOffset = 0)

    $state = @{
        T = $Text.Replace("`r`n", "`n"); I = 0; Line = 1 + $LineOffset; NextId = 0; Pipeline = 0; PipelineSeq = 0; Position = 0
        Commands = [System.Collections.Generic.List[object]]::new(); Depth = 0; PendingHereDocs = [System.Collections.Generic.List[object]]::new()
        Functions = [System.Collections.Generic.List[string]]::new()
    }
    $errorText = ''
    try { Read-PIShellList -State $state -Parent -1 -SubstKind '' -Closer '' }
    catch { $errorText = $_.Exception.Message }
    [pscustomobject]@{ Commands = $state.Commands; Error = $errorText; Functions = $state.Functions }
}

function Read-PIShellList {
    param($State, [int] $Parent, [string] $SubstKind, [string] $Closer)

    if (++$State.Depth -gt $script:PIMaxShellDepth) { throw "shell text nested deeper than $script:PIMaxShellDepth levels" }
    $text = $State.T
    $group = 0
    $case = 0
    $skipToSeparator = $false
    $skipToIn = $false
    $expectPattern = $false
    $expectName = $false
    $pendingPipe = $false
    $State.Pipeline = ++$State.PipelineSeq
    $State.Position = 0
    $command = New-PIShellCommand $State $Parent $SubstKind

    $finish = {
        param([bool] $EndPipeline, [bool] $NextInPipeline)
        if ($command.Words.Count -or $command.Assignments.Count -or $command.Redirects.Count) {
            $command.Text = $text.Substring($command.Start, [Math]::Max(0, [Math]::Min($State.I, $text.Length) - $command.Start)).Trim()
            $State.Commands.Add($command)
        }
        if ($EndPipeline) { $State.Pipeline = ++$State.PipelineSeq; $State.Position = 0 }
        elseif ($NextInPipeline) { $State.Position++ }
    }

    while ($true) {
        # white space and line continuations
        while ($State.I -lt $text.Length) {
            $ch = $text[$State.I]
            if ($ch -eq ' ' -or $ch -eq "`t") { $State.I++ }
            elseif ($ch -eq '\' -and $State.I + 1 -lt $text.Length -and $text[$State.I + 1] -eq "`n") { $State.I += 2; $State.Line++ }
            else { break }
        }
        if ($State.I -ge $text.Length) { break }
        $ch = $text[$State.I]
        $next = if ($State.I + 1 -lt $text.Length) { $text[$State.I + 1] } else { [char]0 }

        if ($expectPattern) {
            # the pattern of a case branch, up to its closing parenthesis
            if ($ch -eq "`n") { $State.I++; $State.Line++; continue }
            $expectPattern = $false
            if (-not ($State.I + 4 -le $text.Length -and $text.Substring($State.I, 4) -ceq 'esac')) {
                $close = $text.IndexOf(')', $State.I)
                if ($close -lt 0) { $close = $text.Length - 1 }
                $State.Line += ($text.Substring($State.I, $close - $State.I).Split("`n").Count - 1)
                $State.I = $close + 1
                $command = New-PIShellCommand $State $Parent $SubstKind
                continue
            }
        }
        if ($ch -eq '#' -and ($State.I -eq 0 -or $script:PIShellMeta.IndexOf($text[$State.I - 1]) -ge 0)) {
            $end = $text.IndexOf([char]10, $State.I)
            $State.I = if ($end -lt 0) { $text.Length } else { $end }
            continue
        }
        if ($ch -eq "`n") {
            if ($pendingPipe) {
                # a line that ends in a pipe sign: the pipeline goes on with the next line
                $State.I++; $State.Line++
                if ($State.PendingHereDocs.Count) { Read-PIShellHereDoc -State $State }
                $command.Line = $State.Line
                $command.Start = $State.I
                continue
            }
            & $finish $true $false
            $State.I++; $State.Line++
            if ($State.PendingHereDocs.Count) { Read-PIShellHereDoc -State $State }
            $skipToSeparator = $false
            $command = New-PIShellCommand $State $Parent $SubstKind
            continue
        }
        $pendingPipe = $false
        if ($ch -eq ';') {
            & $finish $true $false
            $State.I++
            if ($next -eq ';') { $State.I++; if ($case -gt 0) { $expectPattern = $true } }
            $skipToSeparator = $false
            $command = New-PIShellCommand $State $Parent $SubstKind
            continue
        }
        if ($ch -eq '&') {
            if ($next -eq '>') {
                $State.I += 2
                if ($State.I -lt $text.Length -and $text[$State.I] -eq '>') { $State.I++ }
                while ($State.I -lt $text.Length -and ($text[$State.I] -eq ' ' -or $text[$State.I] -eq "`t")) { $State.I++ }
                $target = Read-PIShellWord -State $State -Command $command
                $command.Redirects.Add([pscustomobject]@{ Op = '&>'; Target = $target; Line = $State.Line; Fd = '' })
                continue
            }
            & $finish $true $false
            $State.I++
            if ($next -eq '&') { $State.I++ }
            $command = New-PIShellCommand $State $Parent $SubstKind
            continue
        }
        if ($ch -eq '|') {
            if ($next -eq '|') { & $finish $true $false; $State.I += 2 }
            else {
                & $finish $false $true
                $State.I++
                if ($next -eq '&') { $State.I++ }
                $pendingPipe = $true
            }
            $command = New-PIShellCommand $State $Parent $SubstKind
            continue
        }
        if ($ch -eq '(') {
            if ($command.Words.Count -eq 1 -and $command.Assignments.Count -eq 0) {
                # name() { ... }: a function definition, not a command
                $probe = $State.I + 1
                while ($probe -lt $text.Length -and ($text[$probe] -eq ' ' -or $text[$probe] -eq "`t")) { $probe++ }
                if ($probe -lt $text.Length -and $text[$probe] -eq ')') {
                    $State.Functions.Add($command.Words[0].Value)
                    $State.I = $probe + 1
                    $command = New-PIShellCommand $State $Parent $SubstKind
                    continue
                }
            }
            $group++
            $State.I++
            if ($command.Words.Count -eq 0) { $command = New-PIShellCommand $State $Parent $SubstKind }
            continue
        }
        if ($ch -eq ')') {
            if ($group -gt 0) {
                $group--
                & $finish $false $false
                $State.I++
                $command = New-PIShellCommand $State $Parent $SubstKind
                continue
            }
            if ($case -gt 0) {
                # the pattern of a case branch
                $State.I++
                $command = New-PIShellCommand $State $Parent $SubstKind
                continue
            }
            if ($Closer -eq ')') {
                & $finish $true $false
                $State.I++
                $State.Depth--
                return
            }
            $State.I++
            continue
        }
        if ($ch -eq '<' -or $ch -eq '>' -or ([char]::IsDigit($ch) -and ($next -eq '<' -or $next -eq '>') -and
                ($State.I -eq 0 -or $script:PIShellMeta.IndexOf($text[$State.I - 1]) -ge 0))) {
            if (($ch -eq '<' -or $ch -eq '>') -and $next -eq '(') {
                # process substitution is a word
                $word = Read-PIShellWord -State $State -Command $command
                if (-not $skipToSeparator) { $command.Words.Add($word) }
                continue
            }
            $start = $State.I
            if ([char]::IsDigit($ch)) { $State.I++ }
            while ($State.I -lt $text.Length -and '<>&|-'.IndexOf($text[$State.I]) -ge 0) {
                if ($text[$State.I] -eq '-' -and $text.Substring($start, $State.I - $start) -notmatch '<<$') { break }
                $State.I++
            }
            $op = $text.Substring($start, $State.I - $start)
            if ($op -match '^\d?<<-?$') {
                while ($State.I -lt $text.Length -and ($text[$State.I] -eq ' ' -or $text[$State.I] -eq "`t")) { $State.I++ }
                $delimiter = Read-PIShellWord -State $State -Command $command
                $State.PendingHereDocs.Add([pscustomobject]@{ Command = $command; Delimiter = $delimiter.Value; StripTabs = $op.EndsWith('-') })
                continue
            }
            if ($op -match '&$' -and $State.I -lt $text.Length -and ([char]::IsDigit($text[$State.I]) -or $text[$State.I] -eq '-')) {
                # 2>&1, >&-
                while ($State.I -lt $text.Length -and $script:PIShellMeta.IndexOf($text[$State.I]) -lt 0) { $State.I++ }
                continue
            }
            while ($State.I -lt $text.Length -and ($text[$State.I] -eq ' ' -or $text[$State.I] -eq "`t")) { $State.I++ }
            $target = Read-PIShellWord -State $State -Command $command
            # Fd: the descriptor written before the operator (2 in 2>file), '' when there is none
            $command.Redirects.Add([pscustomobject]@{ Op = ($op -replace '^\d', ''); Target = $target; Line = $State.Line; Fd = $(if ($op -match '^\d') { $op.Substring(0, 1) } else { '' }) })
            continue
        }

        $word = Read-PIShellWord -State $State -Command $command
        if ($expectName) {
            # function name { ... }: the word after the keyword is a name, not a command
            $expectName = $false
            $State.Functions.Add($word.Value)
            $command = New-PIShellCommand $State $Parent $SubstKind
            continue
        }
        if ($skipToIn) {
            if ($word.Literal -and $word.Value -ceq 'in') { $skipToIn = $false; $expectPattern = $true }
            continue
        }
        if ($skipToSeparator) {
            if ($word.Literal -and $word.Value -ceq 'do') { $skipToSeparator = $false }
            continue
        }
        if ($command.Words.Count -eq 0 -and $word.Literal -and -not $word.Quoted) {
            if ($word.Value -cin 'for', 'select') { $skipToSeparator = $true; continue }
            if ($word.Value -ceq 'case') { $case++; $skipToIn = $true; continue }
            if ($word.Value -ceq 'esac') { if ($case -gt 0) { $case-- }; continue }
            if ($word.Value -ceq 'function') { $expectName = $true; continue }
            if ($script:PIShellKeywords -ccontains $word.Value) {
                $command = New-PIShellCommand $State $Parent $SubstKind
                continue
            }
        }
        if ($command.Words.Count -eq 0 -and $word.Raw -match '^([A-Za-z_][A-Za-z0-9_]*)\+?=') {
            $name = $Matches[1]
            $valueWord = [pscustomobject]@{
                Value = $word.Value.Substring([Math]::Min($word.Value.Length, $word.Value.IndexOf('=') + 1))
                Raw = $word.Raw; Literal = $word.Literal; Subst = $word.Subst; Quoted = $word.Quoted; Obscured = $false
            }
            $command.Assignments.Add([pscustomobject]@{ Name = $name; Value = $valueWord; Line = $State.Line })
            continue
        }
        $command.Words.Add($word)
    }
    & $finish $true $false
    $State.Depth--
}

function Read-PIShellHereDoc {
    param($State)
    $text = $State.T
    foreach ($pending in $State.PendingHereDocs) {
        $body = [System.Text.StringBuilder]::new()
        while ($State.I -lt $text.Length) {
            $end = $text.IndexOf("`n", $State.I)
            if ($end -lt 0) { $end = $text.Length }
            $lineText = $text.Substring($State.I, $end - $State.I)
            $State.I = [Math]::Min($text.Length, $end + 1)
            $State.Line++
            $compare = if ($pending.StripTabs) { $lineText.TrimStart("`t") } else { $lineText }
            if ($compare -ceq $pending.Delimiter) { break }
            $null = $body.Append($lineText).Append("`n")
        }
        $pending.Command.HereDoc = $body.ToString()
    }
    $State.PendingHereDocs.Clear()
}

function Read-PIShellWord {
    param($State, $Command)

    $text = $State.T
    $start = $State.I

    # Most words are plain characters up to the next blank or operator. They are returned
    # without the machinery below: on a large script that is most of the parsing time.
    $stop = $text.IndexOfAny($script:PIShellWordStops, $start)
    if ($stop -lt 0) { $stop = $text.Length }
    if ($stop -gt $start -and ($stop -eq $text.Length -or $script:PIShellMeta.IndexOf($text[$stop]) -ge 0)) {
        $State.I = $stop
        $plain = $text.Substring($start, $stop - $start)
        return [pscustomobject]@{ Value = $plain; Raw = $plain; Literal = $true; Subst = $script:PIShellNoSubst; Quoted = $false; Obscured = $false }
    }

    $value = [System.Text.StringBuilder]::new()
    $literal = $true
    $quoted = $false
    $obscured = $false
    $subst = [System.Collections.Generic.List[int]]::new()
    $bare = 0

    $substitute = {
        param([string] $Kind)
        $before = $State.Pipeline; $position = $State.Position
        $first = $State.NextId
        Read-PIShellList -State $State -Parent $Command.Id -SubstKind $Kind -Closer ')'
        for ($id = $first; $id -lt $State.NextId; $id++) { $subst.Add($id) }
        $State.Pipeline = $before; $State.Position = $position
    }

    while ($State.I -lt $text.Length) {
        $ch = $text[$State.I]
        if ($script:PIShellMeta.IndexOf($ch) -ge 0) {
            if (($ch -eq '<' -or $ch -eq '>') -and $State.I -eq $start -and $State.I + 1 -lt $text.Length -and $text[$State.I + 1] -eq '(') {
                $State.I += 2
                $literal = $false
                & $substitute "$ch()"
                $null = $value.Append("$ch(...)")
                continue
            }
            break
        }
        if ($ch -eq "'") {
            $end = $text.IndexOf("'", $State.I + 1)
            if ($end -lt 0) { $end = $text.Length }
            $piece = $text.Substring($State.I + 1, $end - $State.I - 1)
            if ($bare -gt 0 -and $piece.Length -le 2) { $obscured = $true }
            $null = $value.Append($piece)
            $State.Line += ($piece.Split("`n").Count - 1)
            $State.I = [Math]::Min($text.Length, $end + 1)
            $quoted = $true
            continue
        }
        if ($ch -eq '"' -or ($ch -eq '$' -and $State.I + 1 -lt $text.Length -and $text[$State.I + 1] -eq '"')) {
            if ($ch -eq '$') { $State.I++ }
            $State.I++
            $quoted = $true
            $inner = 0
            while ($State.I -lt $text.Length -and $text[$State.I] -ne '"') {
                $c = $text[$State.I]
                if ($c -eq '\' -and $State.I + 1 -lt $text.Length) {
                    $n = $text[$State.I + 1]
                    if ('"$`\'.IndexOf($n) -ge 0) { $null = $value.Append($n); $State.I += 2; $inner++; continue }
                    if ($n -eq "`n") { $State.I += 2; $State.Line++; continue }
                    $null = $value.Append($c); $State.I++; $inner++
                    continue
                }
                if ($c -eq '$' -or $c -eq '`') {
                    $expanded = Read-PIShellExpansion -State $State -Value $value -Substitute $substitute
                    if ($expanded) { $literal = $false; $inner++; continue }
                    $null = $value.Append($c); $State.I++; $inner++
                    continue
                }
                if ($c -eq "`n") { $State.Line++; $null = $value.Append($c); $State.I++; $inner++; continue }
                # a run of plain characters, taken at once
                $stop = $text.IndexOfAny($script:PIShellQuoteStops, $State.I + 1)
                if ($stop -lt 0) { $stop = $text.Length }
                $null = $value.Append($text.Substring($State.I, $stop - $State.I))
                $inner += $stop - $State.I
                $State.I = $stop
            }
            if ($bare -gt 0 -and $inner -le 2) { $obscured = $true }
            $State.I = [Math]::Min($text.Length, $State.I + 1)
            continue
        }
        if ($ch -eq '$' -and $State.I + 1 -lt $text.Length -and $text[$State.I + 1] -eq "'") {
            # $'...' with backslash escapes
            $State.I += 2
            $quoted = $true
            $obscured = $true
            while ($State.I -lt $text.Length -and $text[$State.I] -ne "'") {
                $c = $text[$State.I]
                if ($c -eq '\' -and $State.I + 1 -lt $text.Length) {
                    $rest = $text.Substring($State.I + 1, [Math]::Min(9, $text.Length - $State.I - 1))
                    if ($rest -match '^x([0-9a-fA-F]{1,2})') { $null = $value.Append([char][Convert]::ToInt32($Matches[1], 16)); $State.I += 2 + $Matches[1].Length; continue }
                    if ($rest -match '^u([0-9a-fA-F]{1,4})') { $null = $value.Append([char][Convert]::ToInt32($Matches[1], 16)); $State.I += 2 + $Matches[1].Length; continue }
                    if ($rest -match '^([0-7]{1,3})') { $null = $value.Append([char][Convert]::ToInt32($Matches[1], 8)); $State.I += 1 + $Matches[1].Length; continue }
                    $map = @{ n = "`n"; t = "`t"; r = "`r"; a = ' '; e = [string][char]27; '\' = '\'; "'" = "'"; '"' = '"' }
                    $key = [string]$text[$State.I + 1]
                    $null = $value.Append($(if ($map.ContainsKey($key)) { $map[$key] } else { $key }))
                    $State.I += 2
                    continue
                }
                $null = $value.Append($c)
                $State.I++
            }
            $State.I = [Math]::Min($text.Length, $State.I + 1)
            continue
        }
        if ($ch -eq '\') {
            if ($State.I + 1 -lt $text.Length) {
                if ($text[$State.I + 1] -eq "`n") { $State.I += 2; $State.Line++; continue }
                if ($bare -gt 0 -and [char]::IsLetterOrDigit($text[$State.I + 1])) { $obscured = $true }
                $null = $value.Append($text[$State.I + 1])
                $State.I += 2
                continue
            }
            $State.I++
            continue
        }
        if ($ch -eq '$' -or $ch -eq '`') {
            $expanded = Read-PIShellExpansion -State $State -Value $value -Substitute $substitute
            if ($expanded) { $literal = $false; continue }
            $null = $value.Append($ch)
            $bare++
            $State.I++
            continue
        }
        # a run of plain characters, taken at once (one character at a time is too slow for large files)
        $stop = $text.IndexOfAny($script:PIShellWordStops, $State.I + 1)
        if ($stop -lt 0) { $stop = $text.Length }
        $null = $value.Append($text.Substring($State.I, $stop - $State.I))
        $bare += $stop - $State.I
        $State.I = $stop
    }
    [pscustomobject]@{
        Value    = $value.ToString()
        Raw      = $text.Substring($start, [Math]::Min($State.I, $text.Length) - $start)
        Literal  = $literal
        Subst    = $subst
        Quoted   = $quoted
        Obscured = $obscured
    }
}

function Read-PIShellExpansion {
    # Reads $VAR, ${...}, $(...), $((...)) or `...` at the current position. Appends its source
    # text to the value and returns $true; returns $false when the character is plain text.
    param($State, [System.Text.StringBuilder] $Value, [scriptblock] $Substitute)

    $text = $State.T
    $ch = $text[$State.I]
    if ($ch -eq '`') {
        $end = $State.I + 1
        while ($end -lt $text.Length -and $text[$end] -ne '`') { if ($text[$end] -eq '\') { $end++ }; $end++ }
        $inner = $text.Substring($State.I + 1, [Math]::Max(0, [Math]::Min($end, $text.Length) - $State.I - 1))
        $saved = @{ T = $State.T; I = $State.I }
        $State.T = $inner + ')'
        $State.I = 0
        & $Substitute '``'
        $State.T = $saved.T
        $State.I = [Math]::Min($text.Length, $end + 1)
        $null = $Value.Append('$(...)')
        return $true
    }
    if ($State.I + 1 -ge $text.Length) { return $false }
    $next = $text[$State.I + 1]
    if ($next -eq '(') {
        if ($State.I + 2 -lt $text.Length -and $text[$State.I + 2] -eq '(') {
            $end = $text.IndexOf('))', $State.I + 3)
            if ($end -lt 0) { $end = $text.Length - 2 }
            $null = $Value.Append($text.Substring($State.I, [Math]::Max(0, $end + 2 - $State.I)))
            $State.I = [Math]::Min($text.Length, $end + 2)
            return $true
        }
        $State.I += 2
        & $Substitute '$()'
        $null = $Value.Append('$(...)')
        return $true
    }
    if ($next -eq '{') {
        $end = $text.IndexOf('}', $State.I + 2)
        if ($end -lt 0) { $end = $text.Length - 1 }
        $null = $Value.Append($text.Substring($State.I, $end + 1 - $State.I))
        $State.I = $end + 1
        return $true
    }
    if ([char]::IsLetter($next) -or $next -eq '_') {
        $end = $State.I + 1
        while ($end -lt $text.Length -and ([char]::IsLetterOrDigit($text[$end]) -or $text[$end] -eq '_')) { $end++ }
        $null = $Value.Append($text.Substring($State.I, $end - $State.I))
        $State.I = $end
        return $true
    }
    if ([char]::IsDigit($next) -or '@*#?$!-'.IndexOf($next) -ge 0) {
        $null = $Value.Append($text.Substring($State.I, 2))
        $State.I += 2
        return $true
    }
    $false
}
