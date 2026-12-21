# The YAML header of a Markdown file, read with YamlDotNet's parser events into the same node
# shape as JSON (see Json.ps1). Nothing is deserialised into types: tags are ignored and every
# scalar stays text. Headers with anchors or aliases, over 64 KiB or nested deeper than 100
# levels are not read.

$script:PIMaxHeaderChars = 64KB
$script:PIMaxHeaderDepth = 100

function Get-PIFrontmatter {
    <#
    .SYNOPSIS
    Splits a Markdown text into header and body.
    .OUTPUTS
    Present, Raw (header text), Data (node tree or $null), Error, Body, BodyLine (line number
    in the file where the body starts).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)

    $result = [pscustomobject]@{ Present = $false; Raw = ''; Data = $null; Error = ''; Body = $Text; BodyLine = 1 }
    if (-not ($Text.StartsWith("---`n") -or $Text.StartsWith("--- `n") -or $Text -match '\A---[ \t]*\n')) { return $result }
    $firstBreak = $Text.IndexOf("`n")
    $close = [regex]::Match($Text.Substring($firstBreak + 1), '(?m)^---[ \t]*$', 'None', $script:PIRegexTimeout)
    if (-not $close.Success) {
        $result.Present = $true
        $result.Error = 'header starts with --- but has no closing --- line'
        return $result
    }
    $raw = $Text.Substring($firstBreak + 1, $close.Index)
    $afterClose = $firstBreak + 1 + $close.Index + $close.Length
    $result.Present = $true
    $result.Raw = $raw
    $result.Body = if ($afterClose + 1 -lt $Text.Length) { $Text.Substring($afterClose + 1) } else { '' }
    $result.BodyLine = (Get-PILineOf -Text $Text -Offset $afterClose) + 1
    $parsed = ConvertFrom-PIYaml -Text $raw -LineOffset 1
    $result.Data = $parsed.Root
    $result.Error = $parsed.Error
    $result
}

function ConvertFrom-PIYaml {
    <#
    .SYNOPSIS
    Parses YAML text into nodes. Returns Root ($null on error) and Error.
    .PARAMETER LineOffset
    Added to every line number, for YAML that starts below the first line of its file.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text, [int] $LineOffset = 0)

    $result = [pscustomobject]@{ Root = $null; Error = '' }
    if ($Text.Length -gt $script:PIMaxHeaderChars) { $result.Error = 'header is larger than 64 KiB'; return $result }
    Initialize-PIAssembly
    try {
        $parser = [YamlDotNet.Core.Parser]::new([System.IO.StringReader]::new($Text))
        $stack = [System.Collections.Generic.Stack[object]]::new()
        $root = $null
        $pendingKey = [System.Collections.Generic.Stack[object]]::new()
        while ($parser.MoveNext()) {
            $item = $parser.Current
            $line = [int]$item.Start.Line + $LineOffset
            $node = $null
            $closing = $false
            if ($item -is [YamlDotNet.Core.Events.AnchorAlias]) { throw 'header uses a YAML alias' }
            if ($item -is [YamlDotNet.Core.Events.NodeEvent] -and -not $item.Anchor.IsEmpty) { throw 'header uses a YAML anchor' }
            if ($item -is [YamlDotNet.Core.Events.MappingStart]) { $node = New-PINode -Type object -Line $line }
            elseif ($item -is [YamlDotNet.Core.Events.SequenceStart]) { $node = New-PINode -Type array -Line $line }
            elseif ($item -is [YamlDotNet.Core.Events.Scalar]) {
                $plain = $item.Style -eq [YamlDotNet.Core.ScalarStyle]::Plain
                if ($plain -and $item.Value -cmatch '^(~|null|Null|NULL|)$') { $node = New-PINode -Type null -Line $line }
                elseif ($plain -and $item.Value -cmatch '^(true|false|True|False|TRUE|FALSE)$') { $node = New-PINode -Type bool -Line $line -Value $item.Value.ToLowerInvariant() }
                else { $node = New-PINode -Type string -Line $line -Value ([string]$item.Value) }
            }
            elseif ($item -is [YamlDotNet.Core.Events.MappingEnd] -or $item -is [YamlDotNet.Core.Events.SequenceEnd]) { $closing = $true }
            else { continue }

            if ($closing) {
                $done = $stack.Pop()
                if ($done.Type -eq 'object') { $null = $pendingKey.Pop() }
                continue
            }
            if ($stack.Count -eq 0) { $root = $node }
            else {
                $parent = $stack.Peek()
                if ($parent.Type -eq 'array') { $parent.Items.Add($node) }
                else {
                    $key = $pendingKey.Pop()
                    if ($null -eq $key) {
                        # this node is a key
                        if ($node.Type -in 'object', 'array') { throw 'header uses a list or mapping as a key' }
                        $name = if ($node.Type -eq 'null') { '' } else { [string]$node.Value }
                        $pendingKey.Push([pscustomobject]@{ Name = $name; Line = $line })
                        continue
                    }
                    $parent.Members[$key.Name] = $node
                    $parent.Keys.Add($key)
                    $pendingKey.Push($null)
                }
            }
            if ($node.Type -in 'object', 'array') {
                if ($stack.Count -ge $script:PIMaxHeaderDepth) { throw "header is nested deeper than $script:PIMaxHeaderDepth levels" }
                $stack.Push($node)
                if ($node.Type -eq 'object') { $pendingKey.Push($null) }
            }
        }
        $result.Root = $root
    }
    catch {
        $message = $_.Exception.Message
        if ($_.Exception.InnerException) { $message = $_.Exception.InnerException.Message }
        $result.Error = "header is not valid YAML ($message)"
    }
    $result
}
