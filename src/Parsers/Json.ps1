# A JSON reader that keeps line numbers and notices duplicate keys, and the node helpers that
# the rules use for JSON and YAML alike.
#
# A node is: Type (object, array, string, number, bool, null), Line, and
#   object: Members (ordered name -> node, the last one wins) and Keys (name and line of each)
#   array:  Items (list of nodes)
#   scalar: Value (string; a number or boolean keeps its text form)

$script:PIMaxJsonDepth = 100

function New-PINode {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Type, [int] $Line = 1, $Value = $null)
    $node = [pscustomobject]@{ Type = $Type; Line = $Line; Value = $Value; Members = $null; Keys = $null; Items = $null }
    # Assigned one by one: an empty list that passes through an `if` expression becomes $null.
    if ($Type -eq 'object') {
        $node.Members = [ordered]@{}
        $node.Keys = [System.Collections.Generic.List[object]]::new()
    }
    elseif ($Type -eq 'array') { $node.Items = [System.Collections.Generic.List[object]]::new() }
    $node
}

function ConvertFrom-PIJson {
    <#
    .SYNOPSIS
    Parses JSON text into nodes. Returns Root ($null when the text is not valid JSON), Error and
    Duplicates (key, line) for keys written twice in one object.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)

    $state = @{ T = $Text; I = 0; Line = 1; Depth = 0; Duplicates = [System.Collections.Generic.List[object]]::new() }
    $result = [pscustomobject]@{ Root = $null; Error = ''; Duplicates = $state.Duplicates }
    try {
        Skip-PIJsonSpace $state
        $root = Read-PIJsonValue $state
        Skip-PIJsonSpace $state
        if ($state.I -lt $state.T.Length) { throw "unexpected text after the value at line $($state.Line)" }
        $result.Root = $root
    }
    catch { $result.Error = $_.Exception.Message }
    $result
}

function Skip-PIJsonSpace {
    param($State)
    $text = $State.T
    while ($State.I -lt $text.Length) {
        $ch = $text[$State.I]
        if ($ch -eq "`n") { $State.Line++ }
        elseif ($ch -ne ' ' -and $ch -ne "`t" -and $ch -ne "`r") { break }
        $State.I++
    }
}

function Read-PIJsonValue {
    param($State)
    $text = $State.T
    if ($State.I -ge $text.Length) { throw "unexpected end of text at line $($State.Line)" }
    $ch = $text[$State.I]
    $line = $State.Line
    if ($ch -eq '{') {
        if (++$State.Depth -gt $script:PIMaxJsonDepth) { throw "nested deeper than $script:PIMaxJsonDepth levels" }
        $node = New-PINode -Type object -Line $line
        $State.I++
        Skip-PIJsonSpace $State
        if ($State.I -lt $text.Length -and $text[$State.I] -eq '}') { $State.I++; $State.Depth--; return $node }
        while ($true) {
            Skip-PIJsonSpace $State
            if ($State.I -ge $text.Length -or $text[$State.I] -ne '"') { throw "expected a key at line $($State.Line)" }
            $keyLine = $State.Line
            $key = Read-PIJsonString $State
            Skip-PIJsonSpace $State
            if ($State.I -ge $text.Length -or $text[$State.I] -ne ':') { throw "expected ':' at line $($State.Line)" }
            $State.I++
            Skip-PIJsonSpace $State
            $value = Read-PIJsonValue $State
            if ($node.Members.Contains($key)) { $State.Duplicates.Add([pscustomobject]@{ Key = $key; Line = $keyLine }) }
            $node.Members[$key] = $value
            $node.Keys.Add([pscustomobject]@{ Name = $key; Line = $keyLine })
            Skip-PIJsonSpace $State
            if ($State.I -ge $text.Length) { throw "unexpected end of text at line $($State.Line)" }
            if ($text[$State.I] -eq ',') { $State.I++; continue }
            if ($text[$State.I] -eq '}') { $State.I++; break }
            throw "expected ',' or '}' at line $($State.Line)"
        }
        $State.Depth--
        return $node
    }
    if ($ch -eq '[') {
        if (++$State.Depth -gt $script:PIMaxJsonDepth) { throw "nested deeper than $script:PIMaxJsonDepth levels" }
        $node = New-PINode -Type array -Line $line
        $State.I++
        Skip-PIJsonSpace $State
        if ($State.I -lt $text.Length -and $text[$State.I] -eq ']') { $State.I++; $State.Depth--; return $node }
        while ($true) {
            Skip-PIJsonSpace $State
            $node.Items.Add((Read-PIJsonValue $State))
            Skip-PIJsonSpace $State
            if ($State.I -ge $text.Length) { throw "unexpected end of text at line $($State.Line)" }
            if ($text[$State.I] -eq ',') { $State.I++; continue }
            if ($text[$State.I] -eq ']') { $State.I++; break }
            throw "expected ',' or ']' at line $($State.Line)"
        }
        $State.Depth--
        return $node
    }
    if ($ch -eq '"') { return New-PINode -Type string -Line $line -Value (Read-PIJsonString $State) }
    $start = $State.I
    # Double quotes: in single quotes the backticks would be literal and t, r, n would end a word.
    while ($State.I -lt $text.Length -and ",]} `t`r`n".IndexOf($text[$State.I]) -lt 0) { $State.I++ }
    $word = $text.Substring($start, $State.I - $start)
    if ($word -ceq 'true' -or $word -ceq 'false') { return New-PINode -Type bool -Line $line -Value $word }
    if ($word -ceq 'null') { return New-PINode -Type null -Line $line -Value $null }
    if ($word -match '^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?$') { return New-PINode -Type number -Line $line -Value $word }
    throw "unexpected '$(Format-PIConstruct -Text $word -MaxLength 20)' at line $line"
}

function Read-PIJsonString {
    param($State)
    $text = $State.T
    $State.I++
    $builder = [System.Text.StringBuilder]::new()
    while ($true) {
        if ($State.I -ge $text.Length) { throw "string without closing quote at line $($State.Line)" }
        $ch = $text[$State.I]
        if ($ch -eq '"') { $State.I++; break }
        if ($ch -eq "`n") { throw "line break inside a string at line $($State.Line)" }
        if ($ch -eq '\') {
            $State.I++
            if ($State.I -ge $text.Length) { throw "string without closing quote at line $($State.Line)" }
            $escape = $text[$State.I]
            switch -CaseSensitive ($escape) {
                'n' { $null = $builder.Append("`n") }
                't' { $null = $builder.Append("`t") }
                'r' { $null = $builder.Append("`r") }
                'b' { $null = $builder.Append("`b") }
                'f' { $null = $builder.Append("`f") }
                'u' {
                    if ($State.I + 4 -ge $text.Length) { throw "bad \u escape at line $($State.Line)" }
                    $hex = $text.Substring($State.I + 1, 4)
                    if ($hex -notmatch '^[0-9a-fA-F]{4}$') { throw "bad \u escape at line $($State.Line)" }
                    $null = $builder.Append([char][Convert]::ToInt32($hex, 16))
                    $State.I += 4
                }
                default {
                    if ('"\/'.IndexOf($escape) -lt 0) { throw "bad escape \$escape at line $($State.Line)" }
                    $null = $builder.Append($escape)
                }
            }
            $State.I++
            continue
        }
        $null = $builder.Append($ch)
        $State.I++
    }
    $builder.ToString()
}

function Get-PINode {
    <#
    .SYNOPSIS
    Follows member names down from a node. $null when a step is missing.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Node, [string[]] $Path = @())
    $current = $Node
    foreach ($name in $Path) {
        if ($null -eq $current -or $current.Type -ne 'object' -or -not $current.Members.Contains($name)) { return $null }
        $current = $current.Members[$name]
    }
    $current
}

function Get-PINodeText {
    <#
    .SYNOPSIS
    The text of a scalar node; $null for objects, arrays, null and a missing node.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Node)
    if ($null -eq $Node -or $Node.Type -in 'object', 'array', 'null') { return $null }
    [string]$Node.Value
}

function Get-PINodeItem {
    <#
    .SYNOPSIS
    The items of an array node; a single other node as a list of one; nothing for $null.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Node)
    if ($null -eq $Node) { return }
    if ($Node.Type -eq 'array') { $Node.Items } else { $Node }
}

function Get-PINodeString {
    <#
    .SYNOPSIS
    Every string in a node tree with its line, keys excluded.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Node)
    if ($null -eq $Node) { return }
    switch ($Node.Type) {
        'object' { foreach ($member in $Node.Members.Values) { Get-PINodeString -Node $member } }
        'array' { foreach ($item in $Node.Items) { Get-PINodeString -Node $item } }
        'string' { [pscustomobject]@{ Value = [string]$Node.Value; Line = $Node.Line } }
    }
}

function ConvertFrom-PINode {
    <#
    .SYNOPSIS
    A node tree as plain hashtables, arrays and strings (numbers and booleans as text).
    #>
    [CmdletBinding()]
    param([AllowNull()] $Node)
    if ($null -eq $Node) { return $null }
    switch ($Node.Type) {
        'object' {
            $map = [ordered]@{}
            foreach ($key in $Node.Members.Keys) { $map[$key] = ConvertFrom-PINode -Node $Node.Members[$key] }
            return $map
        }
        'array' { return , @($Node.Items | ForEach-Object { ConvertFrom-PINode -Node $_ }) }
        'null' { return $null }
        default { return [string]$Node.Value }
    }
}
