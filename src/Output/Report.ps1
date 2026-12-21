# The Markdown report (job summary and sticky pull request comment) and the JSON report.
# Every piece of text from the scan goes through the functions in Escape.ps1.

$script:PIReportMarker = '<!-- pluginspect-report -->'
# Order and titles of the "What runs" tables.
$script:PIInventoryTitle = [ordered]@{
    'hook'         = 'Hooks'
    'mcp-server'   = 'MCP servers'
    'lsp-server'   = 'LSP servers'
    'monitor'      = 'Monitors'
    'status-line'  = 'Status line'
    'bang-command' = 'Commands that run on invocation (!)'
    'bin'          = 'Files in bin/'
    'sign-in'      = 'Sign-ins'
    'host'         = 'Hosts'
}

function Get-PIOrderedFinding {
    <#
    .SYNOPSIS
    Findings in report order: severity (critical first), then path, line, rule and
    fingerprint. The comparison is ordinal, so the order is the same on every system.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Finding)

    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Finding) { if ($null -ne $item) { $items.Add($item) } }
    if ($items.Count -eq 0) { return }
    $sorted = $items.ToArray()
    $keys = [string[]]::new($sorted.Length)
    for ($i = 0; $i -lt $sorted.Length; $i++) {
        $item = $sorted[$i]
        $rank = [int]$script:PISeverityRank[[string]$item.Severity]
        $keys[$i] = '{0}{1}{2}{1}{3:D10}{1}{4}{1}{5}' -f (9 - $rank), "`0", [string]$item.Path, (Get-PILineNumber -Value $item.Line),
        [string]$item.RuleId, [string]$item.Fingerprint
    }
    foreach ($index in (Get-PISortIndex -Key $keys)) { $sorted[$index] }
}

function Get-PISortIndex {
    <#
    .SYNOPSIS
    The positions of the keys in ordinal order. Equal keys keep their order. Ordinal, so the
    order does not depend on the language settings of the machine.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([AllowNull()] [AllowEmptyCollection()] [string[]] $Key)

    if ($null -eq $Key -or $Key.Length -eq 0) { return }
    # The position is made part of the key: sorting keys and items as a pair would sort a
    # copy of the items, and Array.Sort alone does not keep equal keys in order.
    $tagged = [string[]]::new($Key.Length)
    for ($i = 0; $i -lt $Key.Length; $i++) { $tagged[$i] = $Key[$i] + "`0" + $i.ToString('D10') }
    [array]::Sort($tagged, [System.StringComparer]::Ordinal)
    foreach ($entry in $tagged) { [int]$entry.Substring($entry.Length - 10) }
}

function Get-PILineNumber {
    <#
    .SYNOPSIS
    A line number that is at least 1, whatever the value was.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([AllowNull()] $Value)
    $line = $Value -as [int]
    if ($null -eq $line -or $line -lt 1) { return 1 }
    $line
}

function Get-PIResultView {
    <#
    .SYNOPSIS
    Sorts the findings of a scan result into the groups every output uses. Each finding is in
    exactly one group; the first that applies wins.
    .OUTPUTS
    Blocking, Suppressed, New (only with a base revision), Other (in touched plugins, or all
    remaining ones without pull request context), Elsewhere; each sorted. HasTouched, HasBase.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Result)

    $touched = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($name in $Result.Touched) { if ($name) { $null = $touched.Add([string]$name) } }
    $hasTouched = $touched.Count -gt 0
    $hasBase = [bool]$Result.HasBase

    $groups = @{}
    foreach ($name in 'Blocking', 'Suppressed', 'New', 'Other', 'Elsewhere') { $groups[$name] = [System.Collections.Generic.List[object]]::new() }
    foreach ($finding in @(Get-PIOrderedFinding -Finding @($Result.Findings))) {
        # A finding marked both blocking and suppressed is shown as blocking: the visible mistake.
        if ($finding.Blocking) { $groups.Blocking.Add($finding) }
        elseif ($finding.Suppressed) { $groups.Suppressed.Add($finding) }
        elseif ($hasBase -and $finding.New) { $groups.New.Add($finding) }
        elseif (-not $hasTouched -or ($finding.Plugin -and $touched.Contains([string]$finding.Plugin))) { $groups.Other.Add($finding) }
        else { $groups.Elsewhere.Add($finding) }
    }
    [pscustomobject]@{
        Blocking   = $groups.Blocking.ToArray()
        Suppressed = $groups.Suppressed.ToArray()
        New        = $groups.New.ToArray()
        Other      = $groups.Other.ToArray()
        Elsewhere  = $groups.Elsewhere.ToArray()
        Touched    = $touched
        HasTouched = $hasTouched
        HasBase    = $hasBase
    }
}

function Format-PICount {
    <#
    .SYNOPSIS
    "1 finding", "4 findings".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([int] $Count, [Parameter(Mandatory)] [string] $Singular, [string] $Plural = '')
    if (-not $Plural) { $Plural = $Singular + 's' }
    if ($Count -eq 1) { "1 $Singular" } else { "$Count $Plural" }
}

function Format-PIReportLocation {
    <#
    .SYNOPSIS
    "path:line" as code, linked to the file when a blob URL is known.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Path, [AllowNull()] $Line, [string] $BlobUrl = '', [switch] $Table)

    $name = [string]$Path
    $number = Get-PILineNumber -Value $Line
    $label = if ($name) { (Limit-PIText -Text $name -MaxLength 300) + ':' + $number } else { '' }
    if (-not $label) { return '' }
    $code = if ($Table) { ConvertTo-PIHtmlCode -Text $label } else { ConvertTo-PICodeSpan -Text $label }
    # No link for a path that had to be cut: the link would be longer than the cut saved.
    if ($BlobUrl -and $name.Length -le 300) {
        $uri = ConvertTo-PIUriPath -Path $name
        if ($uri) { return '[' + $code + '](' + $BlobUrl + '/' + $uri + '#L' + $number + ')' }
    }
    $code
}

function Format-PIReportFinding {
    <#
    .SYNOPSIS
    One blocking finding in full, with a suppression entry ready to paste.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Finding, [string] $BlobUrl = '')

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('#### ' + (ConvertTo-PIMarkdownText -Text (Limit-PIText -Text "$($Finding.RuleId) $($Finding.Name)" -MaxLength 120)))
    $lines.Add('')
    $lines.Add('- **Severity:** ' + (ConvertTo-PIMarkdownText -Text (Limit-PIText -Text ([string]$Finding.Severity) -MaxLength 20)))
    $location = Format-PIReportLocation -Path $Finding.Path -Line $Finding.Line -BlobUrl $BlobUrl
    if ($location) { $lines.Add('- **Location:** ' + $location) }
    if ($Finding.Plugin) { $lines.Add('- **Plugin:** ' + (ConvertTo-PICodeSpan -Text (Limit-PIText -Text ([string]$Finding.Plugin) -MaxLength 100))) }
    if ($Finding.Construct) { $lines.Add('- **Construct:** ' + (ConvertTo-PICodeSpan -Text (Limit-PIText -Text ([string]$Finding.Construct) -MaxLength 300))) }
    foreach ($part in @('Origin', 'Origin', 200), @('Why', 'Why', 500), @('Note', 'Note', 500), @('Fix', 'Fix', 500)) {
        $value = ConvertTo-PIMarkdownText -Text (Limit-PIText -Text ([string]$Finding.($part[1])) -MaxLength $part[2])
        if ($value) { $lines.Add('- **' + $part[0] + ':** ' + $value) }
    }

    $entry = [ordered]@{
        rule        = [string]$Finding.RuleId
        path        = [string]$Finding.Path
        fingerprint = [string]$Finding.Fingerprint
        reason      = ''
        approvedBy  = ''
    }
    $lines.Add('')
    $json = ConvertTo-PIJsonText -InputObject $entry
    if ($json.Length -gt 2000) {
        # A path of several thousand characters would crowd out the other findings.
        $lines.Add('_The suppression entry is not shown because the path is too long. Rule, path and fingerprint are in the JSON report._')
    }
    else {
        # The blank lines matter: after <summary> they hand the block back to Markdown, so the
        # fence is read as a code block, and before </details> they end that block.
        $lines.Add('<details>')
        $lines.Add('<summary>Suppression entry, if a maintainer accepts this finding</summary>')
        $lines.Add('')
        $lines.Add((ConvertTo-PICodeFence -Text $json -Language 'json'))
        $lines.Add('')
        $lines.Add('</details>')
    }
    $lines -join "`n"
}

function Get-PIReportRow {
    <#
    .SYNOPSIS
    The table rows of a list of findings, grouped by plugin. Each string starts with a line
    break and is one unit the report may keep or drop; the first row of a group carries the
    name of the plugin and the table header, so a table is never left without rows.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object[]] $Finding, [string] $BlobUrl = '', [switch] $Suppressed)

    $groups = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new([System.StringComparer]::Ordinal)
    foreach ($item in $Finding) {
        if ($null -eq $item) { continue }
        $plugin = [string]$item.Plugin
        if (-not $groups.ContainsKey($plugin)) { $groups[$plugin] = [System.Collections.Generic.List[object]]::new() }
        $groups[$plugin].Add($item)
    }
    $names = [string[]]@($groups.Keys)
    [array]::Sort($names, [System.StringComparer]::Ordinal)
    # Files that belong to no plugin (empty name) come last.
    $names = @($names | Where-Object { $_ }) + @($names | Where-Object { -not $_ })

    $last = if ($Suppressed) { 'Reason' } else { 'Why' }
    $header = "| Severity | Rule | Location | Construct | $last |`n|---|---|---|---|---|"
    foreach ($name in $names) {
        $title = if ($name) { '**Plugin** ' + (ConvertTo-PICodeSpan -Text (Limit-PIText -Text $name -MaxLength 100)) } else { '**Outside plugins**' }
        $first = $true
        foreach ($item in $groups[$name]) {
            $text = if ($Suppressed) { Limit-PIText -Text ([string]$item.SuppressReason) -MaxLength 500 }
            else { Limit-PIText -Text (("$($item.Why) $($item.Note)").Trim()) -MaxLength 600 }
            $cells = @(
                (ConvertTo-PIMarkdownText -Text (Limit-PIText -Text ([string]$item.Severity) -MaxLength 20)),
                (ConvertTo-PIMarkdownText -Text (Limit-PIText -Text "$($item.RuleId) $($item.Name)" -MaxLength 120)),
                (Format-PIReportLocation -Path $item.Path -Line $item.Line -BlobUrl $BlobUrl -Table),
                (ConvertTo-PIHtmlCode -Text (Limit-PIText -Text ([string]$item.Construct) -MaxLength 300)),
                (ConvertTo-PIMarkdownText -Text $text)
            )
            $row = '| ' + ($cells -join ' | ') + ' |'
            if ($first) { "`n`n$title`n`n$header`n$row"; $first = $false }
            else { "`n$row" }
        }
    }
}

function Get-PIReportInventoryRow {
    <#
    .SYNOPSIS
    The "What runs" tables, one per kind, as units like those of Get-PIReportRow.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [object[]] $Inventory, [switch] $MarkNew)

    $kinds = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new([System.StringComparer]::Ordinal)
    foreach ($item in $Inventory) {
        if ($null -eq $item) { continue }
        $kind = [string]$item.Kind
        if (-not $kinds.ContainsKey($kind)) { $kinds[$kind] = [System.Collections.Generic.List[object]]::new() }
        $kinds[$kind].Add($item)
    }
    $known = [string[]]@($script:PIInventoryTitle.Keys)
    $extra = [string[]]@($kinds.Keys | Where-Object { $_ -cnotin $known })
    [array]::Sort($extra, [System.StringComparer]::Ordinal)

    $header = if ($MarkNew) { "| Plugin | Location | What | New |`n|---|---|---|---|" } else { "| Plugin | Location | What |`n|---|---|---|" }
    foreach ($kind in @($known) + @($extra)) {
        if (-not $kinds.ContainsKey($kind)) { continue }
        $items = $kinds[$kind].ToArray()
        $keys = [string[]]::new($items.Length)
        for ($i = 0; $i -lt $items.Length; $i++) {
            $keys[$i] = '{0}{1}{2}{1}{3:D10}{1}{4}' -f [string]$items[$i].Plugin, "`0", [string]$items[$i].Path,
            (Get-PILineNumber -Value $items[$i].Line), [string]$items[$i].Summary
        }
        $items = @(foreach ($index in (Get-PISortIndex -Key $keys)) { $items[$index] })

        $title = if ($script:PIInventoryTitle.Contains($kind)) { $script:PIInventoryTitle[$kind] } else { ConvertTo-PIMarkdownText -Text (Limit-PIText -Text $kind -MaxLength 60) }
        $first = $true
        foreach ($item in $items) {
            $cells = [System.Collections.Generic.List[string]]::new()
            $cells.Add((ConvertTo-PIMarkdownText -Text (Limit-PIText -Text ([string]$item.Plugin) -MaxLength 100)))
            $cells.Add((Format-PIReportLocation -Path $item.Path -Line $item.Line -Table))
            $cells.Add((ConvertTo-PIHtmlCode -Text (Limit-PIText -Text ([string]$item.Summary) -MaxLength 300)))
            if ($MarkNew) { $cells.Add($(if ($item.New) { '**new**' } else { '' })) }
            $row = '| ' + ($cells -join ' | ') + ' |'
            if ($first) { "`n`n**$title** ($($items.Length))`n`n$header`n$row"; $first = $false }
            else { "`n$row" }
        }
    }
}

function New-PIReportSection {
    <#
    .SYNOPSIS
    One section of the report: a head, units that can be dropped from the end, and a foot.
    .PARAMETER Id
    1 to 6, the place of the section in the report; sections are dropped by this number.
    .PARAMETER More
    Line that replaces dropped units, with {0} for their number.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [int] $Id,
        [Parameter(Mandatory)] [string] $Head,
        [AllowNull()] [string[]] $Item,
        [string] $Foot = '',
        [string] $More = "`n`n_More entries that are not shown here: {0}._"
    )
    $items = [string[]]@($Item | Where-Object { $_ })
    $size = $Head.Length + $Foot.Length
    foreach ($text in $items) { $size += $text.Length }
    @{ Id = $Id; Head = $Head; Items = $items; Foot = $Foot; More = $More; Size = $size }
}

function Join-PIReportSection {
    <#
    .SYNOPSIS
    Puts the report together within a maximum length.
    .DESCRIPTION
    When everything fits, that is the report. Otherwise section 6 goes, then section 5, then
    units are dropped from the end of what remains (section 4 first) until it fits. Only
    whole units are dropped (a table row, a finding, a collapsed block), so no code span,
    table row or <details> is ever cut, and a line at the end says the report was shortened.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $Preamble,
        [AllowNull()] [object[]] $Section,
        [Parameter(Mandatory)] [string] $Trailer,
        [Parameter(Mandatory)] [int] $MaxLength
    )

    $sections = @($Section | Where-Object { $null -ne $_ })
    foreach ($cut in 7, 6, 5) {
        $kept = @($sections | Where-Object { $_.Id -lt $cut })
        $shortened = $kept.Count -lt $sections.Count
        $size = $Preamble.Length
        foreach ($part in $kept) { $size += $part.Size }
        if ($shortened) { $size += $Trailer.Length }
        if ($size -gt $MaxLength) { continue }
        $builder = [System.Text.StringBuilder]::new($Preamble, $size)
        foreach ($part in $kept) {
            $null = $builder.Append($part.Head)
            foreach ($text in $part.Items) { $null = $builder.Append($text) }
            $null = $builder.Append($part.Foot)
        }
        if ($shortened) { $null = $builder.Append($Trailer) }
        return $builder.ToString()
    }

    $builder = [System.Text.StringBuilder]::new($Preamble)
    $budget = $MaxLength - $Preamble.Length - $Trailer.Length
    foreach ($part in @($sections | Where-Object { $_.Id -lt 5 })) {
        if ($part.Size -le $budget) {
            $null = $builder.Append($part.Head)
            foreach ($text in $part.Items) { $null = $builder.Append($text) }
            $null = $builder.Append($part.Foot)
            $budget -= $part.Size
            continue
        }
        # This section is the one that gets shortened; everything after it is dropped.
        $total = $part.Items.Length
        $room = $budget - $part.Head.Length - $part.Foot.Length - ($part.More -f $total).Length
        $count = 0
        while ($count -lt $total -and $part.Items[$count].Length -le $room) {
            $room -= $part.Items[$count].Length
            $count++
        }
        # Even with no room for a single unit, the heading and the count of what is missing stay.
        if ($room -ge 0) {
            $null = $builder.Append($part.Head)
            for ($i = 0; $i -lt $count; $i++) { $null = $builder.Append($part.Items[$i]) }
            $null = $builder.Append(($part.More -f ($total - $count)))
            $null = $builder.Append($part.Foot)
        }
        break
    }
    $text = $builder.Append($Trailer).ToString()
    if ($text.Length -le $MaxLength) { return $text }
    # Cannot happen with the minimum of -MaxLength, but the limit holds whatever comes.
    $script:PIReportMarker + "`n## PlugInspect`n`nThe report does not fit here. The full report is in the job summary and in the report artifact of this run."
}

function ConvertTo-PIReport {
    <#
    .SYNOPSIS
    The Markdown report of a scan, used as job summary and as the sticky pull request comment.
    .PARAMETER Result
    The scan result (see docs/internals.md).
    .PARAMETER BlobUrl
    Address of the scanned revision, such as https://github.com/owner/repo/blob/<sha>.
    Locations become links to <BlobUrl>/<path>#L<line>.
    .PARAMETER MaxLength
    Upper limit in characters. A comment on GitHub holds 65,536.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [string] $BlobUrl = '',
        [ValidateRange(1000, [int]::MaxValue)] [int] $MaxLength = 65000
    )

    $link = $BlobUrl.TrimEnd('/')
    if ($link -and -not (Test-PIMatch -Text $link -Pattern '^https?://[A-Za-z0-9._~/:%@+-]+\z' -CaseSensitive)) {
        # The address goes into every link unescaped, so only plain URL characters are accepted.
        Write-Warning 'PlugInspect: -BlobUrl is not a plain http(s) address; the report is written without links.'
        $link = ''
    }

    $view = Get-PIResultView -Result $Result
    $others = $view.New.Length + $view.Other.Length
    $blocking = $view.Blocking.Length
    $where = if ($view.HasTouched) { ' in the plugins this pull request touches' } else { '' }

    $verdict = if ($blocking -gt 0 -and $others -gt 0) { "$(Format-PICount -Count $blocking -Singular 'blocking finding'), $(Format-PICount -Count $others -Singular 'other')$where." }
    elseif ($blocking -gt 0) { "$(Format-PICount -Count $blocking -Singular 'blocking finding')$where." }
    elseif ($others -gt 0) { "$(Format-PICount -Count $others -Singular 'finding')$where, none blocking." }
    else { "No findings$where." }

    $failOn = ConvertTo-PIMarkdownText -Text (Limit-PIText -Text ([string]$Result.FailOn) -MaxLength 20)
    $scope = if ([string]$Result.BlockScope -eq 'touched') { 'in touched plugins' } else { 'anywhere in the repository' }
    $blocks = if (-not $failOn -or $failOn -eq 'none') { 'Nothing blocks.' } else { "Blocks on $failOn findings $scope." }
    $version = ConvertTo-PIMarkdownText -Text (Limit-PIText -Text ([string]$Result.ToolVersion) -MaxLength 30)
    $files = Format-PICount -Count ($Result.FilesScanned -as [int]) -Singular 'file'
    $tool = if ($version) { "PlugInspect $version" } else { 'PlugInspect' }
    $preamble = "$($script:PIReportMarker)`n## PlugInspect`n`n**$verdict**`n`n$files scanned by $tool. $blocks"

    $sections = [System.Collections.Generic.List[object]]::new()

    # 1. Blocking
    if ($blocking -gt 0) {
        $items = foreach ($finding in $view.Blocking) { "`n`n" + (Format-PIReportFinding -Finding $finding -BlobUrl $link) }
        $sections.Add((New-PIReportSection -Id 1 -Head "`n`n### Blocking" -Item @($items) -More "`n`n**More blocking findings that are not shown here: {0}.**"))
    }

    # 2. Suppressions and configuration changed in this pull request
    $changes = @($Result.SuppressionChanges | Where-Object { $null -ne $_ })
    if ($changes.Count -gt 0 -or $Result.ConfigChanged) {
        $title = if ($changes.Count -gt 0) { 'Suppressions changed in this pull request' } else { 'Configuration changed in this pull request' }
        $head = "`n`n### $title`n`nA maintainer must agree to these."
        if ($Result.ConfigChanged) { $head += ' The PlugInspect configuration file changed in this pull request.' }
        $rows = [System.Collections.Generic.List[string]]::new()
        if ($changes.Count -gt 0) {
            $head += "`n`n| Rule | Path | Fingerprint | Reason | Approved by | Expires |`n|---|---|---|---|---|---|"
            $keys = [string[]]::new($changes.Count)
            for ($i = 0; $i -lt $changes.Count; $i++) {
                $keys[$i] = '{0}{1}{2}{1}{3}{1}{4}' -f [string]$changes[$i].Rule, "`0", [string]$changes[$i].Path, [string]$changes[$i].Fingerprint, [string]$changes[$i].Reason
            }
            $changes = @(foreach ($index in (Get-PISortIndex -Key $keys)) { $changes[$index] })
            foreach ($entry in $changes) {
                $expires = if ($entry.Expires -is [datetime]) { $entry.Expires.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) }
                else { ConvertTo-PIMarkdownText -Text (Limit-PIText -Text ([string]$entry.Expires) -MaxLength 30) }
                $fingerprint = if ($entry.Fingerprint) { ConvertTo-PIHtmlCode -Text (Limit-PIText -Text ([string]$entry.Fingerprint) -MaxLength 80) }
                else { '_none: every finding of this rule in the file_' }
                $cells = @(
                    (ConvertTo-PIMarkdownText -Text (Limit-PIText -Text ([string]$entry.Rule) -MaxLength 40)),
                    (ConvertTo-PIHtmlCode -Text (Limit-PIText -Text ([string]$entry.Path) -MaxLength 300)),
                    $fingerprint,
                    (ConvertTo-PIMarkdownText -Text (Limit-PIText -Text ([string]$entry.Reason) -MaxLength 500)),
                    (ConvertTo-PIMarkdownText -Text (Limit-PIText -Text ([string]$entry.ApprovedBy) -MaxLength 100)),
                    $expires
                )
                $rows.Add("`n| " + ($cells -join ' | ') + ' |')
            }
        }
        $sections.Add((New-PIReportSection -Id 2 -Head $head -Item $rows.ToArray()))
    }

    # 3. New in this pull request
    if ($view.New.Length -gt 0) {
        $items = Get-PIReportRow -Finding $view.New -BlobUrl $link
        $sections.Add((New-PIReportSection -Id 3 -Head "`n`n### New in this pull request" -Item @($items) -More "`n`n_More findings that are not shown here: {0}._"))
    }

    # 4. Other findings in touched plugins, or all remaining findings without pull request context
    if ($view.Other.Length -gt 0) {
        $title = if ($view.HasTouched) { 'Other findings in touched plugins' } else { 'Findings' }
        $items = Get-PIReportRow -Finding $view.Other -BlobUrl $link
        $sections.Add((New-PIReportSection -Id 4 -Head "`n`n### $title" -Item @($items) -More "`n`n_More findings that are not shown here: {0}._"))
    }

    # 5. What runs
    $inventory = @($Result.Inventory | Where-Object { $null -ne $_ -and (-not $view.HasTouched -or ($_.Plugin -and $view.Touched.Contains([string]$_.Plugin))) })
    if ($inventory.Count -gt 0) {
        $items = Get-PIReportInventoryRow -Inventory $inventory -MarkNew:$view.HasBase
        $sections.Add((New-PIReportSection -Id 5 -Head "`n`n### What runs" -Item @($items)))
    }

    # 6. Collapsed: findings elsewhere, suppressed findings, notes. A <summary> holds only our own text.
    if ($view.Elsewhere.Length -gt 0) {
        $items = Get-PIReportRow -Finding $view.Elsewhere -BlobUrl $link
        $head = "`n`n<details>`n<summary>$(Format-PICount -Count $view.Elsewhere.Length -Singular 'finding') elsewhere in the repository</summary>"
        $sections.Add((New-PIReportSection -Id 6 -Head $head -Item @($items) -Foot "`n`n</details>"))
    }
    if ($view.Suppressed.Length -gt 0) {
        $items = Get-PIReportRow -Finding $view.Suppressed -BlobUrl $link -Suppressed
        $head = "`n`n<details>`n<summary>$(Format-PICount -Count $view.Suppressed.Length -Singular 'suppressed finding')</summary>"
        $sections.Add((New-PIReportSection -Id 6 -Head $head -Item @($items) -Foot "`n`n</details>"))
    }
    $notes = @($Result.Notes | ForEach-Object { ConvertTo-PIMarkdownText -Text (Limit-PIText -Text ([string]$_) -MaxLength 500) } | Where-Object { $_ })
    if ($notes.Count -gt 0) {
        $items = for ($i = 0; $i -lt $notes.Count; $i++) { $(if ($i -eq 0) { "`n`n- " } else { "`n- " }) + $notes[$i] }
        $head = "`n`n<details>`n<summary>$(Format-PICount -Count $notes.Count -Singular 'note')</summary>"
        $sections.Add((New-PIReportSection -Id 6 -Head $head -Item @($items) -Foot "`n`n</details>"))
    }

    $trailer = "`n`n_This report was shortened to fit. The full report is in the job summary and in the report artifact of this run._"
    Join-PIReportSection -Preamble $preamble -Section $sections.ToArray() -Trailer $trailer -MaxLength $MaxLength
}

function ConvertTo-PIStableValue {
    <#
    .SYNOPSIS
    A value ready for ConvertTo-Json with a fixed order: the keys of every dictionary sorted.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value, [int] $Depth = 0)

    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -or $Value -is [bool] -or $Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) { return $Value }
    if ($Value -is [datetime]) { return $Value.ToString('yyyy-MM-ddTHH:mm:ss', [cultureinfo]::InvariantCulture) }
    if ($Depth -ge 8) { return [string]$Value }
    if ($Value -is [System.Collections.IDictionary]) {
        $keys = [string[]]@($Value.Keys | ForEach-Object { [string]$_ })
        [array]::Sort($keys, [System.StringComparer]::Ordinal)
        $map = [ordered]@{}
        foreach ($key in $keys) { $map[$key] = ConvertTo-PIStableValue -Value $Value[$key] -Depth ($Depth + 1) }
        return $map
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) { $list.Add((ConvertTo-PIStableValue -Value $item -Depth ($Depth + 1))) }
        return , $list.ToArray()
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $map = [ordered]@{}
        foreach ($property in ($Value.PSObject.Properties | Sort-Object { $_.Name } -Culture '')) { $map[$property.Name] = ConvertTo-PIStableValue -Value $property.Value -Depth ($Depth + 1) }
        return $map
    }
    [string]$Value
}

function ConvertTo-PIJsonReport {
    <#
    .SYNOPSIS
    The scan result as JSON text for scripts: toolVersion, findings, inventory,
    suppressionChanges, summary, configChanged, notes. Property names in camelCase, findings
    in report order, pure ASCII. The values are the scanned text itself, not escaped for any
    display: whoever shows them must escape them.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [object] $Result)

    $ordered = @(Get-PIOrderedFinding -Finding @($Result.Findings))
    $bySeverity = [ordered]@{ critical = 0; high = 0; medium = 0; low = 0 }
    $counts = @{ blocking = 0; suppressed = 0; new = 0 }
    $findings = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $ordered) {
        if ($item.Blocking) { $counts.blocking++ }
        if ($item.Suppressed) { $counts.suppressed++ }
        else {
            if ($item.New) { $counts.new++ }
            $level = ([string]$item.Severity).ToLowerInvariant()
            if ($bySeverity.Contains($level)) { $bySeverity[$level]++ }
        }
        $findings.Add([ordered]@{
                ruleId         = [string]$item.RuleId
                name           = [string]$item.Name
                severity       = [string]$item.Severity
                path           = [string]$item.Path
                line           = Get-PILineNumber -Value $item.Line
                column         = [Math]::Max(0, [int]($item.Column -as [int]))
                construct      = [string]$item.Construct
                why            = [string]$item.Why
                fix            = [string]$item.Fix
                note           = [string]$item.Note
                plugin         = if ($item.Plugin) { [string]$item.Plugin } else { $null }
                origin         = [string]$item.Origin
                inInstructions = [bool]$item.InInstructions
                fingerprint    = [string]$item.Fingerprint
                new            = [bool]$item.New
                suppressed     = [bool]$item.Suppressed
                suppressReason = [string]$item.SuppressReason
                blocking       = [bool]$item.Blocking
            })
    }

    $inventory = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Result.Inventory) {
        if ($null -eq $item) { continue }
        $detail = ConvertTo-PIStableValue -Value $item.Detail
        $inventory.Add([ordered]@{
                kind    = [string]$item.Kind
                plugin  = if ($item.Plugin) { [string]$item.Plugin } else { $null }
                path    = [string]$item.Path
                line    = Get-PILineNumber -Value $item.Line
                summary = [string]$item.Summary
                detail  = if ($detail -is [System.Collections.IDictionary]) { $detail } else { [ordered]@{} }
                new     = [bool]$item.New
            })
    }

    $changes = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Result.SuppressionChanges) {
        if ($null -eq $item) { continue }
        $changes.Add([ordered]@{
                rule        = [string]$item.Rule
                path        = [string]$item.Path
                fingerprint = [string]$item.Fingerprint
                reason      = [string]$item.Reason
                approvedBy  = [string]$item.ApprovedBy
                expires     = if ($item.Expires -is [datetime]) { $item.Expires.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } elseif ($item.Expires) { [string]$item.Expires } else { $null }
            })
    }

    $document = [ordered]@{
        toolVersion        = [string]$Result.ToolVersion
        findings           = $findings.ToArray()
        inventory          = $inventory.ToArray()
        suppressionChanges = $changes.ToArray()
        summary            = [ordered]@{
            filesScanned = [int]($Result.FilesScanned -as [int])
            findings     = $ordered.Count
            # Counts by severity leave out suppressed findings.
            bySeverity   = $bySeverity
            suppressed   = $counts.suppressed
            new          = $counts.new
            blocking     = $counts.blocking
            failOn       = [string]$Result.FailOn
            blockScope   = [string]$Result.BlockScope
            hasBase      = [bool]$Result.HasBase
            touched      = [string[]]@($Result.Touched | Where-Object { $_ } | ForEach-Object { [string]$_ })
        }
        configChanged      = [bool]$Result.ConfigChanged
        notes              = [string[]]@($Result.Notes | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
    }
    ConvertTo-PIJsonText -InputObject $document
}
