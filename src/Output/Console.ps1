# The listing for a terminal. Nothing from a scanned file reaches the terminal unfiltered: an
# escape character in a file name or a reason could move the cursor and rewrite what is shown.
# In a workflow the same lines go to the job log, where a line that starts with "::" is a
# command to the runner. So every line begins with text of our own, never with scanned text.

$script:PIConsoleColour = @{ critical = 'Magenta'; high = 'Red'; medium = 'Yellow'; low = 'Cyan' }

function Test-PIConsoleColour {
    <#
    .SYNOPSIS
    True when the listing may use colour: the host can show it, NO_COLOR is not set and
    PowerShell is not set to plain text.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    if ($env:NO_COLOR) { return $false }
    if ($PSStyle -and [string]$PSStyle.OutputRendering -eq 'PlainText') { return $false }
    try { [bool]$Host.UI.SupportsVirtualTerminal } catch { $false }
}

function Write-PIConsole {
    <#
    .SYNOPSIS
    Writes the findings of a scan to the host as plain text: grouped by plugin, one block per
    finding, suppressed findings as a count, and totals on the last line.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [object] $Result)

    $colour = Test-PIConsoleColour
    $all = @(Get-PIOrderedFinding -Finding @($Result.Findings))
    $shown = @($all | Where-Object { $_.Blocking -or -not $_.Suppressed })
    $suppressed = $all.Count - $shown.Count

    $version = ConvertTo-PIConsoleText -Text (Limit-PIText -Text ([string]$Result.ToolVersion) -MaxLength 30)
    Write-Host "PlugInspect $version, $(Format-PICount -Count ($Result.FilesScanned -as [int]) -Singular 'file') scanned"

    $groups = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new([System.StringComparer]::Ordinal)
    foreach ($finding in $shown) {
        $plugin = [string]$finding.Plugin
        if (-not $groups.ContainsKey($plugin)) { $groups[$plugin] = [System.Collections.Generic.List[object]]::new() }
        $groups[$plugin].Add($finding)
    }
    $names = [string[]]@($groups.Keys)
    [array]::Sort($names, [System.StringComparer]::Ordinal)
    $names = @($names | Where-Object { $_ }) + @($names | Where-Object { -not $_ })

    $count = @{ critical = 0; high = 0; medium = 0; low = 0 }
    $blocking = 0
    foreach ($name in $names) {
        Write-Host ''
        Write-Host $(if ($name) { 'Plugin ' + (ConvertTo-PIConsoleText -Text (Limit-PIText -Text $name -MaxLength 100)) } else { 'Outside plugins' })
        foreach ($finding in $groups[$name]) {
            $severity = ([string]$finding.Severity).ToLowerInvariant()
            if ($count.ContainsKey($severity)) { $count[$severity]++ }
            if ($finding.Blocking) { $blocking++ }

            $rule = ConvertTo-PIConsoleText -Text (Limit-PIText -Text "$($finding.RuleId) $($finding.Name)" -MaxLength 120)
            $location = (ConvertTo-PIConsoleText -Text ([string]$finding.Path)) + ':' + (Get-PILineNumber -Value $finding.Line)
            $rest = "  $rule  $location"
            if ($finding.Blocking) { $rest += '  [blocking]' }
            if ($Result.HasBase -and $finding.New) { $rest += '  [new]' }
            # The severity starts the line, so only the four known words are printed.
            $label = '  ' + $(if ($count.ContainsKey($severity)) { $severity } else { 'other' }).PadRight(8)
            if ($colour -and $script:PIConsoleColour.ContainsKey($severity)) {
                Write-Host $label -ForegroundColor $script:PIConsoleColour[$severity] -NoNewline
                Write-Host $rest
            }
            else { Write-Host ($label + $rest) }

            # Format-PIConstruct shows control characters as <U+XXXX>; ConvertTo-PIConsoleText
            # also covers the invisible characters outside the basic plane.
            $construct = ConvertTo-PIConsoleText -Text (Format-PIConstruct -Text ([string]$finding.Construct))
            if ($construct) { Write-Host "      > $construct" }
            $why = ConvertTo-PIConsoleText -Text (Format-PIConstruct -Text ("$($finding.Why) $($finding.Note)") -MaxLength 600)
            if ($why) { Write-Host "      Why: $why" }
            $fix = ConvertTo-PIConsoleText -Text (Format-PIConstruct -Text ([string]$finding.Fix) -MaxLength 300)
            if ($fix) { Write-Host "      Fix: $fix" }
        }
    }

    Write-Host ''
    foreach ($note in $Result.Notes) {
        $text = ConvertTo-PIConsoleText -Text (Format-PIConstruct -Text ([string]$note) -MaxLength 500)
        if ($text) { Write-Host "Note: $text" }
    }
    if ($suppressed -gt 0) { Write-Host "$(Format-PICount -Count $suppressed -Singular 'suppressed finding') not listed." }
    $totals = "$(Format-PICount -Count $shown.Count -Singular 'finding'): $($count.critical) critical, $($count.high) high, $($count.medium) medium, $($count.low) low. $blocking blocking."
    if ($colour -and $blocking -gt 0) { Write-Host $totals -ForegroundColor Red } else { Write-Host $totals }
}
