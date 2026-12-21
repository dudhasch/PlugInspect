# GitHub workflow commands that put findings on the file and line in a pull request.

function Format-PIAnnotation {
    <#
    .SYNOPSIS
    One workflow command line for a finding: ::<level> file=<path>,line=<line>,title=<title>::<message>
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [ValidateSet('error', 'warning', 'notice')] [string] $Level,
        [Parameter(Mandatory)] $Finding
    )

    # Format-PIConstruct puts each part on one line and caps its length; the escape functions
    # then make the line safe as a workflow command.
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($text in (Format-PIConstruct -Text ([string]$Finding.Why) -MaxLength 300), (Format-PIConstruct -Text ([string]$Finding.Note) -MaxLength 300)) {
        if ($text) { $parts.Add($text) }
    }
    $construct = Format-PIConstruct -Text ([string]$Finding.Construct)
    if ($construct) { $parts.Add("Construct: $construct") }
    $fix = Format-PIConstruct -Text ([string]$Finding.Fix) -MaxLength 300
    if ($fix) { $parts.Add("Fix: $fix") }

    $properties = [System.Collections.Generic.List[string]]::new()
    if ($Finding.Path) {
        $properties.Add('file=' + (ConvertTo-PIAnnotationProperty -Text ([string]$Finding.Path)))
        $properties.Add('line=' + (Get-PILineNumber -Value $Finding.Line))
    }
    $title = Format-PIConstruct -Text "PlugInspect $($Finding.RuleId) $($Finding.Name)" -MaxLength 120
    $properties.Add('title=' + (ConvertTo-PIAnnotationProperty -Text $title))

    '::' + $Level + ' ' + ($properties -join ',') + '::' + (ConvertTo-PIAnnotationData -Text ($parts -join ' -- '))
}

function Write-PIAnnotation {
    <#
    .SYNOPSIS
    Writes one GitHub workflow command per finding to the output stream, and nothing else.
    .DESCRIPTION
    Blocking findings become errors. Other unsuppressed findings that are new or lie in a
    touched plugin (in any plugin when the scan has no pull request context) become warnings
    from medium upwards and notices for low. Findings elsewhere in the repository and
    suppressed findings get no annotation; they are in the report.
    GitHub shows only the first 10 errors and 10 warnings of a step, so errors come first and
    the most severe first within each level.
    .PARAMETER Max
    Number of annotations written. When there are more, one notice says how many are left.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [object] $Result,
        [ValidateRange(0, 10000)] [int] $Max = 30
    )

    $view = Get-PIResultView -Result $Result
    $queue = [System.Collections.Generic.List[object]]::new()
    foreach ($finding in $view.Blocking) { $queue.Add(@{ Level = 'error'; Finding = $finding }) }
    # New and Other are each sorted; sorted together, low severity comes last, after every warning.
    foreach ($finding in @(Get-PIOrderedFinding -Finding (@($view.New) + @($view.Other)))) {
        $level = if ([int]$script:PISeverityRank[[string]$finding.Severity] -ge 2) { 'warning' } else { 'notice' }
        $queue.Add(@{ Level = $level; Finding = $finding })
    }

    $written = 0
    foreach ($entry in $queue) {
        if ($written -ge $Max) { break }
        Write-Output (Format-PIAnnotation -Level $entry.Level -Finding $entry.Finding)
        $written++
    }
    $left = $queue.Count - $written
    if ($left -gt 0) {
        $text = if ($left -eq 1) { '1 more finding is in the job summary.' } else { "$left more findings are in the job summary." }
        Write-Output "::notice title=PlugInspect::$text"
    }
}
