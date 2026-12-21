<#
.SYNOPSIS
Scans a Claude plugin marketplace repository for dangerous behaviour. Static: it reads files
and never runs them.

.DESCRIPTION
Run it from the root of the repository to scan, or pass -Path. It prints the findings, can
write a Markdown report, SARIF and JSON, and ends with exit code 1 when a finding blocks
(severity at or above failOn, not suppressed). Exit code 2 means PlugInspect itself could not
run. Configuration and suppressions are read from the scanned repository:
.github/pluginspect.json and .github/pluginspect-suppressions.json.

.PARAMETER Path
Root of the repository to scan. Default: the current folder.

.PARAMETER Ref
Scan this git revision instead of the files in the folder. The tree is unpacked from git
objects into a temporary folder; nothing is checked out.

.PARAMETER BaseRef
Compare with the merge base of this revision: findings and inventory that are absent there
are marked as new, and the changed files decide which plugins the run may block on.

.PARAMETER ChangedFile
Paths the pull request changes, when they are known from elsewhere (the GitHub API). Without
-BaseRef and -ChangedFile there is no pull request context and every finding can block.

.PARAMETER FailOn
Overrides failOn of the configuration: none, low, medium, high or critical.

.PARAMETER ReportPath
Write the Markdown report (job summary, pull request comment) to this file.

.PARAMETER SarifPath
Write SARIF 2.1.0 to this file.

.PARAMETER JsonPath
Write findings and inventory as JSON to this file.

.PARAMETER BlobUrl
Base of links to files in the report, e.g. https://github.com/owner/repo/blob/<sha>.

.PARAMETER Annotations
Write GitHub workflow annotations. On by default inside GitHub Actions.

.PARAMETER Offline
Never download: fail when a pinned assembly is not restored yet.

.PARAMETER RequirePython
Fail when Python 3 is missing instead of reporting .py files as not analysed.

.PARAMETER PassThru
Return the result object instead of setting an exit code.

.EXAMPLE
./src/Invoke-PlugInspect.ps1

.EXAMPLE
./src/Invoke-PlugInspect.ps1 -Path ../marketplace -BaseRef origin/main -ReportPath out/report.md -SarifPath out/pluginspect.sarif
#>
[CmdletBinding()]
param(
    [string] $Path = '.',
    [string] $Ref,
    [string] $BaseRef,
    [string[]] $ChangedFile,
    [string] $Config = '.github/pluginspect.json',
    [string] $Suppressions = '.github/pluginspect-suppressions.json',
    [ValidateSet('', 'none', 'low', 'medium', 'high', 'critical')] [string] $FailOn = '',
    [string] $ReportPath,
    [string] $SarifPath,
    [string] $JsonPath,
    [string] $BlobUrl,
    [int] $ReportMaxLength = 65000,
    [switch] $Annotations,
    [switch] $Offline,
    [switch] $RequirePython,
    [switch] $Quiet,
    [switch] $PassThru
)

$ErrorActionPreference = 'Stop'
$temporary = [System.Collections.Generic.List[string]]::new()

function Read-TreeFile {
    # Text of a file in a tree, or $null.
    param([string] $Tree, [string] $Relative)
    $full = Join-Path $Tree $Relative
    if (Test-Path -LiteralPath $full -PathType Leaf) { return [System.IO.File]::ReadAllText($full) }
    $null
}

try {
    if ($PSVersionTable.PSVersion -lt [version]'7.4') { throw "PlugInspect needs PowerShell 7.4 or later; this is $($PSVersionTable.PSVersion)." }
    Import-Module (Join-Path $PSScriptRoot 'PlugInspect.psm1') -Force
    Initialize-PIAssembly -Offline:$Offline

    $repository = (Resolve-Path -LiteralPath $Path).Path
    $tree = $repository
    if ($Ref) {
        $tree = Export-PIGitRef -Repository $repository -Ref $Ref
        $temporary.Add($tree)
    }

    $configText = Read-TreeFile $tree $Config
    $settings = Read-PIConfig -Text $configText -Name $Config
    if ($FailOn) { $settings.failOn = $FailOn }
    $arguments = @{ Root = $tree; Config = $settings; ConfigPath = $Config; SuppressionPath = $Suppressions; RequirePython = $RequirePython }

    if ($BaseRef) {
        $head = if ($Ref) { $Ref } else { 'HEAD' }
        $mergeBase = (& git -C $repository merge-base $BaseRef $head 2>$null)
        if ($LASTEXITCODE -ne 0 -or -not $mergeBase) { throw "No merge base between '$BaseRef' and '$head'. Fetch the base branch (fetch-depth: 0), or pass -ChangedFile instead of -BaseRef." }
        $baseTree = Export-PIGitRef -Repository $repository -Ref $mergeBase
        $temporary.Add($baseTree)
        $baseConfigText = Read-TreeFile $baseTree $Config
        # The base is scanned with the configuration of the pull request, so that a changed
        # allowlist does not make old findings look new.
        $arguments.Base = Invoke-PIScan -Root $baseTree -Config $settings -ConfigPath $Config -SuppressionPath $Suppressions -RequirePython:$RequirePython
        $arguments.BaseSuppressionText = [string](Read-TreeFile $baseTree $Suppressions)
        $arguments.BaseConfigText = [string]$baseConfigText
        if (-not $PSBoundParameters.ContainsKey('ChangedFile')) {
            if ($Ref) {
                $names = & git -C $repository -c core.quotepath=off diff --name-only -z --no-renames $mergeBase $Ref 2>$null
                # An empty list after a failure would mean "nothing changed", and nothing would block.
                if ($LASTEXITCODE -ne 0) { throw "git diff between '$BaseRef' and '$Ref' failed (exit code $LASTEXITCODE); the changed files are unknown." }
                $ChangedFile = @(($names -join "`n") -split "`0" | Where-Object { $_ })
            }
            else { $ChangedFile = @((Get-PIChangedFile -Repository $repository -BaseRef $BaseRef).Paths) }
        }
    }
    if ($null -ne $ChangedFile) { $arguments.ChangedFile = @($ChangedFile) }

    $result = Invoke-PIScan @arguments
    # paths in reports are relative to the repository, whichever folder held the files
    $result.Root = $repository

    foreach ($target in @($ReportPath, $SarifPath, $JsonPath)) {
        if ($target) {
            $folder = Split-Path -Parent ([System.IO.Path]::GetFullPath($target))
            if ($folder -and -not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
        }
    }
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    if ($ReportPath) {
        $reportArguments = @{ Result = $result; MaxLength = $ReportMaxLength }
        if ($BlobUrl) { $reportArguments.BlobUrl = $BlobUrl }
        [System.IO.File]::WriteAllText([System.IO.Path]::GetFullPath($ReportPath), (ConvertTo-PIReport @reportArguments), $utf8)
    }
    if ($SarifPath) { [System.IO.File]::WriteAllText([System.IO.Path]::GetFullPath($SarifPath), (ConvertTo-PISarif -Result $result), $utf8) }
    if ($JsonPath) { [System.IO.File]::WriteAllText([System.IO.Path]::GetFullPath($JsonPath), (ConvertTo-PIJsonReport -Result $result), $utf8) }

    if (-not $Quiet) { Write-PIConsole -Result $result }
    if ($Annotations -or ($env:GITHUB_ACTIONS -eq 'true' -and -not $PSBoundParameters.ContainsKey('Annotations'))) {
        # Write-Host, not the output stream: with -PassThru the output stream carries the result.
        Write-PIAnnotation -Result $result | ForEach-Object { Write-Host $_ }
    }
    $blocking = [int]$result.Blocking
}
catch {
    $message = ($_.Exception.Message -replace '[\r\n]+', ' ')
    if ($env:GITHUB_ACTIONS -eq 'true') { Write-Host "::error title=PlugInspect::PlugInspect could not run: $($message.Replace('%', '%25'))" }
    else { Write-Host "PlugInspect could not run: $message" }
    if ($PassThru) { throw }
    exit 2
}
finally {
    foreach ($folder in $temporary) {
        Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($PassThru) { return $result }
if ($blocking -gt 0) { exit 1 }
exit 0
