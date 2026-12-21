<#
.SYNOPSIS
Posts a PlugInspect report as one comment on a pull request, or rewrites the comment a
previous run left. Needs the GitHub CLI and a token with pull-requests: write in GH_TOKEN.

.DESCRIPTION
The comment is recognised by the marker on the first line of the report and by its author,
github-actions[bot], so a person quoting the marker is never overwritten. The report text is
sent from the file; it is never written to the log.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Repository,
    [Parameter(Mandatory)] [string] $PullRequest,
    [Parameter(Mandatory)] [string] $ReportPath
)

$ErrorActionPreference = 'Stop'
$marker = '<!-- pluginspect-report -->'

if ($Repository -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') { throw "Not a repository name: $Repository" }
if ($PullRequest -notmatch '^\d+$') { throw "Not a pull request number: $PullRequest" }
if (-not (Test-Path -LiteralPath $ReportPath -PathType Leaf)) { throw "Report not found: $ReportPath" }
$first = Get-Content -LiteralPath $ReportPath -TotalCount 1
if ($first -ne $marker) { throw "The report does not start with the marker $marker; refusing to post it." }
if ((Get-Item -LiteralPath $ReportPath).Length -gt 65536) { throw 'The report is longer than a GitHub comment may be (65,536 characters).' }

$query = '.[] | select(.user.login == "github-actions[bot]") | select(.body | startswith("' + $marker + '")) | .id'
$ids = @(gh api "repos/$Repository/issues/$PullRequest/comments" --paginate --jq $query)
if ($LASTEXITCODE -ne 0) { throw 'Listing the pull request comments failed. The job needs pull-requests: write.' }
$id = $ids | Select-Object -First 1
if ($id) { gh api "repos/$Repository/issues/comments/$id" -X PATCH -F "body=@$ReportPath" | Out-Null }
else { gh api "repos/$Repository/issues/$PullRequest/comments" -F "body=@$ReportPath" | Out-Null }
if ($LASTEXITCODE -ne 0) { throw 'Posting the report comment failed.' }
