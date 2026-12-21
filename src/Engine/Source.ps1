# Where file names and file content come from. Content is only ever read as bytes and text.

$script:PISkipFolders = @('.git', 'node_modules')

function Get-PIFileList {
    <#
    .SYNOPSIS
    Paths of the files to scan, relative to the root, with forward slashes. In a git work tree:
    tracked files and untracked files that are not ignored. Elsewhere: every file.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Root)

    $paths = $null
    if (Test-Path -LiteralPath (Join-Path $Root '.git')) {
        $output = & git -C $Root -c core.quotepath=off ls-files -z --cached --others --exclude-standard 2>$null
        if ($LASTEXITCODE -eq 0) {
            $paths = @(($output -join "`n") -split "`0" | Where-Object { $_ })
        }
    }
    if ($null -eq $paths) {
        $prefix = (Resolve-Path -LiteralPath $Root).Path.TrimEnd('\', '/').Length + 1
        $paths = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue |
                ForEach-Object { $_.FullName.Substring($prefix).Replace('\', '/') })
    }
    $paths | Where-Object {
        $parts = $_ -split '/'
        -not ($parts | Where-Object { $script:PISkipFolders -contains $_ }) -and (Test-Path -LiteralPath (Join-Path $Root $_) -PathType Leaf)
    } | Sort-Object -Unique -CaseSensitive
}

function Read-PIFileText {
    <#
    .SYNOPSIS
    Reads a file as UTF-8 text. Returns a record with Text ($null when the file is binary or
    over the size limit) and Skipped (the reason).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $FullPath)

    $info = [System.IO.FileInfo]::new($FullPath)
    if ($info.Length -gt $script:PIMaxFileBytes) {
        return [pscustomobject]@{ Text = $null; Skipped = "larger than $([int]($script:PIMaxFileBytes / 1MB)) MiB" }
    }
    $bytes = [System.IO.File]::ReadAllBytes($FullPath)
    $probe = [Math]::Min($bytes.Length, 8000)
    for ($i = 0; $i -lt $probe; $i++) {
        if ($bytes[$i] -eq 0) { return [pscustomobject]@{ Text = $null; Skipped = 'binary' } }
    }
    $text = [System.Text.UTF8Encoding]::new($false, $false).GetString($bytes)
    if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) { $text = $text.Substring(1) }
    [pscustomobject]@{ Text = $text.Replace("`r`n", "`n"); Skipped = '' }
}

function Get-PIText {
    <#
    .SYNOPSIS
    The text of a file record, read once. $null for binary and oversized files.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] $File)
    if (-not $File.Loaded) {
        $read = Read-PIFileText -FullPath (Join-Path $Context.Root $File.Path)
        $File.Text = $read.Text
        $File.Skipped = $read.Skipped
        $File.Loaded = $true
    }
    $File.Text
}

function Export-PIGitRef {
    <#
    .SYNOPSIS
    Writes the tree of a git revision into a new temporary folder and returns its path. The
    files are unpacked from an archive; nothing is checked out and no hook or filter runs.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Repository, [Parameter(Mandatory)] [string] $Ref)

    $commit = (& git -C $Repository rev-parse --verify --quiet "$Ref^{commit}" 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $commit) { throw "git revision '$Ref' not found in $Repository." }
    $target = Join-Path ([System.IO.Path]::GetTempPath()) ("pluginspect-tree-" + [guid]::NewGuid().ToString('n'))
    $null = New-Item -ItemType Directory -Path $target -Force
    $zip = Join-Path $target '.tree.zip'
    & git -C $Repository -c core.autocrlf=false archive --format=zip -o $zip $commit 2>$null
    if ($LASTEXITCODE -ne 0) { throw "git archive of '$Ref' failed." }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $target)
    Remove-Item -LiteralPath $zip -Force
    $target
}

function Get-PIChangedFile {
    <#
    .SYNOPSIS
    Paths that differ between the merge base of a revision and the work tree or HEAD.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Repository, [Parameter(Mandatory)] [string] $BaseRef)

    $base = (& git -C $Repository merge-base $BaseRef HEAD 2>$null)
    if ($LASTEXITCODE -ne 0 -or -not $base) { throw "No merge base between '$BaseRef' and HEAD." }
    # A list that is empty because git failed would look like "nothing changed", and then no
    # finding would block. Each call is checked, so a failure stops the scan instead.
    $output = & git -C $Repository -c core.quotepath=off diff --name-only -z --no-renames $base 2>$null
    if ($LASTEXITCODE -ne 0) { throw "git diff against '$BaseRef' failed (exit code $LASTEXITCODE); the changed files are unknown." }
    $untracked = & git -C $Repository -c core.quotepath=off ls-files -z --others --exclude-standard 2>$null
    if ($LASTEXITCODE -ne 0) { throw "git ls-files failed (exit code $LASTEXITCODE); the changed files are unknown." }
    [pscustomobject]@{
        MergeBase = [string]$base
        Paths     = @((($output -join "`n") + "`0" + ($untracked -join "`n")) -split "`0" | Where-Object { $_ } | Sort-Object -Unique)
    }
}
