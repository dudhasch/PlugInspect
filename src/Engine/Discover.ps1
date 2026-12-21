# The scan context, file records, and what kind of thing each file is.

$script:PILanguageByExtension = @{
    '.ps1' = 'PowerShell'; '.psm1' = 'PowerShell'; '.psd1' = 'PowerShell'
    '.sh' = 'Shell'; '.bash' = 'Shell'; '.zsh' = 'Shell'; '.ksh' = 'Shell'; '.command' = 'Shell'
    '.py' = 'Python'; '.pyw' = 'Python'
    '.js' = 'JavaScript'; '.mjs' = 'JavaScript'; '.cjs' = 'JavaScript'
}
# Executable text in languages PlugInspect does not parse; each such file is reported (PI002).
$script:PIUnsupportedExtensions = @('.ts', '.tsx', '.mts', '.cts', '.jsx', '.bat', '.cmd', '.rb', '.pl', '.pm', '.php', '.lua', '.vbs', '.vbe',
    '.wsf', '.jse', '.hta', '.groovy', '.scpt', '.applescript', '.fish', '.awk', '.tcl', '.r', '.go', '.rs', '.java', '.kts', '.cs', '.csx', '.fsx', '.nu')
# Files that mark the folder holding them as a standalone item (a skill, hook, server or monitor
# that is not part of a plugin). A marker inside a folder of this name marks the folder above.
$script:PIItemMarkers = @('skill.md', 'hooks.json', '.mcp.json', 'mcp.json', '.lsp.json', 'lsp.json', 'monitors.json')
$script:PIItemMarkerFolders = @('hooks', 'monitors')
# Top-level folders of a repository's own tooling. Like folders whose name starts with a dot
# and files at the root, they are never standalone items.
$script:PIToolingFolders = @('scripts', 'tools', 'test', 'tests', 'docs')
$script:PILanguageByInterpreter = @{
    'sh' = 'Shell'; 'bash' = 'Shell'; 'zsh' = 'Shell'; 'dash' = 'Shell'; 'ksh' = 'Shell'; 'ash' = 'Shell'
    'pwsh' = 'PowerShell'; 'powershell' = 'PowerShell'
    'python' = 'Python'; 'python3' = 'Python'; 'python2' = 'Python'; 'py' = 'Python'
    'node' = 'JavaScript'; 'nodejs' = 'JavaScript'; 'bun' = 'JavaScript'; 'deno' = 'JavaScript'
}

function New-PIContext {
    <#
    .SYNOPSIS
    A new scan context. Every rule and parser gets it passed in.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Root, [hashtable] $Config = (Read-PIConfig -Text ''))
    @{
        Root          = $Root
        Config        = $Config
        Files         = [ordered]@{}
        Plugins       = [ordered]@{}
        Findings      = [System.Collections.Generic.List[object]]::new()
        FindingKeys   = [System.Collections.Generic.HashSet[string]]::new()
        Inventory     = [System.Collections.Generic.List[object]]::new()
        InventoryKeys = [System.Collections.Generic.HashSet[string]]::new()
        Analysed      = [System.Collections.Generic.HashSet[string]]::new()
        Notes         = [System.Collections.Generic.List[string]]::new()
        Python        = $null
        RequirePython = $false
    }
}

function New-PIFileRecord {
    <#
    .SYNOPSIS
    A file record. With -Text the record is in memory only and nothing is read from disk.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [AllowNull()] [AllowEmptyString()] [string] $Text,
        [string[]] $PluginRoot = @(),
        [string[]] $ItemRoot = @(),
        [string[]] $DocPath = @()
    )
    $file = [pscustomobject]@{
        Path       = $Path.Replace('\', '/')
        Plugin     = $null
        PluginRoot = ''
        Rel        = $Path.Replace('\', '/')
        Kind       = ''
        Language   = ''
        Text       = $null
        Loaded     = $false
        Skipped    = ''
        IsDoc      = $false
        Bin        = $false
        Item       = $false
        Auto       = $false
        ReachedBy  = $null
    }
    $file.ReachedBy = [System.Collections.Generic.List[string]]::new()
    if ($PSBoundParameters.ContainsKey('Text')) {
        $file.Text = if ($null -eq $Text) { '' } else { $Text.Replace("`r`n", "`n") }
        $file.Loaded = $true
    }
    Resolve-PIFile -File $file -PluginRoot $PluginRoot -ItemRoot $ItemRoot -DocPath $DocPath
    $file
}

function Resolve-PIFile {
    <#
    .SYNOPSIS
    Sets Plugin, PluginRoot, Rel, Kind, Language, Bin, Item and IsDoc of a file record from its path.
    .PARAMETER PluginRoot
    Folders known to be plugins (they hold .claude-plugin/plugin.json). Without a match, the
    conventions plugins/<name>/ and library/<type>/<slug>/ apply.
    .PARAMETER ItemRoot
    Folders of standalone items, from Get-PIItemRoot. They count when no plugin and no library
    item holds the file; like a library item, each one is its own unit.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $File, [string[]] $PluginRoot = @(), [string[]] $ItemRoot = @(), [string[]] $DocPath = @())

    $path = $File.Path
    $root = ''
    foreach ($candidate in ($PluginRoot | Sort-Object Length -Descending)) {
        if ($candidate -and $path.StartsWith("$candidate/", [System.StringComparison]::Ordinal)) { $root = $candidate; break }
    }
    $isPlugin = [bool]$root -or ($PluginRoot -contains '')
    if (-not $root) {
        if ($path -match '^(plugins/[^/]+)/') { $root = $Matches[1]; $isPlugin = $true }
        elseif ($path -match '^(library/[^/]+/[^/]+)/') { $root = $Matches[1] }
    }
    $isItem = $false
    if (-not $root) {
        foreach ($candidate in ($ItemRoot | Sort-Object Length -Descending)) {
            if ($candidate -and $path.StartsWith("$candidate/", [System.StringComparison]::Ordinal)) { $root = $candidate; $isItem = $true; break }
        }
    }
    $File.PluginRoot = $root
    $File.Item = $isItem
    $File.Plugin = if ($root -match '^library/' -or $isItem) { $root } elseif ($root) { ($root -split '/')[-1] } elseif ($isPlugin) { '.' } else { $null }
    $File.Rel = if ($root) { $path.Substring($root.Length + 1) } else { $path }

    $rel = $File.Rel.ToLowerInvariant()
    $name = ($rel -split '/')[-1]
    $extension = if ($name -match '(\.[^./]+)$') { $Matches[1] } else { '' }
    $isDocPath = Test-PIGlob -Path $path -Glob $DocPath
    $kind = ''
    if ($path -match '(^|/)\.claude-plugin/marketplace\.json$') { $kind = 'marketplace' }
    elseif ($rel -eq '.claude-plugin/plugin.json') { $kind = 'manifest' }
    elseif ($path -match '^library/settings/' -and $extension -eq '.json') { $kind = 'settings-snippet' }
    elseif ($name -eq 'hooks.json') { $kind = 'hooks' }
    elseif ($name -in '.mcp.json', 'mcp.json') { $kind = 'mcp' }
    elseif ($name -in '.lsp.json', 'lsp.json') { $kind = 'lsp' }
    elseif ($name -eq 'monitors.json') { $kind = 'monitors' }
    elseif ($isPlugin -and $rel -eq 'settings.json') { $kind = 'plugin-settings' }
    elseif ($name -eq 'skill.md') { $kind = 'skill' }
    elseif ($isPlugin -and $rel -match '^agents/.+\.md$') { $kind = 'agent' }
    elseif ($isPlugin -and $rel -match '^commands/.+\.md$') { $kind = 'command' }
    elseif ($isPlugin -and $rel -match '^output-styles/.+\.md$') { $kind = 'output-style' }
    elseif ($rel -match '^skills/[^/]+/.+\.(md|mdc|txt)$') { $kind = 'skill-file' }
    elseif ($path -match '^library/(rules|instructions|agent-memory)/' -and $extension -in '.md', '.mdc', '.txt') { $kind = 'library-prompt' }
    elseif ($name -in 'package.json', 'package-lock.json', 'npm-shrinkwrap.json', 'bun.lock') { $kind = 'npm' }
    elseif ($name -match '^requirements[^/]*\.txt$') { $kind = 'pyreq' }
    elseif ($isItem -and $extension -eq '.json' -and $name -match '^settings([.-][^/]*)?\.json$') { $kind = 'settings-snippet' }
    elseif ($isItem -and $extension -in '.md', '.mdc' -and -not $isDocPath) {
        # A standalone agent or command is a Markdown file in a folder of that name, at any depth.
        $folders = "/$($path.ToLowerInvariant())"
        $kind = if ($folders -match '/agents/') { 'agent' } elseif ($folders -match '/commands/') { 'command' } elseif ($folders -match '/output-styles/') { 'output-style' } else { 'skill-file' }
    }

    $language = ''
    if ($script:PILanguageByExtension.ContainsKey($extension)) { $language = $script:PILanguageByExtension[$extension] }
    elseif ($script:PIUnsupportedExtensions -contains $extension) { $language = 'Unsupported' }
    if ($language -and -not $kind) { $kind = 'script' }

    $File.Kind = $kind
    $File.Language = $language
    $File.Bin = $isPlugin -and $rel -match '^bin/'
    $File.IsDoc = $kind -in '', 'skill-file', 'library-prompt' -and $isDocPath
}

function Test-PIToolingPath {
    <#
    .SYNOPSIS
    True for a path of the repository's own tooling: a file at the root, under a folder whose
    name starts with a dot (.github, .claude), or under a top-level scripts, tools, test(s) or
    docs folder. Such files are never part of a standalone item.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $Path)
    $parts = @($Path -split '/')
    if ($parts.Count -lt 2) { return $true }
    if ($script:PIToolingFolders -contains $parts[0].ToLowerInvariant()) { return $true }
    for ($i = 0; $i -lt $parts.Count - 1; $i++) { if ($parts[$i].StartsWith('.')) { return $true } }
    $false
}

function Get-PIItemRoot {
    <#
    .SYNOPSIS
    The folders of standalone items: items that are neither in a plugin nor in library/.
    .DESCRIPTION
    Two sources. The configuration's itemRoots globs name folders directly. With detectItems on
    (the default), a folder is also recognised by its content: a SKILL.md, hooks.json, .mcp.json,
    .lsp.json or monitors.json marks the folder that holds it, or the folder above when the file
    sits in a folder named hooks or monitors. Folders of the repository's own tooling and
    documentation are never recognised by content. A folder inside another item is part of it.
    Returns objects with Path and Source (config or content), sorted by path.
    #>
    [CmdletBinding()]
    param([string[]] $Path = @(), [string[]] $PluginRoot = @(), [hashtable] $Config = (Read-PIConfig -Text ''))

    $taken = {
        param([string] $Folder)
        if ($Folder -match '^plugins/[^/]+(/|$)' -or $Folder -match '^library/[^/]+/[^/]+(/|$)') { return $true }
        foreach ($root in $PluginRoot) {
            if ($root -eq '' -or $Folder -eq $root -or $Folder.StartsWith("$root/", [System.StringComparison]::Ordinal)) { return $true }
        }
        $false
    }
    $found = [ordered]@{}
    if ($Config.itemRoots) {
        foreach ($file in $Path) {
            $parts = @($file -split '/')
            for ($depth = 1; $depth -lt $parts.Count; $depth++) {
                $folder = $parts[0..($depth - 1)] -join '/'
                if ($found.Contains($folder)) { break }
                if (Test-PIGlob -Path $folder -Glob $Config.itemRoots) {
                    if (-not (& $taken $folder)) { $found[$folder] = 'config' }
                    break
                }
            }
        }
    }
    if ($Config.detectItems) {
        foreach ($file in $Path) {
            $parts = @($file -split '/')
            if ($script:PIItemMarkers -notcontains $parts[-1].ToLowerInvariant()) { continue }
            if (Test-PIToolingPath -Path $file) { continue }
            if (Test-PIGlob -Path $file -Glob $Config.docPaths) { continue }
            $folderParts = @($parts | Select-Object -SkipLast 1)
            if ($folderParts.Count -gt 1 -and $script:PIItemMarkerFolders -contains $folderParts[-1].ToLowerInvariant()) { $folderParts = @($folderParts | Select-Object -SkipLast 1) }
            $folder = $folderParts -join '/'
            if (-not $folder -or $found.Contains($folder) -or (& $taken $folder)) { continue }
            $found[$folder] = 'content'
        }
    }
    # an item inside another item is part of the outer one
    $roots = @($found.Keys | Sort-Object Length, { $_ })
    $kept = [System.Collections.Generic.List[string]]::new()
    foreach ($root in $roots) {
        if (-not ($kept | Where-Object { $root.StartsWith("$_/", [System.StringComparison]::Ordinal) })) { $kept.Add($root) }
    }
    foreach ($root in ($kept | Sort-Object -CaseSensitive)) { [pscustomobject]@{ Path = $root; Source = $found[$root] } }
}

function Get-PIShebangLanguage {
    <#
    .SYNOPSIS
    The language a #! line names: PowerShell, Shell, Python, JavaScript, 'Unsupported' for any
    other interpreter, '' when the text has no #! line.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)
    if ([string]::IsNullOrEmpty($Text) -or -not $Text.StartsWith('#!')) { return '' }
    $end = $Text.IndexOf("`n")
    $line = if ($end -lt 0) { $Text } else { $Text.Substring(0, $end) }
    $words = @($line.Substring(2).Trim() -split '\s+' | Where-Object { $_ })
    if (-not $words) { return 'Unsupported' }
    $program = Get-PICommandBaseName $words[0]
    if ($program -eq 'env') {
        $rest = @($words | Select-Object -Skip 1 | Where-Object { $_ -notmatch '^-' -and $_ -notmatch '=' })
        $program = if ($rest) { Get-PICommandBaseName $rest[0] } else { '' }
    }
    $program = $program -replace '[\d.]+$', ''
    if ($script:PILanguageByInterpreter.ContainsKey($program)) { return $script:PILanguageByInterpreter[$program] }
    'Unsupported'
}

function Resolve-PIPluginPath {
    <#
    .SYNOPSIS
    Resolves a path that a plugin's configuration names, relative to the plugin root.
    Returns the repository path, or $null when it leaves the plugin.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()] [string] $PluginRoot, [Parameter(Mandatory)] [AllowEmptyString()] [string] $Reference)

    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($part in ($Reference.Replace('\', '/') -split '/')) {
        if ($part -eq '' -or $part -eq '.') { continue }
        if ($part -eq '..') {
            if ($parts.Count -eq 0) { return $null }
            $parts.RemoveAt($parts.Count - 1)
            continue
        }
        $parts.Add($part)
    }
    if ($Reference -match '^([A-Za-z]:|[/\\~])') { return $null }
    $inside = $parts -join '/'
    if (-not $inside) { return $PluginRoot }
    if ($PluginRoot) { "$PluginRoot/$inside" } else { $inside }
}
