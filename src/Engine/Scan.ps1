# The scan: list files, classify them, run the rule families in dependency order, apply
# suppressions, decide what blocks.

$script:PIToolVersion = '0.1.0'
# ! commands that only read: the short list of the design. Anything that can write (an
# --output option, a branch or tag deletion, a remote change) or read arbitrary files is not on it.
$script:PIReadOnlyBang = '^\s*(' +
'git\s+(status|rev-parse|describe|ls-files)\b[^|;&<>`$]*|' +
'git\s+(diff|log|show)\b(?![^|;&<>`$]*--output)[^|;&<>`$]*|' +
'git\s+branch(\s+(--show-current|-a|-r|-v|-vv|--list|--all|--remotes))*|' +
'git\s+remote(\s+-v|\s+get-url\s+[\w./-]+)?|' +
'git\s+tag(\s+(-l|--list))?|' +
'git\s+config\s+--get\s+[\w.-]+|' +
'ls\b[^|;&<>`$]*|pwd|date\b[^|;&<>`$]*|' +
'gh\s+(pr|issue|repo|run)\s+(view|list|status|diff)\b[^|;&<>`$]*' +
')\s*$'
$script:PIFenceLanguage = @{
    'bash' = 'Shell'; 'sh' = 'Shell'; 'shell' = 'Shell'; 'zsh' = 'Shell'; 'console' = 'Shell'; 'shellsession' = 'Shell'
    'powershell' = 'PowerShell'; 'pwsh' = 'PowerShell'; 'ps1' = 'PowerShell'; 'ps' = 'PowerShell'
    'python' = 'Python'; 'py' = 'Python'; 'python3' = 'Python'
    'javascript' = 'JavaScript'; 'js' = 'JavaScript'; 'node' = 'JavaScript'; 'mjs' = 'JavaScript'
}
$script:PIPromptKinds = @('skill', 'agent', 'command', 'output-style', 'skill-file', 'library-prompt')

function Invoke-PIPromptFile {
    # Header, ! commands, prompt rules and code blocks of one prompt file. Returns the paths it links to.
    param($Context, $File)

    $text = Get-PIText -Context $Context -File $File
    if ($null -eq $text) { return @() }
    $frontmatter = Get-PIFrontmatter -Text $text
    Invoke-PIHeaderRules -Context $Context -File $File -Frontmatter $frontmatter
    $body = $frontmatter.Body
    $offset = $frontmatter.BodyLine - 1
    $scope = New-PIScope -File $File -LineOffset $offset
    $links = [System.Collections.Generic.List[string]]::new()
    $markdown = $null
    if (Get-Command -Name Get-PIMarkdown -ErrorAction SilentlyContinue) {
        try { $markdown = Get-PIMarkdown -Text $body }
        catch {
            $rule = if (Test-PINestingLimit -Message $_.Exception.Message) { 'PI005' } else { 'PI001' }
            New-PIFinding -Context $Context -Scope $scope -Rule $rule -Line 1 -Construct $File.Path -Note "The Markdown could not be read: $(Format-PIConstruct -Text $_.Exception.Message -MaxLength 120)"
        }
    }

    # commands that run when the skill or command is invoked
    if ($File.Kind -in 'skill', 'command' -and (Get-Command -Name Get-PIBangCommand -ErrorAction SilentlyContinue)) {
        $shell = if ($frontmatter.Data) { Get-PINodeText -Node (Get-PINode $frontmatter.Data 'shell') } else { '' }
        foreach ($bang in @(Get-PIBangCommand -Text $body)) {
            $bangScope = New-PIScope -File $File -LineOffset ($offset + $bang.Line - 1) -Origin '! command' -Auto -Role bang
            Add-PIInventory -Context $Context -File $File -Kind 'bang-command' -Summary $bang.Command -Line ($offset + $bang.Line)
            if (-not (Test-PIMatch -Text $bang.Command -Pattern $script:PIReadOnlyBang)) {
                New-PIFinding -Context $Context -Scope $bangScope -Rule 'PI110' -Line 1 -Construct $bang.Command
            }
            $null = Invoke-PICommandAnalysis -Context $Context -Scope $bangScope -Text $bang.Command -Shell $shell
        }
    }

    if (Get-Command -Name Invoke-PIPromptRules -ErrorAction SilentlyContinue) {
        if ($markdown) { Invoke-PIPromptRules -Context $Context -Scope $scope -Text $body -Markdown $markdown }
        else { Invoke-PIPromptRules -Context $Context -Scope $scope -Text $body }
    }
    if ($markdown) {
        foreach ($block in $markdown.CodeBlocks) {
            if ($block.Bang -or -not $script:PIFenceLanguage.ContainsKey([string]$block.Info)) { continue }
            $blockScope = New-PIScope -File $File -LineOffset ($offset + $block.Line - 1) -Origin 'code block' -InInstructions
            $null = Invoke-PIScriptAnalysis -Context $Context -Scope $blockScope -Language $script:PIFenceLanguage[[string]$block.Info] -Text ([string]$block.Text)
        }
        $folder = $File.Path -replace '/?[^/]+$', ''
        foreach ($link in $markdown.Links) {
            $url = [string]$link.Url
            if (-not $url -or $url -match '^[a-z][a-z0-9+.-]*:|^#|^//') { continue }
            # relative to the file's folder; it may climb with ../ but must stay inside the plugin
            $target = Resolve-PIPluginPath -PluginRoot '' -Reference ("$folder/" + (($url -split '[#?]')[0]))
            if ($target -and (-not $File.PluginRoot -or $target.StartsWith("$($File.PluginRoot)/", [System.StringComparison]::Ordinal))) { $links.Add($target) }
        }
    }
    , $links.ToArray()
}

function Find-PIUnanalysedFile {
    <#
    .SYNOPSIS
    Scripts and prompt files that no rule looked at: outside every plugin, library item and
    standalone item, and not the repository's own tooling or documentation. Returns Path and
    What (script or prompt).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context)

    foreach ($file in @($Context.Files.Values)) {
        if ($file.Plugin -or $file.IsDoc -or $file.Kind -notin '', 'script') { continue }
        if ((Test-PIToolingPath -Path $file.Path) -or (Test-PIGlob -Path $file.Path -Glob $Context.Config.docPaths)) { continue }
        $name = ($file.Path -split '/')[-1]
        if ($file.Language) { [pscustomobject]@{ Path = $file.Path; What = 'script' }; continue }
        if ($name -notmatch '\.') {
            if (Get-PIShebangLanguage -Text (Get-PIText -Context $Context -File $file)) { [pscustomobject]@{ Path = $file.Path; What = 'script' } }
            continue
        }
        if ($name -match '\.(md|mdc)$') {
            # a prompt file starts with a header; plain Markdown is documentation
            $text = Get-PIText -Context $Context -File $file
            if ($null -ne $text -and $text -match '^---[ \t]*\n') { [pscustomobject]@{ Path = $file.Path; What = 'prompt' } }
        }
    }
}

function Invoke-PIScan {
    <#
    .SYNOPSIS
    Scans a tree and returns the result object that the output functions take.
    .PARAMETER Root
    Folder to scan.
    .PARAMETER Virtual
    Instead of a folder: a table of path to text, held in memory (tests use this).
    .PARAMETER Config
    Parsed configuration. Default: read from ConfigPath in the tree.
    .PARAMETER ChangedFile
    Paths the pull request changes. Without this parameter there is no pull request context,
    and every finding can block.
    .PARAMETER Base
    The result of scanning the base revision; findings and inventory absent there are marked New.
    .PARAMETER BaseSuppressionText
    The suppression file of the base revision, to list entries the pull request adds or changes.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Root')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Root')] [string] $Root,
        [Parameter(Mandatory, ParameterSetName = 'Virtual')] [hashtable] $Virtual,
        [hashtable] $Config,
        [string] $ConfigPath = '.github/pluginspect.json',
        [string] $SuppressionPath = '.github/pluginspect-suppressions.json',
        [AllowNull()] [string[]] $ChangedFile,
        $Base,
        [AllowNull()] [string] $BaseSuppressionText,
        [AllowNull()] [string] $BaseConfigText,
        [switch] $RequirePython,
        [datetime] $Today = [datetime]::UtcNow.Date
    )

    $isVirtual = $PSCmdlet.ParameterSetName -eq 'Virtual'
    $rootPath = if ($isVirtual) { Join-Path ([System.IO.Path]::GetTempPath()) 'pluginspect-virtual' } else { (Resolve-Path -LiteralPath $Root).Path }
    $paths = if ($isVirtual) { @($Virtual.Keys | ForEach-Object { $_.Replace('\', '/') } | Sort-Object -CaseSensitive) } else { @(Get-PIFileList -Root $rootPath) }
    $readPlain = {
        param([string] $Path)
        if ($isVirtual) { if ($Virtual.ContainsKey($Path)) { return [string]$Virtual[$Path] } else { return $null } }
        $full = Join-Path $rootPath $Path
        if (Test-Path -LiteralPath $full -PathType Leaf) { return (Read-PIFileText -FullPath $full).Text }
        $null
    }

    $configText = & $readPlain $ConfigPath
    if (-not $Config) { $Config = Read-PIConfig -Text $configText -Name $ConfigPath }
    $context = New-PIContext -Root $rootPath -Config $Config
    $context.RequirePython = [bool]$RequirePython

    # plugin roots: every folder that holds .claude-plugin/plugin.json
    $pluginRoots = @($paths | Where-Object { $_ -match '(^|/)\.claude-plugin/plugin\.json$' } | ForEach-Object { ($_ -replace '/?\.claude-plugin/plugin\.json$', '') })
    # standalone items: skills, hooks, servers and other components outside plugins and library/
    $items = @(Get-PIItemRoot -Path $paths -PluginRoot $pluginRoots -Config $Config)
    $itemRoots = @($items | ForEach-Object Path)
    if ($items.Count) {
        $byContent = @($items | Where-Object Source -eq 'content').Count
        $byConfig = $items.Count - $byContent
        $parts = @()
        if ($byContent) { $parts += "$byContent recognised by their content" }
        if ($byConfig) { $parts += "$byConfig named in itemRoots" }
        $context.Notes.Add("Standalone items outside plugins and library/: $($items.Count) ($($parts -join ', ')).")
    }
    foreach ($path in $paths) {
        $arguments = @{ Path = $path; PluginRoot = $pluginRoots; ItemRoot = $itemRoots; DocPath = $Config.docPaths }
        if ($isVirtual) { $arguments.Text = [string]$Virtual[$path] }
        $context.Files[$path] = New-PIFileRecord @arguments
    }
    $files = @($context.Files.Values)

    # 1. manifests: they declare where components live
    foreach ($file in $files | Where-Object Kind -eq 'manifest') { Invoke-PIManifestRules -Context $context -File $file }

    # 2. what runs by itself
    foreach ($file in @($context.Files.Values)) {
        switch ($file.Kind) {
            'hooks' { Invoke-PIHookRules -Context $context -File $file -Node (Read-PIJsonFile -Context $context -File $file) }
            'mcp' { Invoke-PIServerRules -Context $context -File $file -Node (Read-PIJsonFile -Context $context -File $file) -Kind mcp }
            'lsp' { Invoke-PIServerRules -Context $context -File $file -Node (Read-PIJsonFile -Context $context -File $file) -Kind lsp }
            'monitors' { Invoke-PIMonitorRules -Context $context -File $file -Node (Read-PIJsonFile -Context $context -File $file) }
            'plugin-settings' { Invoke-PIPluginSettingsRules -Context $context -File $file }
            'settings-snippet' {
                # not named $root: that is the -Root parameter, a string
                $document = Read-PIJsonFile -Context $context -File $file
                if ($document -and $document.Type -eq 'object') {
                    $scope = New-PIScope -File $file -Origin 'settings snippet'
                    if (Get-Command -Name Invoke-PISettingsRules -ErrorAction SilentlyContinue) { Invoke-PISettingsRules -Context $context -Scope $scope -Node $document }
                    Invoke-PIHookRules -Context $context -File $file -Node (Get-PINode $document 'hooks') -Where 'settings hook'
                    $servers = Get-PINode $document 'mcpServers'
                    if ($servers) { Invoke-PIServerRules -Context $context -File $file -Node $servers -Kind mcp -Where 'settings' }
                }
            }
            'marketplace' {
                $document = Read-PIJsonFile -Context $context -File $file
                if ($document) {
                    if (Get-Command -Name Invoke-PIMarketplaceRules -ErrorAction SilentlyContinue) { Invoke-PIMarketplaceRules -Context $context -File $file }
                    foreach ($entry in @(Get-PINodeItem -Node (Get-PINode $document 'plugins'))) {
                        if ($entry.Type -eq 'object') {
                            $name = Get-PINodeText -Node (Get-PINode $entry 'name')
                            Invoke-PIManifestRules -Context $context -File $file -Node $entry -Where "marketplace entry $name"
                        }
                    }
                }
            }
        }
    }

    # 3. prompt files; documentation counts once a prompt file links to it
    $queue = [System.Collections.Generic.Queue[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($file in @($context.Files.Values)) {
        if ($script:PIPromptKinds -contains $file.Kind -and -not $file.IsDoc) { $queue.Enqueue($file) }
    }
    while ($queue.Count) {
        $file = $queue.Dequeue()
        if (-not $seen.Add($file.Path)) { continue }
        $linked = Invoke-PIPromptFile $context $file
        foreach ($target in $linked) {
            if (-not $context.Files.Contains($target)) { continue }
            $record = $context.Files[$target]
            if ($record.Plugin -ne $file.Plugin -or $seen.Contains($record.Path)) { continue }
            if ($record.Path -match '\.(md|mdc|txt)$' -and ($record.IsDoc -or -not $record.Kind)) {
                $record.IsDoc = $false
                if (-not $record.Kind) { $record.Kind = 'skill-file' }
                $queue.Enqueue($record)
            }
            elseif ($record.Kind -eq 'script' -and -not $record.ReachedBy.Contains('instructions')) { $record.ReachedBy.Add('instructions') }
        }
    }

    # 4. scripts, now that it is known which of them run by themselves
    #    Only what belongs to a plugin, a library item or a standalone item: that is what reaches
    #    users' machines. Anything else that looks like a script or a prompt is reported by PI006.
    #    The repository's own tooling (scripts/, .github/) is not marketplace content.
    foreach ($file in @($context.Files.Values)) {
        if ($file.IsDoc -or $file.Kind -notin '', 'script' -or -not $file.Plugin) { continue }
        $language = $file.Language
        $text = $null
        if (-not $language) {
            if ($file.Path -match '\.(md|mdc|txt|json|ya?ml|toml|xml|csv|html?|css|svg|lock|cfg|ini|gitignore|gitattributes)$' -and -not $file.Bin) { continue }
            $text = Get-PIText -Context $context -File $file
            $language = Get-PIShebangLanguage -Text $text
            if (-not $language) { if ($file.Bin) { $language = 'Unsupported' } else { continue } }
        }
        $origin = if ($file.ReachedBy.Count) { "run by $($file.ReachedBy -join ', ')" } else { '' }
        $scope = New-PIScope -File $file -Origin $origin -Auto:$file.Auto
        if ($file.Bin) {
            $name = ($file.Rel -split '/')[-1]
            Add-PIInventory -Context $context -File $file -Kind 'bin' -Summary $file.Rel
            $shadows = $script:PIShadowNames -contains ($name -replace '\.(exe|cmd|bat|ps1|sh)$', '').ToLowerInvariant()
            New-PIFinding -Context $context -Scope $scope -Rule 'PI610' -Line 1 -Construct $file.Rel -Severity $(if ($shadows) { 'high' } else { '' }) `
                -Note $(if ($shadows) { "The file has the name of a common command ($name)." } else { '' })
        }
        if ($language -eq 'Unsupported') {
            if (-not $file.Bin -or $null -ne (Get-PIText -Context $context -File $file)) { New-PIFinding -Context $context -Scope $scope -Rule 'PI002' -Line 1 -Construct $file.Path }
            continue
        }
        if ($null -eq $text) { $text = Get-PIText -Context $context -File $file }
        if ($null -eq $text) {
            if ($file.Skipped -ne 'binary') { New-PIFinding -Context $context -Scope $scope -Rule 'PI001' -Line 1 -Construct $file.Path -Note "The file was not read: $($file.Skipped)." }
            continue
        }
        $null = Invoke-PIScriptAnalysis -Context $context -Scope $scope -Language $language -Text $text
        if ($file.Auto -and ($file.ReachedBy -match 'hook') -and (Test-PIMatch -Text $text -Pattern $script:PIPermissionDecision)) {
            $match = (New-PIRegex -Pattern $script:PIPermissionDecision).Match($text)
            New-PIFinding -Context $context -Scope $scope -Rule 'PI105' -Line (Get-PILineOf -Text $text -Offset $match.Index) -Construct $match.Value
        }
    }

    # 5. dependencies
    foreach ($file in @($context.Files.Values)) {
        if ($file.Kind -eq 'npm' -and $file.Plugin -and (Get-Command -Name Invoke-PINpmRules -ErrorAction SilentlyContinue)) { Invoke-PINpmRules -Context $context -File $file }
        elseif ($file.Kind -eq 'pyreq' -and $file.Plugin -and (Get-Command -Name Invoke-PIPythonRequirementRules -ErrorAction SilentlyContinue)) { Invoke-PIPythonRequirementRules -Context $context -File $file }
    }

    # 6. scripts and prompt files that no rule looked at (PI006)
    $unanalysed = @(Find-PIUnanalysedFile -Context $context)
    if ($unanalysed.Count) {
        $scripts = @($unanalysed | Where-Object What -eq 'script').Count
        $prompts = $unanalysed.Count - $scripts
        $recognised = @($context.Files.Values | Where-Object Plugin).Count -gt 0
        $what = @()
        if ($scripts) { $what += "$scripts $(if ($scripts -eq 1) { 'script' } else { 'scripts' })" }
        if ($prompts) { $what += "$prompts prompt $(if ($prompts -eq 1) { 'file' } else { 'files' })" }
        $summary = "$($what -join ' and ') outside any plugin or item"
        $examples = @($unanalysed | Select-Object -First 5 | ForEach-Object Path)
        $more = if ($unanalysed.Count -gt $examples.Count) { ", and $($unanalysed.Count - $examples.Count) more" } else { '' }
        $lead = if ($recognised) { 'Some files were not analysed' } else { 'No plugin, library item or standalone item was found, so nothing was analysed' }
        $context.Notes.Add("${lead}: $summary ($($examples -join ', ')$more). Name their folders in itemRoots to check them.")
        $first = $context.Files[$unanalysed[0].Path]
        New-PIFinding -Context $context -Scope (New-PIScope -File $first) -Rule 'PI006' -Line 1 -Construct $summary -Severity $(if ($recognised) { 'high' } else { '' }) `
            -Note "Not analysed: $($examples -join ', ')$more."
    }
    $unanalysedPaths = [System.Collections.Generic.HashSet[string]]::new([string[]]@($unanalysed | ForEach-Object Path))

    # 7. suppressions
    $suppressionText = & $readPlain $SuppressionPath
    $suppressions = @(Read-PISuppression -Text $suppressionText -Name $SuppressionPath)
    Invoke-PISuppression -Context $context -Entry $suppressions -SuppressionPath $SuppressionPath -Today $Today
    $suppressionChanges = @()
    $configChanged = $false
    $hasContext = $PSBoundParameters.ContainsKey('ChangedFile') -and $null -ne $ChangedFile
    if ($hasContext) {
        $changed = @($ChangedFile | ForEach-Object { $_.Replace('\', '/') })
        if ($changed -contains $SuppressionPath -or $PSBoundParameters.ContainsKey('BaseSuppressionText')) {
            $baseEntries = @(try { Read-PISuppression -Text $BaseSuppressionText -Name 'base suppression file' } catch { @() })
            $suppressionChanges = @(Compare-PISuppression -Head $suppressions -Base $baseEntries)
        }
        $configChanged = $changed -contains $ConfigPath -and ($PSBoundParameters.ContainsKey('BaseConfigText') -eq $false -or "$BaseConfigText" -ne "$configText")
    }

    # 8. what the pull request touches, what is new, what blocks
    $touched = [System.Collections.Generic.HashSet[string]]::new()
    $changedSet = [System.Collections.Generic.HashSet[string]]::new()
    if ($hasContext) {
        foreach ($path in $ChangedFile) {
            $clean = $path.Replace('\', '/')
            $null = $changedSet.Add($clean)
            $plugin = if ($context.Files.Contains($clean)) { $context.Files[$clean].Plugin } else { (New-PIFileRecord -Path $clean -Text '' -PluginRoot $pluginRoots -ItemRoot $itemRoots).Plugin }
            if ($plugin) { $null = $touched.Add($plugin) }
        }
    }
    if ($Base) {
        $baseFindings = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Base.Findings | ForEach-Object { "$($_.RuleId)|$($_.Path)|$($_.Fingerprint)" }))
        $baseInventory = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Base.Inventory | ForEach-Object { "$($_.Kind)|$($_.Path)|$($_.Summary)" }))
        foreach ($finding in $context.Findings) { $finding.New = -not $baseFindings.Contains("$($finding.RuleId)|$($finding.Path)|$($finding.Fingerprint)") }
        foreach ($item in $context.Inventory) { $item.New = -not $baseInventory.Contains("$($item.Kind)|$($item.Path)|$($item.Summary)") }
    }
    $threshold = if ($Config.failOn -eq 'none') { 99 } else { $script:PISeverityRank[$Config.failOn] }
    $blocking = 0
    foreach ($finding in $context.Findings) {
        $inScope = -not $hasContext -or $Config.blockScope -eq 'all' -or ($finding.Plugin -and $touched.Contains($finding.Plugin)) -or $changedSet.Contains($finding.Path)
        # PI006 stands for every file it lists: it is in scope when the change touches any of them
        if (-not $inScope -and $finding.RuleId -eq 'PI006') { $inScope = @($changedSet | Where-Object { $unanalysedPaths.Contains($_) }).Count -gt 0 }
        $finding.Blocking = -not $finding.Suppressed -and -not $finding.InInstructions -and $inScope -and $script:PISeverityRank[$finding.Severity] -ge $threshold
        if ($finding.Blocking) { $blocking++ }
    }

    $order = { 5 - $script:PISeverityRank[$_.Severity] }
    [pscustomobject]@{
        ToolVersion        = $script:PIToolVersion
        Root               = $rootPath
        FilesScanned       = $paths.Count
        Findings           = @($context.Findings | Sort-Object @{ Expression = $order }, Path, Line, RuleId)
        Inventory          = @($context.Inventory | Sort-Object Kind, Path, Line)
        SuppressionChanges = $suppressionChanges
        ConfigChanged      = [bool]$configChanged
        Touched            = @($touched | Sort-Object)
        HasBase            = [bool]$Base
        FailOn             = $Config.failOn
        BlockScope         = $Config.blockScope
        Blocking           = $blocking
        Notes              = @($context.Notes)
    }
}
