# Dependency rules: npm (PI701, PI702), Python requirements (PI703) and PowerShell module
# requirements (PI704). Nothing is installed or resolved: the files are read as data.

# Scripts npm runs by itself when a package is installed or removed.
$script:PINpmLifecycle = @('preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'preuninstall', 'postuninstall')
$script:PINpmDependencyKey = @('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'bundledDependencies', 'bundleDependencies')
# A lockfile of any package manager counts as "the versions are written down".
$script:PINpmLockName = @('package-lock.json', 'npm-shrinkwrap.json', 'bun.lock', 'bun.lockb', 'yarn.lock', 'pnpm-lock.yaml')
$script:PINpmLockLimit = 50
$script:PIPythonIndexHost = @('pypi.org', 'files.pythonhosted.org')

function Get-PINpmSpecSource {
    <#
    .SYNOPSIS
    What a dependency spec points to when it is not a registry version, range or tag; '' when
    it is one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Spec)

    $text = "$Spec".Trim()
    if (-not $text) { return '' }
    $lower = $text.ToLowerInvariant()
    if ($lower.StartsWith('npm:')) { return 'an alias for another package' }
    if ($lower.StartsWith('file:')) { return 'a folder or file' }
    if ($lower.StartsWith('link:') -or $lower.StartsWith('portal:')) { return 'a link to a folder' }
    if ($lower.StartsWith('workspace:')) { return 'a workspace package' }
    foreach ($prefix in 'github:', 'gitlab:', 'bitbucket:', 'gist:') { if ($lower.StartsWith($prefix)) { return 'a git repository' } }
    if ($lower.Contains('://') -or $lower -match '^(?:https?|git|ssh|git\+[a-z]+):' -or $lower -match '^[^/\\@:]+@[^/\\@:]+:') { return 'a URL' }
    if ($text.StartsWith('.') -or $text.StartsWith('/') -or $text.StartsWith('~/') -or $text.StartsWith('\') -or $text -match '^[A-Za-z]:[\\/]') { return 'a path' }
    # A version, a range and a tag never hold a slash or a colon.
    if ($text.Contains('/')) { return 'a git repository (owner/repo)' }
    if ($text.Contains(':') -or $text.Contains('\')) { return 'not a registry version' }
    ''
}

function Get-PINpmLockProblem {
    # One lockfile entry: nothing when it is a registry package with an integrity hash, else
    # the construct and a note. Called for every entry of a large file, so kept plain.
    param([string] $Name, $Entry)

    if ($Entry -isnot [System.Collections.IDictionary]) { return }
    if ($Entry['link'] -eq $true) {
        return @{ Construct = "${Name}: link $($Entry['resolved'])"; Note = 'The entry is a link to a folder, not a package from the registry.' }
    }
    $resolved = $Entry['resolved']
    if ($resolved -isnot [string] -or -not $resolved) {
        # lockfileVersion 1 writes a git or folder dependency into "version".
        $version = $Entry['version']
        if ($version -is [string] -and ($version.Contains(':') -or $version.Contains('/'))) {
            return @{ Construct = "${Name}: version $version"; Note = 'The version is an address, not a registry version.' }
        }
        return
    }
    $integrity = $Entry['integrity']
    $hashed = $integrity -is [string] -and $integrity.Length -gt 0
    if (-not $resolved.StartsWith('https://registry.npmjs.org/', [System.StringComparison]::Ordinal)) {
        $uri = $null
        $registry = [uri]::TryCreate($resolved, [System.UriKind]::Absolute, [ref]$uri) -and $uri.Scheme -eq 'https' -and
            $uri.Host -eq 'registry.npmjs.org' -and $uri.IsDefaultPort -and -not $uri.UserInfo
        if (-not $registry) {
            $note = 'Resolved from outside the npm registry.'
            if (-not $hashed) { $note += ' The entry has no integrity hash either.' }
            return @{ Construct = "${Name}: resolved $resolved"; Note = $note }
        }
    }
    if (-not $hashed) {
        return @{ Construct = "${Name}: resolved $resolved without integrity"; Note = 'The entry has no integrity hash.' }
    }
}

function Invoke-PINpmLockRules {
    <#
    .SYNOPSIS
    Checks package-lock.json or npm-shrinkwrap.json: every entry must come from the npm
    registry and carry an integrity hash (PI702).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] $File, [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)

    # No line numbers are needed, and these files are large: the plain JSON reader is enough.
    $data = $null
    try { $data = $Text | ConvertFrom-Json -AsHashtable -Depth 100 -ErrorAction Stop }
    catch { return }
    if ($data -isnot [System.Collections.IDictionary]) { return }

    $scope = New-PIScope -File $File -Origin 'lockfile'
    $total = 0
    $packages = $data['packages']
    if ($packages -is [System.Collections.IDictionary]) {
        foreach ($key in @($packages.Keys)) {
            if ("$key" -eq '') { continue }
            $problem = Get-PINpmLockProblem "$key" $packages[$key]
            if ($null -eq $problem) { continue }
            $total++
            if ($total -le $script:PINpmLockLimit) {
                New-PIFinding -Context $Context -Scope $scope -Rule 'PI702' -Line 1 -Construct $problem.Construct -Severity high -Note $problem.Note
            }
        }
    }
    elseif ($data['dependencies'] -is [System.Collections.IDictionary]) {
        # lockfileVersion 1: entries nest in "dependencies". A stack, so depth cannot hurt.
        $stack = [System.Collections.Generic.Stack[object]]::new()
        $stack.Push(@('', $data['dependencies']))
        while ($stack.Count -gt 0) {
            $frame = $stack.Pop()
            $prefix = $frame[0]
            $map = $frame[1]
            foreach ($key in @($map.Keys)) {
                $entry = $map[$key]
                $name = if ($prefix) { "$prefix > $key" } else { "$key" }
                $problem = Get-PINpmLockProblem $name $entry
                if ($null -ne $problem) {
                    $total++
                    if ($total -le $script:PINpmLockLimit) {
                        New-PIFinding -Context $Context -Scope $scope -Rule 'PI702' -Line 1 -Construct $problem.Construct -Severity high -Note $problem.Note
                    }
                }
                if ($entry -is [System.Collections.IDictionary] -and $entry['dependencies'] -is [System.Collections.IDictionary]) {
                    $stack.Push(@($name, $entry['dependencies']))
                }
            }
        }
    }
    if ($total -gt $script:PINpmLockLimit) {
        New-PIFinding -Context $Context -Scope $scope -Rule 'PI702' -Line 1 -Construct 'further lockfile entries' -Severity high `
            -Note "$($total - $script:PINpmLockLimit) more entries of this lockfile have the same kind of problem and are not listed."
    }
}

function Invoke-PINpmRules {
    <#
    .SYNOPSIS
    Checks an npm file: lifecycle scripts and dependency sources in package.json (PI701,
    PI702), entries of a lockfile (PI702). bun.lock is reported as not analysed (PI002).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] $File)

    $path = [string]$File.Path
    $cut = $path.LastIndexOf('/')
    $folder = if ($cut -ge 0) { $path.Substring(0, $cut + 1) } else { '' }
    $leaf = $path.Substring($cut + 1).ToLowerInvariant()

    if ($leaf -eq 'bun.lock') {
        New-PIFinding -Context $Context -Scope (New-PIScope -File $File -Origin 'lockfile') -Rule 'PI002' -Line 1 -Construct 'bun.lock' `
            -Note 'PlugInspect does not read the lockfile of bun; where its packages come from was not checked.'
        return
    }
    $text = Get-PIText -Context $Context -File $File
    if ([string]::IsNullOrWhiteSpace($text)) { return }
    if ($leaf -in 'package-lock.json', 'npm-shrinkwrap.json') {
        Invoke-PINpmLockRules -Context $Context -File $File -Text $text
        return
    }
    if ($leaf -ne 'package.json') { return }

    $root = (ConvertFrom-PIJson -Text $text).Root
    if ($null -eq $root -or $root.Type -ne 'object') { return }
    $scope = New-PIScope -File $File -Origin 'package.json'

    $scripts = Get-PINode $root 'scripts'
    if ($null -ne $scripts -and $scripts.Type -eq 'object') {
        foreach ($key in $scripts.Keys) {
            $name = [string]$key.Name
            $value = $scripts.Members[$name]
            if ($null -eq $value -or $value.Type -ne 'string') { continue }
            $lifecycle = $script:PINpmLifecycle -ccontains $name
            if ($lifecycle) {
                New-PIFinding -Context $Context -Scope $scope -Rule 'PI701' -Line $key.Line -Construct "scripts.$name = $($value.Value)"
            }
            Invoke-PISettingsCommand -Context $Context -Scope $scope -Text $value.Value -Line $value.Line -Origin "npm script $name" `
                -Role 'npm-script' -NotAuto:(-not $lifecycle)
        }
    }

    $count = 0
    $firstLine = 0
    foreach ($section in $script:PINpmDependencyKey) {
        $node = Get-PINode $root $section
        # bundledDependencies is normally a list of names without versions: nothing to check.
        if ($null -eq $node -or $node.Type -ne 'object') { continue }
        if ($node.Keys.Count -gt 0 -and $firstLine -eq 0) { $firstLine = Get-PISettingsKeyLine $root $section }
        foreach ($key in $node.Keys) {
            $name = [string]$key.Name
            $count++
            $value = $node.Members[$name]
            if ($null -eq $value -or $value.Type -ne 'string') { continue }
            $source = Get-PINpmSpecSource -Spec $value.Value
            if ($source) {
                New-PIFinding -Context $Context -Scope $scope -Rule 'PI702' -Line $key.Line -Construct "$section.$name = $($value.Value)" `
                    -Severity high -Note "The dependency is $source, not a version from the npm registry."
            }
        }
    }
    if ($count -gt 0) {
        $locked = $false
        foreach ($name in $script:PINpmLockName) { if ($Context.Files.Contains("$folder$name")) { $locked = $true; break } }
        if (-not $locked) {
            New-PIFinding -Context $Context -Scope $scope -Rule 'PI702' -Line ([Math]::Max(1, $firstLine)) -Construct 'dependencies without a lockfile' `
                -Severity medium -Note 'Without a lockfile every install picks the newest versions that match.'
        }
    }
}

function Get-PIPythonRequirementHost {
    <#
    .SYNOPSIS
    The host of an index address or a --trusted-host value; '' when there is none (a folder).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Value)

    $text = "$Value".Trim().Trim('"', "'")
    if (-not $text) { return '' }
    if ($text.Contains('://')) {
        $uri = $null
        if ([uri]::TryCreate($text, [System.UriKind]::Absolute, [ref]$uri)) { return $uri.Host.ToLowerInvariant() }
        return ''
    }
    if ($text.IndexOfAny([char[]]@('/', '\')) -ge 0 -or $text.StartsWith('.')) { return '' }
    # host or host:port
    $colon = $text.LastIndexOf(':')
    if ($colon -gt 0 -and $text.IndexOf(']') -lt $colon) { $text = $text.Substring(0, $colon) }
    $text.ToLowerInvariant()
}

function Invoke-PIPythonRequirementRules {
    <#
    .SYNOPSIS
    Checks a requirements file: every requirement pinned with == and taken from PyPI (PI703).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] $File)

    $text = Get-PIText -Context $Context -File $File
    if ([string]::IsNullOrWhiteSpace($text)) { return }
    $scope = New-PIScope -File $File -Origin 'requirements'
    $blank = [char[]]@(' ', "`t", "`r")
    $lines = $text.Split("`n")
    $i = 0
    while ($i -lt $lines.Length) {
        $start = $i + 1
        $logical = $lines[$i].TrimEnd($blank)
        # A backslash at the end joins the next line (the usual place of --hash).
        while ($logical.EndsWith('\') -and $i + 1 -lt $lines.Length) {
            $i++
            $logical = $logical.Substring(0, $logical.Length - 1) + ' ' + $lines[$i].TrimEnd($blank)
        }
        $i++

        # A comment starts at a # that opens the line or follows white space.
        for ($k = 0; $k -lt $logical.Length; $k++) {
            if ($logical[$k] -eq '#' -and ($k -eq 0 -or [char]::IsWhiteSpace($logical[$k - 1]))) { $logical = $logical.Substring(0, $k); break }
        }
        $logical = $logical.Trim()
        if (-not $logical) { continue }
        $words = $logical.Split($blank, [System.StringSplitOptions]::RemoveEmptyEntries)

        if ($logical.StartsWith('-')) {
            for ($w = 0; $w -lt $words.Length; $w++) {
                $option = $words[$w]
                if (-not $option.StartsWith('-')) { continue }
                $value = $null
                $equals = $option.IndexOf('=')
                if ($option.StartsWith('--') -and $equals -gt 0) {
                    $value = $option.Substring($equals + 1)
                    $option = $option.Substring(0, $equals)
                }
                elseif ($w + 1 -lt $words.Length -and -not $words[$w + 1].StartsWith('-')) { $value = $words[$w + 1] }
                switch -CaseSensitive ($option) {
                    { $_ -cin '-i', '--index-url', '--extra-index-url', '-f', '--find-links', '--trusted-host' } {
                        $hostName = Get-PIPythonRequirementHost -Value $value
                        if ($script:PIPythonIndexHost -notcontains $hostName) {
                            New-PIFinding -Context $Context -Scope $scope -Rule 'PI703' -Line $start -Construct "$option $value" -Severity high `
                                -Note 'Packages are taken from another place than PyPI.'
                        }
                        break
                    }
                    { $_ -cin '-e', '--editable' } {
                        New-PIFinding -Context $Context -Scope $scope -Rule 'PI703' -Line $start -Construct "$option $value" -Severity high `
                            -Note 'The requirement is a folder or a repository, not a release from PyPI.'
                        break
                    }
                    { $_ -cin '-r', '--requirement', '-c', '--constraint' } {
                        # A local include is read as its own file; one from the network never is.
                        if ("$value".Contains('://')) {
                            New-PIFinding -Context $Context -Scope $scope -Rule 'PI703' -Line $start -Construct "$option $value" -Severity high `
                                -Note 'The requirements are read from the network at install time.'
                        }
                        break
                    }
                }
            }
            continue
        }

        # Options after the requirement (--hash=...) and the environment marker are not part of it.
        $kept = [System.Collections.Generic.List[string]]::new()
        foreach ($word in $words) { if ($word.StartsWith('--')) { break }; $kept.Add($word) }
        $requirement = ($kept -join ' ')
        $address = $requirement.Contains('://')
        if (-not $address) {
            $marker = $requirement.IndexOf(';')
            if ($marker -ge 0) { $requirement = $requirement.Substring(0, $marker) }
        }
        $requirement = $requirement.Trim()
        if (-not $requirement) { continue }

        if ($address -or $requirement -match '^(?:git|hg|svn|bzr)\+' -or $requirement.StartsWith('file:', [System.StringComparison]::OrdinalIgnoreCase)) {
            New-PIFinding -Context $Context -Scope $scope -Rule 'PI703' -Line $start -Construct $requirement -Severity high `
                -Note 'The requirement is an address or a repository, not a release from PyPI.'
            continue
        }
        $isPath = $requirement.StartsWith('.') -or $requirement.StartsWith('~') -or $requirement.IndexOfAny([char[]]@('/', '\')) -ge 0
        if (-not $isPath) {
            foreach ($suffix in '.whl', '.zip', '.tar.gz', '.tgz', '.tar.bz2') {
                if ($requirement.EndsWith($suffix, [System.StringComparison]::OrdinalIgnoreCase)) { $isPath = $true; break }
            }
        }
        if ($isPath) {
            New-PIFinding -Context $Context -Scope $scope -Rule 'PI703' -Line $start -Construct $requirement -Severity high `
                -Note 'The requirement is a local file or folder, not a release from PyPI.'
            continue
        }

        # Pinned means == or === with a full version: "==2.*" still floats.
        $pinned = $false
        $at = $requirement.IndexOf('==', [System.StringComparison]::Ordinal)
        if ($at -ge 0) {
            $version = $requirement.Substring($at + 2).TrimStart('=').Trim()
            $end = $version.IndexOfAny([char[]]@(',', ' ', "`t"))
            if ($end -ge 0) { $version = $version.Substring(0, $end) }
            $pinned = $version.Length -gt 0 -and -not $version.Contains('*')
        }
        if (-not $pinned) {
            New-PIFinding -Context $Context -Scope $scope -Rule 'PI703' -Line $start -Construct $requirement
        }
    }
}

function ConvertTo-PIDepsPowerShellAst {
    <#
    .SYNOPSIS
    Parses PowerShell text without running or loading anything. Uses the shared front end when
    it is loaded.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)

    if (Get-Command -Name 'ConvertTo-PIPowerShellAst' -ErrorAction SilentlyContinue) { return ConvertTo-PIPowerShellAst -Text $Text }
    # The parser opens the files that "using module" and "using assembly" name. A static tool
    # must not, so those statements are blanked first; line numbers stay the same.
    $clean = $null
    try { $clean = (New-PIRegex -Pattern '(?<=^|;)[ \t]*using[ \t]+(?:module|assembly)\b[^\n;]*;?' -Multiline).Replace($Text, '') }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { return $null }
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($clean, [ref]$tokens, [ref]$errors)
    [pscustomobject]@{ Ast = $ast; Tokens = $tokens; Errors = $errors }
}

function Get-PIDepsModuleEntry {
    <#
    .SYNOPSIS
    The single entries of a RequiredModules value, read from the syntax tree: strings and
    hashtables inside @( ), a comma list or parentheses.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Ast, [int] $Depth = 0)

    if ($null -eq $Ast -or $Depth -gt 10) { return }
    if ($Ast -is [System.Management.Automation.Language.PipelineAst]) {
        Get-PIDepsModuleEntry -Ast $Ast.GetPureExpression() -Depth ($Depth + 1)
    }
    elseif ($Ast -is [System.Management.Automation.Language.CommandExpressionAst]) {
        Get-PIDepsModuleEntry -Ast $Ast.Expression -Depth ($Depth + 1)
    }
    elseif ($Ast -is [System.Management.Automation.Language.ArrayExpressionAst]) {
        foreach ($statement in $Ast.SubExpression.Statements) { Get-PIDepsModuleEntry -Ast $statement -Depth ($Depth + 1) }
    }
    elseif ($Ast -is [System.Management.Automation.Language.ArrayLiteralAst]) {
        foreach ($element in $Ast.Elements) { Get-PIDepsModuleEntry -Ast $element -Depth ($Depth + 1) }
    }
    elseif ($Ast -is [System.Management.Automation.Language.ParenExpressionAst]) {
        Get-PIDepsModuleEntry -Ast $Ast.Pipeline -Depth ($Depth + 1)
    }
    elseif ($Ast -is [System.Management.Automation.Language.HashtableAst] -or $Ast -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
        $Ast -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
        $Ast
    }
}

function Invoke-PIModuleRequirementRules {
    <#
    .SYNOPSIS
    Reports PowerShell modules that are required without an exact version (PI704): in
    #Requires -Modules, and in RequiredModules when the file is a .psd1 manifest.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [hashtable] $Scope,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text
    )
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    $parsed = ConvertTo-PIDepsPowerShellAst -Text $Text
    if ($null -eq $parsed -or $null -eq $parsed.Ast) { return }
    $ast = $parsed.Ast

    # #Requires -Modules
    $required = $null
    if ($null -ne $ast.ScriptRequirements) { $required = $ast.ScriptRequirements.RequiredModules }
    if ($null -ne $required) {
        $comments = [System.Collections.Generic.List[object]]::new()
        foreach ($token in @($parsed.Tokens)) {
            if ($null -ne $token -and $token.Kind -eq [System.Management.Automation.Language.TokenKind]::Comment -and
                $token.Text.StartsWith('#requires', [System.StringComparison]::OrdinalIgnoreCase)) { $comments.Add($token) }
        }
        foreach ($module in $required) {
            if ($null -eq $module -or $null -ne $module.RequiredVersion) { continue }
            $name = [string]$module.Name
            $line = 1
            foreach ($token in $comments) {
                if ($token.Text.IndexOf($name, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $line = $token.Extent.StartLineNumber; break }
            }
            $note = ''
            if ($null -ne $module.Version -or $null -ne $module.MaximumVersion) { $note = 'A minimum or maximum version is a range, not one version.' }
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI704' -Line $line -Construct "#Requires -Modules $name" -Note $note
        }
    }

    # RequiredModules of a module manifest
    if (-not ([string]$Scope.File.Path).EndsWith('.psd1', [System.StringComparison]::OrdinalIgnoreCase)) { return }
    $table = $null
    if ($null -ne $ast.EndBlock -and $ast.EndBlock.Statements.Count -gt 0) {
        $first = $ast.EndBlock.Statements[0]
        if ($first -is [System.Management.Automation.Language.PipelineAst]) { $table = $first.GetPureExpression() }
    }
    if ($table -isnot [System.Management.Automation.Language.HashtableAst]) { return }
    foreach ($pair in $table.KeyValuePairs) {
        $key = $pair.Item1
        if ($key -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or $key.Value -ne 'RequiredModules') { continue }
        foreach ($entry in @(Get-PIDepsModuleEntry -Ast $pair.Item2)) {
            if ($null -eq $entry) { continue }
            $note = ''
            if ($entry -is [System.Management.Automation.Language.HashtableAst]) {
                $pinned = $false
                $ranged = $false
                foreach ($field in $entry.KeyValuePairs) {
                    if ($field.Item1 -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { continue }
                    if ($field.Item1.Value -eq 'RequiredVersion') { $pinned = $true }
                    elseif ($field.Item1.Value -in 'ModuleVersion', 'MaximumVersion') { $ranged = $true }
                }
                if ($pinned) { continue }
                if ($ranged) { $note = 'A minimum or maximum version is a range, not one version.' }
            }
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI704' -Line $entry.Extent.StartLineNumber `
                -Construct "RequiredModules = $($entry.Extent.Text)" -Note $note
        }
    }
}
