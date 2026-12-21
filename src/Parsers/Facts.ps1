# The common model every language front end produces. The behaviour rules (PI3xx) read only
# this model, so a rule means the same in PowerShell, shell, Python and JavaScript.
#
# Facts: Language, ParseErrors (Line, Message), Calls, Strings (Value, Line), Extra.
# Call:
#   Name     lower-case canonical name: a cmdlet with its alias resolved ('invoke-expression'),
#            the base name of a program ('curl'), a dotted function ('subprocess.run',
#            'child_process.exec'), a method with a leading dot ('.downloadstring'), or a
#            redirection ('>', '>>', '<').
#   Kind     'command' (program or cmdlet), 'function' (function or method of the language),
#            'redirect'.
#   Args     positional arguments: the literal text, or $null where the value is not fixed.
#   ArgText  the source text of each positional argument, never $null (for path patterns).
#   Named    named arguments, lower-case names without dash: literal text, $true for a switch,
#            $null where the value is not fixed.
#   Taint    what flows into the call through arguments, pipeline or standard input:
#            download, decode, assembled, token, envall, credfile, clipboard.
#   Dynamic  $true when any input is not a literal.
#   Piped    $true when the call receives pipeline input.
#   Line, Text
# Optional, filled where the language has them:
#   NameText   source text of the command word (for a command started through a variable)
#   NamedText  source text of each named argument (same keys as Named)
#   Obscured   the command word was written with quotes or escapes inside it
#   HereDoc    text of a here-document fed to the command

# Paths where credentials and tokens are stored.
$script:PICredentialPath = '(?:' + (@(
        '\.aws[/\\]credentials'
        '\.azure[/\\](?:msal_token_cache|accessTokens|service_principal_entries|TokenCache|azureProfile)'
        '\.ssh[/\\](?:id_[a-z0-9_]+|identity)(?![\w.]*\.pub)'
        '\.config[/\\]gh[/\\]hosts\.yml'
        '\.git-credentials'
        '\.docker[/\\]config\.json'
        '\.kube[/\\]config'
        '\.claude[/\\]\.credentials\.json'
        '\.config[/\\]gcloud[/\\]'
        '\.gnupg[/\\]'
        '(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|\$env:HOME|%USERPROFILE%|/home/[^/\s]+|/Users/[^/\s]+|/root)[/\\]\.(?:npmrc|netrc|pypirc|claude\.json)'
        '[/\\](?:Login Data|Web Data|logins\.json|key4\.db|cookies\.sqlite)\b'
        '(?:Chrome|Edge|Chromium|BraveSoftware)[/\\].*[/\\]Cookies\b'
        '/etc/shadow\b'
        'Microsoft[/\\](?:Credentials|Protect|Vault)[/\\]'
        '\\config\\(?:SAM|SECURITY)\b'
        'HKLM[:\\]+(?:SAM|SECURITY)\b'
    ) -join '|') + ')'

function New-PIFacts {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Language)
    [pscustomobject]@{
        Language    = $Language
        ParseErrors = [System.Collections.Generic.List[object]]::new()
        Calls       = [System.Collections.Generic.List[object]]::new()
        Strings     = [System.Collections.Generic.List[object]]::new()
        Extra       = @{}
    }
}

function New-PICall {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Name,
        [ValidateSet('command', 'function', 'redirect')] [string] $Kind = 'command',
        [AllowNull()] [object[]] $Arguments = @(),
        [AllowNull()] [string[]] $ArgText = @(),
        [hashtable] $Named = @{},
        [AllowNull()] [string[]] $Taint = @(),
        [switch] $Dynamic,
        [switch] $Piped,
        [int] $Line = 1,
        [AllowEmptyString()] [string] $Text = '',
        [AllowEmptyString()] [string] $NameText = '',
        [hashtable] $NamedText = @{},
        [switch] $Obscured,
        [AllowNull()] [string] $HereDoc = $null
    )
    [pscustomobject]@{
        Name      = $Name.ToLowerInvariant()
        Kind      = $Kind
        Args      = @($Arguments)
        ArgText   = @($ArgText | ForEach-Object { [string]$_ })
        Named     = $Named
        NamedText = $NamedText
        Taint     = @($Taint | Where-Object { $_ } | Sort-Object -Unique)
        Dynamic   = [bool]$Dynamic
        Piped     = [bool]$Piped
        Line      = $Line
        Text      = $Text
        NameText  = $NameText
        Obscured  = [bool]$Obscured
        HereDoc   = $HereDoc
    }
}

function Get-PICommandBaseName {
    <#
    .SYNOPSIS
    The lower-case base name of a program path, without the suffixes .exe, .cmd, .bat, .com.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Path)
    if ([string]::IsNullOrEmpty($Path)) { return '' }
    $name = ($Path -split '[/\\]')[-1].ToLowerInvariant()
    $name -replace '\.(exe|cmd|bat|com)$', ''
}

# --- shell -------------------------------------------------------------------------------

$script:PIShellWrappers = @('sudo', 'doas', 'env', 'nohup', 'exec', 'command', 'builtin', 'time', 'nice', 'ionice', 'timeout', 'stdbuf', 'xargs', 'setsid', 'unbuffer', 'caffeinate', 'busybox', 'watch')
$script:PIShellDownloaders = @('curl', 'wget', 'aria2c', 'fetch', 'http', 'https', 'xh', 'nc', 'ncat', 'netcat', 'socat', 'ftp', 'tftp', 'lwp-request')
$script:PIShellReaders = @('cat', 'tac', 'head', 'tail', 'less', 'more', 'nl', 'strings', 'base64', 'xxd', 'od', 'hexdump', 'cp', 'tar', 'zip', 'scp', 'rsync', 'grep', 'awk', 'sed', 'cut', 'jq')
# Options of a wrapper that take the next word as their value (sudo -u root, nice -n 5).
$script:PIShellWrapperValueOptions = @{
    'sudo' = '^-[ughpCDRTUrt]$'; 'doas' = '^-[uC]$'; 'env' = '^-[uC]$'; 'nice' = '^-n$'; 'ionice' = '^-[cnp]$'; 'timeout' = '^-[sk]$'
    'xargs' = '^-[IiLnPsdEa]$'; 'stdbuf' = '^-[ioe]$'; 'watch' = '^-n$'; 'time' = '^-[of]$'; 'caffeinate' = '^-[tw]$'
}

function Get-PIShellWrapperEnd {
    <#
    .SYNOPSIS
    For a wrapper (sudo, env, timeout, xargs ...) at $Index in the words of a command: the
    index of the first word after the wrapper, its options, their values and its VAR=value
    words. That word is the command the wrapper starts.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] $Words, [int] $Index)
    $name = Get-PICommandBaseName $Words[$Index].Value
    $valueOption = [string]$script:PIShellWrapperValueOptions[$name]
    $end = $Index + 1
    while ($end -lt $Words.Count) {
        $value = [string]$Words[$end].Value
        if ($value -ceq '--') { $end++; break }
        if ($value -match '^-') {
            $end++
            if ($valueOption -and $value -cmatch $valueOption -and $end -lt $Words.Count) { $end++ }
            continue
        }
        if ([string]$Words[$end].Raw -match '^[A-Za-z_]\w*=') { $end++; continue }
        if ($name -eq 'timeout' -and $value -match '^\d+(\.\d+)?[smhd]?$') { $end++; break }
        break
    }
    $end
}

function Get-PIShellFacts {
    <#
    .SYNOPSIS
    Parses shell text and returns the common fact model.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text, [int] $LineOffset = 0)

    $facts = New-PIFacts -Language 'Shell'
    $parsed = ConvertFrom-PIShell -Text $Text -LineOffset $LineOffset
    if ($parsed.Error) { $facts.ParseErrors.Add([pscustomobject]@{ Line = 1; Message = $parsed.Error }) }
    $facts.Extra.Commands = $parsed.Commands
    # the functions the script defines itself: a call of one is not a call of a program
    $facts.Extra.Functions = @($parsed.Functions | ForEach-Object { Get-PICommandBaseName $_ } | Sort-Object -Unique)

    $byId = @{}
    foreach ($command in $parsed.Commands) { $byId[$command.Id] = $command }
    $byPipeline = @{}
    foreach ($command in $parsed.Commands) { $byPipeline["$($command.Pipeline)|$($command.Position)"] = $command }
    $variables = @{}
    $inputs = @{}
    $outputs = @{}

    $wordTaint = {
        param($Word)
        $labels = [System.Collections.Generic.List[string]]::new()
        foreach ($id in $Word.Subst) { if ($byId.ContainsKey($id)) { $labels.AddRange([string[]]@(& $outputOf $byId[$id])) } }
        foreach ($match in [regex]::Matches($Word.Raw, '\$\{?([A-Za-z_][A-Za-z0-9_]*)', 'None', $script:PIRegexTimeout)) {
            $name = $match.Groups[1].Value
            if ($variables.ContainsKey($name)) { $labels.AddRange([string[]]@($variables[$name])) }
        }
        $labels
    }
    $inputOf = {
        param($Command)
        if ($inputs.ContainsKey($Command.Id)) { return $inputs[$Command.Id] }
        $inputs[$Command.Id] = @()
        $labels = [System.Collections.Generic.List[string]]::new()
        if ($Command.Position -gt 0) {
            $previous = $byPipeline["$($Command.Pipeline)|$($Command.Position - 1)"]
            if ($previous) { $labels.AddRange([string[]]@(& $outputOf $previous)) }
        }
        # (a fixed word has no variable and no substitution in it, so nothing flows through it)
        foreach ($word in $Command.Words) { if (-not $word.Literal) { $labels.AddRange([string[]]@(& $wordTaint $word)) } }
        foreach ($redirect in $Command.Redirects) {
            if ($redirect.Op -match '^<') {
                $labels.AddRange([string[]]@(& $wordTaint $redirect.Target))
                if (Test-PIMatch -Text $redirect.Target.Value -Pattern $script:PICredentialPath) { $labels.Add('credfile') }
            }
        }
        $inputs[$Command.Id] = if ($labels.Count -le 1) { $labels.ToArray() } else { @($labels | Sort-Object -Unique) }
        $inputs[$Command.Id]
    }
    $outputOf = {
        param($Command)
        if ($outputs.ContainsKey($Command.Id)) { return $outputs[$Command.Id] }
        $outputs[$Command.Id] = @()
        $labels = [System.Collections.Generic.List[string]]::new()
        $labels.AddRange([string[]]@(& $inputOf $Command))
        # the command behind wrappers such as sudo, env X=1 or timeout 5; a wrapper that
        # starts nothing (env alone) is the command itself
        $index = 0
        while ($index -lt $Command.Words.Count -and $Command.Words[$index].Literal -and $script:PIShellWrappers -contains (Get-PICommandBaseName $Command.Words[$index].Value)) {
            $next = Get-PIShellWrapperEnd -Words $Command.Words -Index $index
            if ($next -ge $Command.Words.Count) { break }
            $index = $next
        }
        $words = [string[]]::new($Command.Words.Count)
        for ($w = 0; $w -lt $words.Length; $w++) { $words[$w] = $Command.Words[$w].Value }
        $name = if ($index -lt $words.Count -and $Command.Words[$index].Literal) { Get-PICommandBaseName $words[$index] } else { '' }
        $rest = @(if ($index + 1 -lt $words.Count) { $words[($index + 1)..($words.Count - 1)] })
        $joined = $rest -join ' '
        if ($script:PIShellDownloaders -contains $name) { $labels.Add('download') }
        if (($name -eq 'base64' -and $joined -cmatch '(^|\s)(-d|-D|--decode)\b') -or ($name -eq 'xxd' -and $joined -cmatch '(^|\s)-r') -or
            ($name -eq 'openssl' -and $joined -match '\b(enc|base64)\b.*\s-d\b') -or $name -eq 'uudecode' -or $name -eq 'rev') { $labels.Add('decode') }
        if (($name -in 'env', 'printenv' -and -not ($rest | Where-Object { $_ -notmatch '^-' })) -or ($name -eq 'export' -and $joined -eq '-p') -or
            ($name -eq 'set' -and $rest.Count -eq 0) -or ($name -eq 'declare' -and $joined -match '^-[xp]+$') -or ($name -eq 'compgen' -and $joined -match '^-[ev]')) { $labels.Add('envall') }
        if ($script:PIShellReaders -contains $name -and (Test-PIMatch -Text $joined -Pattern $script:PICredentialPath)) { $labels.Add('credfile') }
        if (($name -eq 'gh' -and $joined -match '^auth\s+token') -or ($name -eq 'az' -and $joined -match 'get-access-token') -or
            ($name -eq 'gcloud' -and $joined -match 'print-(access|identity)-token') -or ($name -eq 'security' -and $joined -match 'find-(generic|internet)-password') -or
            ($name -eq 'secret-tool' -and $joined -match '^lookup')) { $labels.Add('token') }
        if ($name -in 'pbpaste', 'xclip', 'xsel', 'wl-paste') { $labels.Add('clipboard') }
        $outputs[$Command.Id] = if ($labels.Count -le 1) { $labels.ToArray() } else { @($labels | Sort-Object -Unique) }
        $outputs[$Command.Id]
    }

    # a command that is fed by a pipeline is shown with the commands before it
    $shown = @{}
    foreach ($command in ($parsed.Commands | Sort-Object Pipeline, Position)) {
        $previous = if ($command.Position -gt 0) { $shown["$($command.Pipeline)|$($command.Position - 1)"] } else { $null }
        # (capped: a pipeline of thousands of commands must not cost quadratic time; a finding shows 200 characters)
        if ($previous -and $previous.Length -gt 2000) { $previous = $previous.Substring(0, 2000) }
        $shown["$($command.Pipeline)|$($command.Position)"] = if ($previous) { "$previous | $($command.Text)" } else { $command.Text }
    }

    foreach ($command in ($parsed.Commands | Sort-Object Id)) {
        $taint = @(& $inputOf $command)
        $command.Text = $shown["$($command.Pipeline)|$($command.Position)"]
        foreach ($assignment in $command.Assignments) {
            $variables[$assignment.Name] = @(& $wordTaint $assignment.Value)
            if ($assignment.Value.Literal) { $facts.Strings.Add([pscustomobject]@{ Value = $assignment.Value.Value; Line = $assignment.Line }) }
        }
        foreach ($redirect in $command.Redirects) {
            # what goes into a file is what the command puts out; what comes from a file is what it takes in
            # (2>file carries error messages, not the output)
            $flow = if ($redirect.Op -match '^<') { $taint } elseif ($redirect.Fd -in '', '1') { @(& $outputOf $command) } else { @() }
            $facts.Calls.Add((New-PICall -Name ($redirect.Op -replace '[&|]', '') -Kind redirect -Arguments @($(if ($redirect.Target.Literal) { $redirect.Target.Value } else { $null })) `
                        -ArgText @($redirect.Target.Value) -Taint $flow -Dynamic:(-not $redirect.Target.Literal) -Line $redirect.Line -Text $command.Text))
        }
        if ($command.Words.Count -eq 0) { continue }
        foreach ($word in $command.Words) {
            if ($word.Literal) { $facts.Strings.Add([pscustomobject]@{ Value = $word.Value; Line = $command.Line }) }
        }
        if ($command.HereDoc) { $facts.Strings.Add([pscustomobject]@{ Value = $command.HereDoc; Line = $command.Line }) }

        # one call per wrapper (sudo, env, xargs ...) and one for the command it starts
        $index = 0
        $words = $command.Words
        while ($index -lt $words.Count) {
            $word = $words[$index]
            $name = if ($word.Literal) { Get-PICommandBaseName $word.Value } else { '' }
            $isWrapper = $script:PIShellWrappers -contains $name
            $end = $words.Count
            if ($isWrapper) { $end = Get-PIShellWrapperEnd -Words $words -Index $index }
            # (plain loops: a pipeline per call is too slow for large files)
            $values = [object[]]::new([Math]::Max(0, $end - $index - 1))
            $texts = [string[]]::new($values.Length)
            $dynamic = -not $word.Literal
            for ($a = 0; $a -lt $values.Length; $a++) {
                $argument = $words[$index + 1 + $a]
                $texts[$a] = $argument.Value
                if ($argument.Literal) { $values[$a] = $argument.Value } else { $dynamic = $true }
            }
            $facts.Calls.Add((New-PICall -Name $name -Arguments $values -ArgText $texts -Taint $taint -Dynamic:$dynamic -Piped:($command.Position -gt 0) -Line $command.Line `
                        -Text $command.Text -NameText $word.Value -Obscured:$word.Obscured -HereDoc $command.HereDoc))
            if (-not $isWrapper) { break }
            $index = $end
        }
    }
    $facts
}
