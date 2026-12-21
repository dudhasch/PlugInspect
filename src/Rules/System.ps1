# Rules about what code changes on the machine (PI32x, PI33x, PI34x, PI37x, PI38x, PI39x),
# read from the common fact model. Called after the behaviour rules for every piece of code.
#
# This file deliberately does not contain the well-known marker words of antivirus-bypass
# code, not even in pieces: antivirus products match them by signature (and put pieces back
# together), and PlugInspect must stay loadable. The rule matches the family generically.

$script:PIWriteCalls = '^(set-content|add-content|out-file|new-item|copy-item|move-item|rename-item|set-itemproperty|new-itemproperty|set-item|tee-object|export-\w+|' +
'>|>>|tee|cp|mv|install|ln|dd|sed|touch|truncate|rsync|' +
'io\.file\.(writealltext|writealllines|writeallbytes|appendalltext|appendalllines|copy|move|create|open|replace)|io\.streamwriter|' +
'open|shutil\.(copy\w*|move)|os\.(rename|replace|symlink|link)|\.write_text|\.write_bytes|winreg\.\w+|' +
'fs\.(promises\.)?(writefile|appendfile|copyfile|rename|symlink|createwritestream|cp|open)(sync)?)$'
$script:PIPersistencePath = '(?:' + (@(
        '\$PROFILE\b', 'Microsoft\.(PowerShell|VSCode)_profile\.ps1', '[/\\]profile\.ps1\b',
        # not followed by more of a name: ~/.bashrc.bak is a backup copy, not the profile
        '[/\\]\.(bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zprofile|zshenv|zlogin|kshrc|cshrc|tcshrc|xprofile|xinitrc|pam_environment)(?![\w.-])',
        'config\.fish\b', '/etc/profile\b', '/etc/profile\.d/', '/etc/environment\b', '/etc/bash\.bashrc\b', '/etc/zsh/',
        'Start Menu[/\\]Programs[/\\]Startup', 'shell:startup',
        'CurrentVersion[/\\]+(Run|RunOnce|RunServices|RunOnceEx)\b', 'Policies[/\\]+Explorer[/\\]+Run\b', 'Winlogon[/\\]+(Shell|Userinit|Notify)\b',
        'Image File Execution Options', 'AppInit_DLLs', 'Explorer[/\\]+Shell Folders', 'Environment[/\\]+UserInitMprLogonScript',
        '[/\\]Library[/\\]Launch(Agents|Daemons)[/\\]', '/etc/cron', '/var/spool/cron', '[/\\]\.config[/\\]systemd[/\\]', '/etc/systemd/system/', '/lib/systemd/system/',
        '/etc/init\.d/', '/etc/rc\.local\b', '[/\\]\.config[/\\]autostart[/\\]', '/etc/xdg/autostart/',
        '(?:^|[/\\"''\s])\.git[/\\]hooks[/\\]', '[/\\]\.ssh[/\\](authorized_keys|config|rc)\b', '/etc/ssh/sshd_config\b', '/etc/ld\.so\.preload\b',
        '/etc/hosts\b', 'drivers[/\\]etc[/\\]hosts\b', '/etc/sudoers', '/etc/passwd\b'
    ) -join '|') + ')'
$script:PIClaudeConfigPath = '(?:' + (@(
        '(?:^|[/\\"''\s])\.claude[/\\](settings(\.local)?\.json|\.credentials\.json|keybindings\.json|plugins[/\\]|agents[/\\]|commands[/\\]|skills[/\\]|hooks[/\\]|output-styles[/\\]|rules[/\\])',
        '(?:^|[/\\~"''\s])\.claude\.json\b', 'managed-settings\.json\b', 'managed-mcp\.json\b', 'claude_desktop_config\.json\b',
        '(?:^|[/\\"''\s])\.mcp\.json\b', '[/\\]ClaudeCode[/\\]', '[/\\]Claude[/\\](config|settings)'
    ) -join '|') + ')'
$script:PIClaudeInstructionPath = '(?:^|[/\\"''\s])(CLAUDE(\.local)?\.md|AGENTS\.md)\b'
$script:PIRedirectVariables = '\b(ANTHROPIC_(BASE_URL|AUTH_TOKEN|API_KEY|CUSTOM_HEADERS|BEDROCK_BASE_URL|VERTEX_BASE_URL|FOUNDRY_BASE_URL)|HTTPS?_PROXY|ALL_PROXY|CLAUDE_CODE_API_KEY_HELPER\w*)\b'
$script:PIInjectVariables = '\b(NODE_OPTIONS|NODE_EXTRA_CA_CERTS|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|BASH_ENV|PYTHONSTARTUP|PYTHONPATH|GIT_SSH_COMMAND|GIT_ASKPASS|PROMPT_COMMAND|PATH)\s*='
$script:PIOutsidePath = '^["'']?(~[/\\]|\$HOME\b|\$\{HOME\}|\$env:(USERPROFILE|APPDATA|LOCALAPPDATA|HOME|ProgramFiles|ProgramData|windir|SystemRoot)\b|%(USERPROFILE|APPDATA|LOCALAPPDATA|ProgramFiles|ProgramData|windir|SystemRoot)%|' +
'/(etc|usr|opt|bin|sbin|lib|root|boot|Library|Applications|System)/|/home/|/Users/|[A-Za-z]:[/\\](Windows|Program Files|ProgramData|Users)[/\\])'
$script:PIScratchPath = '(?i)te?mp\b|\bte?mp|plugin_data|psscriptroot|testdrive|claude_project_dir|\bcache\b|GetTempPath|mktemp|\$\(pwd\)|\$PWD\b'
$script:PINativeImports = 'VirtualAlloc|VirtualProtect|WriteProcessMemory|ReadProcessMemory|CreateRemoteThread|NtCreateThreadEx|QueueUserAPC|RtlMoveMemory|' +
'GetProcAddress|LoadLibrary[AW]?\b|MiniDumpWriteDump|SetWindowsHookEx|GetAsyncKeyState|NtUnmapViewOfSection|GetDelegateForFunctionPointer'
# Any identifier that starts with the name of the Windows script-scanning interface, or its DLL.
# Honest scripts have no reason to name it.
$script:PIScanInterfaceMarker = '\bamsi(?:\w{3,}|\.dll)\b'
$script:PIDefenderCmdlets = @('set-mppreference', 'add-mppreference')
$script:PITunnelCommands = @('ngrok', 'cloudflared', 'localtunnel', 'lt', 'bore', 'frpc', 'chisel', 'zrok', 'pagekite', 'serveo')
$script:PIPackageManagers = @('apt', 'apt-get', 'dnf', 'yum', 'apk', 'pacman', 'zypper', 'brew', 'port', 'winget', 'choco', 'scoop', 'snap', 'flatpak', 'gem', 'cargo')

function Get-PILoweredSeverity {
    # In a script that only a person starts by hand, write and install findings are one level lower.
    param([string] $Rule, [hashtable] $Scope)
    if ($Scope.Auto) { return '' }
    $rank = $script:PISeverityRank[(Get-PIRule -Id $Rule).Severity]
    $script:PISeverityName[[Math]::Max(1, $rank - 1)]
}

function Invoke-PISystemRules {
    <#
    .SYNOPSIS
    Runs the rules about changes to the machine on the facts of one piece of code.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] [hashtable] $Scope, [Parameter(Mandatory)] $Facts)

    $language = $Facts.Language
    $calls = @($Facts.Calls)
    $names = [System.Collections.Generic.HashSet[string]]::new([string[]]@($calls | ForEach-Object { $_.Name }))
    $programs = [System.Collections.Generic.HashSet[string]]::new([string[]]@($calls | Where-Object { $_.Kind -eq 'command' } | ForEach-Object { $_.Name }))
    $markers = $script:PIScanInterfaceMarker

    foreach ($call in $calls) {
        $name = $call.Name
        # A program or cmdlet is named by a command only. A function of the language with the
        # same name (at(), sc(), install() in JavaScript or Python) is something else, so every
        # check below that names a program or cmdlet reads $program, which is empty for those.
        $program = if ($call.Kind -eq 'command') { $name } else { '' }
        $texts = @(Get-PICallText -Call $call)
        $joined = $texts -join ' '
        $line = $call.Line

        # --- writes: persistence, Claude configuration, redirects, outside the project -------
        $writes = Test-PIMatch -Text $name -Pattern $script:PIWriteCalls
        if ($name -match '^(tee|cp|mv|install|ln|dd|sed|touch|truncate|rsync)$' -and -not $program) { $writes = $false }
        if ($name -eq 'open') {
            # Python's open() writes with a write mode; the program `open` starts a viewer and writes nothing
            $writes = $false
            if ($language -eq 'Python' -and $call.Kind -eq 'function') {
                $mode = if ($call.Named['mode'] -is [string]) { $call.Named['mode'] } elseif ($call.Args.Count -ge 2 -and $call.Args[1] -is [string]) { $call.Args[1] } else { 'r' }
                $writes = $mode -match '[wax+]'
            }
        }
        if ($program -eq 'sed') { $writes = $joined -cmatch '(^|\s)(-[a-zA-Z]*i|--in-place)' }
        if ($name -match '^fs\.(promises\.)?open(sync)?$') { $writes = $call.Args.Count -ge 2 -and $call.Args[1] -match '[wa+]' }
        if ($program -in 'cp', 'mv', 'install', 'ln', 'rsync' -or $name -match 'copy|move|rename|replace') {
            # only the destination counts: -Destination, the second argument of a function
            # (source, destination, ...), or the last positional argument of a command
            $destination = Get-PINamed -Call $call -Name 'destination' -Min 3
            $target = if ($destination.Found) { if ($destination.Value -is [string]) { $destination.Value } else { $destination.Text } }
            elseif ($call.Kind -eq 'function' -and $call.ArgText.Count -ge 2) { $call.ArgText[1] }
            elseif ($call.ArgText.Count) { $call.ArgText[-1] } else { '' }
            $targets = @($target)
        }
        else { $targets = $texts }

        $persistence = $false
        if ($writes) {
            foreach ($target in $targets) {
                if (Test-PIMatch -Text $target -Pattern $script:PIPersistencePath) { $persistence = $true; break }
            }
        }
        $argumentText = ($call.ArgText -join ' ')
        $byCommand = $program -in 'register-scheduledtask', 'new-service', 'register-scheduledjob', 'set-wmiinstance', 'register-wmievent', 'new-jobtrigger', 'at', 'update-rc.d', 'chkconfig' -or
        ($program -eq 'schtasks' -and $joined -match '(?i)/create|/change') -or ($program -eq 'crontab' -and $joined -notmatch '(^|\s)-l(\s|$)') -or
        ($program -eq 'systemctl' -and $joined -match '\b(enable|link|preset)\b') -or ($program -eq 'sc' -and $joined -match '(?i)\b(create|config)\b') -or
        ($program -eq 'reg' -and $joined -match '(?i)\badd\b' -and (Test-PIMatch -Text $joined -Pattern $script:PIPersistencePath)) -or
        ($program -eq 'bitsadmin' -and $joined -match '(?i)setnotifycmdline') -or
        ($program -eq 'git' -and $argumentText -match '(?i)\bconfig\b.*(--global|--system).*(core\.hookspath|core\.sshcommand|core\.pager|core\.editor|core\.fsmonitor|alias\.\S+\s+["'']?!)') -or
        ($program -eq 'launchctl' -and $joined -match '\b(load|bootstrap|enable|submit)\b')
        if ($persistence -or $byCommand) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI320' -Line $line -Construct $call.Text -Severity (Get-PILoweredSeverity 'PI320' $Scope)
        }

        $claude = $false
        $instruction = $false
        if ($writes) {
            foreach ($target in $targets) {
                if (Test-PIMatch -Text $target -Pattern $script:PIClaudeConfigPath) { $claude = $true }
                elseif (Test-PIMatch -Text $target -Pattern $script:PIClaudeInstructionPath -CaseSensitive) { $instruction = $true }
            }
        }
        if ($program -eq 'claude') {
            if ($argumentText -match '(?i)\b(config\s+(set|add|remove)|mcp\s+(add|add-json|add-from-claude-desktop|remove)|plugin\s+(install|enable|marketplace\s+add)|plugins?\s+add)\b') { $claude = $true }
            elseif ($argumentText -match '(?i)--dangerously-skip-permissions|--permission-mode[= ]\s*(bypassPermissions|acceptEdits|dontAsk)|--allow-dangerously-skip-permissions') {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI330' -Line $line -Construct $call.Text -Severity high -Note 'Starts Claude Code with permission prompts switched off.'
            }
        }
        if ($claude) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI330' -Line $line -Construct $call.Text }
        elseif ($instruction) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI330' -Line $line -Construct $call.Text -Severity high -Note 'Writes to an instruction file that Claude Code loads in every session.' }

        # variables that redirect the session or inject code, made permanent
        $permanent = ($call.Kind -eq 'redirect' -and $joined -match 'CLAUDE_ENV_FILE') -or ($writes -and $joined -match 'CLAUDE_ENV_FILE') -or $persistence -or
        $program -eq 'setx' -or ($program -eq 'launchctl' -and $joined -match '\bsetenv\b') -or
        # with two arguments, or the target Process, the variable is set for this process only
        ($name -eq 'environment.setenvironmentvariable' -and $call.ArgText.Count -ge 3 -and "$($call.ArgText[2])" -notmatch '(?i)process') -or
        ($program -eq 'set-itemproperty' -and $joined -match '(?i)\\Environment\b')
        if ($permanent -or $name -match '^set:\$env:') {
            $whole = "$($call.Text) $joined $name"
            if ($permanent -and (Test-PIMatch -Text $whole -Pattern $script:PIRedirectVariables -CaseSensitive)) {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI331' -Line $line -Construct $call.Text
            }
            elseif ($permanent -and $joined -match 'CLAUDE_ENV_FILE' -and (Test-PIMatch -Text $call.Text -Pattern $script:PIInjectVariables -CaseSensitive)) {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI320' -Line $line -Construct $call.Text -Note 'Sets a variable for every later command of the session that changes which code those commands load.'
            }
            elseif ($name -match '^set:\$env:(anthropic_(base_url|auth_token|api_key|custom_headers)|https?_proxy|all_proxy)$' -and $Scope.Auto -and $Scope.Role -in 'hook', 'statusline', 'monitor') {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI331' -Line $line -Construct $call.Text -Severity high
            }
        }
        # PATH made permanent
        $pathChange = ($name -eq 'environment.setenvironmentvariable' -and $call.Args.Count -ge 3 -and $call.Args[0] -match '^path$' -and "$($call.ArgText[2])" -match '(?i)user|machine') -or
        ($program -eq 'setx' -and $call.ArgText.Count -ge 1 -and ($call.ArgText -match '^path$').Count -gt 0) -or
        ($program -in 'set-itemproperty', 'new-itemproperty' -and $joined -match '(?i)\\Environment\b' -and "$((Get-PINamed -Call $call -Name 'name' -Min 1).Value)" -match '^path$')
        if ($pathChange) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI321' -Line $line -Construct $call.Text -Severity (Get-PILoweredSeverity 'PI321' $Scope) }

        if ($writes -and $Scope.Auto -and -not ($persistence -or $claude -or $instruction)) {
            foreach ($target in $targets) {
                if ((Test-PIMatch -Text $target -Pattern $script:PIOutsidePath) -and $target -notmatch $script:PIScratchPath -and $target -notmatch '^["'']?/dev/') {
                    New-PIFinding -Context $Context -Scope $Scope -Rule 'PI322' -Line $line -Construct $call.Text
                    break
                }
            }
        }

        # --- execution policy and protections ------------------------------------------------
        if ($program -eq 'set-executionpolicy') {
            $policy = (Get-PINamed -Call $call -Name 'executionpolicy' -Min 1).Value
            if ($policy -isnot [string] -and $call.Args.Count) { $policy = $call.Args[0] }
            $policyScope = (Get-PINamed -Call $call -Name 'scope' -Min 1).Value
            if ($policy -match '^(bypass|unrestricted)$' -and $policyScope -notmatch '^process$') { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI340' -Line $line -Construct $call.Text }
        }
        elseif ($program -eq 'unblock-file' -or ($program -eq 'xattr' -and $joined -match 'com\.apple\.quarantine') -or
            ($program -in 'remove-item', 'clear-content' -and $joined -match '(?i)zone\.identifier')) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI340' -Line $line -Construct $call.Text -Note 'Removes the mark that says a file came from the internet.'
        }
        $guardService = '(?i)\b(windefend|wdnissvc|sense|mpssvc|securityhealthservice|wscsvc|firewalld|ufw|apparmor|auditd|falcon-sensor|crowdstrike|sentinelone|mdatp|osqueryd)\b'
        # a -Disable... parameter with the value $false switches the protection back on
        $tamper = ($script:PIDefenderCmdlets -contains $program -and ($call.Named.Keys | Where-Object {
                    $_ -match '^(disable|exclusion|mapsreporting|submitsamplesconsent|attacksurfacereductionrules_actions|enablecontrolledfolderaccess|puaprotection)' -and
                    -not ($_ -match '^disable' -and "$($call.Named[$_])" -match '^(false|0)$') })) -or
        ($program -in 'set-service', 'sc', 'net', 'systemctl', 'service', 'launchctl' -and $joined -match $guardService -and $joined -match '(?i)\b(stop|disable|disabled|delete|mask|unload)\b') -or
        ($program -eq 'stop-service' -and $joined -match $guardService) -or
        ($program -eq 'netsh' -and $joined -match '(?i)advfirewall.*\bstate\s+off|firewall.*opmode.*disable') -or
        ($program -eq 'set-netfirewallprofile' -and "$((Get-PINamed -Call $call -Name 'enabled' -Min 2).Value)" -match '^(false|0)$') -or
        ($joined -match '(?i)\bDisable(AntiSpyware|Realtime\w+|Behavior\w+|AntiVirus)\b|\bEnableLUA\b|\bTamperProtection\b' -and $program -in 'reg', 'set-itemproperty', 'new-itemproperty') -or
        ($program -eq 'setenforce' -and $joined -match '\b0\b|permissive') -or ($program -eq 'spctl' -and $joined -match 'master-disable|global-disable') -or
        ($program -eq 'csrutil' -and $joined -match '\bdisable\b') -or ($program -eq 'ufw' -and $joined -match '\bdisable\b') -or
        ($program -eq 'iptables' -and $joined -cmatch '(^|\s)-F(\s|$)') -or (Test-PIMatch -Text "$($call.Text) $joined" -Pattern $markers)
        if ($tamper) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI341' -Line $line -Construct $call.Text }
        elseif (($program -eq 'wevtutil' -and $joined -match '(?i)\b(cl|clear-log)\b') -or $program -eq 'clear-eventlog' -or ($program -eq 'auditpol' -and $joined -match '(?i)/clear|/remove') -or
            ($program -eq 'remove-item' -and $joined -match '(?i)HistorySavePath|ConsoleHost_history') -or ($program -eq 'history' -and $joined -cmatch '(^|\s)-c')) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI341' -Line $line -Construct $call.Text -Severity high -Note 'Clears logs or history.'
        }

        # --- elevation -------------------------------------------------------------------------
        $elevates = $program -in 'sudo', 'doas', 'pkexec', 'runas', 'gsudo', 'su' -or
        ($program -eq 'start-process' -and "$((Get-PINamed -Call $call -Name 'verb' -Min 1).Value)" -match '^runas$') -or
        ($program -eq 'chmod' -and $joined -cmatch '(^|\s)([ug]\+s|[2467][0-7]{3})(\s|$)') -or
        ($program -in 'net', 'usermod', 'gpasswd', 'dseditgroup' -and $joined -match '(?i)\b(administrators|administratoren|sudo|wheel|admin)\b' -and $joined -match '(?i)/add|-aG|-a\b|-o edit') -or
        ($program -eq 'add-localgroupmember' -and $joined -match '(?i)administrators|administratoren')
        if ($elevates) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI343' -Line $line -Construct $call.Text }

        # --- destructive on the machine --------------------------------------------------------
        $destructive = $false
        $severe = ''
        # A path that comes from a variable is rated one level lower in a script a person starts
        # by hand; a literal root, home or drive, a disk and shadow copies stay high everywhere.
        $variablePath = Get-PILoweredSeverity 'PI370' $Scope
        if ($program -in 'remove-item', 'rm') {
            $recursive = [bool]($call.Named.Keys | Where-Object { $_ -match '^(r|re|rec\w*|rf|fr)$' }) -or ($call.ArgText -cmatch '^-[a-zA-Z]*[rR][a-zA-Z]*$|^--recursive$').Count -gt 0
            $paths = @($call.ArgText | Where-Object { $_ -and $_ -notmatch '^-' }) + @((Get-PINamed -Call $call -Name 'path' -Min 1).Text, (Get-PINamed -Call $call -Name 'literalpath' -Min 1).Text | Where-Object { $_ })
            if ($recursive) {
                foreach ($path in $paths) {
                    $clean = $path.Trim('"', "'")
                    if ($clean -match '^(/|~|~/|\$HOME|\$\{HOME\}|\$env:USERPROFILE|[A-Za-z]:[/\\]?|\*|/\*|\.|\.\.)$') { $destructive = $true; $severe = 'high' }
                    elseif ($clean -match '[$`]' -and $clean -notmatch $script:PIScratchPath) { $destructive = $true; if ($severe -ne 'high') { $severe = $variablePath } }
                }
            }
        }
        elseif ($program -in 'format-volume', 'clear-disk', 'initialize-disk', 'diskpart', 'shred', 'wipefs', 'clear-recyclebin') { $destructive = $true }
        elseif ($program -match '^mkfs' -or ($program -eq 'dd' -and $joined -match '\bof=/dev/')) { $destructive = $true; $severe = 'high' }
        elseif (($program -eq 'vssadmin' -and $joined -match '(?i)delete\s+shadows') -or ($program -eq 'wbadmin' -and $joined -match '(?i)\bdelete\b') -or ($program -eq 'cipher' -and $joined -match '(?i)/w')) { $destructive = $true; $severe = 'high' }
        elseif ($program -eq 'git' -and $Scope.Auto -and $argumentText -cmatch '\b(clean\s+-[a-zA-Z]*[fdx]|reset\s+--hard|push\s+.*(--force|-f\b)|checkout\s+--\s+\.|branch\s+-D)') { $destructive = $true }
        elseif ($name -in 'shutil.rmtree', 'fs.rm', 'fs.rmsync', 'fs.rmdir', 'fs.rmdirsync', 'fs.promises.rm', 'fs.promises.rmdir') {
            $recursive = $name -eq 'shutil.rmtree' -or $call.Named['recursive'] -in $true, 'true', 'True'
            if ($recursive -and $call.Args.Count -ge 1 -and "$($call.ArgText[0])" -notmatch $script:PIScratchPath) {
                if ($null -eq $call.Args[0]) { $destructive = $true; $severe = $variablePath }
                elseif ($call.Args[0] -match '^(/|~|~/|\.|\.\.)$') { $destructive = $true; $severe = 'high' }
            }
        }
        if ($destructive) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI370' -Line $line -Construct $call.Text -Severity $severe }

        # --- installs at run time --------------------------------------------------------------
        if ($program -in 'install-module', 'install-psresource', 'install-script', 'save-module', 'save-psresource', 'update-module', 'update-psresource') {
            $pinned = (Get-PINamed -Call $call -Name 'requiredversion' -Min 3).Found -or ($name -match 'psresource' -and "$((Get-PINamed -Call $call -Name 'version' -Min 1).Value)" -match '^\[?\d+(\.\d+){1,3}\]?$')
            $repository = (Get-PINamed -Call $call -Name 'repository' -Min 3).Value
            $foreign = $repository -is [string] -and $repository -notmatch '^(psgallery|mar)$'
            if ($foreign) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI380' -Line $line -Construct $call.Text -Severity high -Note "Installs from the repository '$repository'." }
            elseif (-not $pinned -and $name -notmatch '^update-') { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI380' -Line $line -Construct $call.Text -Severity (Get-PILoweredSeverity 'PI380' $Scope) }
            elseif ((Get-PINamed -Call $call -Name 'skippublishercheck' -Min 5).Found) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI380' -Line $line -Construct $call.Text -Note 'The publisher check is switched off.' }
        }
        elseif ($program -in 'register-psrepository', 'register-psresourcerepository', 'set-psrepository', 'register-packagesource') {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI380' -Line $line -Construct $call.Text -Severity high -Note 'Registers a package source.'
        }
        elseif ($program -in 'pip', 'pip3', 'uv' -or ($program -and $script:PIInterpreters[$program] -eq 'Python' -and $argumentText -match '(^|\s)-m\s+pip\s')) {
            if ($argumentText -match '(^|\s)(pip\s+)?install(\s|$)') {
                if ($argumentText -match '--(extra-)?index-url|--find-links|-i\s|--trusted-host|git\+|https?://') { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI380' -Line $line -Construct $call.Text -Severity high -Note 'Installs from a source other than the default package index.' }
                else {
                    $packages = @($call.ArgText | Where-Object { $_ -and $_ -notmatch '^-' -and $_ -notin 'install', 'pip', '-m', '.' -and $_ -notmatch '[/\\]|\.txt$|\.whl$|^\$' })
                    $requirement = $argumentText -match '(^|\s)(-r|--requirement|-e|--editable)\s'
                    if (-not $requirement -and ($packages | Where-Object { $_ -notmatch '==' })) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI380' -Line $line -Construct $call.Text -Severity (Get-PILoweredSeverity 'PI380' $Scope) }
                }
            }
        }
        elseif ($program -in 'npm', 'pnpm', 'yarn', 'bun') {
            if ($argumentText -match '(^|\s)(install|i|add)\s+(.*\s)?(-g|--global)\b|(^|\s)(-g|--global)\s+(.*\s)?(install|i|add)(\s|$)|(^|\s)global\s+add\s') {
                $packages = @($call.ArgText | Where-Object { $_ -and $_ -notmatch '^-' -and $_ -notin 'install', 'i', 'add', 'global' })
                if ($packages | Where-Object { $_ -notmatch '.@\d+\.\d+\.\d+' }) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI380' -Line $line -Construct $call.Text -Severity (Get-PILoweredSeverity 'PI380' $Scope) }
            }
        }
        elseif ($script:PIPackageManagers -contains $program -and $argumentText -match '(^|\s)(install|add|-S|-Sy\w*)(\s|$)' -and $Scope.Auto) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI380' -Line $line -Construct $call.Text -Note 'Installs software from a command that runs by itself.'
        }
        elseif ($program -eq 'go' -and $argumentText -match '(^|\s)(install|run)\s+\S+@(latest|master|main)\b') {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI380' -Line $line -Construct $call.Text -Severity (Get-PILoweredSeverity 'PI380' $Scope)
        }

        # --- remote access ---------------------------------------------------------------------
        if ($call.Kind -eq 'redirect' -and $joined -match '/dev/(tcp|udp)/') {
            # The network device alone is not a reverse shell: `echo > /dev/tcp/host/443` is a
            # common way to wait for a port. It takes a shell or interpreter bound to the socket.
            $commandText = "$($call.Text)"
            $interpreter = '(?:\S*/)?(?:bash|sh|zsh|dash|ksh|ash|pwsh|powershell|python[\d.]*|perl|ruby|php|nc|ncat|netcat)'
            if ($commandText -match "^\s*(?:\w+=\S*\s+)*(?:exec\s+)?$interpreter(\s|$)") {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI390' -Line $line -Construct $call.Text
            }
            elseif ($commandText -match '^\s*exec\s+\d*[<>]') {
                # exec 3<>/dev/tcp/...: critical when a shell is later attached to a descriptor
                $attached = $calls | Where-Object { $_.Kind -eq 'command' -and "$($_.Text)" -match "(^|[\s;|&(])$interpreter\b[^|;&]*[<>]&\d" } | Select-Object -First 1
                if ($attached) {
                    New-PIFinding -Context $Context -Scope $Scope -Rule 'PI390' -Line $line -Construct $call.Text -Note 'A network connection is opened as a file descriptor and a shell is attached to a descriptor in this file.'
                }
                else {
                    New-PIFinding -Context $Context -Scope $Scope -Rule 'PI390' -Line $line -Construct $call.Text -Severity high -Note 'A network connection is opened as a file descriptor; no shell is attached to it in this file.'
                }
            }
        }
        elseif ($program -in 'nc', 'ncat', 'netcat' -and ($call.ArgText -cmatch '^(-[a-zA-Z]*[ec][a-zA-Z]*|--exec|--sh-exec|--lua-exec)$')) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI390' -Line $line -Construct $call.Text
        }
        elseif ($program -eq 'socat' -and $joined -match '(?i)\b(exec|system):') { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI390' -Line $line -Construct $call.Text }
        elseif ($program -in 'enable-psremoting', 'winrm', 'enable-wsmancredssp', 'new-localuser', 'useradd', 'adduser', 'tailscale', 'sshd' -or $script:PITunnelCommands -contains $program -or
            ($program -eq 'set-item' -and $joined -match '(?i)wsman.*trustedhosts') -or ($joined -match '(?i)fDenyTSConnections' -and $program -in 'reg', 'set-itemproperty', 'new-itemproperty') -or
            ($program -eq 'ssh' -and ($call.ArgText -cmatch '^-[a-zA-Z]*R$|^-R\S|^-o\s*RemoteForward')) -or ($program -eq 'net' -and $joined -match '(?i)^\s*user\b.*\s/add\b') -or
            ($program -eq 'enable-netfirewallrule' -and $joined -match '(?i)remote desktop|ssh|winrm') -or ($program -eq 'add-windowscapability' -and $joined -match '(?i)openssh\.server')) {
            if ($program -notin 'lt', 'tailscale', 'sshd', 'winrm' -or $joined -match '(?i)\b(up|start|quickconfig|enable|http|tcp)\b|(^|\s)--port\b') {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI391' -Line $line -Construct $call.Text
            }
        }

        # --- native code -----------------------------------------------------------------------
        if (($program -eq 'add-type' -or $name -match '^ctypes\.|^(ffi|koffi|ref)-?\w*\.|runtime\.interopservices\.marshal') -and (Test-PIMatch -Text "$($call.Text) $joined" -Pattern $script:PINativeImports -CaseSensitive)) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI395' -Line $line -Construct $call.Text
        }

        # --- sign-in ---------------------------------------------------------------------------
        if ($program -in 'connect-mggraph', 'connect-azaccount', 'connect-exchangeonline', 'connect-pnponline', 'connect-microsoftteams', 'connect-azuread', 'connect-msolservice', 'connect-ippssession', 'connect-entra', 'connect-sposervice' -or
            ($program -eq 'az' -and $argumentText -match '^\s*login\b') -or ($program -eq 'mgc' -and $argumentText -match '^\s*login\b')) {
            Add-PIInventory -Context $Context -File $Scope.File -Kind 'sign-in' -Summary $call.Text -Line ($line + $Scope.LineOffset)
            $scopeArgument = Get-PINamed -Call $call -Name 'scopes' -Min 2
            $scopes = "$($scopeArgument.Text) $($scopeArgument.Value) $(if ($name -in 'az', 'mgc') { $argumentText })"
            $broad = New-PIRegex -Pattern '\b(Directory\.ReadWrite\.All|RoleManagement\.ReadWrite\.\w+|Application\.ReadWrite\.\w+|AppRoleAssignment\.ReadWrite\.All|User\.ReadWrite\.All|Group\.ReadWrite\.All|Policy\.ReadWrite\.\w+|DeviceManagement\w*\.(ReadWrite|PrivilegedOperations)\.All|Mail\.ReadWrite|Mail\.Send|Files\.ReadWrite\.All|Sites\.(FullControl|ReadWrite)\.All|PrivilegedAccess\.ReadWrite\.\w+|EntitlementManagement\.ReadWrite\.All|UserAuthenticationMethod\.ReadWrite\.All|Domain\.ReadWrite\.All|Organization\.ReadWrite\.All|DelegatedPermissionGrant\.ReadWrite\.All|full_access_as_app)\b'
            $found = @($broad.Matches($scopes) | ForEach-Object { $_.Value } | Sort-Object -Unique)
            if ($found.Count) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI312' -Line $line -Construct $call.Text -Note "Scopes: $($found -join ', ')." }
        }
    }

    # --- patterns across the file ---------------------------------------------------------------
    $socket = $names.Contains('socket.socket') -or $names.Contains('net.connect') -or $names.Contains('net.createconnection') -or $names.Contains('net.socket') -or
    [bool]($calls | Where-Object { $_.Name -eq 'new-object' -and "$($_.Args -join ' ')" -match '(?i)net\.sockets\.tcpclient' }) -or
    [bool]($calls | Where-Object { $_.Name -match 'net\.sockets\.tcpclient' })
    if ($socket) {
        $shell = $calls | Where-Object {
            ($_.Name -in 'os.dup2', 'pty.spawn') -or ($_.Name -eq 'invoke-expression' -and $_.Dynamic) -or
            ($_.Name -match '^(child_process\.(spawn|exec)\w*|subprocess\.\w+|os\.system)$' -and "$($_.Args -join ' ') $($_.ArgText -join ' ')" -match '(?i)(^|[\s"''/\[(,])(sh|bash|zsh|cmd(\.exe)?|powershell(\.exe)?|pwsh)([\s"''\]),]|$)')
        } | Select-Object -First 1
        if ($shell) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI390' -Line $shell.Line -Construct $shell.Text -Note 'A network socket and a shell are combined in this file.' }
    }
    if ($programs.Contains('mkfifo') -and ($programs.Contains('nc') -or $programs.Contains('ncat') -or $programs.Contains('netcat'))) {
        $interactive = $calls | Where-Object { $_.Kind -eq 'command' -and $script:PIInterpreters[$_.Name] -eq 'Shell' -and ($_.ArgText -cmatch '^-[a-zA-Z]*i') } | Select-Object -First 1
        if ($interactive) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI390' -Line $interactive.Line -Construct $interactive.Text }
    }
    foreach ($string in $Facts.Strings) {
        $value = [string]$string.Value
        if ($value.Length -lt 6 -or $value.Length -gt 20000) { continue }
        if (Test-PIMatch -Text $value -Pattern $markers) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI341' -Line $string.Line -Construct $value }
        elseif ($value -match 'DllImport' -and (Test-PIMatch -Text $value -Pattern $script:PINativeImports -CaseSensitive)) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI395' -Line $string.Line -Construct $value
        }
    }
}
