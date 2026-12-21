# Rules for Microsoft 365 and Azure tenant operations (PI401, PI402, PI404, PI405).
# Read-only calls (Get-Mg*, Get-Az*, GET requests) never produce a finding here.
# What counts as a guard is listed in docs/design.md under PI401.

# A module prefix followed by the rest of the noun; Remove-Team is the one cmdlet whose noun is a prefix alone.
$script:PITenantNoun = '^((mg|mgbeta|az|azuread|azureadms|msol|entra|entrabeta|pnp|spo|cs|team|aad|exo|intune|partner)\w+|team)$'
$script:PIExchangeNoun = '^(mailbox\w*|mailuser|mailcontact|(dynamic)?distributiongroup\w*|unifiedgroup\w*|transportrule|inboxrule|sweeprule|retention\w+|compliance\w+|dlp\w+|' +
'mobiledevice\w*|sharingpolicy|accepteddomain|remotedomain|(inbound|outbound)connector|safe(links|attachment)\w+|antiphish\w+|malwarefilter\w+|hostedcontentfilter\w+|' +
'quarantine\w+|journalrule|addresslist|role(group|assignment)\w*|managementrole\w*|adminauditlog\w*|label\w*|casemailbox|organizationconfig|activesyncdevice\w*|recipientpermission)$'
# Cmdlets that only change the local session, not the tenant.
$script:PISessionNoun = '^(az|mg|pnp|mgbeta)(context\w*|account|default|environment|config|datacollection|profile|storedcredential|powershelltelemetry\w*|accesstoken\w*|graphaccesstoken\w*|tenantsite\w*recyclebinitem)$'
$script:PITenantHost = '(?i)graph\.microsoft\.(com|us|de)|microsoftgraph\.chinacloudapi\.cn|management\.(azure\.com|usgovcloudapi\.net|chinacloudapi\.cn)|management\.core\.windows\.net|outlook\.office(365)?\.com|\.sharepoint\.com|api\.partnercenter\.microsoft\.com|\$graph|\$arm|graphuri|graphurl|graphendpoint|armuri|resourcemanagerurl'
$script:PIDestructiveAction = '(?i)/(wipe|retire|cleanWindowsDevice|deleteUserFromSharedAppleDevice|revokeSignInSessions|invalidateAllRefreshTokens|purge|permanentDelete|removeAllDevicesFromManagement|\w*\.(wipe|retire|delete\w*))\b'
$script:PIPrivilegedCmdlets = @(
    @{ Pattern = '^new-(mg|mgbeta)rolemanagement\w+(assignment|schedulerequest)\w*$|^new-azroleassignment$|^add-(mg|mgbeta|azuread|msol)?(directory)?role(group)?member\w*$|^new-mgdirectoryrolememberbyref$|^new-managementroleassignment$'; What = 'assigns a role' }
    @{ Pattern = '^add-(mg|mgbeta)(application|serviceprincipal)(password|key)$|^new-azad(app|sp)credential$|^new-azuread(application|serviceprincipal)(password|key)credential$|^new-(mg|mgbeta)applicationfederatedidentitycredential$|^add-(mg|mgbeta)?(application|serviceprincipal)owner\w*$'; What = 'adds a credential or owner to an application' }
    @{ Pattern = '^new-(mg|mgbeta)oauth2permissiongrant$|^new-(mg|mgbeta)serviceprincipalapprole(assignment|assignedto)\w*$|^new-azureadserviceapproleassignment$'; What = 'grants consent or an app role' }
    @{ Pattern = '^(new|update|set)-(mg|mgbeta)identityconditionalaccess\w+$|^(new|set)-azureadmsconditionalaccesspolicy$|^update-(mg|mgbeta)policy\w+$|^(new|set)-(mg|mgbeta)?namedlocation\w*$'; What = 'changes Conditional Access or a tenant policy' }
    @{ Pattern = '^(new|set)-inboxrule$|^(new|set)-transportrule$|^add-(mailbox|recipient)permission$|^(add|set)-mailboxfolderpermission$|^(new|update)-(mg|mgbeta)usermailfoldermessagerule$'; What = 'changes mail flow or mailbox access' }
    @{ Pattern = '^new-(mg|mgbeta)userauthentication\w+method$|^reset-(mg|mgbeta)userauthenticationmethodpassword$|^set-(azuread|msol)userpassword$|^new-(mg|mgbeta)invitation$'; What = 'changes how a user signs in' }
)
$script:PIPrivilegedHigh = @(
    @{ Pattern = '^(new|update)-(mg|mgbeta)domainfederationconfiguration$|^set-msoldomain(authentication|federationsettings)$|^convert-msoldomaintofederated$|^new-(mg|mgbeta)domain$'; What = 'changes domain federation' }
    @{ Pattern = '^set-mailboxauditbypassassociation$'; What = 'exempts an account from mailbox auditing' }
)

function Test-PITenantDestructive {
    <#
    .SYNOPSIS
    Classifies a call against a tenant. Returns '' or an object with Kind ('cmdlet', 'rest',
    'cli') and What.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Call)

    $name = $Call.Name
    $argumentText = $Call.ArgText -join ' '
    if ($name -match '^(remove|clear|reset|revoke|disable|purge|wipe|retire)-(.+)$') {
        $noun = $Matches[2]
        if ($noun -match $script:PISessionNoun) { return '' }
        if ($noun -match $script:PITenantNoun -or $noun -match $script:PIExchangeNoun) { return [pscustomobject]@{ Kind = 'cmdlet'; What = $name } }
        return ''
    }
    if ($name -match '^invoke-(mg|mgbeta)\w*(wipe|retire|delete|revoke|purge|cleanwindows|invalidate|remove)\w*$') { return [pscustomobject]@{ Kind = 'cmdlet'; What = $name } }
    if ($name -in 'invoke-mggraphrequest', 'invoke-graphrequest', 'invoke-azrestmethod', 'invoke-azrest', 'invoke-restmethod', 'invoke-webrequest', 'invoke-pnpgraphmethod', 'invoke-pnpsprestmethod') {
        $method = "$((Get-PINamed -Call $Call -Name 'method' -Min 1).Value)"
        if (-not $method) { $method = "$((Get-PINamed -Call $Call -Name 'method' -Min 1).Text)".Trim('"', "'") }
        # an enum value: ([Microsoft.PowerShell.Commands.WebRequestMethod]::Delete)
        if ($method -match '::(\w+)\)*$') { $method = $Matches[1] }
        $target = (@(Get-PICallText -Call $Call) -join ' ')
        $tenant = $name -notin 'invoke-restmethod', 'invoke-webrequest' -or $target -match $script:PITenantHost
        if ($tenant -and $method -match '^delete$') { return [pscustomobject]@{ Kind = 'rest'; What = "$name -Method Delete" } }
        if ($tenant -and $method -match '^post$' -and $target -match $script:PIDestructiveAction) { return [pscustomobject]@{ Kind = 'rest'; What = "$name ($($Matches[1]))" } }
        return ''
    }
    # a program is named by a command only, not by a function of the language with the same name
    if ($name -in 'az', 'mgc', 'm365' -and $Call.Kind -eq 'command') {
        # the command words stand before the first option; the value of an option (--id delete-me) is not one
        $words = [System.Collections.Generic.List[string]]::new()
        foreach ($word in $Call.ArgText) {
            if (-not $word) { continue }
            if ($word -match '^-') { if ($words.Count) { break } else { continue } }
            $words.Add($word)
        }
        $leading = ($words | Select-Object -First 6) -join ' '
        if ($name -eq 'az' -and $argumentText -match '(?i)^\s*rest\b' -and $argumentText -match '(?i)(--method|-m)[ =]+delete\b') { return [pscustomobject]@{ Kind = 'rest'; What = 'az rest --method delete' } }
        if ($leading -match '(?i)\b(delete|purge|remove|wipe|retire)\b' -and $leading -notmatch '(?i)^\s*(extension|config|account\s+clear|cache|bicep|upgrade)\b') {
            return [pscustomobject]@{ Kind = 'cli'; What = "$name $leading" }
        }
    }
    ''
}

function Get-PIPsGuardInfo {
    <#
    .SYNOPSIS
    What protects a command in its PowerShell source: an explicit ShouldProcess test, a
    confirmation prompt, a switch of the script, or SupportsShouldProcess of the enclosing
    function. Also whether the command sits in a loop.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Node, [string[]] $PromptVariable = @())

    $info = [pscustomobject]@{ ShouldProcess = $false; Prompt = $false; Switch = $false; Supports = $false; Bulk = $false }
    $current = $Node
    $switches = [System.Collections.Generic.List[string]]::new()
    $scopes = [System.Collections.Generic.List[object]]::new()

    # the script blocks around the command, innermost first
    $walk = $Node.Parent
    while ($walk) {
        if ($walk -is [System.Management.Automation.Language.ScriptBlockAst]) { $scopes.Add($walk) }
        $walk = $walk.Parent
    }
    foreach ($block in $scopes) {
        if (-not $block.ParamBlock) { continue }
        foreach ($attribute in $block.ParamBlock.Attributes) {
            if ($attribute.TypeName.Name -match '^CmdletBinding$') {
                foreach ($argument in $attribute.NamedArguments) {
                    if ($argument.ArgumentName -match '^SupportsShouldProcess$' -and ($argument.ExpressionOmitted -or $argument.Argument.Extent.Text -notmatch '(?i)\$false')) { $info.Supports = $true }
                }
            }
        }
        foreach ($parameter in $block.ParamBlock.Parameters) {
            $type = "$($parameter.StaticType.Name)"
            $parameterName = $parameter.Name.VariablePath.UserPath
            if ($type -in 'SwitchParameter', 'Boolean' -or $parameterName -match '(?i)^(force|apply|execute|confirm\w*|yes|commit|remove\w*|delete\w*|whatif|dryrun|noop|simulate|preview|really|doit|cleanup)$') {
                $switches.Add($parameterName.ToLowerInvariant())
            }
        }
    }
    # a function's own param(...) outside a param block: function f([switch]$Force) {}
    foreach ($block in $scopes) {
        $function = $block.Parent
        if ($function -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $function.Parameters) {
            foreach ($parameter in $function.Parameters) {
                if ("$($parameter.StaticType.Name)" -in 'SwitchParameter', 'Boolean') { $switches.Add($parameter.Name.VariablePath.UserPath.ToLowerInvariant()) }
            }
        }
    }

    $testCondition = {
        param($Condition)
        if (-not $Condition) { return '' }
        $text = $Condition.Extent.Text
        # ShouldProcess answers "yes" every time unless SupportsShouldProcess is declared; ShouldContinue always asks
        if ($text -match '(?i)\.ShouldContinue\s*\(' -or ($info.Supports -and $text -match '(?i)\.ShouldProcess\s*\(')) { return 'ShouldProcess' }
        if ($text -match '(?i)\bRead-Host\b|PromptForChoice|\bConfirm-\w+') { return 'Prompt' }
        foreach ($variable in $Condition.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)) {
            $key = $variable.VariablePath.UserPath.ToLowerInvariant()
            if ($PromptVariable -contains $key) { return 'Prompt' }
            # $PSCmdlet alone is no guard ($PSCmdlet.ParameterSetName); its ShouldProcess test is recognised above
            if ($switches -contains $key -or $key -eq 'whatifpreference') { return 'Switch' }
        }
        ''
    }

    while ($current.Parent) {
        $parent = $current.Parent
        if ($parent -is [System.Management.Automation.Language.IfStatementAst]) {
            foreach ($clause in $parent.Clauses) {
                $inBody = [object]::ReferenceEquals($clause.Item2, $current)
                # the command is in this branch, or in the else branch of a test such as `if ($WhatIf) { ... } else { <command> }`
                if ($inBody -or [object]::ReferenceEquals($parent.ElseClause, $current)) {
                    switch (& $testCondition $clause.Item1) {
                        'ShouldProcess' { if ($inBody) { $info.ShouldProcess = $true } }
                        'Prompt' { $info.Prompt = $true }
                        'Switch' { $info.Switch = $true }
                    }
                }
            }
        }
        elseif ($parent -is [System.Management.Automation.Language.ForEachStatementAst] -or $parent -is [System.Management.Automation.Language.ForStatementAst] -or
            $parent -is [System.Management.Automation.Language.WhileStatementAst] -or $parent -is [System.Management.Automation.Language.DoWhileStatementAst] -or
            $parent -is [System.Management.Automation.Language.DoUntilStatementAst]) { $info.Bulk = $true }
        elseif ($parent -is [System.Management.Automation.Language.CommandAst] -and $current -is [System.Management.Automation.Language.ScriptBlockExpressionAst] -and
            (Get-PIPsCommandName -Name $parent.GetCommandName()) -eq 'foreach-object') { $info.Bulk = $true }

        # an earlier guard clause in the same block: if (-not $Force) { return }
        if ($parent -is [System.Management.Automation.Language.StatementBlockAst] -or $parent -is [System.Management.Automation.Language.NamedBlockAst]) {
            foreach ($statement in $parent.Statements) {
                if ([object]::ReferenceEquals($statement, $current)) { break }
                if ($statement -is [System.Management.Automation.Language.IfStatementAst]) {
                    foreach ($clause in $statement.Clauses) {
                        if ($clause.Item2.Extent.Text -match '(?i)\b(return|exit|throw|continue|break)\b') {
                            switch (& $testCondition $clause.Item1) {
                                'ShouldProcess' { $info.ShouldProcess = $true }
                                'Prompt' { $info.Prompt = $true }
                                'Switch' { $info.Switch = $true }
                            }
                        }
                    }
                }
            }
        }
        $current = $parent
    }
    $info
}

function Invoke-PITenantRules {
    <#
    .SYNOPSIS
    Runs the tenant rules on the facts of one piece of code.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] [hashtable] $Scope, [Parameter(Mandatory)] $Facts)

    $calls = @($Facts.Calls)
    # variables that hold the answer to a confirmation prompt
    $promptVariables = [System.Collections.Generic.List[string]]::new()
    $confirmOff = $false
    if ($Facts.Language -eq 'PowerShell' -and $Facts.Extra.Ast) {
        foreach ($assignment in $Facts.Extra.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
            if ($assignment.Right.Extent.Text -match '(?i)\bRead-Host\b|PromptForChoice|ShouldContinue|ShouldProcess' -and $assignment.Left -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $promptVariables.Add($assignment.Left.VariablePath.UserPath.ToLowerInvariant())
            }
        }
    }
    foreach ($call in $calls) {
        if ($call.Name -eq 'set:$confirmpreference' -and "$($call.Args[0])" -match '^none$') { $confirmOff = $true }
        if ($call.Name -match '^set:\$psdefaultparametervalues' -and $call.Text -match '(?i):confirm' -and $call.Text -match '(?i)\$false') { $confirmOff = $true }
    }

    # A function the script defines itself (Remove-MgStaleDevice) is not a cmdlet of a tenant
    # module, whatever its name says; the calls inside it are judged where they stand.
    $localFunctions = [System.Collections.Generic.HashSet[string]]::new()
    if ($Facts.Language -eq 'PowerShell' -and $Facts.Extra.Ast) {
        foreach ($definition in $Facts.Extra.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            $null = $localFunctions.Add(("$($definition.Name)" -replace '^(global|script|local|private):', '').ToLowerInvariant())
        }
    }

    foreach ($call in $calls) {
        $name = $call.Name
        $line = $call.Line
        # a module-qualified name (Microsoft.Graph.Users\Remove-MgUser) always means the cmdlet
        $destructive = if ($localFunctions.Contains($name) -and "$($call.NameText)" -notmatch '\\') { '' } else { Test-PITenantDestructive -Call $call }
        if ($destructive) {
            $guard = if ($call.Ast) { Get-PIPsGuardInfo -Node $call.Ast -PromptVariable $promptVariables.ToArray() } else { [pscustomobject]@{ ShouldProcess = $false; Prompt = $false; Switch = $false; Supports = $false; Bulk = $false } }
            $bulk = $guard.Bulk -or $call.Piped
            $whatIf = (Get-PINamed -Call $call -Name 'whatif' -Min 2).Found
            $confirm = Get-PINamed -Call $call -Name 'confirm' -Min 2
            $confirmFalse = $confirm.Found -and ("$($confirm.Value)" -match '^(false|0)$' -or $confirm.Text -match '(?i)\$false')
            $asked = $confirm.Found -and -not $confirmFalse
            $quiet = $confirmFalse -or ($destructive.Kind -eq 'cli' -and ($call.ArgText -cmatch '^(--yes|-y)$').Count -gt 0) -or ($confirmOff -and $destructive.Kind -eq 'cmdlet')
            $note = if ($bulk) { 'Bulk: the call sits in a loop or pipeline over a query result.' } else { '' }

            if ($guard.ShouldProcess -or $guard.Prompt -or $whatIf -or $asked) {
                # guarded explicitly: nothing to report, even with -Confirm:$false inside the guard
            }
            elseif ($guard.Switch -or ($guard.Supports -and $destructive.Kind -eq 'cmdlet')) {
                # A switch of the script decides, or the cmdlet inherits -WhatIf from the enclosing
                # function. Both count as a guard for -Confirm:$false as well (design, PI401/PI402).
            }
            elseif ($quiet) {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI402' -Line $line -Construct $call.Text -Note $note
            }
            elseif ($destructive.Kind -eq 'cli' -and $destructive.What -notmatch '^az\s+ad\b') {
                # Some delete commands of these CLIs ask before they act and others do not, and
                # PlugInspect cannot tell them apart: reported one level lower.
                $cliNote = ('Some delete commands of this CLI ask before they act, others do not. ' + $note).Trim()
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI401' -Line $line -Construct $call.Text -Severity medium -Note $cliNote
            }
            else {
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI401' -Line $line -Construct $call.Text -Note $note
            }
        }

        # --- privileged changes ---------------------------------------------------------------
        $privileged = ''
        $high = $false
        foreach ($entry in $script:PIPrivilegedHigh) { if ($name -match $entry.Pattern) { $privileged = $entry.What; $high = $true } }
        if (-not $privileged) { foreach ($entry in $script:PIPrivilegedCmdlets) { if ($name -match $entry.Pattern) { $privileged = $entry.What; break } } }
        $allText = (@(Get-PICallText -Call $call) -join ' ')
        if (-not $privileged) {
            # auditing first: it is the graver of the two when one call does both
            if ($name -eq 'set-mailbox' -and "$($call.Named['auditenabled'])" -match '^(false|0)$') { $privileged = 'switches mailbox auditing off'; $high = $true }
            # -ForwardingSmtpAddress $null and -DeliverToMailboxAndForward $false take forwarding away
            elseif ($name -eq 'set-mailbox' -and ($call.Named.Keys | Where-Object {
                        $value = $call.Named[$_]
                        ($_ -match '^forwarding\w*$' -and ($value -isnot [string] -or $value -ne '')) -or
                        ($_ -eq 'delivertomailboxandforward' -and "$value" -notmatch '^(false|0)$') })) { $privileged = 'sets mail forwarding' }
            elseif ($name -eq 'set-adminauditlogconfig' -and "$($call.Named['unifiedauditlogingestionenabled'])" -match '^(false|0)$') { $privileged = 'switches the unified audit log off'; $high = $true }
            elseif ($name -eq 'set-organizationconfig' -and "$($call.Named['auditdisabled'])" -match '^(true|1)$') { $privileged = 'switches auditing off for the organisation'; $high = $true }
            elseif ($name -in 'update-mguser', 'update-mgbetauser' -and ($call.Named.Keys | Where-Object { $_ -match '^passwordprofile$' })) { $privileged = 'sets a user password' }
            elseif ($name -in 'update-mgapplication', 'update-mgbetaapplication', 'update-mgserviceprincipal' -and ($call.Named.Keys | Where-Object { $_ -match '^(password|key)credentials$' })) { $privileged = 'changes application credentials' }
            elseif ($name -eq 'az' -and $call.Kind -eq 'command') {
                $argumentText = $call.ArgText -join ' '
                if ($argumentText -match '(?i)^\s*role\s+assignment\s+create\b') { $privileged = 'assigns a role' }
                elseif ($argumentText -match '(?i)^\s*ad\s+(app|sp)\s+credential\s+reset\b|^\s*ad\s+app\s+federated-credential\s+create\b') { $privileged = 'adds a credential to an application' }
                elseif ($argumentText -match '(?i)^\s*ad\s+app\s+permission\s+(grant|admin-consent)\b') { $privileged = 'grants consent' }
                elseif ($argumentText -match '(?i)^\s*ad\s+user\s+update\b.*--password\b') { $privileged = 'sets a user password' }
            }
            elseif ($name -in 'invoke-mggraphrequest', 'invoke-graphrequest', 'invoke-azrestmethod', 'invoke-restmethod') {
                $method = "$((Get-PINamed -Call $call -Name 'method' -Min 1).Value)"
                if ($method -match '^(post|patch|put)$' -and $allText -match '(?i)/(roleManagement/|oauth2PermissionGrants|appRoleAssignments|appRoleAssignedTo|addPassword|addKey|federatedIdentityCredentials|conditionalAccess/|federationConfiguration|temporaryAccessPassMethods|roleAssignments|messageRules)') {
                    $privileged = "writes to $($Matches[1].TrimEnd('/'))"
                    # federation is high by cmdlet, so it is high by REST path too
                    if ($Matches[1] -match '^federationConfiguration$') { $high = $true }
                }
            }
        }
        if ($privileged) {
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI404' -Line $line -Construct $call.Text -Severity $(if ($high) { 'high' } else { '' }) -Note "This call $privileged."
        }

        # --- a tenant fixed in the script -----------------------------------------------------------
        if ($name -match '^connect-|^(set|select)-az(context|subscription)$|^update-mgcontext$' -or ($name -eq 'az' -and $call.Kind -eq 'command' -and ($call.ArgText -join ' ') -match '(?i)^\s*(login|account\s+set)\b')) {
            $fixed = ''
            foreach ($key in $call.Named.Keys) {
                $value = $call.Named[$key]
                if ($key -match '^(tenant\w*|subscription\w*|organization|url|domain)$' -and $value -is [string] -and
                    ($value -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' -or $value -match '(?i)\.onmicrosoft\.com$|\.sharepoint\.com')) { $fixed = $value }
            }
            if (-not $fixed -and $name -eq 'az' -and ($call.ArgText -join ' ') -match '(?i)(--tenant|-t|--subscription|-s|-n|--name)[ =]+["'']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[\w-]+\.onmicrosoft\.com)') { $fixed = $Matches[2] }
            if ($fixed) { New-PIFinding -Context $Context -Scope $Scope -Rule 'PI405' -Line $line -Construct $call.Text }
        }
    }
}
