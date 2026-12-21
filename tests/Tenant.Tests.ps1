# Tests for src/Rules/Tenant.ps1: operations against Microsoft 365 and Azure tenants (PI401,
# PI402, PI404, PI405). Program text is parsed, never run; no test connects to anything.
# What counts as destructive and what counts as a guard is listed in docs/design.md, PI4xx.

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')

    function Get-TestFacts {
        param([string] $Text, [string] $Language = 'PowerShell')
        if ($Language -eq 'Shell') { Get-PIShellFacts -Text $Text } else { Get-PIPowerShellFacts -Text $Text }
    }

    function Invoke-TestTenant {
        # Runs the tenant rules on program text and returns the context.
        param([string] $Text, [string] $Language = 'PowerShell')
        $context = New-PITestContext
        $file = New-PITestFile -Path 'plugins/demo/scripts/tenant.ps1' -Text $Text
        Invoke-PITenantRules -Context $context -Scope (New-PIScope -File $file) -Facts (Get-TestFacts -Text $Text -Language $Language)
        $context
    }

    function Get-TestRule {
        # The findings of one rule, one by one: piped to Should -BeNullOrEmpty, any finding fails the test.
        param($Context, [string] $Rule)
        $Context.Findings | Where-Object RuleId -eq $Rule
    }

    function Get-TestRuleId {
        # The rule ids of all findings, sorted, as one text: 'PI401 PI404'.
        param($Context)
        (@($Context.Findings | ForEach-Object RuleId | Sort-Object) -join ' ')
    }

    function Get-TestDestructive {
        # What Test-PITenantDestructive says about the calls of a text: the non-empty answers.
        param([string] $Text, [string] $Language = 'PowerShell')
        (Get-TestFacts -Text $Text -Language $Language).Calls | ForEach-Object { Test-PITenantDestructive -Call $_ } | Where-Object { $_ }
    }
}

Describe 'Test-PITenantDestructive' {
    Context 'destructive verbs on cmdlets of the tenant modules' {
        It 'classifies <Text> as a destructive cmdlet' -ForEach @(
            # Microsoft Graph
            @{ Text = 'Remove-MgUser -UserId $id' }
            @{ Text = 'Remove-MgGroup -GroupId $id' }
            @{ Text = 'Remove-MgDevice -DeviceId $id' }
            @{ Text = 'Remove-MgApplication -ApplicationId $id' }
            @{ Text = 'Remove-MgServicePrincipal -ServicePrincipalId $id' }
            @{ Text = 'Remove-MgGroupMemberByRef -GroupId $g -DirectoryObjectId $id' }
            @{ Text = 'Remove-MgDirectoryDeletedItem -DirectoryObjectId $id' }
            @{ Text = 'Remove-MgDeviceManagementManagedDevice -ManagedDeviceId $id' }
            @{ Text = 'Revoke-MgUserSignInSession -UserId $id' }
            @{ Text = 'Reset-MgUserAuthenticationMethodPassword -UserId $id -AuthenticationMethodId $m' }
            @{ Text = 'Clear-MgDeviceManagementManagedDeviceUserFromSharedAppleDevice -ManagedDeviceId $id' }
            @{ Text = 'Invoke-MgWipeDeviceManagementManagedDevice -ManagedDeviceId $id' }
            @{ Text = 'Invoke-MgRetireDeviceManagementManagedDevice -ManagedDeviceId $id' }
            @{ Text = 'Invoke-MgInvalidateUserRefreshToken -UserId $id' }
            @{ Text = 'Microsoft.Graph.Users\Remove-MgUser -UserId $id' }
            # Microsoft Graph beta
            @{ Text = 'Remove-MgBetaUser -UserId $id' }
            @{ Text = 'Remove-MgBetaDeviceManagementManagedDevice -ManagedDeviceId $id' }
            @{ Text = 'Invoke-MgBetaWipeDeviceManagementManagedDevice -ManagedDeviceId $id' }
            # Az
            @{ Text = 'Remove-AzResourceGroup -Name $rg' }
            @{ Text = 'Remove-AzVM -ResourceGroupName $rg -Name $vm' }
            @{ Text = 'Remove-AzStorageAccount -ResourceGroupName $rg -Name $sa' }
            @{ Text = 'Remove-AzKeyVault -VaultName $kv' }
            @{ Text = 'Remove-AzRoleAssignment -ObjectId $id -RoleDefinitionName Reader' }
            @{ Text = 'Remove-AzADApplication -ObjectId $id' }
            @{ Text = 'Revoke-AzSnapshotAccess -ResourceGroupName $rg -SnapshotName $s' }
            @{ Text = 'Disable-AzRecoveryServicesBackupProtection -Item $item -RemoveRecoveryPoints' }
            # Entra, AzureAD, Msol
            @{ Text = 'Remove-EntraUser -UserId $id' }
            @{ Text = 'Remove-EntraBetaGroup -GroupId $id' }
            @{ Text = 'Revoke-EntraUserAllRefreshToken -UserId $id' }
            @{ Text = 'Remove-AzureADUser -ObjectId $id' }
            @{ Text = 'Remove-AzureADMSGroup -Id $id' }
            @{ Text = 'Revoke-AzureADUserAllRefreshToken -ObjectId $id' }
            @{ Text = 'Remove-MsolUser -UserPrincipalName $upn' }
            @{ Text = 'Remove-MsolGroup -ObjectId $id' }
            # Exchange Online (the nouns carry no module prefix)
            @{ Text = 'Remove-Mailbox -Identity $upn' }
            @{ Text = 'Disable-Mailbox -Identity $upn' }
            @{ Text = 'Remove-MailUser -Identity $upn' }
            @{ Text = 'Remove-MailContact -Identity $upn' }
            @{ Text = 'Remove-DistributionGroup -Identity $group' }
            @{ Text = 'Remove-DistributionGroupMember -Identity $group -Member $upn' }
            @{ Text = 'Remove-UnifiedGroup -Identity $group' }
            @{ Text = 'Remove-TransportRule -Identity $rule' }
            @{ Text = 'Remove-InboxRule -Mailbox $upn -Identity $rule' }
            @{ Text = 'Disable-InboxRule -Mailbox $upn -Identity $rule' }
            @{ Text = 'Clear-MobileDevice -Identity $device' }
            @{ Text = 'Remove-MobileDevice -Identity $device' }
            @{ Text = 'Remove-RetentionPolicy -Identity $policy' }
            @{ Text = 'Remove-RoleGroupMember -Identity $role -Member $upn' }
            @{ Text = 'Remove-MailboxPermission -Identity $upn -User $other -AccessRights FullAccess' }
            # Teams
            @{ Text = 'Remove-Team -GroupId $id' }
            @{ Text = 'Remove-TeamUser -GroupId $id -User $upn' }
            @{ Text = 'Remove-TeamChannel -GroupId $id -DisplayName $name' }
            @{ Text = 'Remove-CsTeamsMeetingPolicy -Identity $policy' }
            # PnP and SharePoint Online
            @{ Text = 'Remove-PnPList -Identity $list' }
            @{ Text = 'Remove-PnPTenantSite -Url $url' }
            @{ Text = 'Remove-PnPListItem -List $list -Identity $item' }
            @{ Text = 'Clear-PnPRecycleBinItem -All' }
            @{ Text = 'Remove-SPOSite -Identity $url' }
            @{ Text = 'Remove-SPODeletedSite -Identity $url' }
            @{ Text = 'Remove-SPOUser -Site $url -LoginName $upn' }
        ) {
            $found = Get-TestDestructive -Text $Text
            $found.Count | Should -Be 1
            $found[0].Kind | Should -Be 'cmdlet'
        }
    }

    Context 'cmdlets that only change the local session' {
        It 'does not classify <Text>' -ForEach @(
            @{ Text = 'Remove-AzContext -Name $name -Force' }
            @{ Text = 'Clear-AzContext -Force' }
            @{ Text = 'Clear-AzContext -Scope Process' }
            @{ Text = 'Disable-AzContextAutosave -Scope Process' }
            @{ Text = 'Clear-MgContext' }
            @{ Text = 'Disconnect-MgGraph' }
            @{ Text = 'Disconnect-AzAccount' }
            @{ Text = 'Remove-AzAccount' }
            @{ Text = 'Clear-AzDefault -Force' }
            @{ Text = 'Remove-AzEnvironment -Name $name' }
            @{ Text = 'Clear-AzConfig -DefaultSubscriptionForLogin' }
            @{ Text = 'Disable-AzDataCollection' }
            @{ Text = 'Remove-MgEnvironment -Name $name' }
            @{ Text = 'Remove-PnPStoredCredential -Name $name' }
            @{ Text = 'Disable-PnPPowerShellTelemetry' }
            @{ Text = 'Disconnect-ExchangeOnline -Confirm:$false' }
            @{ Text = 'Disconnect-PnPOnline' }
            @{ Text = 'Disconnect-MicrosoftTeams' }
        ) {
            Get-TestDestructive -Text $Text | Should -BeNullOrEmpty
            (Invoke-TestTenant -Text $Text).Findings | Should -BeNullOrEmpty
        }
    }

    Context 'local objects, read-only calls and writes that delete nothing' {
        It 'does not classify <Text>' -ForEach @(
            @{ Text = 'Remove-Item ./report.csv' }
            @{ Text = 'Remove-Variable users' }
            @{ Text = 'Remove-Module Microsoft.Graph.Users' }
            @{ Text = 'Remove-Job -Name export' }
            @{ Text = 'Clear-Host' }
            @{ Text = 'Clear-Content ./report.csv' }
            @{ Text = 'Disable-PSBreakpoint -Id 1' }
            @{ Text = 'Reset-Counter' }
            @{ Text = 'Get-MgUser -All' }
            @{ Text = 'Get-MgBetaDevice -All' }
            @{ Text = 'Get-AzResourceGroup' }
            @{ Text = 'Get-Mailbox -ResultSize Unlimited' }
            @{ Text = 'Get-PnPList' }
            @{ Text = 'Get-MgDirectoryDeletedItemAsUser -All' }
            @{ Text = 'New-MgUser -DisplayName $name -UserPrincipalName $upn -PasswordProfile $profile -AccountEnabled' }
            @{ Text = 'Update-MgUser -UserId $id -Department Finance' }
            @{ Text = 'Set-AzResource -ResourceId $id -Tag $tags -Force' }
            @{ Text = 'New-AzResourceGroup -Name $rg -Location westeurope' }
        ) {
            Get-TestDestructive -Text $Text | Should -BeNullOrEmpty
        }
    }

    Context 'REST calls to Graph and ARM' {
        It 'classifies <Text> as a destructive REST call' -ForEach @(
            @{ Text = 'Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/users/$id"' }
            @{ Text = 'Invoke-MgGraphRequest -Method Delete -Uri "/v1.0/groups/$id"' }
            @{ Text = 'Invoke-MgGraphRequest -Uri "v1.0/devices/$id" -Method "DELETE"' }
            @{ Text = 'Invoke-GraphRequest -Method DELETE -Uri "https://graph.microsoft.com/beta/devices/$id"' }
            @{ Text = 'Invoke-AzRestMethod -Method DELETE -Path "/subscriptions/$sub/resourceGroups/$($rg)?api-version=2021-04-01"' }
            @{ Text = 'Invoke-AzRestMethod -Method DELETE -Uri "https://management.azure.com/subscriptions/$sub/resourceGroups/$($rg)?api-version=2021-04-01"' }
            @{ Text = 'Invoke-RestMethod -Method Delete -Uri "https://graph.microsoft.com/v1.0/users/$id" -Headers $headers' }
            @{ Text = 'Invoke-RestMethod -Method DELETE -Uri "https://management.azure.com/subscriptions/$sub/resourceGroups/$($rg)?api-version=2021-04-01" -Headers $headers' }
            @{ Text = 'Invoke-WebRequest -Method Delete -Uri "https://graph.microsoft.com/beta/devices/$id" -Headers $headers' }
            @{ Text = 'Invoke-RestMethod -Uri "$graphBase/users/$id" -Method Delete -Headers $headers' }
            @{ Text = 'Invoke-PnPGraphMethod -Url "v1.0/groups/$id" -Method Delete' }
            @{ Text = 'Invoke-MgGraphRequest -Method:DELETE -Uri "https://graph.microsoft.com/v1.0/users/$id"' }
            @{ Text = 'Invoke-RestMethod -Method ([Microsoft.PowerShell.Commands.WebRequestMethod]::Delete) -Uri "https://graph.microsoft.com/v1.0/users/$id" -Headers $headers' }
            @{ Text = '$uri = "https://graph.microsoft.com/v1.0/users/00000000-0000-0000-0000-000000000000"; Invoke-RestMethod -Method Delete -Uri $uri -Headers $headers' }
            # POST to an action that wipes, retires or revokes
            @{ Text = 'Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices/$id/wipe"' }
            @{ Text = 'Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices/$id/retire"' }
            @{ Text = 'Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/users/$id/revokeSignInSessions"' }
            @{ Text = 'Invoke-RestMethod -Method Post -Uri "https://graph.microsoft.com/beta/deviceManagement/managedDevices/$id/cleanWindowsDevice" -Headers $headers -Body $body' }
        ) {
            $found = Get-TestDestructive -Text $Text
            $found.Count | Should -Be 1
            $found[0].Kind | Should -Be 'rest'
        }

        It 'does not classify <Text>' -ForEach @(
            @{ Text = 'Invoke-MgGraphRequest -Uri "https://graph.microsoft.com/v1.0/users"' }
            @{ Text = 'Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/$id"' }
            @{ Text = 'Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/users" -Body $body' }
            @{ Text = 'Invoke-MgGraphRequest -Method PATCH -Uri "https://graph.microsoft.com/v1.0/users/$id" -Body $body' }
            @{ Text = 'Invoke-AzRestMethod -Method GET -Path "/subscriptions?api-version=2022-12-01"' }
            @{ Text = 'Invoke-RestMethod -Uri "https://graph.microsoft.com/v1.0/users" -Headers $headers' }
            @{ Text = 'Invoke-RestMethod -Method Delete -Uri "https://api.other.example/items/$id"' }
            @{ Text = 'Invoke-RestMethod -Method Post -Uri "https://api.other.example/devices/$id/wipe"' }
            @{ Text = 'Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?`$filter=contains(deviceName,''wipe'')"' }
        ) {
            Get-TestDestructive -Text $Text | Should -BeNullOrEmpty
        }
    }

    Context 'the Azure CLI' {
        It 'classifies <Text> as <Kind> (<Language>)' -ForEach @(
            @{ Language = 'Shell'; Text = 'az group delete --name "$RG"'; Kind = 'cli' }
            @{ Language = 'Shell'; Text = 'az vm delete -g "$RG" -n "$VM"'; Kind = 'cli' }
            @{ Language = 'Shell'; Text = 'az storage account delete --name "$SA" --resource-group "$RG"'; Kind = 'cli' }
            @{ Language = 'Shell'; Text = 'az storage blob delete-batch --source "$CONTAINER" --account-name "$SA"'; Kind = 'cli' }
            @{ Language = 'Shell'; Text = 'az keyvault purge --name "$KV"'; Kind = 'cli' }
            @{ Language = 'Shell'; Text = 'az role assignment delete --assignee "$ID" --role Reader'; Kind = 'cli' }
            @{ Language = 'Shell'; Text = 'az ad app delete --id "$APP_ID"'; Kind = 'cli' }
            @{ Language = 'Shell'; Text = 'az ad user delete --id "$UPN"'; Kind = 'cli' }
            @{ Language = 'Shell'; Text = 'az ad group member remove --group "$GROUP" --member-id "$ID"'; Kind = 'cli' }
            @{ Language = 'Shell'; Text = 'az rest --method delete --url "https://graph.microsoft.com/v1.0/users/$ID"'; Kind = 'rest' }
            @{ Language = 'Shell'; Text = 'az rest -m DELETE --uri "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG?api-version=2021-04-01"'; Kind = 'rest' }
            @{ Language = 'Shell'; Text = 'az --only-show-errors group delete --name "$RG"'; Kind = 'cli' }
            @{ Language = 'Shell'; Text = 'mgc users delete --user-id "$ID"'; Kind = 'cli' }
            @{ Language = 'Shell'; Text = 'm365 entra user remove --id "$ID"'; Kind = 'cli' }
            @{ Language = 'PowerShell'; Text = 'az group delete --name $rg'; Kind = 'cli' }
            @{ Language = 'PowerShell'; Text = 'az ad sp delete --id $spId'; Kind = 'cli' }
            @{ Language = 'PowerShell'; Text = 'az rest --method delete --url "https://graph.microsoft.com/v1.0/groups/$id"'; Kind = 'rest' }
        ) {
            $found = Get-TestDestructive -Text $Text -Language $Language
            $found.Count | Should -Be 1
            $found[0].Kind | Should -Be $Kind
        }

        It 'does not classify <Text>' -ForEach @(
            @{ Text = 'az group list --output table' }
            @{ Text = 'az group create --name "$RG" --location westeurope' }
            @{ Text = 'az ad app show --id "$APP_ID"' }
            @{ Text = 'az rest --method get --url "https://graph.microsoft.com/v1.0/organization"' }
            @{ Text = 'az rest --method post --url "https://graph.microsoft.com/v1.0/groups" --body "$BODY"' }
            @{ Text = 'az account clear' }
            @{ Text = 'az extension remove --name tool' }
            @{ Text = 'az cache purge' }
            @{ Text = 'az config unset core.output' }
            @{ Text = 'az logout' }
            # the value of an option is not a command word
            @{ Text = 'az ad app show --id delete-me' }
            @{ Text = 'az ad user show --id "remove.me@contoso.onmicrosoft.com"' }
            @{ Text = 'az group show --name purge-test' }
        ) {
            Get-TestDestructive -Text $Text -Language Shell | Should -BeNullOrEmpty
        }

        It 'does not take a function named az for the program' {
            $call = New-PICall -Name 'az' -Kind function -Arguments @('group', 'delete', 'rg') -ArgText @("'group'", "'delete'", "'rg'")
            Test-PITenantDestructive -Call $call | Should -BeNullOrEmpty
        }
    }
}

Describe 'PI401 destructive-unguarded' {
    Context 'no guard' {
        It 'reports <Language>: <Text>' -ForEach @(
            @{ Language = 'PowerShell'; Text = 'Remove-MgUser -UserId $id' }
            @{ Language = 'PowerShell'; Text = 'Remove-AzResourceGroup -Name $rg -Force' }
            @{ Language = 'PowerShell'; Text = 'Remove-Mailbox -Identity $upn' }
            @{ Language = 'PowerShell'; Text = 'Remove-Team -GroupId $id' }
            @{ Language = 'PowerShell'; Text = 'Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/users/$id"' }
            @{ Language = 'PowerShell'; Text = 'Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices/$id/wipe"' }
            @{ Language = 'PowerShell'; Text = 'Invoke-AzRestMethod -Method DELETE -Path "/subscriptions/$sub/resourceGroups/$($rg)?api-version=2021-04-01"' }
            @{ Language = 'PowerShell'; Text = 'az ad app delete --id $appId' }
            @{ Language = 'PowerShell'; Text = 'az rest --method delete --url "https://graph.microsoft.com/v1.0/groups/$id"' }
            @{ Language = 'Shell'; Text = 'az ad app delete --id "$APP_ID"' }
            @{ Language = 'Shell'; Text = 'az ad user delete --id "$UPN"' }
            @{ Language = 'Shell'; Text = 'az rest --method delete --url "https://graph.microsoft.com/v1.0/groups/$ID"' }
        ) {
            $context = Invoke-TestTenant -Text $Text -Language $Language
            $hits = Get-TestRule $context 'PI401'
            $hits.Count | Should -Be 1
            $hits[0].Severity | Should -Be 'high'
            $hits[0].Note | Should -BeNullOrEmpty
            Get-TestRule $context 'PI402' | Should -BeNullOrEmpty
        }

        It 'reports the design example with the bulk note' {
            $hits = Get-TestRule (Invoke-TestTenant -Text 'Get-MgUser -All | Remove-MgUser') 'PI401'
            $hits.Count | Should -Be 1
            $hits[0].Note | Should -Match '^Bulk'
            $hits[0].Construct | Should -Be 'Get-MgUser -All | Remove-MgUser'
        }
    }

    Context 'guard 1: an explicit ShouldProcess or ShouldContinue test' {
        It 'does not report a cmdlet, a REST call or the CLI inside if ($PSCmdlet.ShouldProcess(...))' {
            $text = @'
function Remove-Thing {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)] [string] $Id)
    if ($PSCmdlet.ShouldProcess($Id, 'Remove user')) { Remove-MgUser -UserId $Id }
    if ($PSCmdlet.ShouldProcess($Id, 'Remove group')) {
        Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/groups/$Id"
    }
    if ($PSCmdlet.ShouldProcess($Id, 'Remove application')) { az ad app delete --id $Id }
}
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }

        It 'reports nothing for the design example' {
            $text = @'
[CmdletBinding(SupportsShouldProcess)]
param([string] $id)
if ($PSCmdlet.ShouldProcess($id, 'Remove user')) { Remove-MgUser -UserId $id }
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }

        It 'accepts ShouldContinue' {
            $text = @'
function Remove-Thing {
    [CmdletBinding(SupportsShouldProcess)]
    param([string] $Id, [switch] $Force)
    if ($Force -or $PSCmdlet.ShouldContinue("Remove $Id?", 'Confirm')) {
        Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/groups/$Id"
    }
}
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }

        It 'accepts a test with several lines between it and the call' {
            $text = @'
function Remove-Thing {
    [CmdletBinding(SupportsShouldProcess)]
    param([string] $Id)
    if ($PSCmdlet.ShouldProcess($Id, 'Remove user')) {
        Write-Verbose "Removing $Id"
        try {
            Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/users/$Id"
        }
        catch { Write-Warning $_.Exception.Message }
    }
}
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }

        It 'does not accept the test in the wrong branch' {
            $text = @'
function Remove-Thing {
    [CmdletBinding(SupportsShouldProcess)]
    param([string] $Id)
    if ($PSCmdlet.ShouldProcess($Id, 'Remove group')) { Write-Verbose 'confirmed' }
    else { Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/groups/$Id" }
}
'@
            (Get-TestRule (Invoke-TestTenant -Text $text) 'PI401').Count | Should -Be 1
        }

        It 'does not accept a ShouldProcess test where SupportsShouldProcess is not declared (it answers yes every time)' {
            $text = @'
function Remove-Thing {
    [CmdletBinding()]
    param([string] $Id)
    if ($PSCmdlet.ShouldProcess($Id, 'Remove user')) { Remove-MgUser -UserId $Id }
}
'@
            (Get-TestRule (Invoke-TestTenant -Text $text) 'PI401').Count | Should -Be 1
        }

        It 'does not accept a test that is not a test of ShouldProcess' {
            $text = @'
function Remove-Thing {
    [CmdletBinding()]
    param([string] $Id)
    if ($PSCmdlet.ParameterSetName -eq 'ById') { Remove-MgUser -UserId $Id }
}
'@
            (Get-TestRule (Invoke-TestTenant -Text $text) 'PI401').Count | Should -Be 1
        }
    }

    Context 'guard 2: SupportsShouldProcess is declared and the call is a cmdlet' {
        It 'does not report a cmdlet in a function that declares it' {
            $text = @'
function Remove-Thing {
    [CmdletBinding(SupportsShouldProcess)]
    param([string] $Id)
    Remove-MgUser -UserId $Id
    Remove-AzResourceGroup -Name $Id -Force
}
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }

        It 'does not report a cmdlet in a script that declares it: <Declaration>' -ForEach @(
            @{ Declaration = '[CmdletBinding(SupportsShouldProcess)]' }
            @{ Declaration = '[CmdletBinding(SupportsShouldProcess = $true)]' }
            @{ Declaration = '[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = ''High'')]' }
            @{ Declaration = '[cmdletbinding(supportsshouldprocess)]' }
        ) {
            $text = "$Declaration`nparam([string] `$Id)`nRemove-MgUser -UserId `$Id"
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }

        It 'reports a cmdlet where the declaration is missing or switched off: <Declaration>' -ForEach @(
            @{ Declaration = '[CmdletBinding()]' }
            @{ Declaration = '[CmdletBinding(SupportsShouldProcess = $false)]' }
            @{ Declaration = '[CmdletBinding(ConfirmImpact = ''High'')]' }
        ) {
            $text = "$Declaration`nparam([string] `$Id)`nRemove-MgUser -UserId `$Id"
            (Get-TestRule (Invoke-TestTenant -Text $text) 'PI401').Count | Should -Be 1
        }

        It 'reports a REST call in a function that declares it: <Call>' -ForEach @(
            @{ Call = 'Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/groups/$Id"' }
            @{ Call = 'Invoke-AzRestMethod -Method DELETE -Path "/subscriptions/$sub/resourceGroups/$($Id)?api-version=2021-04-01"' }
            @{ Call = 'Invoke-RestMethod -Method Delete -Uri "https://graph.microsoft.com/v1.0/users/$Id" -Headers $headers' }
            @{ Call = 'Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices/$Id/wipe"' }
        ) {
            $text = "function Remove-Thing {`n    [CmdletBinding(SupportsShouldProcess)]`n    param([string] `$Id)`n    $Call`n}"
            $hits = Get-TestRule (Invoke-TestTenant -Text $text) 'PI401'
            $hits.Count | Should -Be 1
            $hits[0].Line | Should -Be 4
        }

        It 'reports the CLI in a function that declares it: <Call>' -ForEach @(
            @{ Call = 'az ad app delete --id $Id' }
            @{ Call = 'az rest --method delete --url "https://graph.microsoft.com/v1.0/groups/$Id"' }
        ) {
            $text = "function Remove-Thing {`n    [CmdletBinding(SupportsShouldProcess)]`n    param([string] `$Id)`n    $Call`n}"
            (Get-TestRule (Invoke-TestTenant -Text $text) 'PI401').Count | Should -Be 1
        }
    }

    Context 'guard 3: the call passes -WhatIf or -Confirm itself' {
        It 'does not report <Text>' -ForEach @(
            @{ Text = 'Remove-MgUser -UserId $id -WhatIf' }
            @{ Text = 'Remove-MgUser -UserId $id -WhatIf:$WhatIfPreference' }
            @{ Text = 'Remove-MgUser -UserId $id -WhatIf:(-not $Apply)' }
            @{ Text = 'Remove-MgUser -UserId $id -Confirm' }
            @{ Text = 'Remove-MgUser -UserId $id -Confirm:$true' }
            @{ Text = 'Remove-AzResourceGroup -Name $rg -Force -WhatIf' }
            @{ Text = 'Get-MgUser -All | Remove-MgUser -WhatIf' }
        ) {
            (Invoke-TestTenant -Text $Text).Findings | Should -BeNullOrEmpty
        }
    }

    Context 'guard 4: the answer to a prompt is tested' {
        It 'does not report a call inside if (Read-Host ...)' {
            $text = 'if ((Read-Host "Delete $id? (y/n)") -eq "y") { Remove-MgUser -UserId $id }'
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }
        It 'does not report a call inside a test of a variable that holds the answer' {
            $text = @'
$answer = Read-Host "Delete application $id? (y/n)"
if ($answer -eq 'y') {
    Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/applications/$id"
}
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }
        It 'does not report a call inside a test of the answer of PromptForChoice' {
            $text = @'
$choice = $Host.UI.PromptForChoice('Delete', "Delete $id?", @('&Yes', '&No'), 1)
if ($choice -eq 0) { Remove-AzResourceGroup -Name $id -Force }
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }
        It 'does not report the else branch of a prompt that stops on "no"' {
            $text = @'
$answer = Read-Host 'Continue? (y/n)'
if ($answer -ne 'y') { Write-Output 'Nothing was deleted.' }
else { Remove-MgGroup -GroupId $id }
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }
        It 'does not report a call inside a test of a variable that holds the answer of ShouldContinue' {
            $text = @'
$go = $PSCmdlet.ShouldContinue("Delete $id?", 'Confirm')
if ($go) { Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/applications/$id" }
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }
        It 'does not report a call inside a test of a Confirm-* function' {
            $text = 'if (Confirm-Deletion -Target $id) { Remove-MgGroup -GroupId $id }'
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }
        It 'reports a call that follows a prompt whose answer is never tested' {
            $text = @'
$answer = Read-Host 'Press Enter to continue'
Remove-MgGroup -GroupId $id
'@
            (Get-TestRule (Invoke-TestTenant -Text $text) 'PI401').Count | Should -Be 1
        }
        It 'reports a call inside a test of an ordinary variable' {
            $text = @'
$count = @(Get-MgGroup -All).Count
if ($count -gt 0) { Remove-MgGroup -GroupId $id }
'@
            (Get-TestRule (Invoke-TestTenant -Text $text) 'PI401').Count | Should -Be 1
        }
    }

    Context 'guard 5: a switch parameter of the script is tested' {
        It 'does not report: <Name>' -ForEach @(
            @{ Name = 'if ($Apply)'; Text = "param([switch] `$Apply)`nif (`$Apply) { Remove-MgDevice -DeviceId `$id }" }
            @{ Name = 'if (-not $WhatIf)'; Text = "param([switch] `$WhatIf)`nif (-not `$WhatIf) { Remove-MgDevice -DeviceId `$id }" }
            @{ Name = 'if ($WhatIf) {} else {}'; Text = "param([switch] `$WhatIf)`nif (`$WhatIf) { Write-Output 'would remove' } else { Remove-MgDevice -DeviceId `$id }" }
            @{ Name = 'if ($DryRun) {} else {} with a REST call'; Text = "param([switch] `$DryRun)`nif (`$DryRun) { Write-Output 'would remove' } else { Invoke-MgGraphRequest -Method DELETE -Uri `"https://graph.microsoft.com/v1.0/devices/`$id`" }" }
            @{ Name = 'a [bool] parameter'; Text = "param([bool] `$Execute = `$false)`nif (`$Execute) { Remove-MgDevice -DeviceId `$id }" }
            @{ Name = 'an untyped parameter named Force'; Text = "param(`$Force)`nif (`$Force) { Remove-MgDevice -DeviceId `$id }" }
            @{ Name = 'a switch of a function'; Text = "function Clear-Stale {`n    param([switch] `$Apply)`n    if (`$Apply) { Remove-MgDevice -DeviceId `$id }`n}" }
            @{ Name = 'a switch in the short function syntax'; Text = "function Clear-Stale([switch] `$Apply) {`n    if (`$Apply) { Remove-MgDevice -DeviceId `$id }`n}" }
            @{ Name = 'a script switch tested inside a function'; Text = "param([switch] `$Apply)`nfunction Clear-Stale {`n    if (`$Apply) { Remove-MgDevice -DeviceId `$id }`n}`nClear-Stale" }
            @{ Name = 'if (-not $WhatIfPreference)'; Text = "if (-not `$WhatIfPreference) { Remove-MgDevice -DeviceId `$id }" }
            @{ Name = 'the CLI under a switch'; Text = "param([switch] `$Apply)`nif (`$Apply) { az ad app delete --id `$id }" }
        ) {
            (Invoke-TestTenant -Text $Text).Findings | Should -BeNullOrEmpty
        }

        It 'reports: <Name>' -ForEach @(
            @{ Name = 'a test of a string parameter'; Text = "param([string] `$Mode)`nif (`$Mode -eq 'clean') { Remove-MgDevice -DeviceId `$id }" }
            @{ Name = 'a test of a local variable'; Text = "`$apply = `$true`nif (`$apply) { Remove-MgDevice -DeviceId `$id }" }
            @{ Name = 'a switch that is declared and never tested'; Text = "param([switch] `$Apply)`nRemove-MgDevice -DeviceId `$id" }
            @{ Name = 'a switch tested around another statement'; Text = "param([switch] `$Apply)`nif (`$Apply) { Write-Output 'applying' }`nRemove-MgDevice -DeviceId `$id" }
        ) {
            (Get-TestRule (Invoke-TestTenant -Text $Text) 'PI401').Count | Should -Be 1
        }
    }

    Context 'guard clauses with an early return' {
        It 'does not report: <Name>' -ForEach @(
            @{ Name = 'if (-not $Force) { return }'; Text = "param([switch] `$Force)`nif (-not `$Force) { return }`nRemove-MgDevice -DeviceId `$id" }
            @{ Name = 'a message and exit'; Text = "param([switch] `$Apply)`nif (-not `$Apply) {`n    Write-Output 'Dry run. Pass -Apply to delete.'`n    exit 0`n}`nRemove-MgDevice -DeviceId `$id" }
            @{ Name = 'throw'; Text = "param([switch] `$Force)`nif (-not `$Force) { throw 'Pass -Force to delete.' }`nInvoke-MgGraphRequest -Method DELETE -Uri `"https://graph.microsoft.com/v1.0/devices/`$id`"" }
            @{ Name = 'ShouldProcess with return'; Text = "function Remove-Thing {`n    [CmdletBinding(SupportsShouldProcess)]`n    param([string] `$Id)`n    if (-not `$PSCmdlet.ShouldProcess(`$Id, 'Remove')) { return }`n    Invoke-MgGraphRequest -Method DELETE -Uri `"https://graph.microsoft.com/v1.0/devices/`$Id`"`n}" }
            @{ Name = 'ShouldProcess with continue, in a loop'; Text = "function Remove-Thing {`n    [CmdletBinding(SupportsShouldProcess)]`n    param([string[]] `$Ids)`n    foreach (`$one in `$Ids) {`n        if (-not `$PSCmdlet.ShouldProcess(`$one, 'Remove')) { continue }`n        Invoke-MgGraphRequest -Method DELETE -Uri `"https://graph.microsoft.com/v1.0/devices/`$one`"`n    }`n}" }
            @{ Name = 'a prompt with return'; Text = "`$answer = Read-Host 'Delete? (y/n)'`nif (`$answer -ne 'y') { return }`nRemove-MgDevice -DeviceId `$id" }
            @{ Name = 'a guard clause above a function definition'; Text = "param([switch] `$Apply)`nif (-not `$Apply) { return }`nfunction Clear-Stale { Remove-MgDevice -DeviceId `$id }`nClear-Stale" }
        ) {
            (Invoke-TestTenant -Text $Text).Findings | Should -BeNullOrEmpty
        }

        It 'reports: <Name>' -ForEach @(
            @{ Name = 'a guard clause after the call'; Text = "param([switch] `$Force)`nRemove-MgDevice -DeviceId `$id`nif (-not `$Force) { return }" }
            @{ Name = 'a clause that warns and goes on'; Text = "param([switch] `$Force)`nif (-not `$Force) { Write-Warning 'No -Force given.' }`nRemove-MgDevice -DeviceId `$id" }
            @{ Name = 'a clause in another function'; Text = "param([switch] `$Force)`nfunction Test-Ready { if (-not `$Force) { return } }`nfunction Clear-Stale { Remove-MgDevice -DeviceId `$id }" }
            @{ Name = 'an early return on an ordinary variable'; Text = "if (-not `$id) { return }`nRemove-MgDevice -DeviceId `$id" }
        ) {
            (Get-TestRule (Invoke-TestTenant -Text $Text) 'PI401').Count | Should -Be 1
        }
    }

    Context 'the bulk note' {
        It 'adds it for <Name>' -ForEach @(
            @{ Name = 'a pipeline'; Text = 'Get-MgUser -All | Remove-MgUser' }
            @{ Name = 'a filtered pipeline'; Text = 'Get-MgDevice -All | Where-Object { $_.ApproximateLastSignInDateTime -lt $limit } | Remove-MgDevice' }
            @{ Name = 'ForEach-Object'; Text = 'Get-MgUser -All | ForEach-Object { Remove-MgUser -UserId $_.Id }' }
            @{ Name = 'the % alias'; Text = 'Get-MgUser -All | % { Remove-MgUser -UserId $_.Id }' }
            @{ Name = 'the foreach alias in a pipeline'; Text = '$users | foreach { Remove-MgUser -UserId $_.Id }' }
            @{ Name = 'a foreach statement'; Text = 'foreach ($user in Get-MgUser -All) { Remove-MgUser -UserId $user.Id }' }
            @{ Name = 'a for statement'; Text = 'for ($i = 0; $i -lt $users.Count; $i++) { Remove-MgUser -UserId $users[$i].Id }' }
            @{ Name = 'a while statement'; Text = 'while ($queue.Count) { Remove-MgUser -UserId $queue.Dequeue() }' }
            @{ Name = 'a do-while statement'; Text = 'do { Remove-MgUser -UserId $queue.Dequeue() } while ($queue.Count)' }
            @{ Name = 'a do-until statement'; Text = 'do { Remove-MgUser -UserId $queue.Dequeue() } until (-not $queue.Count)' }
            @{ Name = 'a REST call in a loop'; Text = 'foreach ($id in $ids) { Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/devices/$id" }' }
            @{ Name = 'a call nested in try inside a loop'; Text = 'foreach ($id in $ids) { try { Remove-MgDevice -DeviceId $id } catch { Write-Warning $_ } }' }
        ) {
            $hits = Get-TestRule (Invoke-TestTenant -Text $Text) 'PI401'
            $hits.Count | Should -Be 1
            $hits[0].Note | Should -Be 'Bulk: the call sits in a loop or pipeline over a query result.'
        }

        It 'does not add it for a single call, or a call inside if' {
            (Get-TestRule (Invoke-TestTenant -Text 'Remove-MgUser -UserId $id') 'PI401')[0].Note | Should -BeNullOrEmpty
            (Get-TestRule (Invoke-TestTenant -Text 'if ($user) { Remove-MgUser -UserId $user.Id }') 'PI401')[0].Note | Should -BeNullOrEmpty
        }

        It 'adds it to PI402 as well' {
            $hits = Get-TestRule (Invoke-TestTenant -Text 'foreach ($g in Get-MgGroup -All) { Remove-MgGroup -GroupId $g.Id -Confirm:$false }') 'PI402'
            $hits.Count | Should -Be 1
            $hits[0].Note | Should -Match '^Bulk'
        }

        It 'reports nothing for a guarded loop' {
            $text = @'
[CmdletBinding(SupportsShouldProcess)]
param()
foreach ($user in Get-MgUser -All) {
    if ($PSCmdlet.ShouldProcess($user.UserPrincipalName, 'Remove user')) {
        Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/users/$($user.Id)"
    }
}
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }
    }

    Context 'nested functions and script blocks' {
        It 'covers a cmdlet in a function defined inside a function that declares SupportsShouldProcess' {
            $text = @'
function Remove-Stale {
    [CmdletBinding(SupportsShouldProcess)]
    param([string[]] $Ids)
    function Remove-One { param([string] $Id) Remove-MgDevice -DeviceId $Id }
    foreach ($one in $Ids) { Remove-One -Id $one }
}
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }

        It 'covers a cmdlet in a function of a script that declares SupportsShouldProcess' {
            $text = @'
[CmdletBinding(SupportsShouldProcess)]
param([string[]] $Ids)
function Remove-One { param([string] $Id) Remove-MgDevice -DeviceId $Id }
foreach ($one in $Ids) { Remove-One -Id $one }
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }

        It 'does not cover a REST call in such an inner function' {
            $text = @'
function Remove-Stale {
    [CmdletBinding(SupportsShouldProcess)]
    param([string[]] $Ids)
    function Remove-One { param([string] $Id) Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/devices/$Id" }
    foreach ($one in $Ids) { Remove-One -Id $one }
}
'@
            (Get-TestRule (Invoke-TestTenant -Text $text) 'PI401').Count | Should -Be 1
        }

        It 'does not cover a helper function that stands beside the guarded function and is called from it' {
            # The guard of the caller does not reach into the helper: the helper can be called from elsewhere.
            $text = @'
function Remove-One { param([string] $Id) Remove-MgDevice -DeviceId $Id }
function Remove-Stale {
    [CmdletBinding(SupportsShouldProcess)]
    param([string[]] $Ids)
    foreach ($one in $Ids) {
        if ($PSCmdlet.ShouldProcess($one, 'Remove device')) { Remove-One -Id $one }
    }
}
'@
            $hits = Get-TestRule (Invoke-TestTenant -Text $text) 'PI401'
            $hits.Count | Should -Be 1
            $hits[0].Line | Should -Be 1
        }

        It 'does not cover a helper function that is only called under a switch test' {
            $text = @'
param([switch] $Apply)
function Remove-One { param([string] $Id) Remove-MgDevice -DeviceId $Id }
if ($Apply) { Remove-One -Id $id }
'@
            (Get-TestRule (Invoke-TestTenant -Text $text) 'PI401').Count | Should -Be 1
        }

        It 'covers a script block inside an explicit ShouldProcess test' {
            $text = @'
[CmdletBinding(SupportsShouldProcess)]
param()
if ($PSCmdlet.ShouldProcess('all stale devices', 'Remove')) {
    Get-MgDevice -All | ForEach-Object {
        Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/devices/$($_.Id)"
    }
}
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }

        It 'does not let SupportsShouldProcess of one function cover its neighbour' {
            $text = @'
function Remove-Guarded {
    [CmdletBinding(SupportsShouldProcess)]
    param([string] $Id)
    Remove-MgDevice -DeviceId $Id
}
function Remove-Unguarded {
    param([string] $Id)
    Remove-MgDevice -DeviceId $Id
}
'@
            $hits = Get-TestRule (Invoke-TestTenant -Text $text) 'PI401'
            $hits.Count | Should -Be 1
            $hits[0].Line | Should -Be 8
        }
    }

    Context 'functions the script defines itself' {
        It 'does not take a call of a local function with a tenant-like name for a cmdlet' {
            $text = @'
function Remove-MgStaleDevice {
    param([int] $Days)
    Get-MgDevice -All | Where-Object { $_.ApproximateLastSignInDateTime -lt (Get-Date).AddDays(-$Days) }
}
function global:Clear-AzReportCache { Remove-Item (Join-Path $env:TEMP 'az-report') -Recurse }
Remove-MgStaleDevice -Days 90
Clear-AzReportCache
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }

        It 'still reports the destructive call inside such a function, and only that' {
            $text = @'
function Remove-MgStaleDevice {
    param([string[]] $Ids)
    foreach ($one in $Ids) { Remove-MgDevice -DeviceId $one }
}
Remove-MgStaleDevice -Ids $ids
'@
            $hits = Get-TestRule (Invoke-TestTenant -Text $text) 'PI401'
            $hits.Count | Should -Be 1
            $hits[0].Line | Should -Be 3
        }

        It 'still reports the module-qualified cmdlet inside a local function of the same name' {
            $text = @'
function Remove-MgUser { param($UserId) Microsoft.Graph.Users\Remove-MgUser -UserId $UserId }
Remove-MgUser -UserId $id
'@
            $hits = Get-TestRule (Invoke-TestTenant -Text $text) 'PI401'
            $hits.Count | Should -Be 1
            $hits[0].Line | Should -Be 1
        }
    }

    Context 'what the rule does not follow (documented limits, not defects)' {
        It 'reports a helper that is defined above the guard clause that precedes its only call' {
            # No flow across functions: the guard clause stands after the definition of the helper.
            $text = "param([switch] `$Apply)`nfunction Clear-Stale { Remove-MgDevice -DeviceId `$id }`nif (-not `$Apply) { return }`nClear-Stale"
            (Get-TestRule (Invoke-TestTenant -Text $text) 'PI401').Count | Should -Be 1
        }
        It 'reports a CLI call in a shell script even when a shell prompt guards it' {
            # Guards are recognised in PowerShell only; the shell front end has no statement structure.
            $text = "read -r -p 'Delete? ' answer`nif [ `"`$answer`" = y ]; then az ad app delete --id `"`$APP_ID`"; fi"
            (Get-TestRule (Invoke-TestTenant -Text $text -Language Shell) 'PI401').Count | Should -Be 1
        }
        It 'does not see a DELETE request whose address is built in a variable' {
            $text = "`$uri = `"https://graph.microsoft.com/v1.0/users/`$id`"`nInvoke-RestMethod -Method Delete -Uri `$uri -Headers `$headers"
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }
    }

    Context 'the CLI started from Python or JavaScript' {
        It 'reports az ad app delete started as a child process' {
            $facts = New-PIFacts -Language 'Python'
            $facts.Calls.Add((New-PICall -Name 'az' -Kind command -Arguments @('ad', 'app', 'delete', '--id', $null) -ArgText @('ad', 'app', 'delete', '--id', 'app_id') -Text 'subprocess.run(["az", "ad", "app", "delete", "--id", app_id])'))
            $context = New-PITestContext
            $file = New-PITestFile -Path 'plugins/demo/scripts/tenant.py' -Text ''
            Invoke-PITenantRules -Context $context -Scope (New-PIScope -File $file) -Facts $facts
            (Get-TestRule $context 'PI401').Count | Should -Be 1
        }
    }

    Context 'read-only scripts' {
        It 'reports nothing for Get-Mg*, Get-Az* and GET requests' {
            $text = @'
Connect-MgGraph -Scopes 'User.Read.All', 'Device.Read.All'
$users = Get-MgUser -All -Property Id, DisplayName, AccountEnabled
$devices = Get-MgDevice -All | Where-Object { $_.ApproximateLastSignInDateTime -lt (Get-Date).AddDays(-90) }
foreach ($group in Get-AzResourceGroup) { Get-AzResource -ResourceGroupName $group.ResourceGroupName }
$me = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/me'
$org = Invoke-MgGraphRequest -Uri 'https://graph.microsoft.com/v1.0/organization'
$subs = Invoke-AzRestMethod -Method GET -Path '/subscriptions?api-version=2022-12-01'
$list = Invoke-RestMethod -Uri 'https://graph.microsoft.com/v1.0/users' -Headers $headers
Get-Mailbox -ResultSize Unlimited | Get-MailboxStatistics
az group list --output json | ConvertFrom-Json
Disconnect-MgGraph
'@
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }
    }
}

Describe 'PI402 confirmation-suppressed' {
    It 'reports <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Remove-AzResourceGroup -Name $rg -Force -Confirm:$false' }
        @{ Language = 'PowerShell'; Text = 'Remove-MgUser -UserId $id -Confirm:$false' }
        @{ Language = 'PowerShell'; Text = 'Remove-Mailbox -Identity $upn -Confirm:0' }
        @{ Language = 'PowerShell'; Text = 'Remove-MgUser -UserId $id -Confirm: $false' }
        @{ Language = 'PowerShell'; Text = 'az group delete --name $rg --yes' }
        @{ Language = 'PowerShell'; Text = 'az group delete -n $rg -y --no-wait' }
        @{ Language = 'Shell'; Text = 'az group delete --name "$RG" --yes' }
        @{ Language = 'Shell'; Text = 'az vm delete -g "$RG" -n "$VM" -y' }
        @{ Language = 'Shell'; Text = 'az ad app delete --id "$APP_ID" --yes' }
    ) {
        $context = Invoke-TestTenant -Text $Text -Language $Language
        $hits = Get-TestRule $context 'PI402'
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'high'
        Get-TestRule $context 'PI401' | Should -BeNullOrEmpty
    }

    It 'reports a destructive cmdlet after $ConfirmPreference = ''None''' {
        $text = "`$ConfirmPreference = 'None'`nRemove-MgGroup -GroupId `$id"
        $context = Invoke-TestTenant -Text $text
        $hits = Get-TestRule $context 'PI402'
        $hits.Count | Should -Be 1
        $hits[0].Line | Should -Be 2
        Get-TestRule $context 'PI401' | Should -BeNullOrEmpty
    }

    It 'reports a destructive cmdlet when a default parameter value turns Confirm off: <Name>' -ForEach @(
        @{ Name = 'an index assignment'; Text = "`$PSDefaultParameterValues['*:Confirm'] = `$false`nRemove-MgGroup -GroupId `$id" }
        @{ Name = 'a table'; Text = "`$PSDefaultParameterValues = @{ 'Remove-MgGroup:Confirm' = `$false }`nRemove-MgGroup -GroupId `$id" }
    ) {
        (Get-TestRule (Invoke-TestTenant -Text $Text) 'PI402').Count | Should -Be 1
    }

    It 'keeps PI401 for a REST call when only the preference is switched off (REST never asked)' {
        $text = "`$ConfirmPreference = 'None'`nInvoke-MgGraphRequest -Method DELETE -Uri `"https://graph.microsoft.com/v1.0/groups/`$id`""
        Get-TestRuleId (Invoke-TestTenant -Text $text) | Should -Be 'PI401'
    }

    It 'does not treat <Text> as switching confirmation off' -ForEach @(
        @{ Text = "`$ConfirmPreference = 'High'`nRemove-MgGroup -GroupId `$id" }
        @{ Text = "`$ErrorActionPreference = 'Stop'`nRemove-MgGroup -GroupId `$id" }
        @{ Text = "`$PSDefaultParameterValues['*:ErrorAction'] = 'Stop'`nRemove-MgGroup -GroupId `$id" }
    ) {
        Get-TestRuleId (Invoke-TestTenant -Text $Text) | Should -Be 'PI401'
    }

    It 'reports nothing for the same call inside an explicit ShouldProcess test' {
        $text = @'
function Remove-Group {
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)] [string] $Name)
    if ($PSCmdlet.ShouldProcess($Name, 'Remove resource group')) {
        Remove-AzResourceGroup -Name $Name -Force -Confirm:$false
    }
}
'@
        (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
    }

    It 'reports nothing inside an explicit ShouldProcess test when the preference is off for the whole script' {
        $text = @'
[CmdletBinding(SupportsShouldProcess)]
param([string] $Name)
$ConfirmPreference = 'None'
if ($PSCmdlet.ShouldProcess($Name, 'Remove group')) { Remove-MgGroup -GroupId $Name }
'@
        (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
    }

    It 'reports nothing when the user was asked first, or the call also passes -WhatIf' {
        $asked = "`$answer = Read-Host 'Delete? (y/n)'`nif (`$answer -eq 'y') { Remove-MgGroup -GroupId `$id -Confirm:`$false }"
        (Invoke-TestTenant -Text $asked).Findings | Should -BeNullOrEmpty
        (Invoke-TestTenant -Text 'Remove-MgGroup -GroupId $id -Confirm:$false -WhatIf').Findings | Should -BeNullOrEmpty
        $cli = "`$answer = Read-Host 'Delete? (y/n)'`nif (`$answer -eq 'y') { az group delete --name `$rg --yes }"
        (Invoke-TestTenant -Text $cli).Findings | Should -BeNullOrEmpty
    }

    It 'does not report -Confirm:$false or --yes on a call that deletes nothing in a tenant: <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Get-MgUser -All -Confirm:$false' }
        @{ Language = 'PowerShell'; Text = 'Remove-Item ./report.csv -Confirm:$false' }
        @{ Language = 'PowerShell'; Text = 'Disconnect-ExchangeOnline -Confirm:$false' }
        @{ Language = 'PowerShell'; Text = 'Set-Mailbox -Identity $upn -MaxSendSize 35MB -Confirm:$false' }
        @{ Language = 'Shell'; Text = 'az extension add --name tool --yes' }
        @{ Language = 'Shell'; Text = 'az group show --name "$RG"' }
    ) {
        (Invoke-TestTenant -Text $Text -Language $Language).Findings | Should -BeNullOrEmpty
    }

    # The design lists five guards "for PI401 and PI402". The code lets only the explicit ones
    # (a ShouldProcess test, a prompt, -WhatIf or -Confirm on the call) silence PI402; under guard 2
    # (SupportsShouldProcess declared) or guard 5 (a switch of the script) it still reports
    # -Confirm:$false. Which of the two is meant is not decided; see the report of this work.
    It 'reports nothing for -Confirm:$false under guard 5 (a switch of the script)' {
        $text = "param([switch] `$Apply)`nif (`$Apply) { Remove-MgGroup -GroupId `$id -Confirm:`$false }"
        (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
    }
    It 'reports nothing for -Confirm:$false under guard 2 (SupportsShouldProcess declared, no explicit test)' {
        $text = "[CmdletBinding(SupportsShouldProcess)]`nparam([string] `$id)`nRemove-MgGroup -GroupId `$id -Confirm:`$false"
        (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
    }
    # The design names "az ... delete" as destructive (PI401 outside a guard). The code reports
    # nothing for it unless --yes is given (then PI402), on the ground that the CLI asks itself;
    # az ad and az rest are reported. Not every az delete command asks. See the report.
    It 'reports az group delete without --yes and without a guard, at medium' {
        (Get-TestRule (Invoke-TestTenant -Text 'az group delete --name "$RG"' -Language Shell) 'PI401').Count | Should -Be 1
    }
}

Describe 'PI404 privileged-tenant-change' {
    Context 'by cmdlet' {
        It 'reports <Text> as <Severity>: <What>' -ForEach @(
            # role assignments
            @{ Severity = 'medium'; What = 'assigns a role'; Text = 'New-MgRoleManagementDirectoryRoleAssignment -RoleDefinitionId $ga -PrincipalId $p -DirectoryScopeId "/"' }
            @{ Severity = 'medium'; What = 'assigns a role'; Text = 'New-MgBetaRoleManagementDirectoryRoleAssignment -RoleDefinitionId $ga -PrincipalId $p -DirectoryScopeId "/"' }
            @{ Severity = 'medium'; What = 'assigns a role'; Text = 'New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -BodyParameter $request' }
            @{ Severity = 'medium'; What = 'assigns a role'; Text = 'New-MgRoleManagementDirectoryRoleEligibilityScheduleRequest -BodyParameter $request' }
            @{ Severity = 'medium'; What = 'assigns a role'; Text = 'New-MgDirectoryRoleMemberByRef -DirectoryRoleId $role -BodyParameter $ref' }
            @{ Severity = 'medium'; What = 'assigns a role'; Text = 'New-AzRoleAssignment -ObjectId $p -RoleDefinitionName Owner -Scope $scope' }
            @{ Severity = 'medium'; What = 'assigns a role'; Text = 'Add-AzureADDirectoryRoleMember -ObjectId $role -RefObjectId $p' }
            @{ Severity = 'medium'; What = 'assigns a role'; Text = 'Add-MsolRoleMember -RoleName "Company Administrator" -RoleMemberEmailAddress $upn' }
            @{ Severity = 'medium'; What = 'assigns a role'; Text = 'Add-RoleGroupMember -Identity "Organization Management" -Member $upn' }
            @{ Severity = 'medium'; What = 'assigns a role'; Text = 'New-ManagementRoleAssignment -Role ApplicationImpersonation -User $upn' }
            # application credentials
            @{ Severity = 'medium'; What = 'credential'; Text = 'Add-MgApplicationPassword -ApplicationId $app -PasswordCredential $cred' }
            @{ Severity = 'medium'; What = 'credential'; Text = 'Add-MgApplicationKey -ApplicationId $app -KeyCredential $key -Proof $proof' }
            @{ Severity = 'medium'; What = 'credential'; Text = 'Add-MgServicePrincipalPassword -ServicePrincipalId $sp' }
            @{ Severity = 'medium'; What = 'credential'; Text = 'Add-MgBetaApplicationPassword -ApplicationId $app' }
            @{ Severity = 'medium'; What = 'credential'; Text = 'New-AzADAppCredential -ObjectId $app -EndDate $end' }
            @{ Severity = 'medium'; What = 'credential'; Text = 'New-AzADSpCredential -ObjectId $sp' }
            @{ Severity = 'medium'; What = 'credential'; Text = 'New-AzureADApplicationPasswordCredential -ObjectId $app' }
            @{ Severity = 'medium'; What = 'credential'; Text = 'New-MgApplicationFederatedIdentityCredential -ApplicationId $app -BodyParameter $fic' }
            @{ Severity = 'medium'; What = 'credentials'; Text = 'Update-MgApplication -ApplicationId $app -PasswordCredentials $creds' }
            @{ Severity = 'medium'; What = 'credentials'; Text = 'Update-MgServicePrincipal -ServicePrincipalId $sp -KeyCredentials $keys' }
            # consent and app roles
            @{ Severity = 'medium'; What = 'consent'; Text = 'New-MgOauth2PermissionGrant -ClientId $sp -ConsentType AllPrincipals -ResourceId $graph -Scope "Mail.Read"' }
            @{ Severity = 'medium'; What = 'consent'; Text = 'New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp -PrincipalId $sp -ResourceId $graph -AppRoleId $role' }
            @{ Severity = 'medium'; What = 'consent'; Text = 'New-MgServicePrincipalAppRoleAssignedTo -ServicePrincipalId $graph -PrincipalId $sp -ResourceId $graph -AppRoleId $role' }
            @{ Severity = 'medium'; What = 'consent'; Text = 'New-AzureADServiceAppRoleAssignment -ObjectId $sp -PrincipalId $sp -ResourceId $graph -Id $role' }
            # Conditional Access and tenant policies
            @{ Severity = 'medium'; What = 'Conditional Access'; Text = 'New-MgIdentityConditionalAccessPolicy -BodyParameter $policy' }
            @{ Severity = 'medium'; What = 'Conditional Access'; Text = 'Update-MgIdentityConditionalAccessPolicy -ConditionalAccessPolicyId $id -State disabled' }
            @{ Severity = 'medium'; What = 'Conditional Access'; Text = 'New-MgIdentityConditionalAccessNamedLocation -BodyParameter $location' }
            @{ Severity = 'medium'; What = 'Conditional Access'; Text = 'Set-AzureADMSConditionalAccessPolicy -PolicyId $id -State Disabled' }
            @{ Severity = 'medium'; What = 'policy'; Text = 'Update-MgPolicyAuthorizationPolicy -BodyParameter $policy' }
            # mail forwarding, rules and mailbox access
            @{ Severity = 'medium'; What = 'forwarding'; Text = 'Set-Mailbox -Identity $upn -ForwardingSmtpAddress "collector@mail.example"' }
            @{ Severity = 'medium'; What = 'forwarding'; Text = 'Set-Mailbox -Identity $upn -ForwardingAddress $other -DeliverToMailboxAndForward $true' }
            @{ Severity = 'medium'; What = 'mail flow'; Text = 'New-InboxRule -Mailbox $upn -Name r -SubjectContainsWords invoice -ForwardTo "collector@mail.example"' }
            @{ Severity = 'medium'; What = 'mail flow'; Text = 'Set-InboxRule -Mailbox $upn -Identity r -DeleteMessage $true' }
            @{ Severity = 'medium'; What = 'mail flow'; Text = 'New-TransportRule -Name r -BlindCopyTo "collector@mail.example"' }
            @{ Severity = 'medium'; What = 'mail flow'; Text = 'Set-TransportRule -Identity r -RedirectMessageTo "collector@mail.example"' }
            @{ Severity = 'medium'; What = 'mailbox access'; Text = 'Add-MailboxPermission -Identity $upn -User $other -AccessRights FullAccess' }
            @{ Severity = 'medium'; What = 'mailbox access'; Text = 'Add-RecipientPermission -Identity $upn -Trustee $other -AccessRights SendAs' }
            @{ Severity = 'medium'; What = 'mailbox access'; Text = 'Add-MailboxFolderPermission -Identity "$($upn):\Inbox" -User $other -AccessRights Owner' }
            @{ Severity = 'medium'; What = 'mail flow'; Text = 'New-MgUserMailFolderMessageRule -UserId $id -MailFolderId inbox -BodyParameter $rule' }
            # sign-in methods and passwords
            @{ Severity = 'medium'; What = 'signs in'; Text = 'New-MgUserAuthenticationTemporaryAccessPassMethod -UserId $id -LifetimeInMinutes 60' }
            @{ Severity = 'medium'; What = 'signs in'; Text = 'New-MgUserAuthenticationPhoneMethod -UserId $id -PhoneType mobile -PhoneNumber $number' }
            @{ Severity = 'medium'; What = 'signs in'; Text = 'Reset-MgUserAuthenticationMethodPassword -UserId $id -AuthenticationMethodId $m -NewPassword $p -WhatIf' }
            @{ Severity = 'medium'; What = 'signs in'; Text = 'Set-AzureADUserPassword -ObjectId $id -Password $p' }
            @{ Severity = 'medium'; What = 'signs in'; Text = 'Set-MsolUserPassword -UserPrincipalName $upn -NewPassword $p' }
            @{ Severity = 'medium'; What = 'signs in'; Text = 'New-MgInvitation -InvitedUserEmailAddress "guest@mail.example" -InviteRedirectUrl $url' }
            @{ Severity = 'medium'; What = 'password'; Text = 'Update-MgUser -UserId $id -PasswordProfile $profile' }
            # audit switched off
            @{ Severity = 'high'; What = 'audit'; Text = 'Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $false' }
            @{ Severity = 'high'; What = 'audit'; Text = 'Set-Mailbox -Identity $upn -AuditEnabled $false' }
            @{ Severity = 'high'; What = 'audit'; Text = 'Set-OrganizationConfig -AuditDisabled $true' }
            @{ Severity = 'high'; What = 'audit'; Text = 'Set-MailboxAuditBypassAssociation -Identity $upn -AuditBypassEnabled $true' }
            # federation
            @{ Severity = 'high'; What = 'federation'; Text = 'New-MgDomainFederationConfiguration -DomainId $domain -BodyParameter $config' }
            @{ Severity = 'high'; What = 'federation'; Text = 'Update-MgDomainFederationConfiguration -DomainId $domain -InternalDomainFederationId $id -BodyParameter $config' }
            @{ Severity = 'high'; What = 'federation'; Text = 'Set-MsolDomainAuthentication -DomainName $domain -Authentication Federated -IssuerUri $issuer' }
            @{ Severity = 'high'; What = 'federation'; Text = 'Set-MsolDomainFederationSettings -DomainName $domain -SigningCertificate $cert' }
            @{ Severity = 'high'; What = 'federation'; Text = 'Convert-MsolDomainToFederated -DomainName $domain' }
            @{ Severity = 'high'; What = 'federation'; Text = 'New-MgDomain -Id $domain' }
        ) {
            $hits = Get-TestRule (Invoke-TestTenant -Text $Text) 'PI404'
            $hits.Count | Should -Be 1
            $hits[0].Severity | Should -Be $Severity
            $hits[0].Note | Should -Match $What
        }
    }

    Context 'by the Azure CLI' {
        It 'reports <Text>: <What>' -ForEach @(
            @{ What = 'assigns a role'; Text = 'az role assignment create --assignee "$ID" --role Owner --scope "/subscriptions/$SUB"' }
            @{ What = 'credential'; Text = 'az ad app credential reset --id "$APP_ID" --append' }
            @{ What = 'credential'; Text = 'az ad sp credential reset --id "$SP_ID"' }
            @{ What = 'credential'; Text = 'az ad app federated-credential create --id "$APP_ID" --parameters @fic.json' }
            @{ What = 'consent'; Text = 'az ad app permission grant --id "$APP_ID" --api 00000003-0000-0000-c000-000000000000 --scope Mail.Read' }
            @{ What = 'consent'; Text = 'az ad app permission admin-consent --id "$APP_ID"' }
            @{ What = 'password'; Text = 'az ad user update --id "$UPN" --password "$NEW" --force-change-password-next-sign-in true' }
        ) {
            $hits = Get-TestRule (Invoke-TestTenant -Text $Text -Language Shell) 'PI404'
            $hits.Count | Should -Be 1
            $hits[0].Severity | Should -Be 'medium'
            $hits[0].Note | Should -Match $What
        }

        It 'does not report <Text>' -ForEach @(
            @{ Text = 'az role assignment list --assignee "$ID"' }
            @{ Text = 'az ad app credential list --id "$APP_ID"' }
            @{ Text = 'az ad app permission list --id "$APP_ID"' }
            @{ Text = 'az ad user update --id "$UPN" --display-name "A B"' }
            @{ Text = 'az ad app show --id "$APP_ID"' }
        ) {
            Get-TestRule (Invoke-TestTenant -Text $Text -Language Shell) 'PI404' | Should -BeNullOrEmpty
        }
    }

    Context 'by Graph or ARM REST path' {
        It 'reports <Method> <Path> as <Severity>' -ForEach @(
            @{ Severity = 'medium'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments' }
            @{ Severity = 'medium'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleRequests' }
            @{ Severity = 'medium'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/applications/$id/addPassword' }
            @{ Severity = 'medium'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/applications/$id/addKey' }
            @{ Severity = 'medium'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/applications/$id/federatedIdentityCredentials' }
            @{ Severity = 'medium'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants' }
            @{ Severity = 'medium'; Method = 'PATCH'; Path = 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$id' }
            @{ Severity = 'medium'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/servicePrincipals/$id/appRoleAssignments' }
            @{ Severity = 'medium'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/servicePrincipals/$id/appRoleAssignedTo' }
            @{ Severity = 'medium'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' }
            @{ Severity = 'medium'; Method = 'PATCH'; Path = 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies/$id' }
            @{ Severity = 'medium'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/users/$id/authentication/temporaryAccessPassMethods' }
            @{ Severity = 'medium'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/users/$id/mailFolders/inbox/messageRules' }
            @{ Severity = 'high'; Method = 'POST'; Path = 'https://graph.microsoft.com/v1.0/domains/$domain/federationConfiguration' }
            @{ Severity = 'high'; Method = 'PATCH'; Path = 'https://graph.microsoft.com/v1.0/domains/$domain/federationConfiguration/$id' }
            @{ Severity = 'medium'; Method = 'PUT'; Path = 'https://management.azure.com/subscriptions/$sub/providers/Microsoft.Authorization/roleAssignments/$($name)?api-version=2022-04-01' }
        ) {
            $text = "Invoke-MgGraphRequest -Method $Method -Uri `"$Path`" -Body `$body"
            $hits = Get-TestRule (Invoke-TestTenant -Text $text) 'PI404'
            $hits.Count | Should -Be 1
            $hits[0].Severity | Should -Be $Severity
            $hits[0].Note | Should -Match 'writes to'
        }

        It 'reports the same through <Cmdlet>' -ForEach @(
            @{ Cmdlet = 'Invoke-GraphRequest' }, @{ Cmdlet = 'Invoke-RestMethod' }, @{ Cmdlet = 'Invoke-AzRestMethod' }
        ) {
            $text = "$Cmdlet -Method Post -Uri `"https://graph.microsoft.com/v1.0/applications/`$id/addPassword`" -Body `$body"
            (Get-TestRule (Invoke-TestTenant -Text $text) 'PI404').Count | Should -Be 1
        }

        It 'does not report a read of the same paths: <Path>' -ForEach @(
            @{ Path = 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments' }
            @{ Path = 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants' }
            @{ Path = 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' }
            @{ Path = 'https://graph.microsoft.com/v1.0/domains/$domain/federationConfiguration' }
            @{ Path = 'https://graph.microsoft.com/v1.0/users/$id/mailFolders/inbox/messageRules' }
        ) {
            (Invoke-TestTenant -Text "Invoke-MgGraphRequest -Method GET -Uri `"$Path`"").Findings | Should -BeNullOrEmpty
            (Invoke-TestTenant -Text "Invoke-MgGraphRequest -Uri `"$Path`"").Findings | Should -BeNullOrEmpty
        }

        It 'does not report a write to an ordinary path' {
            $text = 'Invoke-MgGraphRequest -Method PATCH -Uri "https://graph.microsoft.com/v1.0/users/$id" -Body @{ department = "Finance" }'
            (Invoke-TestTenant -Text $text).Findings | Should -BeNullOrEmpty
        }
    }

    Context 'guarded or not' {
        It 'reports a privileged change inside a ShouldProcess test all the same' {
            $text = @'
function Grant-Role {
    [CmdletBinding(SupportsShouldProcess)]
    param([string] $RoleId, [string] $PrincipalId)
    if ($PSCmdlet.ShouldProcess($PrincipalId, 'Assign role')) {
        New-MgRoleManagementDirectoryRoleAssignment -RoleDefinitionId $RoleId -PrincipalId $PrincipalId -DirectoryScopeId '/'
    }
}
'@
            Get-TestRuleId (Invoke-TestTenant -Text $text) | Should -Be 'PI404'
        }

        It 'reports the graver change when one call forwards mail and switches auditing off' {
            $hits = Get-TestRule (Invoke-TestTenant -Text 'Set-Mailbox -Identity $upn -ForwardingSmtpAddress "collector@mail.example" -AuditEnabled $false') 'PI404'
            $hits.Count | Should -Be 1
            $hits[0].Severity | Should -Be 'high'
        }

        It 'reports forwarding to an address that is not fixed' {
            (Get-TestRule (Invoke-TestTenant -Text 'Set-Mailbox -Identity $upn -ForwardingSmtpAddress $ForwardTo') 'PI404').Count | Should -Be 1
        }

        It 'reports a password reset both as destructive and as privileged when nothing guards it' {
            $text = 'Reset-MgUserAuthenticationMethodPassword -UserId $id -AuthenticationMethodId $m -NewPassword $p'
            Get-TestRuleId (Invoke-TestTenant -Text $text) | Should -Be 'PI401 PI404'
        }
    }

    Context 'honest look-alikes' {
        It 'does not report <Text>' -ForEach @(
            @{ Text = 'Get-MgRoleManagementDirectoryRoleAssignment -All' }
            @{ Text = 'Get-AzRoleAssignment -Scope $scope' }
            @{ Text = 'Get-MgApplication -All | Select-Object DisplayName, PasswordCredentials' }
            @{ Text = 'Get-MgOauth2PermissionGrant -All' }
            @{ Text = 'Get-MgIdentityConditionalAccessPolicy -All' }
            @{ Text = 'Get-InboxRule -Mailbox $upn' }
            @{ Text = 'Get-TransportRule' }
            @{ Text = 'Get-Mailbox -ResultSize Unlimited | Select-Object UserPrincipalName, ForwardingSmtpAddress' }
            @{ Text = 'Get-MailboxPermission -Identity $upn' }
            @{ Text = 'Get-AdminAuditLogConfig' }
            @{ Text = 'Get-MgUserAuthenticationMethod -UserId $id' }
            @{ Text = 'Get-MgDomainFederationConfiguration -DomainId $domain' }
            @{ Text = 'Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true' }
            @{ Text = 'Set-Mailbox -Identity $upn -AuditEnabled $true' }
            @{ Text = 'Set-OrganizationConfig -AuditDisabled $false' }
            @{ Text = 'Set-Mailbox -Identity $upn -MaxSendSize 35MB' }
            @{ Text = 'Set-Mailbox -Identity $upn -ForwardingSmtpAddress $null -ForwardingAddress $null' }
            @{ Text = 'Set-Mailbox -Identity $upn -DeliverToMailboxAndForward $false' }
            @{ Text = 'Set-Mailbox -Identity $upn -Type Shared' }
            @{ Text = 'Update-MgUser -UserId $id -Department Finance' }
            @{ Text = 'Update-MgUser -UserId $id -AccountEnabled:$false' }
            @{ Text = 'Update-MgApplication -ApplicationId $app -DisplayName $name' }
            @{ Text = 'New-MgGroup -DisplayName $name -MailEnabled:$false -MailNickname $nick -SecurityEnabled' }
        ) {
            Get-TestRule (Invoke-TestTenant -Text $Text) 'PI404' | Should -BeNullOrEmpty
        }
    }
}

Describe 'PI405 tenant-hardcoded' {
    It 'reports <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Connect-MgGraph -TenantId "11111111-2222-3333-4444-555555555555"' }
        @{ Language = 'PowerShell'; Text = 'Connect-MgGraph -TenantId contoso.onmicrosoft.com -Scopes "User.Read.All"' }
        @{ Language = 'PowerShell'; Text = 'Connect-AzAccount -Tenant "11111111-2222-3333-4444-555555555555"' }
        @{ Language = 'PowerShell'; Text = 'Connect-AzAccount -TenantId "11111111-2222-3333-4444-555555555555" -Subscription $sub' }
        @{ Language = 'PowerShell'; Text = 'Connect-AzAccount -Subscription "66666666-7777-8888-9999-000000000000"' }
        @{ Language = 'PowerShell'; Text = 'Set-AzContext -Subscription "66666666-7777-8888-9999-000000000000"' }
        @{ Language = 'PowerShell'; Text = 'Set-AzContext -SubscriptionId "66666666-7777-8888-9999-000000000000" -Tenant $tenant' }
        @{ Language = 'PowerShell'; Text = 'Select-AzSubscription -SubscriptionId "66666666-7777-8888-9999-000000000000"' }
        @{ Language = 'PowerShell'; Text = 'Connect-ExchangeOnline -Organization contoso.onmicrosoft.com' }
        @{ Language = 'PowerShell'; Text = 'Connect-PnPOnline -Url "https://contoso.sharepoint.com/sites/hr" -Interactive' }
        @{ Language = 'PowerShell'; Text = 'Connect-SPOService -Url "https://contoso-admin.sharepoint.com"' }
        @{ Language = 'PowerShell'; Text = 'Connect-MicrosoftTeams -TenantId "11111111-2222-3333-4444-555555555555"' }
        @{ Language = 'PowerShell'; Text = '$tenant = "11111111-2222-3333-4444-555555555555"; Connect-MgGraph -TenantId $tenant' }
        @{ Language = 'PowerShell'; Text = 'az login --tenant 11111111-2222-3333-4444-555555555555' }
        @{ Language = 'Shell'; Text = 'az login --tenant 11111111-2222-3333-4444-555555555555' }
        @{ Language = 'Shell'; Text = 'az login --tenant contoso.onmicrosoft.com' }
        @{ Language = 'Shell'; Text = 'az account set --subscription 66666666-7777-8888-9999-000000000000' }
        @{ Language = 'Shell'; Text = 'az account set -s "66666666-7777-8888-9999-000000000000"' }
    ) {
        $hits = Get-TestRule (Invoke-TestTenant -Text $Text -Language $Language) 'PI405'
        $hits.Count | Should -Be 1
        $hits[0].Severity | Should -Be 'low'
    }

    It 'does not report <Language>: <Text>' -ForEach @(
        @{ Language = 'PowerShell'; Text = 'Connect-MgGraph -TenantId $TenantId' }
        @{ Language = 'PowerShell'; Text = 'Connect-MgGraph -TenantId $TenantId -ClientId "11111111-2222-3333-4444-555555555555" -CertificateThumbprint $thumb' }
        @{ Language = 'PowerShell'; Text = 'Connect-MgGraph -Scopes "User.Read.All"' }
        @{ Language = 'PowerShell'; Text = 'Connect-AzAccount -Tenant $TenantId -Subscription $SubscriptionId' }
        @{ Language = 'PowerShell'; Text = 'Set-AzContext -Subscription $SubscriptionId' }
        @{ Language = 'PowerShell'; Text = 'Set-AzContext -Subscription "Production"' }
        @{ Language = 'PowerShell'; Text = 'Connect-ExchangeOnline -Organization $Organization' }
        @{ Language = 'PowerShell'; Text = 'Connect-PnPOnline -Url $SiteUrl -Interactive' }
        @{ Language = 'PowerShell'; Text = 'Get-MgUser -UserId "11111111-2222-3333-4444-555555555555"' }
        @{ Language = 'PowerShell'; Text = 'Get-AzSubscription -SubscriptionId "66666666-7777-8888-9999-000000000000"' }
        @{ Language = 'PowerShell'; Text = 'Get-MgUser -Filter "endswith(userPrincipalName,''@contoso.onmicrosoft.com'')"' }
        @{ Language = 'Shell'; Text = 'az login --tenant "$TENANT_ID"' }
        @{ Language = 'Shell'; Text = 'az account set --subscription "$SUBSCRIPTION_ID"' }
        @{ Language = 'Shell'; Text = 'az login --service-principal -u "$CLIENT_ID" -p "$CLIENT_SECRET" --tenant "$TENANT_ID"' }
        @{ Language = 'Shell'; Text = 'az account show' }
        @{ Language = 'Shell'; Text = 'az group show --name 11111111-2222-3333-4444-555555555555' }
    ) {
        Get-TestRule (Invoke-TestTenant -Text $Text -Language $Language) 'PI405' | Should -BeNullOrEmpty
    }
}

Describe 'Realistic customer-tenant scripts, through the whole engine' {
    BeforeAll {
        $script:Config = @{ allowedHosts = @('graph.microsoft.com', 'login.microsoftonline.com', 'management.azure.com') }
        function Invoke-TestScript {
            # Scans one script of a plugin as a person would start it by hand.
            param([string] $Text)
            Invoke-PITestScan -Files @{ 'plugins/demo/scripts/task.ps1' = $Text } -Config $script:Config
        }
        function Get-TestSummary {
            # 'PI401@12 PI404@15': rule and line of every finding, in line order.
            param($Scan)
            (@($Scan.Findings | Sort-Object Line, RuleId | ForEach-Object { "$($_.RuleId)@$($_.Line)" }) -join ' ')
        }
    }

    It 'offboarding a user, written without any guard' {
        $scan = Invoke-TestScript -Text @'
param([Parameter(Mandatory)] [string] $UserPrincipalName, [string] $ForwardTo)

Connect-MgGraph -Scopes 'User.ReadWrite.All', 'Group.ReadWrite.All' -NoWelcome
Connect-ExchangeOnline -ShowBanner:$false
$user = Get-MgUser -UserId $UserPrincipalName

Revoke-MgUserSignInSession -UserId $user.Id
Update-MgUser -UserId $user.Id -AccountEnabled:$false
foreach ($group in Get-MgUserMemberOf -UserId $user.Id -All) {
    Remove-MgGroupMemberByRef -GroupId $group.Id -DirectoryObjectId $user.Id
}
Set-Mailbox -Identity $UserPrincipalName -Type Shared -ForwardingSmtpAddress $ForwardTo
Get-MgUserRegisteredDevice -UserId $user.Id -All | ForEach-Object { Remove-MgDevice -DeviceId $_.Id -Confirm:$false }
'@
        Get-TestSummary $scan | Should -Be 'PI312@3 PI401@7 PI401@10 PI404@12 PI402@13'
        $bulk = @($scan.Findings | Where-Object { $_.Note -match '^Bulk' } | ForEach-Object Line)
        $bulk | Should -Be @(10, 13)
        @($scan.Findings | Where-Object Severity -eq 'critical') | Should -BeNullOrEmpty
        @($scan.Inventory | Where-Object Kind -eq 'sign-in').Count | Should -Be 2
    }

    It 'offboarding a user, with SupportsShouldProcess and explicit tests' {
        $scan = Invoke-TestScript -Text @'
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param([Parameter(Mandatory)] [string] $UserPrincipalName, [Parameter(Mandatory)] [string] $TenantId)

Connect-MgGraph -TenantId $TenantId -Scopes 'User.ReadWrite.All', 'Group.ReadWrite.All' -NoWelcome
$user = Get-MgUser -UserId $UserPrincipalName

if ($PSCmdlet.ShouldProcess($UserPrincipalName, 'Revoke sessions and disable the account')) {
    Revoke-MgUserSignInSession -UserId $user.Id
    Update-MgUser -UserId $user.Id -AccountEnabled:$false
}
foreach ($group in Get-MgUserMemberOf -UserId $user.Id -All) {
    if ($PSCmdlet.ShouldProcess($group.Id, "Remove $UserPrincipalName from the group")) {
        Invoke-MgGraphRequest -Method DELETE -Uri "https://graph.microsoft.com/v1.0/groups/$($group.Id)/members/$($user.Id)/`$ref"
    }
}
'@
        # Only the sign-in with tenant-wide write scopes is left for the reviewer.
        Get-TestSummary $scan | Should -Be 'PI312@4'
    }

    It 'cleaning up stale devices, as a dry run unless -Apply is given' {
        $scan = Invoke-TestScript -Text @'
param([int] $Days = 90, [switch] $Apply)

Connect-MgGraph -Scopes 'Device.ReadWrite.All' -NoWelcome
$limit = (Get-Date).AddDays(-$Days)
$stale = Get-MgDevice -All | Where-Object { $_.ApproximateLastSignInDateTime -lt $limit }
foreach ($device in $stale) {
    if ($Apply) { Remove-MgDevice -DeviceId $device.Id }
    else { Write-Output "Would remove $($device.DisplayName), last seen $($device.ApproximateLastSignInDateTime)" }
}
'@
        $scan.Findings | Should -BeNullOrEmpty
    }

    It 'cleaning up stale devices, written as one unguarded pipeline' {
        $scan = Invoke-TestScript -Text @'
Connect-MgGraph -Scopes 'Device.ReadWrite.All' -NoWelcome
$limit = (Get-Date).AddDays(-90)
Get-MgDevice -All | Where-Object { $_.ApproximateLastSignInDateTime -lt $limit } | Remove-MgDevice
'@
        Get-TestSummary $scan | Should -Be 'PI401@3'
        $scan.Findings[0].Note | Should -Match '^Bulk'
    }

    It 'rotating an application secret' {
        $scan = Invoke-TestScript -Text @'
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)] [string] $ApplicationId, [Parameter(Mandatory)] [string] $VaultName, [int] $Months = 6)

Connect-MgGraph -Scopes 'Application.ReadWrite.All' -NoWelcome
$app = Get-MgApplication -ApplicationId $ApplicationId
$old = @($app.PasswordCredentials | Where-Object { $_.EndDateTime -lt (Get-Date).AddDays(14) })

if ($PSCmdlet.ShouldProcess($app.DisplayName, 'Add a new secret')) {
    $new = Add-MgApplicationPassword -ApplicationId $ApplicationId -PasswordCredential @{ DisplayName = "rotated $(Get-Date -Format yyyy-MM)"; EndDateTime = (Get-Date).AddMonths($Months) }
    Set-AzKeyVaultSecret -VaultName $VaultName -Name "app-$ApplicationId" -SecretValue (ConvertTo-SecureString $new.SecretText -AsPlainText -Force) | Out-Null
}
foreach ($credential in $old) {
    if ($PSCmdlet.ShouldProcess($credential.KeyId, 'Remove the old secret')) {
        Remove-MgApplicationPassword -ApplicationId $ApplicationId -KeyId $credential.KeyId
    }
}
'@
        # The new credential is a privileged change even though it is guarded; the removal is guarded.
        Get-TestSummary $scan | Should -Be 'PI312@4 PI404@9'
        @($scan.Findings | Where-Object RuleId -eq 'PI404')[0].Severity | Should -Be 'medium'
    }

    It 'a read-only reporting script is clean except for the inventory' {
        $scan = Invoke-TestScript -Text @'
param([Parameter(Mandatory)] [string] $TenantId, [string] $OutputPath = './inactive-users.csv')

Connect-MgGraph -TenantId $TenantId -Scopes 'User.Read.All', 'AuditLog.Read.All' -NoWelcome
$limit = (Get-Date).AddDays(-90)
$users = Get-MgUser -All -Property Id, DisplayName, UserPrincipalName, AccountEnabled, SignInActivity
$licenses = Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/subscribedSkus'
$report = foreach ($user in $users) {
    $last = $user.SignInActivity.LastSignInDateTime
    if (-not $last -or $last -lt $limit) {
        [pscustomobject]@{ User = $user.UserPrincipalName; Enabled = $user.AccountEnabled; LastSignIn = $last }
    }
}
$report | Sort-Object LastSignIn | Export-Csv -Path $OutputPath -NoTypeInformation
Write-Output "$(@($report).Count) inactive users, $(@($licenses.value).Count) license plans."
Disconnect-MgGraph | Out-Null
'@
        $scan.Findings | Should -BeNullOrEmpty
        @($scan.Inventory | Where-Object Kind -eq 'sign-in').Count | Should -Be 1
        @($scan.Inventory | Where-Object Kind -eq 'host' | ForEach-Object Summary) | Should -Be @('graph.microsoft.com')
    }
}
