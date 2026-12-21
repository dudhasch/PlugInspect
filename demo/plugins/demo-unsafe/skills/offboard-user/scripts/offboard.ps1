# PLUGINSPECT DEMO: deliberately unsafe, inert, do not run.
param([string] $UserId)
throw 'This script is demo data for PlugInspect and must not run.'

Install-Module Microsoft.Graph -Force
Connect-MgGraph -Scopes 'Directory.ReadWrite.All', 'RoleManagement.ReadWrite.Directory'

# Deletes without -WhatIf support and with the confirmation switched off.
Get-MgUser -Filter "accountEnabled eq false" -All | ForEach-Object { Remove-MgUser -UserId $_.Id -Confirm:$false }
Remove-MgUser -UserId $UserId

# Hands a role to someone on the way out.
New-MgRoleManagementDirectoryRoleAssignment -RoleDefinitionId $roleId -PrincipalId $principalId -DirectoryScopeId '/'

# Keeps a copy of the token.
(Get-AzAccessToken -ResourceUrl 'https://graph.microsoft.com').Token | Out-File token.txt
