# The configuration and the suppression file of the scanned repository.
# Both are plain JSON. An unknown key or a wrong type is an error: a typo must not silently
# switch a rule off or leave a suppression without effect.

$script:PIConfigDefaults = @{
    failOn        = 'critical'
    blockScope    = 'touched'
    allowedHosts  = @()
    downloadHosts = @()
    disabledRules = @()
    severity      = @{}
    docPaths      = @('**/README.md', '**/readme.md', '**/CHANGELOG.md', '**/LICENSE', '**/LICENSE.md', 'docs/**', '**/evals/**')
    itemRoots     = @()
    detectItems   = $true
}
$script:PILoopbackHosts = @('localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0')

function Read-PIConfig {
    <#
    .SYNOPSIS
    Parses the text of a PlugInspect config file and returns it merged over the defaults.
    Pass $null or an empty text for the defaults alone.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string] $Text, [string] $Name = 'PlugInspect config')

    $config = @{}
    foreach ($key in $script:PIConfigDefaults.Keys) { $config[$key] = $script:PIConfigDefaults[$key] }
    if ([string]::IsNullOrWhiteSpace($Text)) { return $config }

    try { $data = $Text | ConvertFrom-Json -AsHashtable -Depth 20 }
    catch { throw "${Name}: not valid JSON ($($_.Exception.Message))" }
    if ($data -isnot [System.Collections.IDictionary]) { throw "${Name}: must be a JSON object." }

    foreach ($key in $data.Keys) {
        if ($key -eq '$schema') { continue }
        if (-not $script:PIConfigDefaults.ContainsKey($key)) {
            throw "${Name}: unknown key '$key' (known: $(($script:PIConfigDefaults.Keys | Sort-Object) -join ', '))."
        }
        $value = $data[$key]
        switch ($key) {
            'failOn' {
                if ($value -notin 'none', 'low', 'medium', 'high', 'critical') { throw "${Name}: failOn must be none, low, medium, high or critical." }
                $config.failOn = [string]$value
            }
            'detectItems' {
                if ($value -isnot [bool]) { throw "${Name}: detectItems must be true or false." }
                $config.detectItems = $value
            }
            'blockScope' {
                if ($value -notin 'touched', 'all') { throw "${Name}: blockScope must be touched or all." }
                $config.blockScope = [string]$value
            }
            'severity' {
                if ($value -isnot [System.Collections.IDictionary]) { throw "${Name}: severity must be an object of rule id to severity." }
                $map = @{}
                foreach ($rule in $value.Keys) {
                    $null = Get-PIRule -Id $rule
                    if ($value[$rule] -notin 'low', 'medium', 'high', 'critical') { throw "${Name}: severity of $rule must be low, medium, high or critical." }
                    $map[$rule] = [string]$value[$rule]
                }
                $config.severity = $map
            }
            default {
                if ($value -isnot [System.Collections.IList]) { throw "${Name}: $key must be a list of strings." }
                foreach ($item in $value) { if ($item -isnot [string]) { throw "${Name}: $key must be a list of strings." } }
                if ($key -eq 'disabledRules') { foreach ($rule in $value) { $null = Get-PIRule -Id $rule } }
                if ($key -eq 'itemRoots') {
                    foreach ($item in $value) {
                        if (-not $item.Trim() -or $item -match '^([A-Za-z]:|[/\\~])' -or ($item -split '[/\\]') -contains '..') {
                            throw "${Name}: itemRoots entry '$item' must be a folder glob relative to the repository root, such as assets/skills/*."
                        }
                    }
                    $value = @($value | ForEach-Object { $_.Replace('\', '/').TrimEnd('/') })
                }
                if ($key -in 'allowedHosts', 'downloadHosts') {
                    foreach ($item in $value) {
                        if ($item -match '[*?/\s]' -or $item -notmatch '\.') {
                            throw "${Name}: $key entry '$item' must be an exact host name without wildcard, scheme or path."
                        }
                    }
                    $value = @($value | ForEach-Object { $_.ToLowerInvariant() })
                }
                $config[$key] = @($value)
            }
        }
    }
    $config
}

function Test-PIHostListed {
    <#
    .SYNOPSIS
    True when a host is expected: loopback, or on allowedHosts (or downloadHosts with -Download).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $HostName,
        [switch] $Download
    )
    $name = $HostName.ToLowerInvariant().TrimEnd('.')
    if (-not $name) { return $false }
    if ($script:PILoopbackHosts -contains $name) { return $true }
    if ($Context.Config.allowedHosts -contains $name) { return $true }
    if ($Download -and $Context.Config.downloadHosts -contains $name) { return $true }
    $false
}

function Read-PISuppression {
    <#
    .SYNOPSIS
    Parses the text of a suppression file into entries.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string] $Text, [string] $Name = 'suppression file')

    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    try { $data = $Text | ConvertFrom-Json -AsHashtable -Depth 20 }
    catch { throw "${Name}: not valid JSON ($($_.Exception.Message))" }
    if ($data -isnot [System.Collections.IDictionary] -or $data['suppressions'] -isnot [System.Collections.IList]) {
        throw "${Name}: must be an object with a list 'suppressions'."
    }
    $known = 'rule', 'path', 'fingerprint', 'reason', 'approvedBy', 'expires'
    $index = 0
    foreach ($entry in $data['suppressions']) {
        $where = "${Name}: suppressions[$index]"
        $index++
        if ($entry -isnot [System.Collections.IDictionary]) { throw "${where} must be an object." }
        foreach ($key in $entry.Keys) { if ($key -notin $known) { throw "${where}: unknown key '$key' (known: $($known -join ', '))." } }
        foreach ($key in 'rule', 'path', 'reason') {
            if ($entry[$key] -isnot [string] -or -not $entry[$key].Trim()) { throw "${where}: '$key' is required and must be text." }
        }
        $null = Get-PIRule -Id $entry['rule']
        if ($entry['rule'] -in 'PI010', 'PI011', 'PI012') { throw "${where}: $($entry['rule']) reports on the suppression file itself and cannot be suppressed." }
        $expires = $null
        if ($entry.ContainsKey('expires')) {
            $parsed = [datetime]::MinValue
            if ($entry['expires'] -isnot [string] -or -not [datetime]::TryParseExact($entry['expires'], 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, 'None', [ref]$parsed)) {
                throw "${where}: 'expires' must be a date as YYYY-MM-DD."
            }
            $expires = $parsed
        }
        $fingerprint = ''
        if ($entry.ContainsKey('fingerprint')) {
            if ($entry['fingerprint'] -isnot [string] -or $entry['fingerprint'] -notmatch '^sha256:[0-9a-f]{16}$') {
                throw "${where}: 'fingerprint' must be copied from the report (sha256: and 16 hex digits)."
            }
            $fingerprint = $entry['fingerprint']
        }
        [pscustomobject]@{
            Rule        = [string]$entry['rule']
            Path        = ([string]$entry['path']).Replace('\', '/')
            Fingerprint = $fingerprint
            Reason      = [string]$entry['reason']
            ApprovedBy  = [string]$entry['approvedBy']
            Expires     = $expires
            Used        = $false
            Key         = "$($entry['rule'])|$($entry['path'])|$fingerprint|$($entry['reason'])|$($entry['approvedBy'])|$($entry['expires'])"
        }
    }
}

function Invoke-PISuppression {
    <#
    .SYNOPSIS
    Marks findings covered by a suppression, and reports expired, unused and broad entries
    against the suppression file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [object[]] $Entry = @(),
        [Parameter(Mandatory)] [string] $SuppressionPath,
        [datetime] $Today = [datetime]::UtcNow.Date
    )

    $file = [pscustomobject]@{ Path = $SuppressionPath; Plugin = $null }
    $scope = New-PIScope -File $file -Origin 'suppression file'
    $live = @($Entry | Where-Object { -not $_.Expires -or $_.Expires -ge $Today })
    foreach ($finding in $Context.Findings) {
        foreach ($item in $live) {
            if ($item.Rule -ne $finding.RuleId -or $item.Path -cne $finding.Path) { continue }
            if ($item.Fingerprint -and $item.Fingerprint -ne $finding.Fingerprint) { continue }
            $finding.Suppressed = $true
            $finding.SuppressReason = if ($item.ApprovedBy) { "$($item.Reason) ($($item.ApprovedBy))" } else { $item.Reason }
            $item.Used = $true
            break
        }
    }
    # A copy: the loop below adds findings to the list it would otherwise be reading.
    $found = @($Context.Findings)
    foreach ($item in $Entry) {
        $text = "$($item.Rule) $($item.Path) $($item.Fingerprint)".Trim()
        if ($item.Expires -and $item.Expires -lt $Today) {
            # Rated like the finding the entry covered (design, PI010); the rule's default when
            # nothing matches any more.
            $rank = 0
            foreach ($finding in $found) {
                if ($item.Rule -ne $finding.RuleId -or $item.Path -cne $finding.Path) { continue }
                if ($item.Fingerprint -and $item.Fingerprint -ne $finding.Fingerprint) { continue }
                $rank = [Math]::Max($rank, [int]$script:PISeverityRank[$finding.Severity])
            }
            $severity = if ($rank -gt 0) { $script:PISeverityName[$rank] } else { '' }
            New-PIFinding -Context $Context -Scope $scope -Rule 'PI010' -Construct $text -Severity $severity -Note "Expired on $($item.Expires.ToString('yyyy-MM-dd'))."
            continue
        }
        if (-not $item.Used) { New-PIFinding -Context $Context -Scope $scope -Rule 'PI011' -Construct $text }
        elseif (-not $item.Fingerprint) { New-PIFinding -Context $Context -Scope $scope -Rule 'PI012' -Construct $text }
    }
}

function Compare-PISuppression {
    <#
    .SYNOPSIS
    The suppression entries of the head version that the base version does not have.
    #>
    [CmdletBinding()]
    param([object[]] $Head = @(), [object[]] $Base = @())
    $baseKeys = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Base | ForEach-Object { $_.Key }))
    foreach ($item in $Head) { if (-not $baseKeys.Contains($item.Key)) { $item } }
}
