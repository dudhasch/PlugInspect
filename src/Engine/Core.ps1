# Rule registry, findings, fingerprints and small helpers every other file uses.

$script:PISeverityRank = @{ low = 1; medium = 2; high = 3; critical = 4 }
$script:PISeverityName = @{ 1 = 'low'; 2 = 'medium'; 3 = 'high'; 4 = 'critical' }
$script:PIRuleTable = $null
# Every regular expression in PlugInspect gets this timeout, so no input can stall a scan.
$script:PIRegexTimeout = [timespan]::FromSeconds(2)
$script:PIMaxFileBytes = 2MB
$script:PIMaxConstruct = 200

function Get-PIRule {
    <#
    .SYNOPSIS
    Returns the metadata of one rule, or of all rules sorted by id.
    #>
    [CmdletBinding()]
    param([string] $Id)

    if (-not $script:PIRuleTable) {
        $file = Join-Path $script:PIRoot (Join-Path 'Data' 'Rules.psd1')
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
        $data = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $false).SafeGetValue()
        $table = [ordered]@{}
        foreach ($key in ($data.Keys | Sort-Object)) {
            $table[$key] = [pscustomobject]@{
                Id       = $key
                Name     = [string]$data[$key].Name
                Severity = [string]$data[$key].Severity
                Why      = [string]$data[$key].Why
                Fix      = [string]$data[$key].Fix
            }
        }
        $script:PIRuleTable = $table
    }
    if ($Id) {
        if (-not $script:PIRuleTable.Contains($Id)) { throw "Unknown rule id '$Id'." }
        return $script:PIRuleTable[$Id]
    }
    $script:PIRuleTable.Values
}

function New-PIRegex {
    <#
    .SYNOPSIS
    A case-insensitive, culture-invariant regular expression with the PlugInspect timeout.
    #>
    [CmdletBinding()]
    [OutputType([regex])]
    param(
        [Parameter(Mandatory)] [string] $Pattern,
        [switch] $CaseSensitive,
        [switch] $Multiline
    )
    $options = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    if (-not $CaseSensitive) { $options = $options -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase }
    if ($Multiline) { $options = $options -bor [System.Text.RegularExpressions.RegexOptions]::Multiline }
    [regex]::new($Pattern, $options, $script:PIRegexTimeout)
}

function Test-PIMatch {
    <#
    .SYNOPSIS
    True when the text matches the pattern. A pattern that times out counts as no match.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $Text,
        [Parameter(Mandatory)] [string] $Pattern,
        [switch] $CaseSensitive
    )
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    try { (New-PIRegex -Pattern $Pattern -CaseSensitive:$CaseSensitive).IsMatch($Text) }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $false }
}

function Test-PINestingLimit {
    <#
    .SYNOPSIS
    True when a message of one of the analysers says that it stopped at its nesting limit.
    Such a stop is reported as PI005, not as a syntax error (PI001).
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string] $Message)
    Test-PIMatch -Text $Message -Pattern 'nested too deeply|nested deeper than \d+ levels|too deeply nested'
}

function Format-PIConstruct {
    <#
    .SYNOPSIS
    The matched construct as one line: white space collapsed, control characters shown as
    <U+XXXX>, cut to the maximum length.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text, [int] $MaxLength = $script:PIMaxConstruct)

    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $builder = [System.Text.StringBuilder]::new()
    $space = $false
    foreach ($ch in $Text.Trim().ToCharArray()) {
        if ([char]::IsWhiteSpace($ch)) { $space = $true; continue }
        if ($space) { $null = $builder.Append(' '); $space = $false }
        if ([char]::IsControl($ch) -or [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($ch) -eq 'Format') {
            $null = $builder.Append('<U+{0:X4}>' -f [int]$ch)
        }
        else { $null = $builder.Append($ch) }
        if ($builder.Length -ge $MaxLength) { break }
    }
    $result = $builder.ToString()
    if ($result.Length -gt $MaxLength) { $result = $result.Substring(0, $MaxLength - 3) + '...' }
    $result
}

function Get-PIFingerprint {
    <#
    .SYNOPSIS
    Stable id of a finding: a hash of the rule id and the matched construct with white space
    collapsed. The line number is not part of it, so moving code keeps the fingerprint and
    changing the construct changes it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Rule, [AllowEmptyString()] [string] $Construct)

    $normal = ($Construct -replace '\s+', ' ').Trim()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes("$Rule`n$normal")
    $hash = [System.Security.Cryptography.SHA256]::HashData($bytes)
    'sha256:' + ([System.Convert]::ToHexString($hash).ToLowerInvariant().Substring(0, 16))
}

function New-PIScope {
    <#
    .SYNOPSIS
    Says where a piece of code or text comes from. Rules pass it to New-PIFinding.
    .PARAMETER File
    The file record the text belongs to.
    .PARAMETER LineOffset
    Added to every line a rule reports, for code embedded in a larger file.
    .PARAMETER Origin
    Short description for the report, e.g. 'hook PreToolUse' or 'code block'.
    .PARAMETER Auto
    The code runs by itself on a user's machine (hook, server, monitor, ! command).
    .PARAMETER InInstructions
    The code sits in a code block of a prompt file: findings are one level lower and never block.
    .PARAMETER Role
    Set when the text is a command of a runtime configuration: hook, mcp, lsp, monitor,
    statusline, bang, helper, source, npm-script.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $File,
        [int] $LineOffset = 0,
        [string] $Origin = '',
        [switch] $Auto,
        [switch] $InInstructions,
        [string] $Role = '',
        [int] $Depth = 0
    )
    @{
        File           = $File
        LineOffset     = $LineOffset
        Origin         = $Origin
        Auto           = [bool]$Auto
        InInstructions = [bool]$InInstructions
        Role           = $Role
        Depth          = $Depth
    }
}

function New-PIFinding {
    <#
    .SYNOPSIS
    Records a finding in the scan context. Every rule reports through this function.
    .PARAMETER Severity
    Overrides the rule's default severity for this finding.
    .PARAMETER Note
    Extra sentence appended to the rule's explanation, for what is specific to this match.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [hashtable] $Scope,
        [Parameter(Mandatory)] [string] $Rule,
        [int] $Line = 1,
        [int] $Column = 0,
        [AllowEmptyString()] [string] $Construct = '',
        [ValidateSet('', 'low', 'medium', 'high', 'critical')] [string] $Severity = '',
        [string] $Note = ''
    )

    $meta = Get-PIRule -Id $Rule
    $config = $Context.Config
    if ($config.disabledRules -contains $Rule) { return }

    $level = if ($Severity) { $Severity } else { $meta.Severity }
    if ($config.severity -and $config.severity.ContainsKey($Rule)) { $level = $config.severity[$Rule] }
    $rank = $script:PISeverityRank[$level]
    if ($Scope.InInstructions -and $rank -gt 1) { $rank-- }
    $level = $script:PISeverityName[$rank]

    $file = $Scope.File
    $text = Format-PIConstruct -Text $Construct
    # The fingerprint covers the whole construct, not the shortened text that is shown:
    # otherwise a suppressed long construct could change behind the cut and stay suppressed.
    $fingerprint = Get-PIFingerprint -Rule $Rule -Construct $Construct
    $reportLine = [Math]::Max(1, $Line + $Scope.LineOffset)
    $key = "$Rule|$($file.Path)|$reportLine|$fingerprint"
    if (-not $Context.FindingKeys.Add($key)) { return }

    $origin = $Scope.Origin
    if ($Scope.InInstructions) { $origin = if ($origin) { "$origin, in instructions" } else { 'in instructions' } }
    $Context.Findings.Add([pscustomobject]@{
            RuleId         = $Rule
            Name           = $meta.Name
            Severity       = $level
            Path           = $file.Path
            Line           = $reportLine
            Column         = $Column
            Construct      = $text
            Why            = $meta.Why
            Fix            = $meta.Fix
            Note           = $Note
            Plugin         = $file.Plugin
            Origin         = $origin
            InInstructions = [bool]$Scope.InInstructions
            Fingerprint    = $fingerprint
            New            = $false
            Suppressed     = $false
            SuppressReason = ''
            Blocking       = $false
        })
}

function Add-PIInventory {
    <#
    .SYNOPSIS
    Records something that runs or connects, for the "what runs" section of the report.
    .PARAMETER Kind
    hook, mcp-server, lsp-server, monitor, status-line, bang-command, bin, sign-in, host.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] $File,
        [Parameter(Mandatory)] [string] $Kind,
        [Parameter(Mandatory)] [string] $Summary,
        [int] $Line = 1,
        [hashtable] $Detail = @{}
    )
    $text = Format-PIConstruct -Text $Summary -MaxLength 300
    $key = "$Kind|$($File.Path)|$text"
    if (-not $Context.InventoryKeys.Add($key)) { return }
    $Context.Inventory.Add([pscustomobject]@{
            Kind    = $Kind
            Plugin  = $File.Plugin
            Path    = $File.Path
            Line    = $Line
            Summary = $text
            Detail  = $Detail
            New     = $false
        })
}

function ConvertTo-PIGlobRegex {
    <#
    .SYNOPSIS
    Turns a path glob (**, *, ?) into an anchored regular expression for forward-slash paths.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Glob)

    $builder = [System.Text.StringBuilder]::new('^')
    $i = 0
    while ($i -lt $Glob.Length) {
        $ch = $Glob[$i]
        if ($ch -eq '*') {
            if ($i + 1 -lt $Glob.Length -and $Glob[$i + 1] -eq '*') {
                if ($i + 2 -lt $Glob.Length -and $Glob[$i + 2] -eq '/') { $null = $builder.Append('(?:.*/)?'); $i += 3; continue }
                $null = $builder.Append('.*'); $i += 2; continue
            }
            $null = $builder.Append('[^/]*')
        }
        elseif ($ch -eq '?') { $null = $builder.Append('[^/]') }
        else { $null = $builder.Append([regex]::Escape([string]$ch)) }
        $i++
    }
    $builder.Append('$').ToString()
}

function Test-PIGlob {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $Path, [string[]] $Glob)
    foreach ($pattern in $Glob) {
        if ($pattern -and (Test-PIMatch -Text $Path -Pattern (ConvertTo-PIGlobRegex -Glob $pattern) -CaseSensitive)) { return $true }
    }
    $false
}

function Get-PILineOf {
    <#
    .SYNOPSIS
    1-based line number of a character offset in a text.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text, [int] $Offset)
    if ($Offset -le 0) { return 1 }
    $count = 1
    $limit = [Math]::Min($Offset, $Text.Length)
    for ($i = 0; $i -lt $limit; $i++) { if ($Text[$i] -eq "`n") { $count++ } }
    $count
}
