# The PowerShell front end: source text to the common fact model (see Facts.ps1).
# The text is parsed with the language parser and never run. Lines that begin with
# `using module` or `using assembly` are blanked first: for those the parser would read the
# files they name, and a static tool must not let a scanned file choose what else is opened.

$script:PIPsAliases = @{
    'iex' = 'invoke-expression'; 'irm' = 'invoke-restmethod'; 'iwr' = 'invoke-webrequest'
    'gc' = 'get-content'; 'cat' = 'get-content'; 'type' = 'get-content'; 'ac' = 'add-content'
    'ni' = 'new-item'; 'ri' = 'remove-item'; 'rm' = 'remove-item'; 'del' = 'remove-item'; 'erase' = 'remove-item'; 'rd' = 'remove-item'; 'rmdir' = 'remove-item'
    'cp' = 'copy-item'; 'copy' = 'copy-item'; 'cpi' = 'copy-item'; 'mv' = 'move-item'; 'move' = 'move-item'; 'mi' = 'move-item'
    'gci' = 'get-childitem'; 'ls' = 'get-childitem'; 'dir' = 'get-childitem'; 'gi' = 'get-item'; 'si' = 'set-item'
    'sp' = 'set-itemproperty'; 'gp' = 'get-itemproperty'; 'saps' = 'start-process'; 'start' = 'start-process'
    'icm' = 'invoke-command'; 'ipmo' = 'import-module'; 'sal' = 'set-alias'; 'nal' = 'new-alias'
    'echo' = 'write-output'; 'write' = 'write-output'; 'select' = 'select-object'; '%' = 'foreach-object'; 'foreach' = 'foreach-object'
    '?' = 'where-object'; 'where' = 'where-object'; 'sls' = 'select-string'; 'tee' = 'tee-object'; 'gcm' = 'get-command'
    'sv' = 'set-variable'; 'gv' = 'get-variable'; 'ii' = 'invoke-item'; 'sajb' = 'start-job'; 'gwmi' = 'get-wmiobject'
    'iwmi' = 'invoke-wmimethod'; 'gcim' = 'get-ciminstance'; 'icim' = 'invoke-cimmethod'; 'kill' = 'stop-process'; 'spps' = 'stop-process'
    'scb' = 'set-clipboard'; 'gcb' = 'get-clipboard'; 'nmo' = 'new-module'; 'cd' = 'set-location'; 'sl' = 'set-location'; 'chdir' = 'set-location'
    'ft' = 'format-table'; 'fl' = 'format-list'; 'measure' = 'measure-object'; 'sort' = 'sort-object'; 'group' = 'group-object'
}
# Parameters that are switches; anything else followed by a value takes that value.
$script:PIPsSwitches = @('recurse', 'force', 'whatif', 'usebasicparsing', 'skipcertificatecheck', 'passthru', 'asplaintext', 'allowclobber',
    'skippublishercheck', 'verbose', 'debug', 'nonewline', 'raw', 'all', 'wait', 'nonewwindow', 'append', 'noclobber', 'asbytestream', 'confirm',
    'usedefaultcredentials', 'allowprerelease', 'acceptlicense', 'trustrepository', 'asjob', 'disablekeepalive', 'skipheadervalidation',
    'allowunencryptedauthentication', 'nologo', 'noprofile', 'noninteractive', 'sta', 'mta', 'noexit', 'ashashtable', 'asstring', 'r', 'rf', 'fr', 'f')
$script:PIPsDownloadCommands = @('invoke-restmethod', 'invoke-webrequest', 'curl', 'wget', 'start-bitstransfer', 'aria2c', 'nc', 'ncat')
$script:PIPsDownloadMethods = @('downloadstring', 'downloaddata', 'openread', 'getstringasync', 'getbytearrayasync', 'getstreamasync', 'getasync',
    'readasstringasync', 'readasbytearrayasync', 'readasstreamasync', 'getresponse', 'getresponsestream', 'downloadstringtaskasync', 'downloaddatataskasync')
$script:PIPsDecodeMethods = @('frombase64string', 'frombase64chararray', 'fromhexstring', 'tryfrombase64string')
# Calls that send a request. What they return is the answer; what was sent does not flow on.
$script:PIPsRequestCommands = $script:PIPsDownloadCommands + @('invoke-mggraphrequest', 'invoke-graphrequest', 'invoke-azrestmethod', 'invoke-pnpgraphmethod', 'invoke-pnpsprestmethod', 'send-mailmessage')
$script:PIPsRequestMethods = $script:PIPsDownloadMethods + @('uploadstring', 'uploaddata', 'uploadfile', 'uploadvalues', 'postasync', 'putasync', 'patchasync', 'deleteasync', 'sendasync', 'postasjsonasync', 'putasjsonasync')
# For the cmdlets that run something only when it came from somewhere suspicious: the
# parameters that name what is run (besides the first positional argument).
$script:PIPsExecParameters = @{
    'start-process'  = @('filepath'); 'invoke-item' = @('path', 'literalpath'); 'import-module' = @('name', 'assembly', 'fullyqualifiedname')
    'add-type'       = @('typedefinition', 'memberdefinition', 'path', 'literalpath', 'assemblyname')
    'invoke-command' = @('scriptblock', 'filepath'); 'start-job' = @('scriptblock', 'filepath', 'literalpath', 'initializationscript'); 'new-module' = @('scriptblock')
}

function ConvertTo-PIPowerShellAst {
    <#
    .SYNOPSIS
    Parses PowerShell text without running it and without letting it name other files to read.
    .OUTPUTS
    Ast, Tokens, Errors, Usings (Kind, Target, Line of every blanked using line), Text (the
    text that was parsed).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)

    $usings = [System.Collections.Generic.List[object]]::new()
    $lines = $Text.Replace("`r`n", "`n") -split "`n"
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        if ($line.Length -lt 500 -and $line -match '^\s*using\s+(module|assembly)\s+(.*?)\s*;?\s*$') {
            $usings.Add([pscustomobject]@{ Kind = $Matches[1].ToLowerInvariant(); Target = $Matches[2].Trim('"', "'"); Line = $i + 1 })
            $lines[$i] = ' ' * $line.Length
        }
    }
    $clean = $lines -join "`n"
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($clean, [ref]$tokens, [ref]$errors)
    [pscustomobject]@{ Ast = $ast; Tokens = $tokens; Errors = $errors; Usings = $usings; Text = $clean }
}

function Get-PIPsLiteral {
    <#
    .SYNOPSIS
    The fixed text of an expression, or $null. Returns Value and Assembled (the text was put
    together from pieces, which a reviewer cannot read at a glance).
    #>
    param($Ast, [hashtable] $Constants, [int] $Depth = 0)

    if ($null -eq $Ast -or $Depth -gt 12) { return $null }
    $A = [System.Management.Automation.Language.TokenKind]
    switch ($Ast.GetType().Name) {
        'StringConstantExpressionAst' { return [pscustomobject]@{ Value = [string]$Ast.Value; Assembled = $false } }
        'ConstantExpressionAst' { return [pscustomobject]@{ Value = [string]$Ast.Value; Assembled = $false } }
        'ExpandableStringExpressionAst' {
            $value = [string]$Ast.Value
            foreach ($nested in $Ast.NestedExpressions) {
                $inner = Get-PIPsLiteral -Ast $nested -Constants $Constants -Depth ($Depth + 1)
                if ($null -eq $inner) { return $null }
                $value = $value.Replace($nested.Extent.Text, $inner.Value)
            }
            return [pscustomobject]@{ Value = $value; Assembled = [bool]$Ast.NestedExpressions.Count }
        }
        'VariableExpressionAst' {
            $name = $Ast.VariablePath.UserPath.ToLowerInvariant()
            if ($name -eq 'true') { return [pscustomobject]@{ Value = 'True'; Assembled = $false } }
            if ($name -eq 'false') { return [pscustomobject]@{ Value = 'False'; Assembled = $false } }
            if ($name -eq 'null') { return [pscustomobject]@{ Value = ''; Assembled = $false } }
            if ($Constants.ContainsKey($name)) { return [pscustomobject]@{ Value = [string]$Constants[$name]; Assembled = $true } }
            return $null
        }
        'ParenExpressionAst' {
            $pipeline = $Ast.Pipeline
            if ($pipeline -is [System.Management.Automation.Language.PipelineAst] -and $pipeline.PipelineElements.Count -eq 1 -and
                $pipeline.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) {
                return Get-PIPsLiteral -Ast $pipeline.PipelineElements[0].Expression -Constants $Constants -Depth ($Depth + 1)
            }
            return $null
        }
        'SubExpressionAst' {
            if ($Ast.SubExpression.Statements.Count -eq 1 -and $Ast.SubExpression.Statements[0] -is [System.Management.Automation.Language.PipelineAst]) {
                $pipeline = $Ast.SubExpression.Statements[0]
                if ($pipeline.PipelineElements.Count -eq 1 -and $pipeline.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) {
                    return Get-PIPsLiteral -Ast $pipeline.PipelineElements[0].Expression -Constants $Constants -Depth ($Depth + 1)
                }
            }
            return $null
        }
        'ConvertExpressionAst' {
            $type = $Ast.Type.TypeName.FullName.ToLowerInvariant()
            if ($type -in 'char', 'system.char') {
                $inner = Get-PIPsLiteral -Ast $Ast.Child -Constants $Constants -Depth ($Depth + 1)
                $code = 0
                if ($inner -and [int]::TryParse($inner.Value, [ref]$code) -and $code -gt 0 -and $code -lt 0x10000) {
                    return [pscustomobject]@{ Value = [string][char]$code; Assembled = $true }
                }
                return $null
            }
            if ($type -in 'char[]', 'system.char[]') {
                $items = Get-PIPsLiteralList -Ast $Ast.Child -Constants $Constants -Depth ($Depth + 1)
                if ($null -eq $items) { return $null }
                $builder = [System.Text.StringBuilder]::new()
                foreach ($item in $items) {
                    $code = 0
                    if (-not [int]::TryParse($item, [ref]$code) -or $code -le 0 -or $code -ge 0x10000) { return $null }
                    $null = $builder.Append([char]$code)
                }
                return [pscustomobject]@{ Value = $builder.ToString(); Assembled = $true }
            }
            if ($type -in 'string', 'system.string') { return Get-PIPsLiteral -Ast $Ast.Child -Constants $Constants -Depth ($Depth + 1) }
            return $null
        }
        'BinaryExpressionAst' {
            if ($Ast.Operator -eq $A::Plus) {
                $left = Get-PIPsLiteral -Ast $Ast.Left -Constants $Constants -Depth ($Depth + 1)
                $right = Get-PIPsLiteral -Ast $Ast.Right -Constants $Constants -Depth ($Depth + 1)
                if ($null -eq $left -or $null -eq $right) { return $null }
                return [pscustomobject]@{ Value = $left.Value + $right.Value; Assembled = $true }
            }
            if ($Ast.Operator -eq $A::Format) {
                $format = Get-PIPsLiteral -Ast $Ast.Left -Constants $Constants -Depth ($Depth + 1)
                $items = Get-PIPsLiteralList -Ast $Ast.Right -Constants $Constants -Depth ($Depth + 1)
                if ($null -eq $format -or $null -eq $items) { return $null }
                try { return [pscustomobject]@{ Value = [string]::Format($format.Value, [object[]]$items); Assembled = $true } } catch { return $null }
            }
            if ($Ast.Operator -eq $A::Join) {
                $items = Get-PIPsLiteralList -Ast $Ast.Left -Constants $Constants -Depth ($Depth + 1)
                $separator = Get-PIPsLiteral -Ast $Ast.Right -Constants $Constants -Depth ($Depth + 1)
                if ($null -eq $items -or $null -eq $separator) { return $null }
                return [pscustomobject]@{ Value = ($items -join $separator.Value); Assembled = $true }
            }
            return $null
        }
        'UnaryExpressionAst' {
            if ($Ast.TokenKind -eq $A::Join) {
                $items = Get-PIPsLiteralList -Ast $Ast.Child -Constants $Constants -Depth ($Depth + 1)
                if ($null -eq $items) { return $null }
                return [pscustomobject]@{ Value = ($items -join ''); Assembled = $true }
            }
            return $null
        }
        'InvokeMemberExpressionAst' {
            $member = if ($Ast.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $Ast.Member.Value.ToLowerInvariant() } else { '' }
            # (a loop, not a pipeline: piping the missing argument list of Trim() would give one null argument)
            $arguments = [System.Collections.Generic.List[object]]::new()
            foreach ($argument in $Ast.Arguments) { $arguments.Add((Get-PIPsLiteral -Ast $argument -Constants $Constants -Depth ($Depth + 1))) }
            if ($arguments -contains $null) { return $null }
            if ($Ast.Static) {
                $type = if ($Ast.Expression -is [System.Management.Automation.Language.TypeExpressionAst]) { $Ast.Expression.TypeName.FullName.ToLowerInvariant() -replace '^system\.', '' } else { '' }
                if ($type -eq 'string' -and $member -eq 'concat') { return [pscustomobject]@{ Value = (@($arguments.Value) -join ''); Assembled = $true } }
                if ($type -eq 'string' -and $member -eq 'join' -and $arguments.Count -ge 2) {
                    return [pscustomobject]@{ Value = (@($arguments | Select-Object -Skip 1 | ForEach-Object Value) -join $arguments[0].Value); Assembled = $true }
                }
                return $null
            }
            $target = Get-PIPsLiteral -Ast $Ast.Expression -Constants $Constants -Depth ($Depth + 1)
            if ($null -eq $target) { return $null }
            switch ($member) {
                'replace' { if ($arguments.Count -eq 2) { return [pscustomobject]@{ Value = $target.Value.Replace($arguments[0].Value, $arguments[1].Value); Assembled = $true } } }
                'tolower' { return [pscustomobject]@{ Value = $target.Value.ToLowerInvariant(); Assembled = $target.Assembled } }
                'toupper' { return [pscustomobject]@{ Value = $target.Value.ToUpperInvariant(); Assembled = $target.Assembled } }
                'trim' { if ($arguments.Count -eq 0) { return [pscustomobject]@{ Value = $target.Value.Trim(); Assembled = $target.Assembled } } }
                'tostring' { if ($arguments.Count -eq 0) { return $target } }
            }
            return $null
        }
    }
    $null
}

function Get-PIPsLiteralList {
    # The fixed items of an array expression ('a','b' or @('a','b') or (1,2)), or $null.
    param($Ast, [hashtable] $Constants, [int] $Depth = 0)
    if ($null -eq $Ast -or $Depth -gt 12) { return $null }
    $node = $Ast
    while ($node -is [System.Management.Automation.Language.ParenExpressionAst] -or $node -is [System.Management.Automation.Language.ArrayExpressionAst]) {
        if ($node -is [System.Management.Automation.Language.ParenExpressionAst]) {
            if ($node.Pipeline -isnot [System.Management.Automation.Language.PipelineAst] -or $node.Pipeline.PipelineElements.Count -ne 1 -or
                $node.Pipeline.PipelineElements[0] -isnot [System.Management.Automation.Language.CommandExpressionAst]) { return $null }
            $node = $node.Pipeline.PipelineElements[0].Expression
        }
        else {
            if ($node.SubExpression.Statements.Count -ne 1 -or $node.SubExpression.Statements[0] -isnot [System.Management.Automation.Language.PipelineAst] -or
                $node.SubExpression.Statements[0].PipelineElements.Count -ne 1 -or
                $node.SubExpression.Statements[0].PipelineElements[0] -isnot [System.Management.Automation.Language.CommandExpressionAst]) { return $null }
            $node = $node.SubExpression.Statements[0].PipelineElements[0].Expression
        }
    }
    $elements = if ($node -is [System.Management.Automation.Language.ArrayLiteralAst]) { $node.Elements } else { @($node) }
    $values = [System.Collections.Generic.List[string]]::new()
    foreach ($element in $elements) {
        $literal = Get-PIPsLiteral -Ast $element -Constants $Constants -Depth ($Depth + 1)
        if ($null -eq $literal) { return $null }
        $values.Add($literal.Value)
    }
    , $values.ToArray()
}

function Get-PIPsCommandName {
    <#
    .SYNOPSIS
    The canonical name of a command: alias resolved, module prefix and path removed, lower-case.
    #>
    param([AllowNull()] [AllowEmptyString()] [string] $Name, [hashtable] $Aliases = @{})
    if ([string]::IsNullOrEmpty($Name)) { return '' }
    $name = $Name.ToLowerInvariant()
    if ($name -match '^[a-z0-9_.]+\\([a-z]+-[a-z0-9]+)$') { $name = $Matches[1] }
    elseif ($name -match '[/\\]') { $name = Get-PICommandBaseName $name }
    else { $name = $name -replace '\.(exe|cmd|bat|com)$', '' }
    for ($hop = 0; $hop -lt 4; $hop++) {
        if ($Aliases.ContainsKey($name)) { $name = $Aliases[$name]; continue }
        if ($script:PIPsAliases.ContainsKey($name)) { $name = $script:PIPsAliases[$name]; continue }
        break
    }
    $name
}

function Get-PIPsTypeName {
    param($TypeExpression)
    if ($TypeExpression -isnot [System.Management.Automation.Language.TypeExpressionAst]) { return '' }
    ($TypeExpression.TypeName.FullName.ToLowerInvariant() -replace '^system\.', '')
}

function Get-PIPowerShellFacts {
    <#
    .SYNOPSIS
    Parses PowerShell text and returns the common fact model. Extra holds Ast, Tokens, Usings.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text, [int] $LineOffset = 0)

    $facts = New-PIFacts -Language 'PowerShell'
    $parsed = ConvertTo-PIPowerShellAst -Text $Text
    $ast = $parsed.Ast
    $facts.Extra.Ast = $ast
    $facts.Extra.Tokens = $parsed.Tokens
    $facts.Extra.Usings = $parsed.Usings
    foreach ($problem in $parsed.Errors) {
        $facts.ParseErrors.Add([pscustomobject]@{ Line = $problem.Extent.StartLineNumber + $LineOffset; Message = $problem.Message })
    }

    $nodes = @($ast.FindAll({ $true }, $true))
    # the functions the script defines itself, by lower-case name without a scope prefix
    $facts.Extra.Functions = @($nodes | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] } |
            ForEach-Object { ($_.Name -replace '^(global|script|local|private):', '').ToLowerInvariant() } | Sort-Object -Unique)

    # A variable assigned exactly once from fixed text counts as a constant.
    $assignCount = @{}
    foreach ($node in $nodes) {
        if ($node -is [System.Management.Automation.Language.AssignmentStatementAst]) {
            $target = $node.Left
            while ($target -is [System.Management.Automation.Language.ConvertExpressionAst] -or $target -is [System.Management.Automation.Language.AttributedExpressionAst]) { $target = $target.Child }
            if ($target -is [System.Management.Automation.Language.VariableExpressionAst]) {
                $key = $target.VariablePath.UserPath.ToLowerInvariant()
                $assignCount[$key] = 1 + [int]$assignCount[$key]
            }
        }
        elseif ($node -is [System.Management.Automation.Language.ForEachStatementAst] -or $node -is [System.Management.Automation.Language.ParameterAst]) {
            $variable = if ($node -is [System.Management.Automation.Language.ParameterAst]) { $node.Name } else { $node.Variable }
            if ($variable) { $assignCount[$variable.VariablePath.UserPath.ToLowerInvariant()] = 2 }
        }
    }

    $constants = @{}
    $splats = @{}
    $aliases = @{}
    $variables = @{}

    $sourceOf = {
        # the taint labels a single node produces by itself
        param($Node)
        if ($Node -is [System.Management.Automation.Language.VariableExpressionAst]) {
            $key = $Node.VariablePath.UserPath.ToLowerInvariant()
            if ($variables.ContainsKey($key)) { return $variables[$key] }
            return
        }
        if ($Node -is [System.Management.Automation.Language.CommandAst]) {
            $name = Get-PIPsCommandName -Name $Node.GetCommandName() -Aliases $aliases
            $text = $Node.Extent.Text
            if ($script:PIPsDownloadCommands -contains $name -and $text -notmatch '(?i)\s-(outfile|o|output|destination)\b') { 'download' }
            if ($name -eq 'get-azaccesstoken' -or ($name -eq 'az' -and $text -match 'get-access-token') -or ($name -eq 'gh' -and $text -match '\bauth\s+token\b') -or
                ($name -eq 'gcloud' -and $text -match 'print-(access|identity)-token') -or $name -in 'get-msaltoken', 'get-adalaccesstoken', 'get-pnpaccesstoken', 'get-pnpgraphaccesstoken') { 'token' }
            if ($name -in 'get-childitem', 'get-item' -and $text -match '(?i)\benv:(\\?\*?)?(\s|$|\))') { 'envall' }
            if ($name -in 'printenv', 'env' -and $Node.CommandElements.Count -eq 1) { 'envall' }
            if ($name -in 'get-content', 'copy-item', 'select-string', 'get-item', 'import-clixml' -and (Test-PIMatch -Text $text -Pattern $script:PICredentialPath)) { 'credfile' }
            if ($name -in 'get-storedcredential', 'vaultcmd' -or ($name -eq 'cmdkey' -and $text -match '/list') -or ($name -eq 'security' -and $text -match 'find-(generic|internet)-password')) { 'credfile' }
            if ($name -eq 'get-clipboard') { 'clipboard' }
            if ($name -eq 'certutil' -and $text -match '(?i)-decode') { 'decode' }
            return
        }
        if ($Node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
            $member = if ($Node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $Node.Member.Value.ToLowerInvariant() } else { '' }
            if ($script:PIPsDownloadMethods -contains $member) { 'download' }
            if ($script:PIPsDecodeMethods -contains $member) { 'decode' }
            if ($Node.Static) {
                $type = Get-PIPsTypeName $Node.Expression
                if ($type -eq 'environment' -and $member -eq 'getenvironmentvariables') { 'envall' }
                if ($type -in 'io.file', 'io.fileinfo' -and $member -match '^(readall|openread|readlines|copy)' -and (Test-PIMatch -Text $Node.Extent.Text -Pattern $script:PICredentialPath)) { 'credfile' }
                if ($type -match 'protecteddata$' -and $member -eq 'unprotect') { 'credfile' }
                if ($type -match 'windows\.(forms\.)?clipboard$') { 'clipboard' }
            }
            if ($member -in 'acquiretokensilent', 'acquiretokeninteractive', 'acquiretokenforclient', 'acquiretokenbydevicecode', 'gettoken', 'gettokenasync') { 'token' }
            return
        }
    }
    $isRequest = {
        # a call that sends a request: what it returns is the answer, not what was sent
        param($Node)
        if ($Node -is [System.Management.Automation.Language.CommandAst]) {
            return $script:PIPsRequestCommands -contains (Get-PIPsCommandName -Name $Node.GetCommandName() -Aliases $aliases)
        }
        if ($Node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $Node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            return $script:PIPsRequestMethods -contains $Node.Member.Value.ToLowerInvariant()
        }
        $false
    }
    $taintOf = {
        # everything that flows out of an expression, statement or command
        param($Node)
        if ($null -eq $Node) { return @() }
        $labels = [System.Collections.Generic.List[string]]::new()
        foreach ($label in (& $sourceOf $Node)) { if ($label) { $labels.Add($label) } }
        foreach ($inner in $Node.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] -or
                    $n -is [System.Management.Automation.Language.CommandAst] -or $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $false)) {
            if ([object]::ReferenceEquals($inner, $Node)) { continue }
            # The token in the header of a request does not come back in the answer: what went
            # into a request is not part of what flows out of it.
            # The same holds for what was piped into a request further down the same pipeline.
            $sent = $false
            $child = $inner
            for ($parent = $inner.Parent; $null -ne $parent; $parent = $parent.Parent) {
                if (& $isRequest $parent) { $sent = $true; break }
                if ($parent -is [System.Management.Automation.Language.PipelineAst]) {
                    for ($later = $parent.PipelineElements.IndexOf($child) + 1; $later -gt 0 -and $later -lt $parent.PipelineElements.Count; $later++) {
                        if (& $isRequest $parent.PipelineElements[$later]) { $sent = $true; break }
                    }
                    if ($sent) { break }
                }
                if ([object]::ReferenceEquals($parent, $Node)) { break }
                $child = $parent
            }
            if ($sent) { continue }
            foreach ($label in (& $sourceOf $inner)) { if ($label) { $labels.Add($label) } }
        }
        @($labels | Sort-Object -Unique)
    }
    $lineOf = { param($Node) $Node.Extent.StartLineNumber + $LineOffset }

    foreach ($node in $nodes) {
        $typeName = $node.GetType().Name
        switch ($typeName) {
            'StringConstantExpressionAst' {
                if ($node.StringConstantType -ne 'BareWord') { $facts.Strings.Add([pscustomobject]@{ Value = [string]$node.Value; Line = (& $lineOf $node) }) }
            }
            'ExpandableStringExpressionAst' { $facts.Strings.Add([pscustomobject]@{ Value = [string]$node.Value; Line = (& $lineOf $node) }) }
            'ForEachStatementAst' {
                if ($node.Variable) { $variables[$node.Variable.VariablePath.UserPath.ToLowerInvariant()] = @(& $taintOf $node.Condition) }
            }
            'AssignmentStatementAst' {
                $target = $node.Left
                while ($target -is [System.Management.Automation.Language.ConvertExpressionAst] -or $target -is [System.Management.Automation.Language.AttributedExpressionAst]) { $target = $target.Child }
                $rightTaint = @(& $taintOf $node.Right)
                $rightExpression = $null
                if ($node.Right -is [System.Management.Automation.Language.CommandExpressionAst]) { $rightExpression = $node.Right.Expression }
                elseif ($node.Right -is [System.Management.Automation.Language.PipelineAst] -and $node.Right.PipelineElements.Count -eq 1 -and
                    $node.Right.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) { $rightExpression = $node.Right.PipelineElements[0].Expression }
                $literal = if ($rightExpression) { Get-PIPsLiteral -Ast $rightExpression -Constants $constants } else { $null }

                if ($target -is [System.Management.Automation.Language.VariableExpressionAst]) {
                    $key = $target.VariablePath.UserPath.ToLowerInvariant()
                    $old = if ($node.Operator -ne 'Equals' -and $variables.ContainsKey($key)) { @($variables[$key]) } else { @() }
                    $labels = @($old + $rightTaint | Sort-Object -Unique)
                    if ($literal -and $literal.Assembled) { $labels = @($labels + 'assembled' | Sort-Object -Unique) }
                    $variables[$key] = $labels
                    if ($assignCount[$key] -eq 1 -and $node.Operator -eq 'Equals') {
                        if ($literal) { $constants[$key] = $literal.Value }
                        elseif ($rightExpression -is [System.Management.Automation.Language.HashtableAst]) { $splats[$key] = $rightExpression }
                        elseif ($node.Right -is [System.Management.Automation.Language.PipelineAst] -and $node.Right.PipelineElements.Count -eq 1 -and
                            $node.Right.PipelineElements[0] -is [System.Management.Automation.Language.CommandAst]) {
                            # $c = Get-Command Invoke-Expression
                            $command = $node.Right.PipelineElements[0]
                            if ((Get-PIPsCommandName -Name $command.GetCommandName()) -eq 'get-command' -and $command.CommandElements.Count -ge 2) {
                                $named = Get-PIPsLiteral -Ast $command.CommandElements[-1] -Constants $constants
                                if ($named) { $constants[$key] = $named.Value; $variables[$key] = @($labels + 'assembled' | Sort-Object -Unique) }
                            }
                        }
                    }
                    # a setting written through a variable: $ConfirmPreference = 'None', $env:X = ...
                    if ($key -match '^(env:|confirmpreference$|erroractionpreference$|whatifpreference$|psdefaultparametervalues$|progresspreference$)') {
                        $facts.Calls.Add((New-PICall -Name "set:`$$key" -Kind function -Arguments @($(if ($literal) { $literal.Value } else { $null })) `
                                    -ArgText @($node.Right.Extent.Text) -Taint $rightTaint -Dynamic:(-not $literal) -Line (& $lineOf $node) -Text $node.Extent.Text))
                    }
                }
                else {
                    # $x.Member = ..., [Type]::Member = ..., $x['key'] = ...
                    $base = $target
                    while ($base -is [System.Management.Automation.Language.MemberExpressionAst] -or $base -is [System.Management.Automation.Language.IndexExpressionAst]) {
                        $base = if ($base -is [System.Management.Automation.Language.IndexExpressionAst]) { $base.Target } else { $base.Expression }
                    }
                    $path = ($target.Extent.Text -replace '\s+', '').ToLowerInvariant() -replace '^\[system\.', '['
                    if ($base -is [System.Management.Automation.Language.VariableExpressionAst]) {
                        $key = $base.VariablePath.UserPath.ToLowerInvariant()
                        $variables[$key] = @(@($variables[$key]) + $rightTaint | Where-Object { $_ } | Sort-Object -Unique)
                    }
                    $facts.Calls.Add((New-PICall -Name "set:$path" -Kind function -Arguments @($(if ($literal) { $literal.Value } else { $null })) `
                                -ArgText @($node.Right.Extent.Text) -Taint $rightTaint -Dynamic:(-not $literal) -Line (& $lineOf $node) -Text $node.Extent.Text))
                }
            }
            'InvokeMemberExpressionAst' {
                $member = if ($node.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $node.Member.Value.ToLowerInvariant() } else { '' }
                $assembled = $false
                if (-not $member) {
                    $folded = Get-PIPsLiteral -Ast $node.Member -Constants $constants
                    if ($folded) { $member = $folded.Value.ToLowerInvariant(); $assembled = $true }
                }
                $name = if ($node.Static) { "$(Get-PIPsTypeName $node.Expression).$member" } else { ".$member" }
                $arguments = @($node.Arguments | ForEach-Object { $literal = Get-PIPsLiteral -Ast $_ -Constants $constants; if ($literal) { $literal.Value } else { $null } })
                # what flows into the call: the value it is called on and its arguments (for a
                # request, $taintOf of the whole node would leave these out)
                $taint = @(& $sourceOf $node) + @(& $taintOf $node.Expression)
                foreach ($argument in $node.Arguments) { $taint += @(& $taintOf $argument) }
                if ($assembled) { $taint += 'assembled' }
                $taint = @($taint | Where-Object { $_ } | Sort-Object -Unique)
                $dynamic = [bool]($node.Arguments | Where-Object { -not (Get-PIPsLiteral -Ast $_ -Constants $constants) })
                $call = New-PICall -Name $name -Kind function -Arguments $arguments -ArgText @($node.Arguments | ForEach-Object { $_.Extent.Text }) `
                    -Taint $taint -Dynamic:$dynamic -Line (& $lineOf $node) -Text $node.Extent.Text -NameText $node.Expression.Extent.Text
                # ExecTaint: what flows into the thing that is run; for a method, only a name built from pieces
                $call | Add-Member -NotePropertyName ExecTaint -NotePropertyValue @(if ($assembled) { 'assembled' })
                $facts.Calls.Add($call)
            }
            'CommandExpressionAst' {
                foreach ($redirection in $node.Redirections) {
                    if ($redirection -isnot [System.Management.Automation.Language.FileRedirectionAst]) { continue }
                    $literal = Get-PIPsLiteral -Ast $redirection.Location -Constants $constants
                    $flows = $redirection.FromStream -in 'Output', 'All'
                    $facts.Calls.Add((New-PICall -Name $(if ($redirection.Append) { '>>' } else { '>' }) -Kind redirect -Arguments @($(if ($literal) { $literal.Value } else { $null })) `
                                -ArgText @($redirection.Location.Extent.Text) -Taint @(if ($flows) { & $taintOf $node.Expression }) -Dynamic:(-not $literal) -Line (& $lineOf $node) -Text $node.Extent.Text))
                }
            }
            'CommandAst' {
                $elements = $node.CommandElements
                $first = $elements[0]
                $rawName = $node.GetCommandName()
                $assembled = $false
                $nameTaint = @()
                if (-not $rawName) {
                    $folded = Get-PIPsLiteral -Ast $first -Constants $constants
                    if ($folded) {
                        $rawName = $folded.Value
                        # A program named by a variable that holds one plain literal ($git = 'git'; & $git),
                        # or by a path written with such a variable (& "$bin/tool"), is not built from pieces.
                        if ($first -is [System.Management.Automation.Language.VariableExpressionAst]) {
                            $assembled = @($variables[$first.VariablePath.UserPath.ToLowerInvariant()]) -contains 'assembled'
                        }
                        elseif ($first -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -and $folded.Value -match '[/\\]') { $assembled = $false }
                        else { $assembled = [bool]$folded.Assembled }
                    }
                    # a script block written here is code of this file, analysed with it
                    elseif ($first -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { $nameTaint = @(& $taintOf $first) }
                }
                $name = if ($rawName) { Get-PIPsCommandName -Name $rawName -Aliases $aliases } else { if ($node.InvocationOperator -eq 'Dot') { '.' } else { '&' } }
                $obscured = $first.Extent.Text -match '[`^]' -and $first -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $first.StringConstantType -eq 'BareWord'
                $isCmdlet = $name -match '^[a-z]+-[a-z0-9]+$'

                # pipeline input
                $piped = $false
                $inputTaint = @()
                $pipeline = $node.Parent
                if ($pipeline -is [System.Management.Automation.Language.PipelineAst]) {
                    $position = $pipeline.PipelineElements.IndexOf($node)
                    if ($position -gt 0) {
                        $piped = $true
                        # everything the commands before it put out; behind a request only its answer
                        $labels = for ($p = $position - 1; $p -ge 0; $p--) {
                            & $taintOf $pipeline.PipelineElements[$p]
                            if (& $isRequest $pipeline.PipelineElements[$p]) { break }
                        }
                        $inputTaint = @($labels | Where-Object { $_ } | Sort-Object -Unique)
                    }
                }
                if ($name -in 'foreach-object', 'where-object' -and $piped) { $variables['_'] = $inputTaint; $variables['psitem'] = $inputTaint }

                $positional = [System.Collections.Generic.List[object]]::new()
                $argText = [System.Collections.Generic.List[string]]::new()
                $named = @{}
                $namedText = @{}
                $dynamic = $false
                $labels = [System.Collections.Generic.List[string]]::new()
                $labels.AddRange([string[]]@($inputTaint))
                $labels.AddRange([string[]]@($nameTaint))
                if ($assembled) { $labels.Add('assembled') }
                # what flows into the thing that is run: the command word, or for cmdlets such as
                # Start-Process the parameters that name the program or script
                $execNames = $script:PIPsExecParameters[$name]
                $execLabels = [System.Collections.Generic.List[string]]::new()
                if (-not $execNames) { $execLabels.AddRange([string[]]@($nameTaint)); if ($assembled) { $execLabels.Add('assembled') } }
                $index = 1
                while ($index -lt $elements.Count) {
                    $element = $elements[$index]
                    $index++
                    if ($element -is [System.Management.Automation.Language.CommandParameterAst]) {
                        if (-not $isCmdlet) {
                            $positional.Add($element.Extent.Text)
                            $argText.Add($element.Extent.Text)
                            if ($element.Argument) { $labels.AddRange([string[]]@(& $taintOf $element.Argument)) }
                            continue
                        }
                        $parameter = $element.ParameterName.ToLowerInvariant()
                        $valueAst = $element.Argument
                        if (-not $valueAst -and $index -lt $elements.Count -and $elements[$index] -isnot [System.Management.Automation.Language.CommandParameterAst] -and
                            $script:PIPsSwitches -notcontains $parameter) {
                            $valueAst = $elements[$index]
                            $index++
                        }
                        if ($valueAst) {
                            $literal = Get-PIPsLiteral -Ast $valueAst -Constants $constants
                            $named[$parameter] = if ($literal) { $literal.Value } else { $null }
                            $namedText[$parameter] = $valueAst.Extent.Text
                            if (-not $literal) { $dynamic = $true }
                            $flow = [string[]]@(& $taintOf $valueAst)
                            $labels.AddRange($flow)
                            if ($execNames -and $valueAst -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst] -and
                                ($execNames | Where-Object { $_.StartsWith($parameter, [System.StringComparison]::Ordinal) })) { $execLabels.AddRange($flow) }
                        }
                        else { $named[$parameter] = $true; $namedText[$parameter] = '' }
                        continue
                    }
                    if ($element -is [System.Management.Automation.Language.VariableExpressionAst] -and $element.Splatted) {
                        $key = $element.VariablePath.UserPath.ToLowerInvariant()
                        if ($splats.ContainsKey($key)) {
                            foreach ($pair in $splats[$key].KeyValuePairs) {
                                $keyLiteral = Get-PIPsLiteral -Ast $pair.Item1 -Constants $constants
                                if (-not $keyLiteral) { continue }
                                $valueAst = $pair.Item2
                                if ($valueAst -is [System.Management.Automation.Language.PipelineAst] -and $valueAst.PipelineElements.Count -eq 1 -and
                                    $valueAst.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) { $valueAst = $valueAst.PipelineElements[0].Expression }
                                $literal = Get-PIPsLiteral -Ast $valueAst -Constants $constants
                                $parameter = $keyLiteral.Value.ToLowerInvariant()
                                $named[$parameter] = if ($literal) { $literal.Value } else { $null }
                                $namedText[$parameter] = $pair.Item2.Extent.Text
                                if (-not $literal) { $dynamic = $true }
                                $flow = [string[]]@(& $taintOf $pair.Item2)
                                $labels.AddRange($flow)
                                if ($execNames -and $valueAst -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst] -and $execNames -contains $parameter) { $execLabels.AddRange($flow) }
                            }
                        }
                        else { $dynamic = $true; $named['@'] = $true }
                        continue
                    }
                    $literal = Get-PIPsLiteral -Ast $element -Constants $constants
                    $positional.Add($(if ($literal) { $literal.Value } else { $null }))
                    $argText.Add($element.Extent.Text)
                    if (-not $literal) { $dynamic = $true }
                    $flow = [string[]]@(& $taintOf $element)
                    $labels.AddRange($flow)
                    if ($execNames -and $positional.Count -eq 1 -and $element -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) { $execLabels.AddRange($flow) }
                }

                if ($name -in 'set-alias', 'new-alias') {
                    $aliasName = if ($named['name']) { $named['name'] } elseif ($positional.Count -ge 1) { $positional[0] } else { $null }
                    $aliasValue = if ($named['value']) { $named['value'] } elseif ($positional.Count -ge 2) { $positional[1] } elseif ($positional.Count -ge 1 -and $named['name']) { $positional[0] } else { $null }
                    if ($aliasName -and $aliasValue) { $aliases[$aliasName.ToLowerInvariant()] = (Get-PIPsCommandName -Name $aliasValue) }
                }
                $call = New-PICall -Name $name -Arguments $positional.ToArray() -ArgText $argText.ToArray() -Named $named -NamedText $namedText `
                    -Taint @($labels | Sort-Object -Unique) -Dynamic:($dynamic -or -not $rawName) -Piped:$piped -Line (& $lineOf $node) `
                    -Text $(if ($piped) { $pipeline.Extent.Text.Substring(0, $node.Extent.EndOffset - $pipeline.Extent.StartOffset) } else { $node.Extent.Text }) `
                    -NameText $first.Extent.Text -Obscured:$obscured
                # the tenant rules look at what surrounds the command (guards, loops)
                $call | Add-Member -NotePropertyName Ast -NotePropertyValue $node
                $call | Add-Member -NotePropertyName ExecTaint -NotePropertyValue @($execLabels | Where-Object { $_ } | Sort-Object -Unique)
                $facts.Calls.Add($call)

                foreach ($redirection in $node.Redirections) {
                    if ($redirection -isnot [System.Management.Automation.Language.FileRedirectionAst]) { continue }
                    $literal = Get-PIPsLiteral -Ast $redirection.Location -Constants $constants
                    # 2>file, 3>file ... carry messages, not what the command puts out
                    $flows = $redirection.FromStream -in 'Output', 'All'
                    $facts.Calls.Add((New-PICall -Name $(if ($redirection.Append) { '>>' } else { '>' }) -Kind redirect -Arguments @($(if ($literal) { $literal.Value } else { $null })) `
                                -ArgText @($redirection.Location.Extent.Text) -Taint @(if ($flows) { @(& $taintOf $node) + @(if (-not (& $isRequest $node)) { $call.Taint }) | Sort-Object -Unique }) -Dynamic:(-not $literal) `
                                -Line (& $lineOf $node) -Text $node.Extent.Text))
                }
            }
        }
    }
    $facts
}
