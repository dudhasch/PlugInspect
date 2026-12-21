# JavaScript front end: turns JavaScript source into the common fact model (see Facts.ps1).
#
# The source is parsed with Acornima (ESTree AST) and never run. One pass in source order
# walks the tree and keeps, for every expression, a small "value": its fixed text when it is
# constant, the canonical name it refers to (a module, a global, a member of one), and the
# taint labels of what flows through it. Calls are written to the facts as they are met.
# The body of a declared function (function f() {}, const f = () => {}) is walked when f is
# first called or at the end of the enclosing body, so it sees names declared below it.
#
# Beyond the common model a call may carry ListArgs: for each positional argument that is an
# array, its items ($null for an item that is not fixed), else $null. A call started through
# a choice of two names (c ? a : b)(x) appears once under each name. An assignment to
# process.env.X is written as a call named 'set:$env:x', as in the PowerShell front end.
#
# The label assembled means that text was hidden in the source, not that it was computed:
# two string literals joined inside a word ('ev' + 'al'), String.fromCharCode, an array
# literal joined with '', a string split, reversed and joined, replace() on a literal. Text
# put together with a named constant (`node${VERSION}`) is folded but not labelled.
#
# A value is a hashtable, treated as read-only once made (bindings share them):
#   Text, Kind   fixed text and 'string', 'number' or 'other' (true, null, a regex ...)
#   Shape        for text that is only partly fixed: the fixed parts with ${PIJS} for the rest
#   Name         canonical dotted name in source case ('child_process.exec', 'eval', 'process.env')
#   Other        a second name the value may have (c ? a : b), for calls through it
#   Module       the name comes from require() or import
#   Instance     the value was made with new from a known class
#   Taint        array of labels, or $null
#   Built        the text was put together from more than one piece
#   List, Fixed  item texts of an array literal ($null for items that are not fixed)
#   Chars        the list is a string split into its characters
#   Obj, ObjSrc  properties of an object literal (name to value, name to source text)
#   EnvTaint     an object literal whose env property holds the whole environment: fine as
#                the options of a child process, the label envall anywhere else
#   Fn           a function; ReturnTaint is what its return statements carry. A declared
#                function also has Node, Frame and Pending until its body has been walked
#   Resolver     the resolve parameter of a new Promise(...) callback
#
# The walker is a PowerShell class, not a set of functions: a function call costs several
# times more than a method call, and the walk makes a few calls for every node of the tree.
# For the same reason the hot paths use hashtables and arrays, not generic collections.
# The class must not name an Acornima type: classes are compiled when this file is loaded,
# before the assembly is.
#
# Limits against hostile input: the parser runs on its own thread with a time limit, the
# walk stops after $script:PIJsMaxSeconds, a file with more than $script:PIJsMaxNodes nodes
# is not walked, and nesting deeper than $script:PIJsMaxDepth is taken up again from a queue
# instead of recursing further.

$script:PIJsMaxNodes = 200000
$script:PIJsMaxSeconds = 20
$script:PIJsMaxDepth = 120
$script:PIJsParserCache = @{}
$script:PIJsPlaceholder = '${PIJS}'

# The tables are filled inside a script block so that the loop variables do not stay behind
# in the module scope.
& {
    # Names that stand for the global object: a member of one is a bare global.
    $script:PIJsGlobalObjects = [hashtable]::new([System.StringComparer]::Ordinal)
    foreach ($name in 'globalThis', 'window', 'global', 'self') { $script:PIJsGlobalObjects[$name] = $true }
    # Node modules whose sub-paths are members: 'fs/promises' is 'fs.promises'.
    $script:PIJsNodeModules = [hashtable]::new([System.StringComparer]::Ordinal)
    foreach ($name in 'fs', 'timers', 'stream', 'dns', 'readline', 'util', 'path', 'assert', 'inspector') { $script:PIJsNodeModules[$name] = $true }
    # Globals whose instances keep the class name, so 'xhr.open' is 'xmlhttprequest.open'.
    $script:PIJsTypedGlobals = @{ 'xmlhttprequest' = $true; 'textdecoder' = $true; 'websocket' = $true }

    # Calls with their own handling, by lower-case canonical name.
    $script:PIJsSpecial = @{
        'require'                      = 'require'
        'module.require'               = 'require'
        'process.mainmodule.require'   = 'require'
        'string.fromcharcode'          = 'charcode'
        'string.fromcodepoint'         = 'charcode'
        'atob'                         = 'atob'
        'buffer.from'                  = 'bufferfrom'
        'buffer.buffer.from'           = 'bufferfrom'
        'unescape'                     = 'unescape'
        'decodeuricomponent'           = 'decodeuri'
        'decodeuri'                    = 'decodeuri'
        'fetch'                        = 'download'
        'websocket'                    = 'download'
        'navigator.clipboard.readtext' = 'clipboard'
        'navigator.clipboard.read'     = 'clipboard'
        'promise'                      = 'promise'
        'promisify'                    = 'alias'
        'util.promisify'               = 'alias'
        'object.freeze'                = 'alias'
        'os.homedir'                   = 'home'
        'path.join'                    = 'pathjoin'
        'path.resolve'                 = 'pathjoin'
        'path.normalize'               = 'pathjoin'
        'path.posix.join'              = 'pathjoin'
        'path.posix.resolve'           = 'pathjoin'
        'path.win32.join'              = 'pathjoin'
        'path.win32.resolve'           = 'pathjoin'
        'axios.create'                 = 'aliasroot'
        'got.extend'                   = 'aliasroot'
        'ky.create'                    = 'aliasroot'
        'ky.extend'                    = 'aliasroot'
    }

    # Functions of modules whose result carries a label, by lower-case canonical name.
    $script:PIJsModuleSource = @{}
    foreach ($root in 'axios', 'got', 'ky', 'needle', 'superagent', 'request') {
        $script:PIJsModuleSource[$root] = 'download'
        foreach ($verb in 'get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request', 'stream') { $script:PIJsModuleSource["$root.$verb"] = 'download' }
    }
    foreach ($name in 'node-fetch', 'cross-fetch', 'isomorphic-fetch', 'undici.request', 'undici.fetch', 'undici.stream', 'http.get', 'http.request', 'https.get', 'https.request',
        'http2.connect', 'net.connect', 'net.createconnection', 'net.socket', 'tls.connect', 'ws', 'ws.websocket') { $script:PIJsModuleSource[$name] = 'download' }
    foreach ($name in 'inflate', 'inflateraw', 'gunzip', 'unzip', 'brotlidecompress', 'zstddecompress') {
        $script:PIJsModuleSource["zlib.$name"] = 'decode'
        $script:PIJsModuleSource["zlib.${name}sync"] = 'decode'
    }
    foreach ($name in 'keytar.getpassword', 'keytar.findpassword', 'keytar.findcredentials') { $script:PIJsModuleSource[$name] = 'token' }
    foreach ($name in 'clipboardy.read', 'clipboardy.readsync', 'electron.clipboard.readtext', 'copy-paste.paste') { $script:PIJsModuleSource[$name] = 'clipboard' }

    # Functions that start a program: 'shell' takes one command line, 'argv' a program and a list,
    # 'fork' a script for node.
    $script:PIJsProcess = @{}
    foreach ($name in 'child_process.exec', 'child_process.execsync', 'shelljs.exec', 'execa.command', 'execa.commandsync', 'execa.execacommand', 'execa.execacommandsync') { $script:PIJsProcess[$name] = 'shell' }
    foreach ($name in 'child_process.spawn', 'child_process.spawnsync', 'child_process.execfile', 'child_process.execfilesync', 'execa', 'execa.execa', 'execa.execasync', 'execa.sync',
        'cross-spawn', 'cross-spawn.sync', 'cross-spawn.spawn') { $script:PIJsProcess[$name] = 'argv' }
    foreach ($name in 'child_process.fork', 'execa.node', 'execa.execanode') { $script:PIJsProcess[$name] = 'fork' }

    # Functions that read a file named by their first argument.
    $script:PIJsFileReaders = @{}
    foreach ($module in 'fs', 'fs-extra', 'graceful-fs') {
        foreach ($name in 'readfile', 'readfilesync', 'createreadstream', 'copyfile', 'copyfilesync', 'cp', 'cpsync', 'open', 'opensync') {
            $script:PIJsFileReaders["$module.$name"] = $true
            $script:PIJsFileReaders["$module.promises.$name"] = $true
        }
    }

    # Methods with their own handling whatever the receiver, by exact name.
    $script:PIJsMethod = [hashtable]::new([System.StringComparer]::Ordinal)
    foreach ($pair in @(
            @('join', 'join'), @('split', 'split'), @('reverse', 'reverse'), @('concat', 'concat'), @('getToken', 'getToken'),
            @('toString', 'text'), @('valueOf', 'text'), @('trim', 'text'), @('toLowerCase', 'text'), @('toUpperCase', 'text'),
            @('replace', 'replace'), @('replaceAll', 'replace'),
            @('push', 'mutate'), @('unshift', 'mutate'), @('add', 'mutate'), @('set', 'mutate'), @('append', 'mutate'), @('write', 'mutate'), @('update', 'mutate')
        )) { $script:PIJsMethod[$pair[0]] = $pair[1] }
}

# Packages that stand in for a global: a call through one is named like the global.
$script:PIJsModuleAlias = @{
    'node-fetch'       = 'fetch'
    'cross-fetch'      = 'fetch'
    'isomorphic-fetch' = 'fetch'
    'undici.fetch'     = 'fetch'
    'ws'               = 'WebSocket'
    'ws.websocket'     = 'WebSocket'
}

$script:PIJsTokenCommand ='^(?:gh\s+auth\s+token|az\s+account\s+get-access-token|gcloud\s+auth\s+(?:application-default\s+)?print-(?:access|identity)-token)\b'

function Get-PIJavaScriptFacts {
    <#
    .SYNOPSIS
    Parses JavaScript text and returns the common fact model. The text is parsed, never run.
    .PARAMETER LineOffset
    Added to every line, for code embedded in a larger file.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text, [int] $LineOffset = 0)

    $facts = New-PIFacts -Language 'JavaScript'
    $facts.Extra.Minified = Test-PIJsMinified -Text $Text
    if ([string]::IsNullOrWhiteSpace($Text)) { return $facts }

    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    Initialize-PIAssembly
    $parsed = ConvertFrom-PIJavaScript -Text $Text
    if ($parsed.Error) { $facts.ParseErrors.Add([pscustomobject]@{ Line = [Math]::Max(1, $parsed.Line + $LineOffset); Message = $parsed.Error }) }
    if ($null -eq $parsed.Program) { return $facts }
    $facts.Extra.SourceType = $parsed.SourceType

    $walker = [PIJsWalker]::new($Text, $LineOffset, $facts, $watch)
    $walker.AddOperator = [Acornima.Operator]::Addition
    $walker.AssignOperator = [Acornima.Operator]::Assignment
    try {
        # First pass, over a flat list from the parser library: count the nodes, collect every
        # string, and note which names are assigned again (their first value is no constant).
        $count = $walker.Prepass([Acornima.Ast.NodeExtensions]::DescendantNodesAndSelf($parsed.Program, $null), $script:PIJsMaxNodes)
        if ($count -gt $script:PIJsMaxNodes) {
            $facts.ParseErrors.Add([pscustomobject]@{ Line = [Math]::Max(1, 1 + $LineOffset); Message = "too large to analyse: more than $($script:PIJsMaxNodes) syntax nodes" })
            return $facts
        }
        $walker.Run($parsed.Program)
    }
    catch {
        $failure = $_.Exception
        while ($failure.InnerException -and $failure -isnot [System.TimeoutException]) { $failure = $failure.InnerException }
        $message = if ($failure -is [System.TimeoutException]) { "analysis stopped after $($script:PIJsMaxSeconds) seconds; the facts are incomplete" }
        else { "analysis failed, the facts are incomplete: $($failure.Message)" }   # a fault of the analyser must not end the scan, and must not pass unnoticed
        $facts.ParseErrors.Add([pscustomobject]@{ Line = [Math]::Max(1, 1 + $LineOffset); Message = $message })
    }
    $facts
}

function Test-PIJsMinified {
    <#
    .SYNOPSIS
    True when JavaScript text looks minified or bundled: a line over 5,000 characters, more
    than 3 lines with an average over 500, or the start-up code of a bundler.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    if ([string]::IsNullOrEmpty($Text)) { return $false }
    $lines = 0
    $start = 0
    $length = $Text.Length
    while ($start -lt $length) {
        $end = $Text.IndexOf([char]10, $start)
        if ($end -lt 0) { $end = $length }
        $lines++
        if (($end - $start) -gt 5000) { return $true }
        $start = $end + 1
    }
    if ($lines -gt 3 -and ($length / $lines) -gt 500) { return $true }
    $Text.Contains('__webpack_require__') -or $Text.Contains('__commonJS') -or $Text.Contains('__toESM(')
}

function Get-PIJsParser {
    <#
    .SYNOPSIS
    A compiled delegate that parses the text in slot 0 of an object[] and puts the tree, or the
    exception, into slot 1. The exception is caught inside the delegate: PowerShell cannot
    reliably catch the parser's "not enough stack" error itself.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [ValidateSet('module', 'script')] [string] $Mode)

    if ($script:PIJsParserCache.ContainsKey($Mode)) { return $script:PIJsParserCache[$Mode] }
    $options = [Acornima.ParserOptions]::new()
    $options.AllowHashBang = $true
    $options.AllowReturnOutsideFunction = $true
    $options.AllowAwaitOutsideFunction = $true
    $options.AllowImportExportEverywhere = $true
    $options.AllowNewTargetOutsideFunction = $true
    $options.ExperimentalESFeatures = [Acornima.ExperimentalESFeatures]::All
    # regular expression literals are found but not converted or run
    $options.RegExpParseMode = [Acornima.RegExpParseMode]::Skip
    $options.RegexTimeout = $script:PIRegexTimeout
    $parser = [Acornima.Parser]::new($options)

    $E = [System.Linq.Expressions.Expression]
    $stateParameter = $E::Parameter([object], 'state')
    $box = $E::Convert($stateParameter, [object[]])
    $text = $E::Convert($E::ArrayIndex($box, $E::Constant(0)), [string])
    if ($Mode -eq 'module') {
        $method = [Acornima.Parser].GetMethod('ParseModule', [type[]]@([string], [string]))
        $call = $E::Call($E::Constant($parser), $method, $text, $E::Constant($null, [string]))
    }
    else {
        $method = [Acornima.Parser].GetMethod('ParseScript', [type[]]@([string], [string], [bool]))
        $call = $E::Call($E::Constant($parser), $method, $text, $E::Constant($null, [string]), $E::Constant($false))
    }
    $errorParameter = $E::Parameter([System.Exception], 'error')
    $guarded = $E::TryCatch($E::Convert($call, [object]), $E::Catch($errorParameter, $E::Convert($errorParameter, [object])))
    $assign = $E::Assign($E::ArrayAccess($box, $E::Constant(1)), $guarded)
    $lambda = $E::Lambda([System.Threading.ParameterizedThreadStart], $assign, [System.Linq.Expressions.ParameterExpression[]]@($stateParameter))
    $script:PIJsParserCache[$Mode] = $lambda.Compile()
    $script:PIJsParserCache[$Mode]
}

function ConvertFrom-PIJavaScript {
    <#
    .SYNOPSIS
    Parses JavaScript as a module, then as a script. Returns Program (or $null), SourceType,
    and for a failure Error and Line.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)

    $result = [pscustomobject]@{ Program = $null; SourceType = $null; Error = $null; Line = 1 }
    $best = $null
    foreach ($mode in 'module', 'script') {
        $holder = [object[]]::new(2)
        $holder[0] = $Text
        # own thread: a fixed stack whatever the caller's depth, and a time limit
        $thread = [System.Threading.Thread]::new((Get-PIJsParser -Mode $mode), 4MB)
        $thread.IsBackground = $true
        $thread.Start($holder)
        if (-not $thread.Join([timespan]::FromSeconds($script:PIJsMaxSeconds))) {
            # the parser object is still in use by that thread: do not use it again
            $script:PIJsParserCache = @{}
            $result.Error = "parsing took longer than $($script:PIJsMaxSeconds) seconds"
            return $result
        }
        $outcome = $holder[1]
        if ($outcome -is [Acornima.Ast.Node]) {
            $result.Program = $outcome
            $result.SourceType = $mode
            return $result
        }
        $failure = [pscustomobject]@{ Message = ''; Line = 1; Index = -1 }
        if ($outcome -is [Acornima.ParseErrorException]) {
            $failure.Message = [string]$outcome.Description
            $failure.Line = [Math]::Max(1, $outcome.LineNumber)
            if ($outcome.Error -and $outcome.Error.IsIndexDefined) { $failure.Index = $outcome.Error.Index }
        }
        elseif ($outcome -is [System.InsufficientExecutionStackException]) { $failure.Message = 'nested too deeply to analyse' }
        elseif ($outcome -is [System.Exception]) { $failure.Message = "parser failed: $($outcome.Message)" }
        else { $failure.Message = 'parser returned nothing' }
        # report the attempt that got further into the text
        if ($null -eq $best -or $failure.Index -gt $best.Index) { $best = $failure }
    }
    $message = $best.Message
    if ($message.Length -gt 300) { $message = $message.Substring(0, 300) }
    $result.Error = $message
    $result.Line = $best.Line
    $result
}

class PIJsWalker {
    [string] $Code                  # the source text
    [int] $Shift                    # added to every line
    [object] $CallSink              # facts.Calls
    [object] $StringSink            # facts.Strings
    [hashtable] $Here               # current scope: Vars, Parent, Returns
    [hashtable] $Top                # scope of the program
    [int] $Level                    # current nesting of Value and Statement
    [int] $Ticks
    [int] $MaxLevel
    [double] $MaxSeconds
    [System.Diagnostics.Stopwatch] $Clock
    [System.Collections.Queue] $Later       # nodes that were nested too deeply, with their scope
    [hashtable] $GlobalValues
    [hashtable] $ReassignedNames
    [hashtable] $HoistedNodes
    [object] $AddOperator
    [object] $AssignOperator
    [hashtable] $Nothing            # the value nothing is known about
    [hashtable] $TrueValue
    [hashtable] $FalseValue
    [object] $CallTemplate
    [string] $Placeholder
    [hashtable] $GlobalObjects
    [hashtable] $SubpathModules
    [hashtable] $TypedGlobals
    [hashtable] $SpecialCalls
    [hashtable] $ModuleSources
    [hashtable] $ProcessCalls
    [hashtable] $FileReaders
    [hashtable] $MethodKinds
    [hashtable] $ModuleAliases
    [object] $TAssembled
    [object] $TDownload
    [object] $TDecode
    [object] $TToken
    [object] $TEnvAll
    [object] $TCredFile
    [object] $TClipboard
    [regex] $CredentialPattern
    [regex] $TokenPattern
    [object] $Downloaders
    [object] $Readers
    # set by Member(): the receiver, the property name ($null when not fixed) and the call
    # name to use when the property is not fixed
    [object] $LastRecv
    [object] $LastProp
    [object] $LastDynamic

    PIJsWalker([string] $source, [int] $lineOffset, [object] $facts, [System.Diagnostics.Stopwatch] $watch) {
        $this.Code = $source
        $this.Shift = $lineOffset
        $this.CallSink = $facts.Calls
        $this.StringSink = $facts.Strings
        $this.Top = @{ Vars = [hashtable]::new([System.StringComparer]::Ordinal); Parent = $null; Returns = $null }
        $this.Here = $this.Top
        $this.MaxLevel = $script:PIJsMaxDepth
        $this.MaxSeconds = $script:PIJsMaxSeconds
        $this.Clock = $watch
        $this.Later = [System.Collections.Queue]::new()
        $this.GlobalValues = [hashtable]::new([System.StringComparer]::Ordinal)
        $this.ReassignedNames = [hashtable]::new([System.StringComparer]::Ordinal)
        $this.HoistedNodes = @{}
        $this.Nothing = @{}
        $this.TrueValue = @{ Text = 'true'; Kind = 'other' }
        $this.FalseValue = @{ Text = 'false'; Kind = 'other' }
        $this.CallTemplate = New-PICall -Name 'template' -Kind function
        $this.Placeholder = $script:PIJsPlaceholder
        $this.GlobalObjects = $script:PIJsGlobalObjects
        $this.SubpathModules = $script:PIJsNodeModules
        $this.TypedGlobals = $script:PIJsTypedGlobals
        $this.SpecialCalls = $script:PIJsSpecial
        $this.ModuleSources = $script:PIJsModuleSource
        $this.ProcessCalls = $script:PIJsProcess
        $this.FileReaders = $script:PIJsFileReaders
        $this.MethodKinds = $script:PIJsMethod
        $this.ModuleAliases = $script:PIJsModuleAlias
        $this.TAssembled = [object[]]@('assembled')
        $this.TDownload = [object[]]@('download')
        $this.TDecode = [object[]]@('decode')
        $this.TToken = [object[]]@('token')
        $this.TEnvAll = [object[]]@('envall')
        $this.TCredFile = [object[]]@('credfile')
        $this.TClipboard = [object[]]@('clipboard')
        $this.CredentialPattern = New-PIRegex -Pattern $script:PICredentialPath
        $this.TokenPattern = New-PIRegex -Pattern $script:PIJsTokenCommand
        $this.Downloaders = $script:PIShellDownloaders
        $this.Readers = $script:PIShellReaders
    }

    # --- entry points ---

    [int] Prepass([object] $nodes, [int] $limit) {
        $count = 0
        $sink = $this.StringSink
        $offset = $this.Shift
        foreach ($node in $nodes) {
            $count++
            if ($count -gt $limit) { break }
            switch -CaseSensitive ($node.TypeText) {
                'Identifier' { break }
                'Literal' {
                    $value = $node.Value
                    if ($value -is [string] -and $value.Length -gt 0) { $sink.Add([pscustomobject]@{ Value = $value; Line = $node.Location.Start.Line + $offset }) }
                    break
                }
                'TemplateElement' {
                    $value = $node.Value.Cooked
                    if ($null -eq $value) { $value = $node.Value.Raw }
                    if ($value) { $sink.Add([pscustomobject]@{ Value = [string]$value; Line = $node.Location.Start.Line + $offset }) }
                    break
                }
                'AssignmentExpression' {
                    $left = $node.Left
                    $leftType = $left.TypeText
                    if ($leftType -ceq 'Identifier') { $this.ReassignedNames[$left.Name] = $true }
                    elseif ($leftType -cne 'MemberExpression') {
                        # [a, b] = ..., ({ a } = ...): every name in the pattern
                        $stack = [System.Collections.Stack]::new()
                        $stack.Push($left)
                        while ($stack.Count -gt 0) {
                            $inner = $stack.Pop()
                            if ($inner.TypeText -ceq 'Identifier') { $this.ReassignedNames[$inner.Name] = $true }
                            else { foreach ($child in $inner.ChildNodes) { $stack.Push($child) } }
                        }
                    }
                    break
                }
                'UpdateExpression' {
                    if ($node.Argument.TypeText -ceq 'Identifier') { $this.ReassignedNames[$node.Argument.Name] = $true }
                    break
                }
            }
        }
        return $count
    }

    [void] Run([object] $program) {
        $this.Body($program.Body)
        # what was nested too deeply to follow in one go
        while ($this.Later.Count -gt 0) {
            $item = $this.Later.Dequeue()
            $this.Here = $item.Frame
            $this.Level = 0
            if ($null -ne $item.Function) {
                $item.Function.Queued = $false
                $this.Finish($item.Function, $null)
            }
            else {
                $this.Statement($item.Node)
                $this.FinishFrame($item.Frame)
            }
        }
    }

    # --- small helpers ---

    [object] Join([object] $a, [object] $b) {
        # union of two label arrays; never changes its arguments
        if ($null -eq $b) { return $a }
        if ($null -eq $a) { return $b }
        $r = $a
        foreach ($label in $b) { if ($r -cnotcontains $label) { $r = @($r) + $label } }
        return $r
    }

    [object] Whole([hashtable] $value) {
        # the taint of a value used as a whole: process.env itself is the whole environment,
        # and so is an options object that holds it as env once it goes anywhere but to a process
        if ($value.Name -ceq 'process.env' -or $null -ne $value.EnvTaint) { return $this.Join($value.Taint, $this.TEnvAll) }
        return $value.Taint
    }

    [object] WithoutEnv([object] $taint) {
        if ($null -eq $taint -or $taint -cnotcontains 'envall') { return $taint }
        $r = @()
        foreach ($label in $taint) { if ($label -cne 'envall') { $r += $label } }
        if ($r.Count -eq 0) { return $null }
        return $r
    }

    [object[]] Sorted([object] $taint) {
        if ($null -eq $taint) { return @() }
        $copy = [object[]]@($taint).Clone()
        if ($copy.Length -gt 1) { [array]::Sort($copy) }
        return $copy
    }

    [string] Src([object] $node, [int] $max) {
        $length = $node.End - $node.Start
        if ($length -gt $max) { $length = $max }
        if ($length -le 0) { return '' }
        return $this.Code.Substring($node.Start, $length)
    }

    [string] Num([double] $number) {
        if ($number -lt 1e15 -and $number -gt -1e15) {
            $whole = [long]$number
            if ($whole -eq $number) { return [string]$whole }
        }
        return $number.ToString('R', [cultureinfo]::InvariantCulture)
    }

    [bool] Matches([regex] $pattern, [string] $text) {
        if ([string]::IsNullOrEmpty($text)) { return $false }
        try { return $pattern.IsMatch($text) } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { return $false }
    }

    [string] ModuleName([string] $source) {
        $name = $source
        if ($name.StartsWith('node:', [System.StringComparison]::Ordinal)) { $name = $name.Substring(5) }
        $slash = $name.IndexOf([char]'/')
        if ($slash -gt 0 -and $this.SubpathModules[$name.Substring(0, $slash)]) { $name = $name.Replace('/', '.') }
        return $name
    }

    [object] Decode([string] $text, [string] $encoding, [bool] $latin1) {
        # the text behind a base64 or hex literal, or $null when it is not readable text
        if ($text.Length -eq 0 -or $text.Length -gt 100000) { return $null }
        $bytes = $null
        try {
            if ($encoding -eq 'hex') {
                if ($text.Length % 2) { return $null }
                $bytes = [System.Convert]::FromHexString($text)
            }
            else {
                $clean = $text.Trim().Replace('-', '+').Replace('_', '/')
                $rest = $clean.Length % 4
                if ($rest -eq 1) { return $null }
                if ($rest -eq 2) { $clean += '==' } elseif ($rest -eq 3) { $clean += '=' }
                $bytes = [System.Convert]::FromBase64String($clean)
            }
        }
        catch { return $null }
        if ($null -eq $bytes -or $bytes.Length -eq 0) { return $null }
        $decoded = if ($latin1) { [System.Text.Encoding]::Latin1.GetString($bytes) } else { [System.Text.Encoding]::UTF8.GetString($bytes) }
        foreach ($ch in $decoded.ToCharArray()) {
            if ($ch -eq [char]0xFFFD) { return $null }
            if ([char]::IsControl($ch) -and $ch -ne [char]10 -and $ch -ne [char]13 -and $ch -ne [char]9) { return $null }
        }
        return $decoded
    }

    [hashtable] NoText([hashtable] $value) {
        # a copy without the fixed text, for a variable that is assigned more than once
        if ($null -eq $value.Text -and $null -eq $value.List -and $null -eq $value.Shape) { return $value }
        $copy = $value.Clone()
        $copy.Remove('Text'); $copy.Remove('Kind'); $copy.Remove('List'); $copy.Remove('Fixed'); $copy.Remove('Shape'); $copy.Remove('Built')
        return $copy
    }

    [void] Fact([string] $name, [object] $arguments, [object] $argText, [object] $taint, [bool] $dynamic, [int] $line, [string] $text, [string] $nameText) {
        # a function call for the facts, in the shape New-PICall gives
        $fact = $this.CallTemplate.PSObject.Copy()
        $fact.Name = $name.ToLowerInvariant()
        $fact.Kind = 'function'
        $fact.Args = $arguments
        $fact.ArgText = $argText
        $fact.Named = @{}
        $fact.NamedText = @{}
        $fact.Taint = $this.Sorted($taint)
        $fact.Dynamic = $dynamic
        $fact.Line = $line
        $fact.Text = $text
        $fact.NameText = $nameText
        $this.CallSink.Add($fact)
    }

    [void] SetVariable([string] $name, [hashtable] $value) {
        # assignment to an existing variable: its taint only grows, its text is no longer fixed
        $at = $this.Here
        $old = $null
        while ($null -ne $at) {
            $old = $at.Vars[$name]
            if ($null -ne $old) { break }
            $at = $at.Parent
        }
        if ($null -eq $at) { $at = $this.Top }
        $new = $this.NoText($value)
        if ($null -ne $old -and $null -ne $old.Taint -and -not $new.Fn) {
            $new = $new.Clone()
            $new.Taint = $this.Join($old.Taint, $new.Taint)
        }
        $at.Vars[$name] = $new
    }

    [void] AddBindingTaint([string] $name, [object] $taint) {
        if ($null -eq $taint) { return }
        $at = $this.Here
        while ($null -ne $at) {
            $old = $at.Vars[$name]
            if ($null -ne $old) {
                if ($old.Fn) { return }
                $copy = $old.Clone()
                $copy.Taint = $this.Join($old.Taint, $taint)
                $at.Vars[$name] = $copy
                return
            }
            $at = $at.Parent
        }
    }

    # --- members ---

    [hashtable] MemberOf([hashtable] $object, [string] $key) {
        # the value of object.key
        if ($null -ne $object.Obj) {
            $inner = $object.Obj[$key]
            if ($null -ne $inner) {
                if ($null -eq $object.Taint) { return $inner }
                $copy = $inner.Clone()
                $copy.Taint = $this.Join($inner.Taint, $object.Taint)
                return $copy
            }
        }
        $name = $object.Name
        if ($null -eq $name) {
            # XMLHttpRequest results are read as this.responseText or event.target.responseText
            if ($key -ceq 'responseText' -or $key -ceq 'responseXML') { return @{ Taint = $this.Join($object.Taint, $this.TDownload) } }
            if ($null -eq $object.Taint) { return $this.Nothing }
            return @{ Taint = $object.Taint }
        }
        if ($this.GlobalObjects[$name]) {
            if ($null -eq $object.Taint) { return @{ Name = $key } }
            return @{ Name = $key; Taint = $object.Taint }
        }
        if ($object.Module -and $key -ceq 'default') { return $object }
        $value = @{ Name = $name + '.' + $key }
        if ($object.Module) { $value.Module = $true }
        if ($null -ne $object.Taint) { $value.Taint = $object.Taint }
        if ($name -ceq 'process.env') {
            # the home folder, so that a path built from it can be compared with the credential paths
            if ($key -ceq 'HOME' -or $key -ceq 'USERPROFILE') {
                $value.Text = '~'
                $value.Kind = 'string'
            }
        }
        elseif ($key -ceq 'responseText' -or $key -ceq 'responseXML' -or ($key -ceq 'response' -and $object.Instance -and $name -ceq 'XMLHttpRequest')) {
            $value.Taint = $this.Join($value.Taint, $this.TDownload)
        }
        return $value
    }

    [hashtable] Member([object] $node) {
        # a member expression. Also sets LastRecv, LastProp and LastDynamic for a call.
        $object = $this.Value($node.Object)
        $property = $node.Property
        if (-not $node.Computed) {
            $key = $property.Name
            if ($property.TypeText -ceq 'PrivateIdentifier') { $key = '#' + $key }
            # the most common case without a further call: nothing is known about the object
            if ($null -eq $object.Name -and $null -eq $object.Taint -and $null -eq $object.Obj -and $key -cne 'responseText' -and $key -cne 'responseXML') { $value = $this.Nothing }
            else { $value = $this.MemberOf($object, $key) }
            $this.LastRecv = $object
            $this.LastProp = $key
            $this.LastDynamic = $null
            return $value
        }
        $index = $this.Value($property)
        if ($null -ne $index.Text) {
            $value = $null
            if ($index.Kind -ceq 'number' -and $null -ne $object.List) {
                $position = 0
                if ([int]::TryParse($index.Text, [ref]$position) -and $position -ge 0 -and $position -lt $object.List.Count -and $null -ne $object.List[$position]) {
                    $value = @{ Text = [string]$object.List[$position]; Kind = 'string' }
                    if ($null -ne $object.Taint) { $value.Taint = $object.Taint }
                }
            }
            if ($null -eq $value) {
                $value = $this.MemberOf($object, $index.Text)
                # what the name carries goes with it: globalThis['ev' + 'al'] is assembled
                $extra = $index.Taint
                if ($null -ne $extra) {
                    $value = $value.Clone()
                    $value.Taint = $this.Join($value.Taint, $extra)
                }
            }
            $this.LastRecv = $object
            $this.LastProp = $index.Text
            $this.LastDynamic = $null
            return $value
        }
        $dynamic = '.[computed]'
        if ($null -ne $object.Name) { $dynamic = if ($this.GlobalObjects[$object.Name]) { '[computed]' } else { $object.Name + '.[computed]' } }
        $taint = $this.Join($object.Taint, $index.Taint)
        $this.LastRecv = $object
        $this.LastProp = $null
        $this.LastDynamic = $dynamic
        if ($null -eq $taint) { return $this.Nothing }
        return @{ Taint = $taint }
    }

    [System.Collections.ArrayList] Spread([object] $listNode) {
        # the argument nodes behind the list of f.apply(this, list): the elements of an array
        # literal, else the list expression itself as one argument that is not fixed
        $items = [System.Collections.ArrayList]::new()
        if ($null -eq $listNode) { return $items }
        if ($listNode.TypeText -ceq 'ArrayExpression') { foreach ($element in $listNode.Elements) { if ($null -ne $element) { $null = $items.Add($element) } } }
        else { $null = $items.Add($listNode) }
        return $items
    }

    [object] PropertyName([object] $node) {
        # the fixed property name of a member expression node, or $null
        if ($null -eq $node -or $node.TypeText -cne 'MemberExpression') { return $null }
        if (-not $node.Computed) { return $node.Property.Name }
        if ($node.Property.TypeText -ceq 'Literal' -and $node.Property.Value -is [string]) { return $node.Property.Value }
        return $null
    }

    # --- declarations and scopes ---

    [void] Pattern([object] $pattern, [hashtable] $value, [string] $mode) {
        # binds the names of a declaration, parameter or assignment target.
        # mode: 'const' keeps the fixed text, 'let' keeps it unless the name is assigned again,
        # 'assign' updates an existing variable.
        if ($null -eq $pattern) { return }
        $type = $pattern.TypeText
        if ($type -ceq 'Identifier') {
            $name = $pattern.Name
            if ($mode -ceq 'assign') { $this.SetVariable($name, $value) }
            elseif ($mode -ceq 'const' -or -not $this.ReassignedNames[$name]) { $this.Here.Vars[$name] = $value }
            else { $this.Here.Vars[$name] = $this.NoText($value) }
            return
        }
        # a pattern nested deeper than the limit is left alone: its names stay unknown
        if ($this.Level -ge $this.MaxLevel) { return }
        $this.Level++
        if ($type -ceq 'ObjectPattern') {
            foreach ($property in $pattern.Properties) {
                if ($property.TypeText -ceq 'RestElement') {
                    # the rest of process.env is the whole environment
                    $whole = $this.Whole($value)
                    $rest = if ($null -ne $whole) { @{ Taint = $whole } } else { $this.Nothing }
                    $this.Pattern($property.Argument, $rest, $mode)
                    continue
                }
                $key = $null
                $keyNode = $property.Key
                if (-not $property.Computed) {
                    if ($keyNode.TypeText -ceq 'Identifier') { $key = $keyNode.Name }
                    elseif ($keyNode.TypeText -ceq 'Literal') { $key = [string]$keyNode.Value }
                }
                else { $key = $this.Value($keyNode).Text }
                $inner = if ($null -ne $key) { $this.MemberOf($value, $key) } elseif ($null -ne $value.Taint) { @{ Taint = $value.Taint } } else { $this.Nothing }
                $this.Pattern($property.Value, $inner, $mode)
            }
        }
        elseif ($type -ceq 'ArrayPattern') {
            $inner = if ($null -ne $value.Taint) { @{ Taint = $value.Taint } } else { $this.Nothing }
            foreach ($element in $pattern.Elements) {
                if ($null -ne $element) { $this.Pattern($element, $inner, $mode) }
            }
        }
        elseif ($type -ceq 'AssignmentPattern') {
            # a default value: either may be used, so keep the name and the taint of both
            $default = $this.Value($pattern.Right)
            $inner = $value
            if ($null -ne $default.Taint -or ($null -eq $value.Name -and $null -ne $default.Name)) {
                $inner = @{}
                $taint = $this.Join($value.Taint, $default.Taint)
                if ($null -ne $taint) { $inner.Taint = $taint }
                $origin = if ($null -ne $value.Name) { $value } else { $default }
                if ($null -ne $origin.Name) {
                    $inner.Name = $origin.Name
                    if ($origin.Module) { $inner.Module = $true }
                }
            }
            $this.Pattern($pattern.Left, $this.NoText($inner), $mode)
        }
        elseif ($type -ceq 'RestElement') {
            $inner = if ($null -ne $value.Taint) { @{ Taint = $value.Taint } } else { $this.Nothing }
            $this.Pattern($pattern.Argument, $inner, $mode)
        }
        elseif ($type -ceq 'MemberExpression') {
            $this.Value($pattern.Object)
            $base = $pattern.Object
            while ($base.TypeText -ceq 'MemberExpression') { $base = $base.Object }
            if ($base.TypeText -ceq 'Identifier') { $this.AddBindingTaint($base.Name, $value.Taint) }
        }
        $this.Level--
    }

    [hashtable] Walk([object] $node, [object] $paramTaint, [hashtable] $firstParam, [object] $paramValues) {
        # walks a function in a new scope. Parameters take the given values, else the given taint.
        $frame = @{ Vars = [hashtable]::new([System.StringComparer]::Ordinal); Parent = $this.Here; Returns = $null }
        $saved = $this.Here
        $this.Here = $frame
        if ($node.TypeText -ceq 'FunctionExpression' -and $null -ne $node.Id) { $frame.Vars[$node.Id.Name] = $this.Nothing }
        $index = 0
        foreach ($parameter in $node.Params) {
            $value = $this.Nothing
            if ($index -eq 0 -and $null -ne $firstParam) { $value = $firstParam }
            elseif ($null -ne $paramValues -and $index -lt $paramValues.Count) { $value = $this.NoText($paramValues[$index]) }
            elseif ($null -ne $paramTaint) { $value = @{ Taint = $paramTaint } }
            $this.Pattern($parameter, $value, 'let')
            $index++
        }
        $body = $node.Body
        if ($null -ne $body) {
            if ($body.TypeText -ceq 'BlockStatement') { $this.Body($body.Body) }
            else {
                $value = $this.Value($body)
                $frame.Returns = $this.Join($frame.Returns, $this.Whole($value))
            }
        }
        $this.Here = $saved
        $function = @{ Fn = $true }
        if ($null -ne $frame.Returns) { $function.ReturnTaint = $frame.Returns }
        return $function
    }

    [void] Finish([hashtable] $function, [object] $paramTaint) {
        # walks a declared function the first time it is reached or called, in the scope of its
        # declaration, so that a call above the declaration still sees what the function returns
        if (-not $function.Pending) { return }
        if ($this.Level -ge $this.MaxLevel) {
            # nested too deeply to walk now: taken up again from the queue
            if (-not $function.Queued) {
                $function.Queued = $true
                $this.Later.Enqueue(@{ Function = $function; Frame = $function.Frame })
            }
            return
        }
        $function.Pending = $false
        $this.Level++
        $saved = $this.Here
        $this.Here = $function.Frame
        $done = $this.Walk($function.Node, $paramTaint, $null, $null)
        $this.Here = $saved
        $this.Level--
        if ($null -ne $done.ReturnTaint) { $function.ReturnTaint = $done.ReturnTaint }
    }

    [void] Import([object] $node) {
        if ($null -eq $node.Source) { return }
        $from = [string]$node.Source.Value
        $module = @{ Name = $this.ModuleName($from); Module = $true }
        $this.Fact('import', @($from), @([string]$node.Source.Raw), $null, $false, $node.Location.Start.Line + $this.Shift, $this.Src($node, 200), 'import')
        if ($node.TypeText -cne 'ImportDeclaration') { return }
        foreach ($specifier in $node.Specifiers) {
            $value = $module
            if ($specifier.TypeText -ceq 'ImportSpecifier') {
                $imported = $specifier.Imported
                $key = if ($imported.TypeText -ceq 'Identifier') { $imported.Name } else { [string]$imported.Value }
                $value = $this.MemberOf($module, $key)
            }
            $this.Here.Vars[$specifier.Local.Name] = $value
        }
    }

    [void] Body([object] $statements) {
        # the statements of a program or function. Imports and function declarations are known
        # before the first statement runs, so they are bound first.
        foreach ($statement in $statements) {
            $declaration = $statement
            $type = $statement.TypeText
            if ($type -ceq 'ExportNamedDeclaration' -or $type -ceq 'ExportDefaultDeclaration') {
                $declaration = $statement.Declaration
                if ($null -eq $declaration) { continue }
                $type = $declaration.TypeText
            }
            if ($type -ceq 'FunctionDeclaration') {
                if ($null -ne $declaration.Id) { $this.Defer($declaration.Id.Name, $declaration) }
            }
            elseif ($type -ceq 'ImportDeclaration') {
                $this.Import($declaration)
                $this.HoistedNodes[$declaration] = $true
            }
        }
        $frame = $this.Here
        foreach ($statement in $statements) { $this.Statement($statement) }
        $this.FinishFrame($frame)
    }

    [void] Defer([string] $name, [object] $node) {
        # Binds a function whose body is walked later: when it is first called, or at the end
        # of the enclosing body. By then the names it uses are declared, whatever the order in
        # the file (helpers below their callers, a require below the function that uses it).
        $frame = $this.Here
        $function = @{ Name = $name; Fn = $true; Node = $node; Pending = $true; Frame = $frame }
        $frame.Vars[$name] = $function
        if ($null -eq $frame.Funcs) { $frame.Funcs = [System.Collections.ArrayList]::new() }
        $null = $frame.Funcs.Add($function)
    }

    [void] FinishFrame([hashtable] $frame) {
        $waiting = $frame.Funcs
        if ($null -eq $waiting) { return }
        $index = 0
        while ($index -lt $waiting.Count) {
            $function = $waiting[$index]
            if ($function.Pending) { $this.Finish($function, $null) }
            $index++
        }
    }

    [void] Loop([object] $node) {
        # for (x of y) and for (x in y): x carries what y carries
        $right = $this.Value($node.Right)
        $whole = $this.Whole($right)
        $item = if ($null -ne $whole) { @{ Taint = $whole } } else { $this.Nothing }
        $left = $node.Left
        if ($left.TypeText -ceq 'VariableDeclaration') {
            foreach ($declarator in $left.Declarations) { $this.Pattern($declarator.Id, $item, 'let') }
        }
        else { $this.Pattern($left, $item, 'assign') }
        $this.Statement($node.Body)
    }

    # --- statements ---

    [void] Statement([object] $node) {
        if ($null -eq $node) { return }
        if ($this.Level -ge $this.MaxLevel) {
            $this.Later.Enqueue(@{ Node = $node; Frame = $this.Here })
            return
        }
        $this.Level++
        $type = $node.TypeText
        if ($type -ceq 'ExpressionStatement') { $this.Value($node.Expression) }
        elseif ($type -ceq 'VariableDeclaration') {
            $mode = if ("$($node.Kind)" -ceq 'Const') { 'const' } else { 'let' }
            foreach ($declarator in $node.Declarations) {
                $init = $declarator.Init
                if ($null -eq $init) { $value = $this.Nothing }
                else {
                    $initType = $init.TypeText
                    if (($initType -ceq 'ArrowFunctionExpression' -or $initType -ceq 'FunctionExpression') -and $declarator.Id.TypeText -ceq 'Identifier') {
                        # const run = () => { ... }: like a declared function, walked later
                        $this.Defer($declarator.Id.Name, $init)
                        continue
                    }
                    $value = $this.Value($init)
                }
                $this.Pattern($declarator.Id, $value, $mode)
            }
        }
        elseif ($type -ceq 'BlockStatement') {
            foreach ($statement in $node.Body) { $this.Statement($statement) }
        }
        elseif ($type -ceq 'IfStatement') {
            $this.Value($node.Test)
            $this.Statement($node.Consequent)
            $this.Statement($node.Alternate)
        }
        elseif ($type -ceq 'ReturnStatement') {
            if ($null -ne $node.Argument) {
                $value = $this.Value($node.Argument)
                $carried = $this.Whole($value)
                if ($null -ne $carried) { $this.Here.Returns = $this.Join($this.Here.Returns, $carried) }
            }
        }
        elseif ($type -ceq 'FunctionDeclaration') {
            $function = $null
            $id = if ($null -ne $node.Id) { $node.Id.Name } else { $null }
            if ($null -ne $id) {
                $candidate = $this.Here.Vars[$id]
                if ($null -ne $candidate -and $candidate.Fn -and [object]::ReferenceEquals($candidate.Node, $node)) { $function = $candidate }
            }
            if ($null -eq $function) {
                # not bound by Body(): a declaration inside a block, or one without a name
                $function = @{ Fn = $true; Node = $node; Pending = $true; Frame = $this.Here }
                if ($null -ne $id) {
                    $function.Name = $id
                    $this.Here.Vars[$id] = $function
                }
                $this.Finish($function, $null)
            }
        }
        elseif ($type -ceq 'ForStatement') {
            $this.Statement($node.Init)
            $this.Value($node.Test)
            $this.Value($node.Update)
            $this.Statement($node.Body)
        }
        elseif ($type -ceq 'ForOfStatement') { $this.Loop($node) }
        elseif ($type -ceq 'ForInStatement') { $this.Loop($node) }
        elseif ($type -ceq 'WhileStatement') {
            $this.Value($node.Test)
            $this.Statement($node.Body)
        }
        elseif ($type -ceq 'DoWhileStatement') {
            $this.Statement($node.Body)
            $this.Value($node.Test)
        }
        elseif ($type -ceq 'TryStatement') {
            $this.Statement($node.Block)
            if ($null -ne $node.Handler) {
                $this.Pattern($node.Handler.Param, $this.Nothing, 'let')
                $this.Statement($node.Handler.Body)
            }
            $this.Statement($node.Finalizer)
        }
        elseif ($type -ceq 'SwitchStatement') {
            $this.Value($node.Discriminant)
            foreach ($case in $node.Cases) {
                $this.Value($case.Test)
                foreach ($statement in $case.Consequent) { $this.Statement($statement) }
            }
        }
        elseif ($type -ceq 'ThrowStatement') { $this.Value($node.Argument) }
        elseif ($type -ceq 'LabeledStatement') { $this.Statement($node.Body) }
        elseif ($type -ceq 'WithStatement') {
            $this.Value($node.Object)
            $this.Statement($node.Body)
        }
        elseif ($type -ceq 'ClassDeclaration') {
            if ($null -ne $node.Id) { $this.Here.Vars[$node.Id.Name] = @{ Name = $node.Id.Name } }
            $this.Value($node.SuperClass)
            $this.Statement($node.Body)
        }
        elseif ($type -ceq 'ImportDeclaration') {
            if (-not $this.HoistedNodes[$node]) { $this.Import($node) }
        }
        elseif ($type -ceq 'ExportNamedDeclaration') {
            if ($null -ne $node.Declaration) { $this.Statement($node.Declaration) }
            elseif ($null -ne $node.Source) { $this.Import($node) }
        }
        elseif ($type -ceq 'ExportDefaultDeclaration') { $this.Statement($node.Declaration) }
        elseif ($type -ceq 'ExportAllDeclaration') { $this.Import($node) }
        elseif ($type -ceq 'EmptyStatement') { }
        elseif ($type -ceq 'BreakStatement') { }
        elseif ($type -ceq 'ContinueStatement') { }
        elseif ($type -ceq 'DebuggerStatement') { }
        else { $this.Value($node) }
        $this.Level--
    }

    # --- expressions ---

    [hashtable] Value([object] $node) {
        # the value of an expression. Never returns $null.
        if ($null -eq $node) { return $this.Nothing }
        if ($this.Level -ge $this.MaxLevel) {
            $this.Later.Enqueue(@{ Node = $node; Frame = $this.Here })
            return $this.Nothing
        }
        $this.Level++
        $this.Ticks++
        if (($this.Ticks -band 4095) -eq 0 -and $this.Clock.Elapsed.TotalSeconds -gt $this.MaxSeconds) { throw [System.TimeoutException]::new('analysis time limit') }
        $r = $null
        $type = $node.TypeText
        if ($type -ceq 'Identifier') {
            $name = $node.Name
            $at = $this.Here
            while ($null -ne $at) {
                $r = $at.Vars[$name]
                if ($null -ne $r) { break }
                $at = $at.Parent
            }
            if ($null -eq $r) {
                $r = $this.GlobalValues[$name]
                if ($null -eq $r) {
                    $r = if ($name -ceq 'undefined') { @{ Text = 'undefined'; Kind = 'other' } } else { @{ Name = $name } }
                    $this.GlobalValues[$name] = $r
                }
            }
        }
        elseif ($type -ceq 'Literal') {
            $literal = $node.Value
            if ($literal -is [string]) { $r = @{ Text = $literal; Kind = 'string' } }
            elseif ($literal -is [double]) { $r = @{ Text = $this.Num($literal); Kind = 'number' } }
            elseif ($literal -is [bool]) { $r = if ($literal) { $this.TrueValue } else { $this.FalseValue } }
            else { $r = @{ Text = [string]$node.Raw; Kind = 'other' } }
        }
        elseif ($type -ceq 'MemberExpression') { $r = $this.Member($node) }
        elseif ($type -ceq 'CallExpression') { $r = $this.Call($node, $false) }
        elseif ($type -ceq 'NewExpression') { $r = $this.Call($node, $true) }
        elseif ($type -ceq 'BinaryExpression') {
            if ($node.Operator -eq $this.AddOperator) {
                # a + b + c is nested to the left: take the chain apart without recursion
                $operands = [System.Collections.Stack]::new()
                $current = $node
                while ($current.TypeText -ceq 'BinaryExpression' -and $current.Operator -eq $this.AddOperator) {
                    $operands.Push($current.Right)
                    $current = $current.Left
                }
                $values = [System.Collections.ArrayList]::new($operands.Count + 1)
                $written = [System.Collections.ArrayList]::new($operands.Count + 1)
                while ($null -ne $current) {
                    $null = $values.Add($this.Value($current))
                    $null = $written.Add($this.Written($current))
                    $current = if ($operands.Count -gt 0) { $operands.Pop() } else { $null }
                }
                $r = $this.Pieces($values, $written, $false, $node.Location.Start.Line + $this.Shift)
            }
            else {
                $left = $this.Value($node.Left)
                $right = $this.Value($node.Right)
                if ($null -ne $left.Taint -or $null -ne $right.Taint) { $r = @{ Taint = $this.Join($left.Taint, $right.Taint) } }
            }
        }
        elseif ($type -ceq 'TemplateLiteral') {
            $expressions = $node.Expressions
            $count = $expressions.Count
            if ($count -eq 0) {
                $cooked = $null
                foreach ($quasi in $node.Quasis) {
                    $cooked = $quasi.Value.Cooked
                    if ($null -eq $cooked) { $cooked = $quasi.Value.Raw }
                }
                $r = @{ Text = [string]$cooked; Kind = 'string' }
            }
            else {
                $values = [System.Collections.ArrayList]::new()
                $written = [System.Collections.ArrayList]::new()
                $index = 0
                foreach ($quasi in $node.Quasis) {
                    $cooked = $quasi.Value.Cooked
                    if ($null -eq $cooked) { $cooked = $quasi.Value.Raw }
                    if ($cooked) {
                        $null = $values.Add(@{ Text = [string]$cooked; Kind = 'string' })
                        $null = $written.Add($true)
                    }
                    if ($index -lt $count) {
                        $null = $values.Add($this.Value($expressions[$index]))
                        $null = $written.Add($this.Written($expressions[$index]))
                    }
                    $index++
                }
                $r = $this.Pieces($values, $written, $true, $node.Location.Start.Line + $this.Shift)
            }
        }
        elseif ($type -ceq 'AssignmentExpression') { $r = $this.Assign($node) }
        elseif ($type -ceq 'ObjectExpression') { $r = $this.ObjectLiteral($node, 0) }
        elseif ($type -ceq 'ArrowFunctionExpression') { $r = $this.Walk($node, $null, $null, $null) }
        elseif ($type -ceq 'FunctionExpression') { $r = $this.Walk($node, $null, $null, $null) }
        elseif ($type -ceq 'ArrayExpression') {
            $elements = $node.Elements
            $list = [object[]]::new($elements.Count)
            $fixed = $true
            $spread = $false
            $taint = $null
            $index = 0
            foreach ($element in $elements) {
                if ($null -eq $element) { $fixed = $false }
                elseif ($element.TypeText -ceq 'SpreadElement') {
                    $value = $this.Value($element.Argument)
                    $spread = $true
                    $taint = $this.Join($taint, $this.Whole($value))
                }
                else {
                    $value = $this.Value($element)
                    $list[$index] = $value.Text
                    if ($null -eq $value.Text) { $fixed = $false }
                    if ($null -ne $value.Taint -or $null -ne $value.Name) { $taint = $this.Join($taint, $this.Whole($value)) }
                }
                $index++
            }
            $r = @{}
            if ($null -ne $taint) { $r.Taint = $taint }
            if (-not $spread) {
                $r.List = $list
                $r.Fixed = $fixed
            }
        }
        elseif ($type -ceq 'AwaitExpression') { $r = $this.Value($node.Argument) }
        elseif ($type -ceq 'ChainExpression') { $r = $this.Value($node.Expression) }
        elseif ($type -ceq 'ParenthesizedExpression') { $r = $this.Value($node.Expression) }
        elseif ($type -ceq 'LogicalExpression') {
            $left = $this.Value($node.Left)
            $right = $this.Value($node.Right)
            if ($left.Count -gt 0 -or $right.Count -gt 0) { $r = $this.Either($left, $right) }
        }
        elseif ($type -ceq 'ConditionalExpression') {
            $this.Value($node.Test)
            $left = $this.Value($node.Consequent)
            $right = $this.Value($node.Alternate)
            if ($left.Count -gt 0 -or $right.Count -gt 0) { $r = $this.Either($left, $right) }
        }
        elseif ($type -ceq 'UnaryExpression') {
            $value = $this.Value($node.Argument)
            $operator = "$($node.Operator)"
            if ($operator -ceq 'UnaryNegation' -and $value.Kind -ceq 'number') { $r = @{ Text = '-' + $value.Text; Kind = 'number' } }
            elseif ($operator -ceq 'UnaryPlus' -and $value.Kind -ceq 'number') { $r = $value }
            elseif ($operator -ceq 'Void') { $r = @{ Text = 'undefined'; Kind = 'other' } }
            elseif ($operator -cne 'TypeOf' -and $operator -cne 'Delete' -and $null -ne $value.Taint) { $r = @{ Taint = $value.Taint } }
        }
        elseif ($type -ceq 'SequenceExpression') {
            foreach ($expression in $node.Expressions) { $r = $this.Value($expression) }
        }
        elseif ($type -ceq 'SpreadElement') {
            $value = $this.Value($node.Argument)
            $taint = $this.Whole($value)
            if ($null -ne $taint) { $r = @{ Taint = $taint } }
        }
        elseif ($type -ceq 'YieldExpression') { $r = $this.Value($node.Argument) }
        elseif ($type -ceq 'TaggedTemplateExpression') { $r = $this.Tagged($node) }
        elseif ($type -ceq 'ImportExpression') {
            $from = $this.Value($node.Source)
            $this.Value($node.Options)
            $taint = $from.Taint
            $this.Fact('import', @($from.Text), @($this.Src($node.Source, 2000)), $taint, ($null -eq $from.Text), $node.Location.Start.Line + $this.Shift, $this.Src($node, 200), 'import')
            $r = @{}
            if ($null -ne $from.Text) {
                $r.Name = $this.ModuleName($from.Text)
                $r.Module = $true
            }
            if ($null -ne $taint) { $r.Taint = $taint }
        }
        elseif ($type -ceq 'ThisExpression') { }
        elseif ($type -ceq 'Super') { }
        elseif ($type -ceq 'UpdateExpression') { }
        elseif ($type -ceq 'MetaProperty') { }
        else {
            # classes and anything not handled above: walk the children so no call is missed
            foreach ($child in $node.ChildNodes) { $this.Statement($child) }
        }
        $this.Level--
        if ($null -eq $r) { return $this.Nothing }
        return $r
    }

    [hashtable] Either([hashtable] $left, [hashtable] $right) {
        # a || b and c ? a : b: either may be the result. The same fixed text stays fixed. A known
        # name is kept (fetch || require('node-fetch')); when both are known and differ, the
        # second is kept as Other, so that a call through the value is reported under both.
        $r = @{}
        if ($null -ne $left.Text -and $left.Text -ceq $right.Text) {
            $r.Text = $left.Text
            $r.Kind = $left.Kind
        }
        else {
            $known = if ($null -ne $left.Name) { $left } elseif ($null -ne $right.Name) { $right } else { $null }
            if ($null -ne $known) {
                $r.Name = $known.Name
                if ($known.Module) { $r.Module = $true }
                if ($null -ne $left.Name -and $null -ne $right.Name -and $left.Name -cne $right.Name) { $r.Other = $right.Name }
            }
        }
        $taint = $this.Join($left.Taint, $right.Taint)
        if ($null -ne $taint) { $r.Taint = $taint }
        return $r
    }

    [bool] Written([object] $node) {
        # true for text written out at this place: a string literal or a template without ${}
        $type = $node.TypeText
        return ($type -ceq 'Literal') -or ($type -ceq 'TemplateLiteral' -and $node.Expressions.Count -eq 0)
    }

    [hashtable] Pieces([object] $values, [object] $written, [bool] $asString, [int] $line) {
        # Folds the operands of a + chain or the parts of a template literal, left to right.
        # Two string literals joined in the middle of a word ('ev' + 'al') mark the result as
        # assembled. A piece that comes from a variable does not: `v${VERSION}` is ordinary code.
        # $written says for each piece whether it is written out in place ($null: all are).
        $builder = [System.Text.StringBuilder]::new()
        $const = $true
        $numeric = $false
        $number = 0.0
        $isString = $asString
        $hasFixed = $false
        $split = $false
        $built = $false
        $lastString = $false
        $taint = $null
        $pieces = 0
        foreach ($value in $values) {
            if ($null -ne $value.Taint) { $taint = $this.Join($taint, $value.Taint) }
            if ($value.Built) { $built = $true }
            $inPlace = ($null -eq $written) -or $written[$pieces]
            $text = $value.Text
            if ($null -ne $text) {
                $hasFixed = $true
                $isNumber = ($value.Kind -ceq 'number') -and -not $asString
                if (-not $const) { $builder.Append($text) }
                elseif ($pieces -eq 0 -and $isNumber) {
                    $numeric = $true
                    $number = [double]::Parse($text, [cultureinfo]::InvariantCulture)
                }
                elseif ($numeric -and $isNumber) { $number += [double]::Parse($text, [cultureinfo]::InvariantCulture) }
                else {
                    if ($numeric) {
                        $builder.Append($this.Num($number))
                        $numeric = $false
                    }
                    if ($pieces -gt 0 -and -not $isString -and $value.Kind -cne 'string') { $const = $false }
                    elseif ($lastString -and $inPlace -and $value.Kind -ceq 'string' -and $builder.Length -gt 0 -and $text.Length -gt 0) {
                        $before = $builder[$builder.Length - 1]
                        $after = $text[0]
                        if (([char]::IsLetterOrDigit($before) -or $before -eq [char]'_') -and ([char]::IsLetterOrDigit($after) -or $after -eq [char]'_')) { $split = $true }
                    }
                    if ($value.Kind -ceq 'string') { $isString = $true }
                    $builder.Append($text)
                }
                $lastString = ($value.Kind -ceq 'string') -and $inPlace
            }
            else {
                if ($numeric) {
                    $builder.Append($this.Num($number))
                    $numeric = $false
                }
                $const = $false
                $lastString = $false
                if ($null -ne $value.Shape) {
                    $builder.Append($value.Shape)
                    $hasFixed = $true
                }
                else { $builder.Append($this.Placeholder) }
            }
            $pieces++
        }
        $result = @{}
        if ($const) {
            if ($numeric) {
                $result.Text = $this.Num($number)
                $result.Kind = 'number'
            }
            else {
                $result.Text = $builder.ToString()
                $result.Kind = if ($isString) { 'string' } else { 'other' }
                if ($pieces -gt 1) {
                    $result.Built = $true
                    if ($result.Text.Length -gt 0) { $this.StringSink.Add([pscustomobject]@{ Value = $result.Text; Line = $line }) }
                }
                elseif ($built) { $result.Built = $true }
                if ($split) { $taint = $this.Join($taint, $this.TAssembled) }
            }
        }
        elseif ($hasFixed) { $result.Shape = $builder.ToString() }
        if ($null -ne $taint) { $result.Taint = $taint }
        return $result
    }

    [hashtable] Assign([object] $node) {
        $left = $node.Left
        $rightNode = $node.Right
        $rightType = $rightNode.TypeText
        if ($left.TypeText -ceq 'MemberExpression') {
            $target = $this.Member($left)
            $receiver = $this.LastRecv
            if ($rightType -ceq 'FunctionExpression' -or $rightType -ceq 'ArrowFunctionExpression') {
                # xhr.onload = function () { ... }: the handler receives what the object carries
                $value = $this.Walk($rightNode, $receiver.Taint, $null, $null)
            }
            else { $value = $this.Value($rightNode) }
            if ($null -ne $value.Taint -and -not $value.Fn) {
                $base = $left.Object
                while ($base.TypeText -ceq 'MemberExpression') { $base = $base.Object }
                if ($base.TypeText -ceq 'Identifier') { $this.AddBindingTaint($base.Name, $value.Taint) }
            }
            $targetName = $target.Name
            if ($null -ne $targetName -and $targetName.StartsWith('process.env.', [System.StringComparison]::Ordinal)) {
                # A setting written for this process and its children. It gets the name the
                # PowerShell front end gives $env:X = ..., so the rules see one behaviour.
                $this.Fact('set:$env:' + $targetName.Substring(12), @($value.Text), @($this.Src($rightNode, 2000)), $value.Taint, ($null -eq $value.Text),
                    $node.Location.Start.Line + $this.Shift, $this.Src($node, 200), $this.Src($left, 200))
            }
            return $value
        }
        $value = $this.Value($rightNode)
        if ($node.Operator -eq $this.AssignOperator) { $this.Pattern($left, $value, 'assign') }
        elseif ($left.TypeText -ceq 'Identifier') {
            # x += y and the like: x keeps its taint and gains that of y
            $added = if ($null -ne $value.Taint) { @{ Taint = $value.Taint } } else { $this.Nothing }
            $this.SetVariable($left.Name, $added)
        }
        return $value
    }

    [hashtable] ObjectLiteral([object] $node, [int] $mode) {
        # an object literal. mode 1: the options of a call that starts a process, where the
        # property env may hold the environment. mode 2: that env object itself.
        if ($this.Level -ge $this.MaxLevel) {
            $this.Later.Enqueue(@{ Node = $node; Frame = $this.Here })
            return $this.Nothing
        }
        $this.Level++
        $properties = [hashtable]::new([System.StringComparer]::Ordinal)
        $sources = [hashtable]::new([System.StringComparer]::Ordinal)
        $taint = $null
        $fixed = $true
        $heldEnv = $false
        foreach ($property in $node.Properties) {
            if ($property.TypeText -ceq 'SpreadElement') {
                $value = $this.Value($property.Argument)
                if ($mode -eq 2) { $inner = $this.WithoutEnv($value.Taint) }
                else {
                    $inner = $value.Taint
                    if ($value.Name -ceq 'process.env') { $inner = $this.Join($inner, $this.TEnvAll) }
                    if ($null -ne $value.EnvTaint -and $mode -eq 0) { $heldEnv = $true }
                }
                $taint = $this.Join($taint, $inner)
                if ($null -ne $value.Obj) {
                    foreach ($key in @($value.Obj.Keys)) {
                        $properties[$key] = $value.Obj[$key]
                        $sources[$key] = [string]$value.ObjSrc[$key]
                    }
                    if (-not $value.Fixed) { $fixed = $false }
                }
                else { $fixed = $false }
                continue
            }
            $key = $null
            $keyNode = $property.Key
            if (-not $property.Computed) {
                if ($keyNode.TypeText -ceq 'Identifier') { $key = $keyNode.Name }
                elseif ($keyNode.TypeText -ceq 'Literal') { $key = if ($keyNode.Value -is [string]) { $keyNode.Value } else { [string]$keyNode.Raw } }
            }
            else {
                $keyValue = $this.Value($keyNode)
                $key = $keyValue.Text
                $taint = $this.Join($taint, $keyValue.Taint)
            }
            $valueNode = $property.Value
            $envKey = $key -ceq 'env'
            if ($valueNode.TypeText -ceq 'ObjectExpression') { $value = $this.ObjectLiteral($valueNode, $(if ($envKey -and $mode -eq 1) { 2 } else { 0 })) }
            else { $value = $this.Value($valueNode) }
            $inner = $this.Whole($value)
            if ($envKey -and $null -ne $inner -and $inner -ccontains 'envall') {
                # Handing the environment to a child process is what the env option is for. In the
                # options of such a call it is dropped; elsewhere it is kept aside (EnvTaint) and
                # counts again when the object goes anywhere but to a process.
                $inner = $this.WithoutEnv($inner)
                if ($mode -ne 1) { $heldEnv = $true }
            }
            $taint = $this.Join($taint, $inner)
            if ($null -eq $value.Text -and -not $value.Fixed -and -not $value.Fn) { $fixed = $false }
            if ($null -eq $key) {
                $fixed = $false
                continue
            }
            $properties[$key] = $value
            $sources[$key] = $this.Src($valueNode, 200)
        }
        $result = @{ Obj = $properties; ObjSrc = $sources; Fixed = $fixed }
        if ($null -ne $taint) { $result.Taint = $taint }
        if ($heldEnv) { $result.EnvTaint = $true }
        $this.Level--
        return $result
    }

    [void] Named([hashtable] $named, [hashtable] $namedText, [hashtable] $value, [string] $prefix, [int] $depth) {
        # object literal properties become named arguments; nested objects get dotted names
        foreach ($key in @($value.Obj.Keys)) {
            $inner = $value.Obj[$key]
            $name = ($prefix + $key).ToLowerInvariant()
            if (-not $named.ContainsKey($name)) {
                $named[$name] = $inner.Text
                $namedText[$name] = [string]$value.ObjSrc[$key]
            }
            if ($null -ne $inner.Obj -and $depth -lt 3) { $this.Named($named, $namedText, $inner, "$name.", $depth + 1) }
        }
    }

    # --- programs started from JavaScript ---

    [object] Label([string] $name, [string] $rest) {
        # what a program started from JavaScript gives back, by its name and arguments
        $labels = $null
        if ($this.Downloaders -contains $name) { $labels = $this.Join($labels, $this.TDownload) }
        if ($name -in 'pbpaste', 'xclip', 'xsel', 'wl-paste') { $labels = $this.Join($labels, $this.TClipboard) }
        if ($name -in 'gh', 'az', 'gcloud' -and $this.Matches($this.TokenPattern, "$name $rest")) { $labels = $this.Join($labels, $this.TToken) }
        if ($this.Readers -contains $name -and $this.Matches($this.CredentialPattern, $rest)) { $labels = $this.Join($labels, $this.TCredFile) }
        if (($name -eq 'env' -or $name -eq 'printenv') -and -not $rest) { $labels = $this.Join($labels, $this.TEnvAll) }
        return $labels
    }

    [object] Shell([string] $text, [int] $line, [object] $taint, [bool] $dynamic) {
        # adds the commands of a shell command line found in JavaScript. Returns the labels of
        # what the command line gives back.
        $labels = $null
        $shell = $null
        try { $shell = Get-PIShellFacts -Text $text -LineOffset ($line - 1) } catch { return $null }
        if ($null -eq $shell) { return $null }
        foreach ($call in $shell.Calls) {
            if ($null -ne $taint) { $call.Taint = $this.Sorted($this.Join(@($call.Taint), $taint)) }
            if ($dynamic) { $call.Dynamic = $true }
            $this.CallSink.Add($call)
            if ($call.Kind -eq 'command' -and $call.Name) { $labels = $this.Join($labels, $this.Label($call.Name, (@($call.ArgText) -join ' '))) }
        }
        return $labels
    }

    [object] Command([string] $kind, [object] $values, [object] $argNodes, [hashtable] $named, [object] $taint, [int] $line, [string] $text) {
        # the program behind child_process.exec, spawn and the like, when its text is fixed
        if ($values.Count -eq 0) { return $null }
        $command = $values[0]
        if ($kind -ceq 'shell') {
            if ($null -ne $command.Text) { return $this.Shell($command.Text, $line, $taint, $false) }
            if ($null -ne $command.Shape) { return $this.Shell($command.Shape, $line, $taint, $true) }
            return $null
        }
        $list = $null
        $listFixed = $false
        $unknownArguments = $false
        if ($values.Count -gt 1 -and $null -eq $values[1].Obj -and -not $values[1].Fn) {
            if ($null -ne $values[1].List) {
                $list = $values[1].List
                $listFixed = [bool]$values[1].Fixed
            }
            elseif ($values[1].Text -cne 'undefined' -and $values[1].Text -cne 'null') { $unknownArguments = $true }
        }
        $useShell = $named.ContainsKey('shell') -and $null -ne $named['shell'] -and $named['shell'] -cne 'false'
        if ($useShell) {
            # with the shell option the program and its arguments are one command line
            $commandLine = if ($null -ne $command.Text) { $command.Text } else { $command.Shape }
            if ($null -eq $commandLine) { return $null }
            $dynamic = ($null -eq $command.Text) -or $unknownArguments
            $whole = [System.Text.StringBuilder]::new($commandLine)
            foreach ($item in $list) {
                $whole.Append(' ')
                if ($null -ne $item) { $whole.Append([string]$item) }
                else {
                    $whole.Append($this.Placeholder)
                    $dynamic = $true
                }
            }
            return $this.Shell($whole.ToString(), $line, $taint, $dynamic)
        }
        if ($null -eq $command.Text) { return $null }
        $name = Get-PICommandBaseName $command.Text
        $offset = if ($kind -ceq 'fork') { 1 } else { 0 }
        $listCount = if ($null -ne $list) { $list.Count } else { 0 }
        $items = [object[]]::new($offset + $listCount)
        $itemText = [string[]]::new($offset + $listCount)
        $known = [System.Text.StringBuilder]::new()
        if ($kind -ceq 'fork') {
            # fork(script) runs the script with node
            $name = 'node'
            $items[0] = $command.Text
            $itemText[0] = $command.Text
            $known.Append($command.Text)
        }
        if ($null -ne $list) {
            $elements = $null
            if ($argNodes.Count -gt 1 -and $argNodes[1].TypeText -ceq 'ArrayExpression') { $elements = $argNodes[1].Elements }
            for ($i = 0; $i -lt $listCount; $i++) {
                $item = $list[$i]
                $items[$offset + $i] = $item
                if ($null -ne $item) {
                    $itemText[$offset + $i] = [string]$item
                    if ($known.Length -gt 0) { $known.Append(' ') }
                    $known.Append([string]$item)
                }
                elseif ($null -ne $elements -and $i -lt $elements.Count -and $null -ne $elements[$i]) { $itemText[$offset + $i] = $this.Src($elements[$i], 2000) }
                else { $itemText[$offset + $i] = '' }
            }
        }
        $dynamic = $unknownArguments -or ($null -ne $list -and -not $listFixed)
        $this.CallSink.Add((New-PICall -Name $name -Kind command -Arguments $items -ArgText $itemText -Taint ([string[]]$this.Sorted($taint)) -Dynamic:$dynamic `
                    -Line $line -Text $text -NameText $command.Text))
        return $this.Label($name, $known.ToString())
    }

    [hashtable] Tagged([object] $node) {
        # tag`text` is a call of tag. zx runs the text of $`...` in a shell.
        $tag = $this.Value($node.Tag)
        $quasi = $this.Value($node.Quasi)
        $name = $tag.Name
        if ($null -eq $name) {
            $name = if ($node.Tag.TypeText -ceq 'Identifier') { $node.Tag.Name } elseif ($node.Tag.TypeText -ceq 'MemberExpression' -and -not $node.Tag.Computed) { '.' + $node.Tag.Property.Name } else { '' }
        }
        $taint = $this.Join($tag.Taint, $quasi.Taint)
        $line = $node.Location.Start.Line + $this.Shift
        if ($name.Length -gt 0) {
            $this.Fact($name, @($quasi.Text), @($this.Src($node.Quasi, 2000)), $taint, ($null -eq $quasi.Text), $line, $this.Src($node, 200), $this.Src($node.Tag, 200))
        }
        $lower = $name.ToLowerInvariant()
        if (($tag.Module -and $lower -ceq 'zx.$') -or (-not $tag.Module -and $name -ceq '$')) {
            if ($null -ne $quasi.Text) { $taint = $this.Join($taint, $this.Shell($quasi.Text, $line, $taint, $false)) }
            elseif ($null -ne $quasi.Shape) { $taint = $this.Join($taint, $this.Shell($quasi.Shape, $line, $taint, $true)) }
        }
        if ($null -eq $taint) { return $this.Nothing }
        return @{ Taint = $taint }
    }

    # --- calls ---

    [hashtable] Call([object] $node, [bool] $isNew) {
        # a call or new expression: resolves the name, reads the arguments, writes the call to
        # the facts and returns the value of the result.
        $callee = $node.Callee
        $calleeType = $callee.TypeText
        $argList = $node.Arguments

        # (function (a) { ... })(x): walk the function with its arguments bound
        if ($calleeType -ceq 'FunctionExpression' -or $calleeType -ceq 'ArrowFunctionExpression') {
            $bound = [object[]]::new($argList.Count)
            $index = 0
            foreach ($argument in $argList) {
                $bound[$index] = $this.Value($argument)
                $index++
            }
            $function = $this.Walk($callee, $null, $null, $bound)
            if ($null -eq $function.ReturnTaint) { return $this.Nothing }
            return @{ Taint = $function.ReturnTaint }
        }

        $recv = $null
        $prop = $null
        $target = $this.Nothing
        $name = $null
        $isMember = $calleeType -ceq 'MemberExpression'
        if ($isMember) {
            $target = $this.Member($callee)
            $recv = $this.LastRecv
            $prop = $this.LastProp
            $name = $target.Name
            if ($null -eq $name) { $name = if ($null -ne $prop) { '.' + $prop } else { $this.LastDynamic } }
        }
        elseif ($calleeType -ceq 'Super') { $name = 'super' }
        else {
            $target = $this.Value($callee)
            $name = $target.Name
            if ($null -eq $name) { $name = if ($calleeType -ceq 'Identifier') { $callee.Name } else { '' } }
        }

        $dynamic = $isMember -and $null -eq $prop
        $anchor = if ($isMember) { $callee.Property } else { $node }

        # f.call(this, a), f.apply(this, [a]), Reflect.apply(f, this, [a]): the callee is f
        if ($null -ne $prop -and -not $isNew) {
            if (($prop -ceq 'call' -or $prop -ceq 'apply' -or $prop -ceq 'bind') -and $null -ne $recv.Name -and $recv.Name -cne 'Reflect') {
                if ($prop -ceq 'bind') {
                    foreach ($argument in $argList) { $this.Value($argument) }
                    return $recv
                }
                $rest = [System.Collections.ArrayList]::new()
                foreach ($argument in $argList) { $null = $rest.Add($argument) }
                if ($rest.Count -gt 0) { $rest.RemoveAt(0) }
                if ($prop -ceq 'apply') {
                    $listNode = if ($rest.Count -gt 0) { $rest[0] } else { $null }
                    $rest = $this.Spread($listNode)
                    if ($null -ne $listNode -and $listNode.TypeText -cne 'ArrayExpression') { $dynamic = $true }
                }
                $argList = $rest
                $target = $recv
                $name = $recv.Name
                $recv = $null
                $prop = $null
            }
            elseif (($name -ceq 'Reflect.apply' -or $name -ceq 'Reflect.construct') -and $argList.Count -ge 1) {
                $function = $this.Value($argList[0])
                $functionName = $function.Name
                if ($null -eq $functionName -and $argList[0].TypeText -ceq 'Identifier') { $functionName = $argList[0].Name }
                if ($null -ne $functionName) {
                    $listIndex = if ($name -ceq 'Reflect.apply') { 2 } else { 1 }
                    $listNode = if ($argList.Count -gt $listIndex) { $argList[$listIndex] } else { $null }
                    if ($null -ne $listNode -and $listNode.TypeText -cne 'ArrayExpression') { $dynamic = $true }
                    $argList = $this.Spread($listNode)
                    $target = $function
                    $name = $functionName
                    $recv = $null
                    $prop = $null
                }
            }
            elseif (($prop -ceq 'then' -or $prop -ceq 'catch' -or $prop -ceq 'finally') -and $recv.Module -and -not $recv.Instance) {
                # import('x').then(...): the receiver is a promise for the module, not the module
                $name = '.' + $prop
                $target = if ($null -ne $recv.Taint) { @{ Taint = $recv.Taint } } else { $this.Nothing }
            }
            elseif ($prop -ceq 'constructor') {
                # x.constructor.constructor('code') and (() => {}).constructor('code') are Function('code')
                if ($recv.Fn -or $recv.Name -ceq 'Function' -or $recv.Name -ceq 'Function.prototype' -or $this.PropertyName($callee.Object) -ceq 'constructor') {
                    $name = 'Function'
                    $target = @{ Name = 'Function'; Taint = $this.Join($recv.Taint, $this.TAssembled) }
                }
            }
        }

        if ($target.Fn -and $target.Pending) { $this.Finish($target, $null) }

        $lname = $name.ToLowerInvariant()
        $isModule = [bool]$target.Module
        if ($isModule) {
            # packages that stand in for a global get its name: one behaviour, one name
            $alias = $this.ModuleAliases[$lname]
            if ($null -ne $alias) {
                $name = $alias
                $lname = $alias.ToLowerInvariant()
            }
        }
        $procKind = if ($isModule) { $this.ProcessCalls[$lname] } else { $null }
        $objectMode = if ($null -ne $procKind -or ($isModule -and $lname -ceq 'worker_threads.worker')) { 1 } else { 0 }

        # --- arguments ---
        $count = $argList.Count
        $arguments = [object[]]::new($count)
        $argText = [object[]]::new($count)
        $values = [object[]]::new($count)
        $named = @{}
        $namedText = @{}
        $listArgs = $null
        $functions = $null
        $taint = $target.Taint
        $index = 0
        foreach ($argument in $argList) {
            $type = $argument.TypeText
            if ($type -ceq 'ArrowFunctionExpression' -or $type -ceq 'FunctionExpression') {
                # a callback is walked after the call is known, so its parameters can be tainted
                if ($null -eq $functions) { $functions = [System.Collections.ArrayList]::new() }
                $null = $functions.Add($argument)
                $argText[$index] = $this.Src($argument, 200)
                $values[$index] = @{ Fn = $true }
                $index++
                continue
            }
            $spread = $false
            if ($type -ceq 'Literal' -and $argument.Value -is [string]) { $value = @{ Text = $argument.Value; Kind = 'string' } }   # as Value() does, without the call
            elseif ($type -ceq 'ObjectExpression') { $value = $this.ObjectLiteral($argument, $objectMode) }
            elseif ($type -ceq 'SpreadElement') {
                $value = $this.Value($argument.Argument)
                $spread = $true
            }
            else { $value = $this.Value($argument) }
            $values[$index] = $value
            $carried = $value.Taint
            if ($value.Name -ceq 'process.env' -or ($null -ne $value.EnvTaint -and $objectMode -eq 0)) { $carried = $this.Join($carried, $this.TEnvAll) }
            if ($null -ne $carried) { $taint = $this.Join($taint, $carried) }
            if ($spread) {
                $argText[$index] = $this.Src($argument, 2000)
                $dynamic = $true
            }
            elseif ($null -ne $value.Text) {
                $arguments[$index] = $value.Text
                $argText[$index] = $this.Src($argument, 2000)
            }
            elseif ($null -ne $value.List) {
                if ($null -eq $listArgs) { $listArgs = [object[]]::new($count) }
                $listArgs[$index] = $value.List
                if ($value.Fixed) {
                    $joined = $value.List -join ' '
                    $arguments[$index] = $joined
                    $argText[$index] = $joined
                }
                else {
                    $argText[$index] = $this.Src($argument, 2000)
                    $dynamic = $true
                }
            }
            elseif ($null -ne $value.Obj) {
                $this.Named($named, $namedText, $value, '', 0)
                $argText[$index] = $this.Src($argument, 2000)
                if (-not $value.Fixed) { $dynamic = $true }
            }
            else {
                $argText[$index] = $this.Src($argument, 2000)
                if ($value.Fn) {
                    # a declared function handed over as a callback
                    if ($value.Pending) {
                        if ($null -eq $functions) { $functions = [System.Collections.ArrayList]::new() }
                        $null = $functions.Add($value)
                    }
                }
                else { $dynamic = $true }
            }
            $index++
        }
        $first = if ($count -gt 0) { $values[0] } else { $this.Nothing }

        # --- what the call gives back ---
        $result = @{}
        $extra = $null        # labels of the result that are not inputs of the call
        $special = $this.SpecialCalls[$lname]
        if ($null -ne $target.Resolver) {
            # resolve(x) inside new Promise(...): the promise carries what x carries
            $target.Resolver.Taint = $this.Join($target.Resolver.Taint, $taint)
        }
        if ($null -ne $special) {
            switch -CaseSensitive ($special) {
                'require' {
                    if ($null -ne $first.Text) {
                        # (a name put together, require('child_' + 'process'), is in $taint already
                        # and stays with the module: every call through it carries it)
                        $result.Name = $this.ModuleName($first.Text)
                        $result.Module = $true
                    }
                    break
                }
                'charcode' {
                    $builder = [System.Text.StringBuilder]::new()
                    $ok = $count -gt 0
                    foreach ($value in $values) {
                        $point = 0
                        if ($value.Kind -ceq 'number' -and [int]::TryParse($value.Text, [ref]$point) -and $point -ge 0 -and $point -le 0x10FFFF -and ($point -lt 0xD800 -or $point -gt 0xDFFF)) {
                            $builder.Append([char]::ConvertFromUtf32($point))
                        }
                        else {
                            $ok = $false
                            break
                        }
                    }
                    if ($ok) {
                        $result.Text = $builder.ToString()
                        $result.Kind = 'string'
                        $result.Built = $true
                        $this.StringSink.Add([pscustomobject]@{ Value = $result.Text; Line = ($anchor.Location.Start.Line + $this.Shift) })
                    }
                    $extra = $this.TAssembled
                    break
                }
                'atob' {
                    $extra = $this.TDecode
                    if ($null -ne $first.Text) {
                        $decoded = $this.Decode($first.Text, 'base64', $true)
                        if ($null -ne $decoded) {
                            $result.Text = $decoded
                            $result.Kind = 'string'
                            $result.Built = $true
                        }
                    }
                    break
                }
                'bufferfrom' {
                    $encoding = if ($count -gt 1 -and $null -ne $values[1].Text) { $values[1].Text.ToLowerInvariant() } else { '' }
                    if ($encoding -in 'base64', 'base64url', 'hex') {
                        $extra = $this.TDecode
                        if ($null -ne $first.Text) {
                            $decoded = $this.Decode($first.Text, $(if ($encoding -eq 'hex') { 'hex' } else { 'base64' }), $false)
                            if ($null -ne $decoded) {
                                $result.Text = $decoded
                                $result.Kind = 'string'
                                $result.Built = $true
                            }
                        }
                    }
                    elseif ($null -ne $first.Text -and $first.Kind -ceq 'string' -and ($count -eq 1 -or $encoding -in 'utf8', 'utf-8', 'latin1', 'binary', 'ascii')) {
                        $result.Text = $first.Text
                        $result.Kind = 'string'
                    }
                    break
                }
                'unescape' {
                    $extra = $this.TDecode
                    if ($null -ne $first.Text) {
                        try {
                            $result.Text = [uri]::UnescapeDataString($first.Text)
                            $result.Kind = 'string'
                            $result.Built = $true
                        }
                        catch { $result.Remove('Text') }
                    }
                    break
                }
                'decodeuri' {
                    # decodeURIComponent(escape(x)) is the old way to decode bytes; on its own it is not decoding
                    $inner = if ($count -gt 0) { $argList[0] } else { $null }
                    if ($null -ne $inner -and $inner.TypeText -ceq 'CallExpression' -and $inner.Callee.TypeText -ceq 'Identifier' -and $inner.Callee.Name -ceq 'escape') { $extra = $this.TDecode }
                    if ($null -ne $first.Text) {
                        try {
                            $result.Text = [uri]::UnescapeDataString($first.Text)
                            $result.Kind = 'string'
                            if ($result.Text -cne $first.Text) {
                                $result.Built = $true
                                if ($this.Written($argList[0])) { $extra = $this.Join($extra, $this.TAssembled) }   # decodeURIComponent('%65val')
                            }
                        }
                        catch { $result.Remove('Text') }
                    }
                    break
                }
                'download' { $extra = $this.TDownload; break }
                'clipboard' { $extra = $this.TClipboard; break }
                'alias' {
                    # promisify(f) and Object.freeze(x) stand for their argument
                    if ($lname -ceq 'object.freeze' -or $lname -ceq 'promisify' -or $isModule) {
                        if ($null -ne $first.Name) {
                            $result.Name = $first.Name
                            if ($first.Module) { $result.Module = $true }
                        }
                        if ($null -ne $first.Obj) {
                            $result.Obj = $first.Obj
                            $result.ObjSrc = $first.ObjSrc
                            $result.Fixed = $first.Fixed
                            if ($null -ne $first.EnvTaint) { $result.EnvTaint = $true }
                        }
                    }
                    break
                }
                'aliasroot' {
                    # axios.create(...) is used like axios itself
                    if ($isModule) {
                        $result.Name = $name.Substring(0, $name.LastIndexOf('.'))
                        $result.Module = $true
                    }
                    break
                }
                'home' {
                    if ($isModule) {
                        $result.Text = '~'
                        $result.Kind = 'string'
                    }
                    break
                }
                'pathjoin' {
                    if ($isModule -and $count -gt 0) {
                        $builder = [System.Text.StringBuilder]::new()
                        $ok = $true
                        $rooted = $false
                        foreach ($value in $values) {
                            if ($null -eq $value.Text -or $value.Kind -cne 'string') {
                                $ok = $false
                                break
                            }
                            $part = $value.Text
                            if ($builder.Length -gt 0) { $part = $part.TrimStart('/', '\') }
                            $trimmed = $part.TrimEnd('/', '\')
                            if ($trimmed.Length -eq 0) {
                                if ($part.Length -gt 0 -and $builder.Length -eq 0) { $rooted = $true }   # path.join('/', 'etc')
                                continue
                            }
                            if ($builder.Length -gt 0) { $builder.Append('/') }
                            $builder.Append($trimmed)
                        }
                        if ($ok) {
                            $result.Text = $(if ($rooted) { '/' } else { '' }) + $builder.ToString()
                            $result.Kind = 'string'
                            $result.Built = $true
                        }
                    }
                    break
                }
            }
        }
        elseif ($null -ne $prop) {
            $method = $this.MethodKinds[$prop]
            if ($null -eq $method -and $prop.StartsWith('acquireToken', [System.StringComparison]::Ordinal)) { $method = 'acquire' }
            if ($null -ne $method) {
                switch -CaseSensitive ($method) {
                    'join' {
                        if ($null -ne $recv.List -and $recv.Fixed -and ($count -eq 0 -or $null -ne $first.Text)) {
                            $separator = if ($count -eq 0) { ',' } else { $first.Text }
                            $result.Text = $recv.List -join $separator
                            $result.Kind = 'string'
                            if ($recv.List.Count -gt 1) {
                                $result.Built = $true
                                # an array literal or single characters joined with nothing in between: a word put together
                                if ($separator.Length -eq 0 -and ($recv.Chars -or $callee.Object.TypeText -ceq 'ArrayExpression')) { $extra = $this.TAssembled }
                                if ($result.Text.Length -gt 0) { $this.StringSink.Add([pscustomobject]@{ Value = $result.Text; Line = ($anchor.Location.Start.Line + $this.Shift) }) }
                            }
                        }
                        break
                    }
                    'split' {
                        if ($null -ne $recv.Text -and $recv.Kind -ceq 'string' -and $null -ne $first.Text -and $first.Kind -ceq 'string' -and $recv.Text.Length -le 10000) {
                            if ($first.Text.Length -eq 0) {
                                $characters = $recv.Text.ToCharArray()
                                $list = [object[]]::new($characters.Length)
                                for ($i = 0; $i -lt $characters.Length; $i++) { $list[$i] = [string]$characters[$i] }
                                $result.List = $list
                                $result.Chars = $true
                            }
                            else { $result.List = [object[]]$recv.Text.Split([string[]]@($first.Text), [System.StringSplitOptions]::None) }
                            $result.Fixed = $true
                        }
                        break
                    }
                    'reverse' {
                        if ($null -ne $recv.List) {
                            $copy = [object[]]$recv.List.Clone()
                            [array]::Reverse($copy)
                            $result.List = $copy
                            $result.Fixed = [bool]$recv.Fixed
                            if ($recv.Chars) {
                                # a string taken apart and turned round: text written backwards
                                $result.Chars = $true
                                $extra = $this.TAssembled
                            }
                        }
                        break
                    }
                    'concat' {
                        if ($null -ne $recv.Text -and $recv.Kind -ceq 'string') {
                            $pieces = @($recv) + $values
                            $inPlace = [System.Collections.ArrayList]::new()
                            $null = $inPlace.Add($this.Written($callee.Object))
                            foreach ($argument in $argList) { $null = $inPlace.Add($this.Written($argument)) }
                            $joined = $this.Pieces($pieces, $inPlace, $true, $anchor.Location.Start.Line + $this.Shift)
                            foreach ($key in 'Text', 'Kind', 'Built', 'Shape') { if ($joined.ContainsKey($key)) { $result[$key] = $joined[$key] } }
                            if ($joined.Taint -ccontains 'assembled') { $extra = $this.TAssembled }
                        }
                        break
                    }
                    'text' {
                        $plain = $count -eq 0 -or ($prop -ceq 'toString' -and $first.Text -in 'utf8', 'utf-8', 'latin1', 'binary', 'ascii')
                        if ($null -ne $recv.Text -and $plain) {
                            if ($prop -ceq 'trim') { $result.Text = $recv.Text.Trim() }
                            elseif ($prop -ceq 'toLowerCase') { $result.Text = $recv.Text.ToLowerInvariant() }
                            elseif ($prop -ceq 'toUpperCase') { $result.Text = $recv.Text.ToUpperInvariant() }
                            else { $result.Text = $recv.Text }
                            $result.Kind = 'string'
                            if ($recv.Built) { $result.Built = $true }
                        }
                        break
                    }
                    'replace' {
                        if ($null -ne $recv.Text -and $recv.Kind -ceq 'string' -and $count -eq 2 -and $first.Kind -ceq 'string' -and $first.Text.Length -gt 0 -and $null -ne $values[1].Text) {
                            $found = $recv.Text.IndexOf($first.Text, [System.StringComparison]::Ordinal)
                            if ($found -lt 0) { $result.Text = $recv.Text }
                            elseif ($prop -ceq 'replaceAll') { $result.Text = $recv.Text.Replace($first.Text, $values[1].Text) }
                            else { $result.Text = $recv.Text.Substring(0, $found) + $values[1].Text + $recv.Text.Substring($found + $first.Text.Length) }
                            $result.Kind = 'string'
                            if ($found -ge 0) {
                                $result.Built = $true
                                if ($this.Written($callee.Object)) { $extra = $this.TAssembled }   # 'evXal'.replace('X', '')
                            }
                        }
                        break
                    }
                    'getToken' {
                        if ($null -ne $recv.Name -and $recv.Name.StartsWith('@azure/identity', [System.StringComparison]::Ordinal)) { $extra = $this.TToken }
                        break
                    }
                    'mutate' {
                        # chunks.push(data): the collection now carries what was put into it
                        if ($callee.Object.TypeText -ceq 'Identifier') {
                            $added = $null
                            foreach ($value in $values) { $added = $this.Join($added, $this.Whole($value)) }
                            $this.AddBindingTaint($callee.Object.Name, $added)
                        }
                        break
                    }
                    'acquire' { $extra = $this.TToken; break }
                }
            }
        }
        if ($isModule) {
            $source = $this.ModuleSources[$lname]
            if ($null -ne $source) { $extra = $this.Join($extra, @($source)) }
            if ($this.FileReaders[$lname] -and $null -ne $first.Text -and $this.Matches($this.CredentialPattern, $first.Text)) {
                # the call that reads a credential file carries the label itself (the rules report
                # that call), and so does what it returns
                $taint = $this.Join($taint, $this.TCredFile)
            }
        }
        if ($null -ne $target.ReturnTaint) { $extra = $this.Join($extra, $target.ReturnTaint) }

        # --- the call itself ---
        $line = $anchor.Location.Start.Line + $this.Shift
        $start = $node.Start
        $prefix = ''
        if ($isMember -and -not $isNew) {
            # in a long chain show the call itself, not the start of the chain
            $objectType = $callee.Object.TypeText
            if ($objectType -ceq 'CallExpression' -or $objectType -ceq 'AwaitExpression' -or ($callee.Property.Start - $start) -gt 80) {
                $start = $callee.Property.Start
                $prefix = if ($callee.Computed) { '[' } else { '.' }
            }
        }
        $length = $node.End - $start
        if ($length -gt (200 - $prefix.Length)) { $length = 200 - $prefix.Length }
        $text = $prefix + $this.Code.Substring($start, $length)
        if ($lname.Length -gt 0) {
            # (a call of a call result, f()(), has no name and is left out; the inner call is there)
            $fact = $this.CallTemplate.PSObject.Copy()
            $fact.Name = $lname
            $fact.Kind = 'function'
            $fact.Args = $arguments
            $fact.ArgText = $argText
            $fact.Named = $named
            $fact.NamedText = $namedText
            if ($null -eq $taint) { $fact.Taint = @() } else { $fact.Taint = $this.Sorted($taint) }
            $fact.Dynamic = $dynamic
            $fact.Line = $line
            $fact.Text = $text
            # NameText: the callee as written; for a method on a value of unknown type the value
            # (the rules look there for a path or address the value was made from)
            $written = if ($isMember -and $lname[0] -ceq [char]'.') { $callee.Object } else { $callee }
            $length = $written.End - $written.Start
            if ($length -gt 200) { $length = 200 }
            $fact.NameText = $this.Code.Substring($written.Start, $length)
            if ($null -ne $listArgs) { $fact.PSObject.Properties.Add([psnoteproperty]::new('ListArgs', $listArgs)) }
            $this.CallSink.Add($fact)
            if ($null -ne $target.Other) {
                # (cond ? eval : run)(x): the same call under the other name it may have
                $other = $fact.PSObject.Copy()
                $other.Name = ([string]$target.Other).ToLowerInvariant()
                $this.CallSink.Add($other)
            }
        }

        $resultTaint = $this.Join($taint, $extra)
        if ($null -ne $procKind) { $resultTaint = $this.Join($resultTaint, $this.Command($procKind, $values, $argList, $named, $taint, $line, $text)) }

        # --- callbacks: their parameters receive what the call produces ---
        if ($null -ne $functions) {
            $firstParam = $null
            $resolver = $null
            if ($special -ceq 'promise' -and $isNew) {
                $resolver = @{ Taint = $null }
                $firstParam = @{ Resolver = $resolver }
            }
            elseif ($prop -ceq 'then' -and $null -ne $recv -and $recv.Module) { $firstParam = $recv }   # import('x').then(m => ...)
            foreach ($function in $functions) {
                if ($function -is [hashtable]) {
                    $this.Finish($function, $resultTaint)
                    $done = $function
                }
                else { $done = $this.Walk($function, $resultTaint, $firstParam, $null) }
                $firstParam = $null
                if ($null -ne $done.ReturnTaint) { $resultTaint = $this.Join($resultTaint, $done.ReturnTaint) }
            }
            if ($null -ne $resolver -and $null -ne $resolver.Taint) { $resultTaint = $this.Join($resultTaint, $resolver.Taint) }
        }

        if ($null -ne $resultTaint) { $result.Taint = $resultTaint }
        if ($isNew -and $null -eq $result.Name -and ($isModule -or $this.TypedGlobals[$lname])) {
            # an instance of a known class keeps the class name: cred.getToken, xhr.responseText
            $result.Name = $name
            $result.Instance = $true
            if ($isModule) { $result.Module = $true }
        }
        return $result
    }
}
