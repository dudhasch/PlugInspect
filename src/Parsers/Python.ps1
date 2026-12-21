# The Python front end. Python source is parsed by Python's own ast module in a helper
# process (pyfacts.py, next to this file); this file starts the helper and turns its answer
# into the common fact model (Facts.ps1).
#
# The helper only parses. It gets the source on standard input, never as a program, and runs
# as `python -I -S` from an empty folder, so no module planted next to an analysed file (a
# json.py, an ast.py) can be imported.

$script:PIPythonHelper = Join-Path $PSScriptRoot 'pyfacts.py'
$script:PIPythonPath = $null
$script:PIPythonSearched = $false
$script:PIPythonTimeoutMs = 20000
# A longer string given to a shell is not read as shell text; that is reported as a parse error.
$script:PIPythonMaxShellText = 200000
# Calls that start a program (names as the helper gives them; the same list is in pyfacts.py).
$script:PIPythonStarters = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
        'os.system', 'os.popen', 'os.posix_spawn', 'os.posix_spawnp'
        'os.execl', 'os.execle', 'os.execlp', 'os.execlpe', 'os.execv', 'os.execve', 'os.execvp', 'os.execvpe'
        'os.spawnl', 'os.spawnle', 'os.spawnlp', 'os.spawnlpe', 'os.spawnv', 'os.spawnve', 'os.spawnvp', 'os.spawnvpe'
        'subprocess.run', 'subprocess.call', 'subprocess.check_call', 'subprocess.check_output', 'subprocess.popen'
        'subprocess.getoutput', 'subprocess.getstatusoutput'
        'asyncio.create_subprocess_shell', 'asyncio.create_subprocess_exec', 'pty.spawn'
    ), [System.StringComparer]::Ordinal)
# Of these, the ones that always hand their string to a shell.
$script:PIPythonShellCalls = @('os.system', 'os.popen', 'subprocess.getoutput', 'subprocess.getstatusoutput', 'asyncio.create_subprocess_shell')

function Invoke-PIPythonProcess {
    <#
    .SYNOPSIS
    Starts a program without a shell, writes text to its standard input and waits for it.
    .OUTPUTS
    Started, TimedOut, ExitCode, Output, Error. A program that runs longer than the time limit
    is killed with its child processes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $FilePath,
        [string[]] $ArgumentList = @(),
        [AllowNull()] [AllowEmptyString()] [string] $InputText = '',
        [int] $TimeoutMs = 20000,
        [string] $WorkingDirectory = ''
    )

    $result = [pscustomobject]@{ Started = $false; TimedOut = $false; ExitCode = -1; Output = ''; Error = '' }
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    $info = [System.Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $FilePath
    foreach ($argument in $ArgumentList) { $info.ArgumentList.Add($argument) }
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardInputEncoding = $utf8
    $info.StandardOutputEncoding = $utf8
    $info.StandardErrorEncoding = $utf8
    if ($WorkingDirectory) { $info.WorkingDirectory = $WorkingDirectory }

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $info
    try {
        try { $null = $process.Start() }
        catch { $result.Error = [string]$_.Exception.Message; return $result }
        $result.Started = $true
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        # both output streams are read while the input is written, so no pipe can fill up and block
        $outTask = $process.StandardOutput.ReadToEndAsync()
        $errTask = $process.StandardError.ReadToEndAsync()
        try {
            $writeTask = $process.StandardInput.WriteAsync([string]$InputText)
            if ($writeTask.Wait($TimeoutMs)) { $process.StandardInput.Close() }
        }
        catch { $null = $_ }     # the program ended before it read everything; its exit code tells
        $left = [Math]::Max(0, $TimeoutMs - [int]$watch.ElapsedMilliseconds)
        if (-not $process.WaitForExit($left)) {
            $result.TimedOut = $true
            try { $process.Kill($true) } catch { $null = $_ }
            $null = $process.WaitForExit(5000)
            return $result
        }
        try { $null = [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($outTask, $errTask), 5000) } catch { $null = $_ }
        $result.ExitCode = $process.ExitCode
        if ($outTask.IsCompletedSuccessfully) { $result.Output = [string]$outTask.Result }
        if ($errTask.IsCompletedSuccessfully) { $result.Error = [string]$errTask.Result }
    }
    finally { $process.Dispose() }
    $result
}

function New-PIPythonWorkFolder {
    # A new, empty folder for the helper to run in.
    $folder = Join-Path ([System.IO.Path]::GetTempPath()) ('pluginspect-py-' + [guid]::NewGuid().ToString('N'))
    $null = [System.IO.Directory]::CreateDirectory($folder)
    $folder
}

function Remove-PIPythonWorkFolder {
    # Removes the folder only when it is still empty: nothing of value is ever in it.
    param([string] $Path)
    if (-not $Path) { return }
    try { [System.IO.Directory]::Delete($Path, $false) } catch { $null = $_ }
}

function Get-PIPython {
    <#
    .SYNOPSIS
    The path of a Python 3.8 or later interpreter, or $null when none is installed.
    .DESCRIPTION
    Tries python3, python and the py launcher, in this order, and asks each candidate for its
    version and its real path. A candidate that does not answer is skipped: this is how the
    Windows Store placeholder (a python3.exe under WindowsApps that prints nothing) is told
    from a real interpreter. The answer is kept for the session.
    .PARAMETER Force
    Search again instead of using the answer kept from before.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([switch] $Force)

    if ($script:PIPythonSearched -and -not $Force) { return $script:PIPythonPath }
    $script:PIPythonPath = $null
    $probe = 'import sys; sys.stdout.write("%d.%d\n%s" % (sys.version_info[0], sys.version_info[1], sys.executable))'
    $candidates = @(
        @{ Name = 'python3'; Arguments = @() }
        @{ Name = 'python'; Arguments = @() }
        @{ Name = 'py'; Arguments = @('-3') }
    )
    $folder = New-PIPythonWorkFolder
    try {
        :search foreach ($candidate in $candidates) {
            foreach ($command in @(Get-Command -Name $candidate.Name -CommandType Application -ErrorAction Ignore)) {
                $file = [string]$command.Source
                # a .bat or .cmd shim would be run by cmd.exe, and no shell is used here
                if (-not $file -or [System.IO.Path]::GetExtension($file) -in '.bat', '.cmd', '.ps1') { continue }
                $run = Invoke-PIPythonProcess -FilePath $file -ArgumentList (@($candidate.Arguments) + @('-I', '-S', '-c', $probe)) -TimeoutMs 10000 -WorkingDirectory $folder
                if (-not $run.Started -or $run.TimedOut -or $run.ExitCode -ne 0) { continue }
                $lines = @($run.Output -split "`r?`n")
                if ($lines.Count -lt 2 -or $lines[0] -notmatch '^(\d{1,3})\.(\d{1,3})$') { continue }
                if ([int]$Matches[1] -ne 3 -or [int]$Matches[2] -lt 8) { continue }
                $path = $lines[1].Trim()
                if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
                $script:PIPythonPath = $path
                break search
            }
        }
    }
    finally { Remove-PIPythonWorkFolder -Path $folder }
    $script:PIPythonSearched = $true
    $script:PIPythonPath
}

function Get-PIPythonJsonValue {
    # A JSON string, true, false or null as a PowerShell value. Strings stay strings: nothing
    # is turned into a date or a number, as ConvertFrom-Json would do.
    param($Element)
    switch ($Element.ValueKind) {
        'String' { return $Element.GetString() }
        'True' { return $true }
        'False' { return $false }
        'Number' { return $Element.GetRawText() }
        default { return $null }
    }
}

function New-PIPythonCommandCall {
    <#
    .SYNOPSIS
    The command calls for the words of a program that Python code starts: one call per wrapper
    (sudo, env ...) and one for the command it starts, as the shell front end does it.
    .PARAMETER Word
    The words; $null where a word is not fixed.
    .PARAMETER WordText
    The text of each word (source text where it is not fixed).
    .PARAMETER Call
    The Python call that starts the program; taint, line and text are taken from it.
    #>
    [CmdletBinding()]
    param([AllowNull()] [object[]] $Word, [AllowNull()] [string[]] $WordText, [Parameter(Mandatory)] $Call)

    $words = @($Word)
    $texts = @($WordText)
    $index = 0
    while ($index -lt $words.Count) {
        $current = $words[$index]
        $name = if ($current -is [string]) { Get-PICommandBaseName $current } else { '' }
        $isWrapper = $name -and ($script:PIShellWrappers -contains $name)
        $end = $words.Count
        if ($isWrapper) {
            $end = $index + 1
            while ($end -lt $words.Count -and $words[$end] -is [string] -and (
                    (Test-PIMatch -Text $words[$end] -Pattern '^(?:-|[A-Za-z_]\w*=)' -CaseSensitive) -or
                    ($name -eq 'timeout' -and (Test-PIMatch -Text $words[$end] -Pattern '^\d+[smhd]?$')) -or
                    ($name -eq 'xargs' -and $words[$end - 1] -is [string] -and (Test-PIMatch -Text $words[$end - 1] -Pattern '^-[IiLnPsdE]$' -CaseSensitive)))) { $end++ }
        }
        $arguments = [System.Collections.Generic.List[object]]::new()
        $argumentText = [System.Collections.Generic.List[string]]::new()
        $dynamic = $current -isnot [string]
        for ($i = $index + 1; $i -lt $end; $i++) {
            $arguments.Add($words[$i])
            $argumentText.Add($(if ($i -lt $texts.Count -and $null -ne $texts[$i]) { [string]$texts[$i] } else { [string]$words[$i] }))
            if ($words[$i] -isnot [string]) { $dynamic = $true }
        }
        $nameText = if ($index -lt $texts.Count -and $null -ne $texts[$index]) { [string]$texts[$index] } else { [string]$current }
        New-PICall -Name $name -Kind command -Arguments $arguments.ToArray() -ArgText $argumentText.ToArray() -Taint $Call.Taint `
            -Dynamic:$dynamic -Line $Call.Line -Text $Call.Text -NameText $nameText
        if (-not $isWrapper) { break }
        $index = $end
    }
}

function Get-PIPythonCommand {
    <#
    .SYNOPSIS
    What a Python call that starts a program starts, as calls of the fact model.
    .DESCRIPTION
    subprocess.run(["curl", "-d", x, u]) gives a command call 'curl'. os.system("curl u | sh")
    and every string that goes to a shell give the calls the shell front end finds in the
    string. A string that does not go to a shell is taken as a command line and split at
    white space.
    .OUTPUTS
    Calls, and for a shell string that could not be read completely one object with the
    property ParseError.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Call, [switch] $NoAlternatives)

    $name = [string]$Call.Name
    if (-not $script:PIPythonStarters.Contains($name)) { return }
    $arguments = @($Call.Args)
    $lists = @($Call.ListArgs)
    $listTexts = @($Call.ListArgText)
    $isExec = $name.StartsWith('os.exec', [System.StringComparison]::Ordinal) -or $name.StartsWith('os.posix_spawn', [System.StringComparison]::Ordinal)
    $isSpawn = $name.StartsWith('os.spawn', [System.StringComparison]::Ordinal)
    # os.spawn*(mode, path, ...): the program is the second argument
    $at = if ($isSpawn) { 1 } else { 0 }
    if ($arguments.Count -le $at) { return }

    if (-not $NoAlternatives) {
        # 'cls' if windows else 'clear': the commands of every value the argument can have, so
        # that a command in the second branch is seen as well
        Get-PIPythonCommand -Call $Call -NoAlternatives
        $choices = @($Call.ArgAlternatives)
        if ($at -lt $choices.Count -and $null -ne $choices[$at]) {
            foreach ($choice in @($choices[$at])) {
                $variant = $Call.PSObject.Copy()
                $variant.Args = [object[]]$arguments.Clone()
                $variant.ListArgs = [object[]]::new($arguments.Count)
                $variant.ListArgText = [object[]]::new($arguments.Count)
                for ($i = 0; $i -lt $arguments.Count; $i++) {
                    if ($i -lt $lists.Count) { $variant.ListArgs[$i] = $lists[$i] }
                    if ($i -lt $listTexts.Count) { $variant.ListArgText[$i] = $listTexts[$i] }
                }
                if ($choice -is [string]) {
                    $variant.Args[$at] = $choice
                    $variant.ListArgs[$at] = $null
                    $variant.ListArgText[$at] = $null
                }
                else {
                    $words = [string[]]@($choice)
                    $variant.Args[$at] = $words -join ' '
                    $variant.ListArgs[$at] = [object[]]$words
                    $variant.ListArgText[$at] = $words
                }
                Get-PIPythonCommand -Call $variant -NoAlternatives
            }
        }
        return
    }
    $list = if ($at -lt $lists.Count) { $lists[$at] } else { $null }

    if ($null -ne $list) {
        if (@($list).Count -eq 0) { return }
        $texts = if ($at -lt $listTexts.Count -and $null -ne $listTexts[$at]) { @($listTexts[$at]) } else { @() }
        New-PIPythonCommandCall -Word @($list) -WordText $texts -Call $Call
        return
    }
    $program = $arguments[$at]
    if ($program -isnot [string] -or [string]::IsNullOrWhiteSpace($program)) { return }

    if ($isExec -or $isSpawn) {
        # the program is a path; its arguments follow as a list (execv) or one by one (execl),
        # in both forms after the name the program is given for itself
        $words = [System.Collections.Generic.List[object]]::new()
        $texts = [System.Collections.Generic.List[string]]::new()
        $words.Add($program); $texts.Add($program)
        $next = $at + 1
        $rest = if ($next -lt $lists.Count) { $lists[$next] } else { $null }
        if ($null -ne $rest) {
            $restTexts = if ($next -lt $listTexts.Count -and $null -ne $listTexts[$next]) { @($listTexts[$next]) } else { @() }
            $items = @($rest)
            for ($i = 1; $i -lt $items.Count; $i++) {
                $words.Add($items[$i])
                $texts.Add($(if ($i -lt $restTexts.Count) { [string]$restTexts[$i] } else { [string]$items[$i] }))
            }
        }
        elseif ($name.StartsWith('os.execl', [System.StringComparison]::Ordinal) -or $name.StartsWith('os.spawnl', [System.StringComparison]::Ordinal)) {
            $last = $arguments.Count - 1
            if ($name.EndsWith('e', [System.StringComparison]::Ordinal)) { $last-- }     # the environment comes last
            $argText = @($Call.ArgText)
            for ($i = $next + 1; $i -le $last; $i++) {
                $words.Add($arguments[$i])
                $texts.Add($(if ($i -lt $argText.Count) { [string]$argText[$i] } else { '' }))
            }
        }
        New-PIPythonCommandCall -Word $words.ToArray() -WordText $texts.ToArray() -Call $Call
        return
    }

    if ($name -eq 'asyncio.create_subprocess_exec') {
        $argText = @($Call.ArgText)
        $texts = @(for ($i = 0; $i -lt $arguments.Count; $i++) { if ($arguments[$i] -is [string]) { $arguments[$i] } elseif ($i -lt $argText.Count) { [string]$argText[$i] } else { '' } })
        New-PIPythonCommandCall -Word $arguments -WordText $texts -Call $Call
        return
    }

    $named = $Call.Named
    $shell = $script:PIPythonShellCalls -contains $name
    if (-not $shell -and $named -and $named.ContainsKey('shell')) {
        # shell=True, or a value that is not fixed: read the string as shell text to be safe
        $value = $named['shell']
        $shell = $value -isnot [string] -or $value -notin 'False', 'None', '0', ''
    }
    if ($shell) {
        if ($program.Length -gt $script:PIPythonMaxShellText) {
            [pscustomobject]@{ ParseError = "a shell command of $($program.Length) characters in a string was not read" }
            return
        }
        $inner = $null
        try { $inner = Get-PIShellFacts -Text $program -LineOffset ($Call.Line - 1) }
        catch { [pscustomobject]@{ ParseError = 'the shell command in a string could not be read' }; return }
        foreach ($problem in @($inner.ParseErrors)) {
            if ($problem) { [pscustomobject]@{ ParseError = "shell command in a string: $($problem.Message)" } }
        }
        foreach ($command in @($inner.Calls)) {
            if (-not $command) { continue }
            # what flows into the Python call flows into the command line it runs
            $command.Taint = @(@($command.Taint) + @($Call.Taint) | Where-Object { $_ } | Sort-Object -Unique)
            $command
        }
        return
    }
    # no shell: a command line, split at white space
    $words = @($program.Split([char[]]@(' ', "`t", "`r", "`n"), [System.StringSplitOptions]::RemoveEmptyEntries))
    if ($words.Count) { New-PIPythonCommandCall -Word $words -WordText $words -Call $Call }
}

function Get-PIPythonFacts {
    <#
    .SYNOPSIS
    Parses Python text and returns the common fact model, or $null when Python is not installed.
    .DESCRIPTION
    Beyond the common model each call of kind 'function' has:
      ListArgs      per positional argument: the items of a list or tuple written in the code
                    (literal text, $null for an item that is not fixed), or $null when the
                    argument is not such a list. Args and ArgText hold the items joined by a
                    space (Args only when every item is fixed).
      ListArgText   the same shape, with the source text for items that are not fixed.
      ArgAssembled  per positional argument: $true when its literal was put together from
                    pieces ('a' + 'b', '%s' % ..., chr(...), a decoded literal).
      ArgAlternatives  per positional argument: $null, or the other values of an argument
                    written as a choice between fixed values ('cls' if windows else 'clear',
                    CMD or 'clear'). Args holds the first value and the argument does not count
                    as dynamic; each other value is a string, or a string array for a list. For
                    calls that start a program the commands of every value are added. For exec,
                    eval and compile such an argument stays not fixed.
    Facts.Extra.Encoding holds the encoding a coding line declares, when there is one.
    .PARAMETER Text
    The Python source.
    .PARAMETER LineOffset
    Added to every line, for code embedded in a larger file.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text, [int] $LineOffset = 0)

    $python = Get-PIPython
    if (-not $python) { return $null }
    $facts = New-PIFacts -Language 'Python'
    $fail = { param([string] $Message) $facts.ParseErrors.Add([pscustomobject]@{ Line = 1 + $LineOffset; Message = $Message }) }

    $folder = $null
    $run = $null
    try {
        $folder = New-PIPythonWorkFolder
        $run = Invoke-PIPythonProcess -FilePath $python -ArgumentList @('-I', '-S', $script:PIPythonHelper, $script:PICredentialPath) `
            -InputText $Text -TimeoutMs $script:PIPythonTimeoutMs -WorkingDirectory $folder
    }
    catch { & $fail "the Python helper could not be run: $($_.Exception.Message)"; return $facts }
    finally { Remove-PIPythonWorkFolder -Path $folder }

    if (-not $run.Started) { & $fail "Python could not be started: $($run.Error)"; return $facts }
    if ($run.TimedOut) { & $fail "timed out: the Python parser did not finish within $([int]($script:PIPythonTimeoutMs / 1000)) seconds"; return $facts }
    if ($run.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($run.Output)) {
        $detail = @(([string]$run.Error).Trim() -split "`r?`n" | Where-Object { $_ })
        $last = if ($detail.Count) { [string]$detail[-1] } else { '' }
        if ($last.Length -gt 200) { $last = $last.Substring(0, 200) }
        & $fail ("the Python parser failed (exit code $($run.ExitCode))" + $(if ($last) { ": $last" } else { '' }))
        return $facts
    }

    $document = $null
    try { $document = [System.Text.Json.JsonDocument]::Parse([string]$run.Output) }
    catch { & $fail 'the Python parser gave an answer that cannot be read'; return $facts }
    try {
        $root = $document.RootElement
        $element = [System.Text.Json.JsonElement]::new()
        $part = [System.Text.Json.JsonElement]::new()

        if ($root.TryGetProperty('errors', [ref]$element)) {
            foreach ($item in $element.EnumerateArray()) {
                $facts.ParseErrors.Add([pscustomobject]@{
                        Line    = [Math]::Max(1, $item.GetProperty('line').GetInt32()) + $LineOffset
                        Message = $item.GetProperty('message').GetString()
                    })
            }
        }
        if ($root.TryGetProperty('encoding', [ref]$element) -and $element.ValueKind -eq 'String') { $facts.Extra.Encoding = $element.GetString() }
        if ($root.TryGetProperty('strings', [ref]$element)) {
            foreach ($item in $element.EnumerateArray()) {
                $facts.Strings.Add([pscustomobject]@{ Value = $item.GetProperty('value').GetString(); Line = $item.GetProperty('line').GetInt32() + $LineOffset })
            }
        }
        if ($root.TryGetProperty('calls', [ref]$element)) {
            foreach ($item in $element.EnumerateArray()) {
                $arguments = [System.Collections.Generic.List[object]]::new()
                foreach ($value in $item.GetProperty('args').EnumerateArray()) { $arguments.Add((Get-PIPythonJsonValue $value)) }
                $argText = [System.Collections.Generic.List[string]]::new()
                foreach ($value in $item.GetProperty('argtext').EnumerateArray()) { $argText.Add([string]$value.GetString()) }
                # the helper leaves out what is empty: lists, assembled flags, named arguments, taint, dynamic
                $count = $arguments.Count
                $listArgs = [object[]]::new($count)
                $listText = [object[]]::new($count)
                $assembled = [bool[]]::new($count)
                if ($item.TryGetProperty('listargs', [ref]$part)) {
                    $index = 0
                    foreach ($value in $part.EnumerateArray()) {
                        if ($index -lt $count -and $value.ValueKind -eq 'Array') {
                            $items = [System.Collections.Generic.List[object]]::new()
                            foreach ($entry in $value.EnumerateArray()) { $items.Add((Get-PIPythonJsonValue $entry)) }
                            $listArgs[$index] = $items.ToArray()
                        }
                        $index++
                    }
                }
                if ($item.TryGetProperty('listtext', [ref]$part)) {
                    $index = 0
                    foreach ($value in $part.EnumerateArray()) {
                        if ($index -lt $count -and $value.ValueKind -eq 'Array') {
                            $items = [System.Collections.Generic.List[string]]::new()
                            foreach ($entry in $value.EnumerateArray()) { $items.Add([string]$entry.GetString()) }
                            $listText[$index] = $items.ToArray()
                        }
                        $index++
                    }
                }
                if ($item.TryGetProperty('argasm', [ref]$part)) {
                    $index = 0
                    foreach ($value in $part.EnumerateArray()) { if ($index -lt $count) { $assembled[$index] = $value.ValueKind -eq 'True' }; $index++ }
                }
                $alternatives = [object[]]::new($count)
                if ($item.TryGetProperty('alts', [ref]$part)) {
                    $index = 0
                    foreach ($value in $part.EnumerateArray()) {
                        if ($index -lt $count -and $value.ValueKind -eq 'Array') {
                            $items = [System.Collections.Generic.List[object]]::new()
                            foreach ($entry in $value.EnumerateArray()) {
                                if ($entry.ValueKind -eq 'Array') {
                                    $words = [System.Collections.Generic.List[string]]::new()
                                    foreach ($word in $entry.EnumerateArray()) { $words.Add([string]$word.GetString()) }
                                    $items.Add($words.ToArray())
                                }
                                elseif ($entry.ValueKind -eq 'String') { $items.Add($entry.GetString()) }
                            }
                            $alternatives[$index] = $items.ToArray()
                        }
                        $index++
                    }
                }
                $named = @{}
                $namedText = @{}
                if ($item.TryGetProperty('named', [ref]$part)) {
                    foreach ($property in $part.EnumerateObject()) { $named[$property.Name] = Get-PIPythonJsonValue $property.Value }
                }
                if ($item.TryGetProperty('namedtext', [ref]$part)) {
                    foreach ($property in $part.EnumerateObject()) { $namedText[$property.Name] = [string]$property.Value.GetString() }
                }
                $taint = [System.Collections.Generic.List[string]]::new()
                if ($item.TryGetProperty('taint', [ref]$part)) {
                    foreach ($value in $part.EnumerateArray()) { $taint.Add($value.GetString()) }
                }
                $dynamic = $item.TryGetProperty('dynamic', [ref]$part) -and $part.ValueKind -eq 'True'

                $call = New-PICall -Name $item.GetProperty('name').GetString() -Kind function -Arguments $arguments.ToArray() -ArgText $argText.ToArray() `
                    -Named $named -NamedText $namedText -Taint $taint.ToArray() -Dynamic:$dynamic `
                    -Line ($item.GetProperty('line').GetInt32() + $LineOffset) -Text $item.GetProperty('text').GetString() -NameText $item.GetProperty('nametext').GetString()
                $call.PSObject.Properties.Add([psnoteproperty]::new('ListArgs', $listArgs))
                $call.PSObject.Properties.Add([psnoteproperty]::new('ListArgText', $listText))
                $call.PSObject.Properties.Add([psnoteproperty]::new('ArgAssembled', $assembled))
                $call.PSObject.Properties.Add([psnoteproperty]::new('ArgAlternatives', $alternatives))
                $facts.Calls.Add($call)

                if (-not $script:PIPythonStarters.Contains($call.Name)) { continue }
                foreach ($command in @(Get-PIPythonCommand -Call $call)) {
                    if (-not $command) { continue }
                    if ($command.PSObject.Properties['ParseError']) {
                        $facts.ParseErrors.Add([pscustomobject]@{ Line = $call.Line; Message = [string]$command.ParseError })
                    }
                    else { $facts.Calls.Add($command) }
                }
            }
        }
    }
    catch { & $fail "the answer of the Python parser could not be used: $($_.Exception.Message)" }
    finally { $document.Dispose() }
    $facts
}
