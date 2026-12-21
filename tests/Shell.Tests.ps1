# Tests of the shell front end: the command-level parser (src/Parsers/Shell.ps1) and the facts
# made from it (Get-PIShellFacts in src/Parsers/Facts.ps1).
# Every input is an inline string of harmless commands. Hosts are under .example. Nothing here
# is run by a shell: the text only goes through the parser. The rules that read these facts
# are tested in Behaviour.Tests.ps1.

BeforeAll {
    . (Join-Path $PSScriptRoot 'Helpers.ps1')

    function Get-ShCommand {
        # The simple commands of a piece of shell text, given as lines.
        param([Parameter(Mandatory)] [AllowEmptyString()] [string[]] $Line, [int] $LineOffset = 0)
        @((ConvertFrom-PIShell -Text ($Line -join "`n") -LineOffset $LineOffset).Commands)
    }

    function Get-ShWord {
        # The values of the words of every command, each command as 'word|word|word'.
        param([Parameter(Mandatory)] [AllowEmptyString()] [string[]] $Line)
        @(Get-ShCommand -Line $Line | ForEach-Object { ($_.Words | ForEach-Object Value) -join '|' })
    }

    function Get-ShCall {
        # The calls of a piece of shell text; with -Name only those of one name.
        param([Parameter(Mandatory)] [AllowEmptyString()] [string[]] $Line, [string] $Name, [string] $Kind = 'command')
        $facts = Get-PIShellFacts -Text ($Line -join "`n")
        @($facts.Calls | Where-Object { $_.Kind -eq $Kind -and (-not $PSBoundParameters.ContainsKey('Name') -or $_.Name -eq $Name) })
    }
}

Describe 'ConvertFrom-PIShell: the shape of the result' {
    It 'returns commands, an empty error and the functions for plain text' {
        $parsed = ConvertFrom-PIShell -Text 'git status --short'
        $parsed.Error | Should -BeNullOrEmpty
        $parsed.Commands.Count | Should -Be 1
        $parsed.Functions.Count | Should -Be 0
        $command = $parsed.Commands[0]
        @($command.Words | ForEach-Object Value) | Should -Be @('git', 'status', '--short')
        $command.Line | Should -Be 1
        $command.Text | Should -Be 'git status --short'
        $command.Position | Should -Be 0
        $command.Parent | Should -Be -1
        $command.HereDoc | Should -BeNullOrEmpty
        $command.Redirects.Count | Should -Be 0
        $command.Assignments.Count | Should -Be 0
    }

    It 'returns nothing for empty text, blank lines and comments' {
        (ConvertFrom-PIShell -Text '').Commands.Count | Should -Be 0
        (ConvertFrom-PIShell -Text "`n`n   `n").Commands.Count | Should -Be 0
        (ConvertFrom-PIShell -Text "# only a comment`n  # and another").Commands.Count | Should -Be 0
    }

    It 'reads Windows line ends like Unix ones' {
        $commands = @((ConvertFrom-PIShell -Text "echo a`r`necho b`r`n").Commands)
        $commands.Count | Should -Be 2
        @($commands[1].Words | ForEach-Object Value) | Should -Be @('echo', 'b')
        $commands[1].Line | Should -Be 2
    }

    It 'gives every command its own id, in source order' {
        $commands = Get-ShCommand 'echo a; echo b', 'echo c'
        @($commands | ForEach-Object Id) | Should -Be @(0, 1, 2)
    }
}

Describe 'ConvertFrom-PIShell: quoting' {
    It 'keeps the text of single quotes as it is' {
        $command = (Get-ShCommand 'echo ''a  b'' ''$HOME'' ''x"y''')[0]
        @($command.Words | ForEach-Object Value) | Should -Be @('echo', 'a  b', '$HOME', 'x"y')
        @($command.Words | Where-Object { -not $_.Literal }).Count | Should -Be 0
    }

    It 'takes double quotes off and keeps the words whole' {
        Get-ShWord 'echo "a  b" "c"' | Should -Be 'echo|a  b|c'
    }

    It 'marks a double-quoted word with a variable as not fixed' {
        $word = (Get-ShCommand 'echo "$HOME/x"')[0].Words[1]
        $word.Value | Should -Be '$HOME/x'
        $word.Literal | Should -BeFalse
        $word.Quoted | Should -BeTrue
    }

    It 'handles the escapes of double quotes' {
        $word = (Get-ShCommand 'echo "a\"b\$c\\d\`e\nf"')[0].Words[1]
        $word.Value | Should -Be 'a"b$c\d`e\nf'
        $word.Literal | Should -BeTrue
    }

    It 'decodes the escapes of dollar-single quotes' {
        $word = (Get-ShCommand 'echo $''a\tb\x41\101\u0042\\\''\n''')[0].Words[1]
        $word.Value | Should -Be "a`tbAAB\'`n"
        $word.Literal | Should -BeTrue
    }

    It 'takes a backslash off the character it protects' {
        Get-ShWord 'echo a\ b \$HOME \"q\" \;' | Should -Be 'echo|a b|$HOME|"q"|;'
        (Get-ShCommand 'echo \$HOME')[0].Words[1].Literal | Should -BeTrue
    }

    It 'keeps an empty quoted string as a word' {
        $command = (Get-ShCommand 'printf ''%s'' "" ''''')[0]
        $command.Words.Count | Should -Be 4
        $command.Words[2].Value | Should -Be ''
        $command.Words[3].Value | Should -Be ''
    }

    It 'reads a quoted string over several lines as one word' {
        $commands = Get-ShCommand 'echo "one', 'two"', 'echo after'
        $commands.Count | Should -Be 2
        $commands[0].Words[1].Value | Should -Be "one`ntwo"
        $commands[1].Line | Should -Be 3
    }

    It 'does not hang on a quote that is never closed' {
        $commands = Get-ShCommand 'echo ''never closed', 'echo next'
        $commands.Count | Should -Be 1
        $commands[0].Words[1].Value | Should -Be "never closed`necho next"
        (Get-ShCommand 'echo "never closed').Count | Should -Be 1
        (Get-ShCommand 'echo $''never closed').Count | Should -Be 1
    }

    It 'does not split or expand on characters inside quotes' {
        Get-ShWord 'echo "a; b | c && d > e" ''f # g''' | Should -Be 'echo|a; b | c && d > e|f # g'
    }
}

Describe 'ConvertFrom-PIShell: words glued from parts, and Obscured' {
    It 'joins quoted and bare parts into one word' {
        Get-ShWord 'echo a"b c"d''e f''g' | Should -Be 'echo|ab cde fg'
        Get-ShWord 'tool --name="my value" --dir=''/opt/x y''' | Should -Be 'tool|--name=my value|--dir=/opt/x y'
    }

    It 'marks <Text> as obscured and reads it as <Value>' -ForEach @(
        @{ Text = 'c""url'; Value = 'curl' }, @{ Text = 'w''g''et'; Value = 'wget' }, @{ Text = 'cu"r"l'; Value = 'curl' }
        @{ Text = 'who\ami'; Value = 'whoami' }, @{ Text = '$''\x63url'''; Value = 'curl' }, @{ Text = 'ba''''sh'; Value = 'bash' }
    ) {
        $word = (Get-ShCommand "$Text --version")[0].Words[0]
        $word.Value | Should -Be $Value
        $word.Obscured | Should -BeTrue
    }

    It 'does not mark <Text> as obscured' -ForEach @(
        @{ Text = 'git' }, @{ Text = './configure' }, @{ Text = '"$HOME/bin/tool"' }, @{ Text = '"$HOME"/bin/tool' }, @{ Text = '''/opt/my tools/run''' }
        @{ Text = '"${TOOL_DIR}"/run.sh' }, @{ Text = '\ls' }, @{ Text = '/usr/local/bin/tool' }, @{ Text = '"C:\Program Files\Git\bin\git.exe"' }
    ) {
        (Get-ShCommand "$Text --version")[0].Words[0].Obscured | Should -BeFalse
    }

    It 'gives the call the plain name and the Obscured flag' {
        $call = (Get-ShCall 'c""url -s https://a.example/x')[0]
        $call.Name | Should -Be 'curl'
        $call.Obscured | Should -BeTrue
        $call.Args | Should -Be @('-s', 'https://a.example/x')
        (Get-ShCall 'curl -s "https://a.example/x"')[0].Obscured | Should -BeFalse
    }

    It 'keeps the source text of a word in Raw' {
        $word = (Get-ShCommand 'echo a"b c"$d')[0].Words[1]
        $word.Raw | Should -Be 'a"b c"$d'
        $word.Value | Should -Be 'ab c$d'
    }
}

Describe 'ConvertFrom-PIShell: comments and line continuations' {
    It 'drops a comment at the end of a line and a line that is a comment' {
        Get-ShWord '# first', 'echo a # trailing', '   # indented', 'echo b' | Should -Be @('echo|a', 'echo|b')
    }

    It 'keeps a hash sign inside a word' {
        Get-ShWord 'echo a#b issue#12 "#c"' | Should -Be 'echo|a#b|issue#12|#c'
    }

    It 'does not read quotes or substitutions inside a comment' {
        $commands = Get-ShCommand '# it''s only a comment with $(rm -rf x) and "one quote', 'echo ok'
        $commands.Count | Should -Be 1
        @($commands[0].Words | ForEach-Object Value) | Should -Be @('echo', 'ok')
        $commands[0].Line | Should -Be 2
    }

    It 'joins lines that end in a backslash' {
        $commands = Get-ShCommand 'curl -s \', '  -o out.txt \', '  https://a.example/x', 'echo after'
        $commands.Count | Should -Be 2
        @($commands[0].Words | ForEach-Object Value) | Should -Be @('curl', '-s', '-o', 'out.txt', 'https://a.example/x')
        $commands[0].Line | Should -Be 1
        $commands[1].Line | Should -Be 4
    }

    It 'joins a word that is continued on the next line' {
        Get-ShWord 'echo ab\', 'cd' | Should -Be 'echo|abcd'
    }
}

Describe 'ConvertFrom-PIShell: lists and pipelines' {
    It 'splits on <Separator>' -ForEach @(
        @{ Separator = ';' }, @{ Separator = '&&' }, @{ Separator = '||' }, @{ Separator = '&' }, @{ Separator = "`n" }
    ) {
        $commands = Get-ShCommand "echo a $Separator echo b"
        $commands.Count | Should -Be 2
        @($commands[1].Words | ForEach-Object Value) | Should -Be @('echo', 'b')
        $commands[0].Pipeline | Should -Not -Be $commands[1].Pipeline
        $commands[0].Position | Should -Be 0
        $commands[1].Position | Should -Be 0
        $commands[0].Text | Should -Be 'echo a'
    }

    It 'keeps the commands of a pipeline together, with their position' {
        $commands = Get-ShCommand 'cat a.txt | grep x | sort -u'
        $commands.Count | Should -Be 3
        @($commands | ForEach-Object Pipeline | Sort-Object -Unique).Count | Should -Be 1
        @($commands | ForEach-Object Position) | Should -Be @(0, 1, 2)
        @($commands | ForEach-Object { $_.Words[0].Value }) | Should -Be @('cat', 'grep', 'sort')
    }

    It 'reads |& as a pipe' {
        $commands = Get-ShCommand 'make |& tee build.log'
        $commands.Count | Should -Be 2
        $commands[1].Position | Should -Be 1
        @($commands[1].Words | ForEach-Object Value) | Should -Be @('tee', 'build.log')
    }

    It 'starts a new pipeline after && inside a line of pipes' {
        $commands = Get-ShCommand 'a | b && c | d'
        @($commands | ForEach-Object Position) | Should -Be @(0, 1, 0, 1)
        $commands[1].Pipeline | Should -Not -Be $commands[2].Pipeline
        $commands[2].Pipeline | Should -Be $commands[3].Pipeline
    }

    It 'continues a pipeline on the next line after a pipe sign' {
        $commands = Get-ShCommand 'cat a.txt |', '  grep x'
        $commands.Count | Should -Be 2
        $commands[1].Position | Should -Be 1
        $commands[1].Line | Should -Be 2
        $commands[1].Text | Should -Be 'grep x'
        $commands[1].Pipeline | Should -Be $commands[0].Pipeline
    }

    It 'continues a pipeline over blank lines and comments after a pipe sign' {
        $commands = Get-ShCommand 'cat a.txt | # first', '', '  # then', '  grep x |', 'sort', 'echo after'
        @($commands | ForEach-Object Position) | Should -Be @(0, 1, 2, 0)
        $commands[2].Line | Should -Be 5
        $commands[3].Pipeline | Should -Not -Be $commands[0].Pipeline
    }

    It 'does not continue a pipeline over a line end after a group' {
        $commands = Get-ShCommand 'a | (b)', 'c'
        ($commands | Where-Object { $_.Words[0].Value -eq 'c' }).Position | Should -Be 0
    }

    It 'reads a here-document whose line ends in a pipe sign' {
        $commands = Get-ShCommand 'cat <<EOF |', 'body', 'EOF', '  grep body'
        $commands.Count | Should -Be 2
        $commands[0].HereDoc | Should -Be "body`n"
        @($commands[1].Words | ForEach-Object Value) | Should -Be @('grep', 'body')
        $commands[1].Position | Should -Be 1
        $commands[1].Line | Should -Be 4
    }

    It 'finds the commands of a subshell and of a group' {
        Get-ShWord '(cd build && make install)' | Should -Be @('cd|build', 'make|install')
        Get-ShWord '{ echo a; echo b; }' | Should -Be @('echo|a', 'echo|b')
        Get-ShWord '( echo a ) | ( grep a )', 'echo after' | Should -Be @('echo|a', 'grep|a', 'echo|after')
    }

    It 'reads leading assignments apart from the words' {
        $command = (Get-ShCommand 'LC_ALL=C TZ="UTC" sort file.txt')[0]
        @($command.Words | ForEach-Object Value) | Should -Be @('sort', 'file.txt')
        @($command.Assignments | ForEach-Object Name) | Should -Be @('LC_ALL', 'TZ')
        $command.Assignments[1].Value.Value | Should -Be 'UTC'
    }

    It 'reads a line that only assigns as a command without words' {
        $command = (Get-ShCommand 'NAME="a b"')[0]
        $command.Words.Count | Should -Be 0
        $command.Assignments[0].Name | Should -Be 'NAME'
        $command.Assignments[0].Value.Value | Should -Be 'a b'
        $command.Assignments[0].Value.Literal | Should -BeTrue
    }

    It 'does not take an assignment-like argument for an assignment' {
        $command = (Get-ShCommand 'make CC=gcc install')[0]
        @($command.Words | ForEach-Object Value) | Should -Be @('make', 'CC=gcc', 'install')
        $command.Assignments.Count | Should -Be 0
    }
}

Describe 'ConvertFrom-PIShell: expansions and substitutions' {
    It 'marks a word with <Text> as not fixed and keeps its text' -ForEach @(
        @{ Text = '$HOME' }, @{ Text = '${HOME}' }, @{ Text = '${NAME:-default value}' }, @{ Text = '$1' }, @{ Text = '$@' }, @{ Text = '$?' }
        @{ Text = '$((1 + 2))' }, @{ Text = '${#items[@]}' }
    ) {
        $command = (Get-ShCommand "echo $Text end")[0]
        $command.Words[1].Literal | Should -BeFalse
        $command.Words[1].Value | Should -Be $Text
        $command.Words[-1].Value | Should -Be 'end'
    }

    It 'reads arithmetic expansion without taking it for commands' {
        $commands = Get-ShCommand 'echo $(( (a + b) * 2 )) done'
        $commands.Count | Should -Be 1
        $commands[0].Words[-1].Value | Should -Be 'done'
    }

    It 'takes a lone dollar sign for plain text' {
        $word = (Get-ShCommand 'echo 5$ a$')[0].Words
        $word[1].Value | Should -Be '5$'
        $word[1].Literal | Should -BeTrue
    }

    It 'reads the command of a command substitution' {
        $commands = Get-ShCommand 'echo "today is $(date +%F)" end'
        $commands.Count | Should -Be 2
        $outer = $commands | Where-Object { $_.Words[0].Value -eq 'echo' }
        $inner = $commands | Where-Object { $_.Words[0].Value -eq 'date' }
        @($inner.Words | ForEach-Object Value) | Should -Be @('date', '+%F')
        $inner.Parent | Should -Be $outer.Id
        $inner.SubstKind | Should -Be '$()'
        $outer.Words[1].Literal | Should -BeFalse
        $outer.Words[1].Value | Should -Be 'today is $(...)'
        @($outer.Words[1].Subst) | Should -Contain $inner.Id
        $outer.Words[2].Value | Should -Be 'end'
    }

    It 'reads nested command substitutions' {
        $commands = Get-ShCommand 'echo "$(basename "$(dirname "$(pwd)")")"'
        @($commands | ForEach-Object { $_.Words[0].Value } | Sort-Object) | Should -Be @('basename', 'dirname', 'echo', 'pwd')
        $byName = @{}
        foreach ($command in $commands) { $byName[$command.Words[0].Value] = $command }
        $byName['basename'].Parent | Should -Be $byName['echo'].Id
        $byName['dirname'].Parent | Should -Be $byName['basename'].Id
        $byName['pwd'].Parent | Should -Be $byName['dirname'].Id
    }

    It 'reads a pipeline inside a substitution without joining it to the outer one' {
        $commands = Get-ShCommand 'echo $(cat a | sort) | wc -l'
        $byName = @{}
        foreach ($command in $commands) { $byName[$command.Words[0].Value] = $command }
        $byName['sort'].Position | Should -Be 1
        $byName['cat'].Pipeline | Should -Be $byName['sort'].Pipeline
        $byName['wc'].Pipeline | Should -Be $byName['echo'].Pipeline
        $byName['wc'].Position | Should -Be 1
        $byName['cat'].Pipeline | Should -Not -Be $byName['echo'].Pipeline
    }

    It 'reads backticks as a command substitution' {
        $commands = Get-ShCommand 'echo `git rev-parse HEAD` end'
        $commands.Count | Should -Be 2
        $inner = $commands | Where-Object { $_.Words[0].Value -eq 'git' }
        @($inner.Words | ForEach-Object Value) | Should -Be @('git', 'rev-parse', 'HEAD')
        $inner.SubstKind | Should -Be '``'
        $outer = $commands | Where-Object { $_.Words[0].Value -eq 'echo' }
        $outer.Words[1].Literal | Should -BeFalse
        $outer.Words[2].Value | Should -Be 'end'
    }

    It 'reads process substitution as words with their own commands' {
        $commands = Get-ShCommand 'diff <(sort a.txt) <(sort b.txt)'
        $commands.Count | Should -Be 3
        $outer = $commands | Where-Object { $_.Words[0].Value -eq 'diff' }
        @($outer.Words | ForEach-Object Value) | Should -Be @('diff', '<(...)', '<(...)')
        $outer.Words[1].Literal | Should -BeFalse
        $outer.Redirects.Count | Should -Be 0
        $inner = @($commands | Where-Object { $_.Words[0].Value -eq 'sort' })
        $inner.Count | Should -Be 2
        $inner[0].Parent | Should -Be $outer.Id
        $inner[0].SubstKind | Should -Be '<()'
    }

    It 'reads an assignment from a substitution' {
        $commands = Get-ShCommand 'VERSION=$(git describe --tags)'
        $outer = $commands | Where-Object { $_.Assignments.Count -gt 0 }
        $outer.Assignments[0].Name | Should -Be 'VERSION'
        $outer.Assignments[0].Value.Literal | Should -BeFalse
        @($commands | Where-Object { $_.Words.Count -and $_.Words[0].Value -eq 'git' }).Count | Should -Be 1
    }

    It 'does not hang on a substitution that is never closed' {
        (Get-ShCommand 'echo $(date').Count | Should -BeGreaterThan 0
        (Get-ShCommand 'echo `date').Count | Should -BeGreaterThan 0
        (Get-ShCommand 'echo ${HOME').Count | Should -BeGreaterThan 0
        (Get-ShCommand 'echo $((1 + 2').Count | Should -BeGreaterThan 0
    }
}

Describe 'ConvertFrom-PIShell: redirections' {
    It 'reads <Text> as the redirection <Op> to <Target>' -ForEach @(
        @{ Text = 'echo a > out.txt'; Op = '>'; Target = 'out.txt'; Fd = '' }
        @{ Text = 'echo a >out.txt'; Op = '>'; Target = 'out.txt'; Fd = '' }
        @{ Text = 'echo a >> log.txt'; Op = '>>'; Target = 'log.txt'; Fd = '' }
        @{ Text = 'echo a 2> err.txt'; Op = '>'; Target = 'err.txt'; Fd = '2' }
        @{ Text = 'echo a 2>> err.txt'; Op = '>>'; Target = 'err.txt'; Fd = '2' }
        @{ Text = 'echo a 1> out.txt'; Op = '>'; Target = 'out.txt'; Fd = '1' }
        @{ Text = 'echo a &> all.txt'; Op = '&>'; Target = 'all.txt'; Fd = '' }
        @{ Text = 'echo a &>> all.txt'; Op = '&>'; Target = 'all.txt'; Fd = '' }
        @{ Text = 'echo a >| out.txt'; Op = '>|'; Target = 'out.txt'; Fd = '' }
        @{ Text = 'sort < in.txt'; Op = '<'; Target = 'in.txt'; Fd = '' }
        @{ Text = 'grep x <<< "some text"'; Op = '<<<'; Target = 'some text'; Fd = '' }
        @{ Text = 'echo a > "$OUT/file name.txt"'; Op = '>'; Target = '$OUT/file name.txt'; Fd = '' }
    ) {
        $command = (Get-ShCommand $Text)[0]
        $command.Redirects.Count | Should -Be 1
        $command.Redirects[0].Op | Should -Be $Op
        $command.Redirects[0].Target.Value | Should -Be $Target
        $command.Redirects[0].Fd | Should -Be $Fd
        $command.Words.Count | Should -BeLessOrEqual 2
        $command.Words[0].Value | Should -Not -Match '[<>]'
    }

    It 'reads <Text> as a merge of streams, without a file' -ForEach @(
        @{ Text = 'make 2>&1' }, @{ Text = 'make >&2' }, @{ Text = 'make 1>&2' }, @{ Text = 'make 2>&-' }, @{ Text = 'make <&0' }
    ) {
        $command = (Get-ShCommand "$Text install")[0]
        $command.Redirects.Count | Should -Be 0
        @($command.Words | ForEach-Object Value) | Should -Be @('make', 'install')
    }

    It 'reads several redirections of one command' {
        $command = (Get-ShCommand 'sort < in.txt > out.txt 2> err.txt')[0]
        @($command.Redirects | ForEach-Object Op) | Should -Be @('<', '>', '>')
        @($command.Redirects | ForEach-Object { $_.Target.Value }) | Should -Be @('in.txt', 'out.txt', 'err.txt')
        @($command.Words | ForEach-Object Value) | Should -Be @('sort')
    }

    It 'keeps a digit that belongs to a word' {
        Get-ShWord 'echo version2 > out.txt' | Should -Be 'echo|version2'
        Get-ShWord 'head -n 2 file.txt' | Should -Be 'head|-n|2|file.txt'
    }

    It 'reads a line that only redirects' {
        $command = (Get-ShCommand '> empty.txt')[0]
        $command.Words.Count | Should -Be 0
        $command.Redirects[0].Target.Value | Should -Be 'empty.txt'
    }

    It 'turns redirections into calls of kind redirect' {
        $calls = Get-ShCall 'echo a > out.txt 2>> "$LOG"' -Kind redirect
        $calls.Count | Should -Be 2
        $calls[0].Name | Should -Be '>'
        $calls[0].Args | Should -Be @('out.txt')
        $calls[0].Dynamic | Should -BeFalse
        $calls[1].Name | Should -Be '>>'
        $calls[1].Args[0] | Should -BeNullOrEmpty
        $calls[1].ArgText | Should -Be @('$LOG')
        $calls[1].Dynamic | Should -BeTrue
        (Get-ShCall 'echo a &> all.txt' -Kind redirect)[0].Name | Should -Be '>'
        (Get-ShCall 'sort < in.txt' -Kind redirect)[0].Name | Should -Be '<'
    }
}

Describe 'ConvertFrom-PIShell: here-documents' {
    It 'gives the body of a here-document to its command' {
        $commands = Get-ShCommand 'cat <<EOF', 'line one', '  line $two', 'EOF', 'echo after'
        $commands.Count | Should -Be 2
        $commands[0].HereDoc | Should -Be "line one`n  line `$two`n"
        @($commands[0].Words | ForEach-Object Value) | Should -Be @('cat')
        @($commands[1].Words | ForEach-Object Value) | Should -Be @('echo', 'after')
        $commands[1].Line | Should -Be 5
    }

    It 'reads a here-document with a <Kind> delimiter' -ForEach @(
        @{ Kind = 'single-quoted'; Start = "<<'EOF'" }, @{ Kind = 'double-quoted'; Start = '<<"EOF"' }, @{ Kind = 'escaped'; Start = '<<\EOF' }, @{ Kind = 'spaced'; Start = '<< EOF' }
    ) {
        $commands = Get-ShCommand "cat $Start", 'body $(not a command)', 'EOF', 'echo after'
        $commands.Count | Should -Be 2
        $commands[0].HereDoc | Should -Be "body `$(not a command)`n"
        $commands[1].Words[1].Value | Should -Be 'after'
    }

    It 'ends a <<- here-document at a delimiter behind tabs' {
        $commands = Get-ShCommand 'if true; then', "`tcat <<-EOF", "`t`tindented body", "`tEOF", 'fi', 'echo after'
        $names = @($commands | Where-Object { $_.Words.Count } | ForEach-Object { $_.Words[0].Value })
        $names | Should -Be @('true', 'cat', 'echo')
        ($commands | Where-Object { $_.Words.Count -and $_.Words[0].Value -eq 'cat' }).HereDoc | Should -Be "`t`tindented body`n"
    }

    It 'does not end a << here-document at an indented delimiter' {
        $commands = Get-ShCommand 'cat <<EOF', 'body', '  EOF', 'still body', 'EOF', 'echo after'
        $commands[0].HereDoc | Should -Be "body`n  EOF`nstill body`n"
        $commands[1].Words[1].Value | Should -Be 'after'
    }

    It 'does not read the body as commands' {
        $commands = Get-ShCommand 'cat <<EOF > notes.txt', 'git push --force', 'sudo make install; echo "x" | tee y', 'EOF'
        $commands.Count | Should -Be 1
        $commands[0].Redirects[0].Target.Value | Should -Be 'notes.txt'
    }

    It 'reads the rest of the line after the delimiter' {
        $commands = Get-ShCommand 'cat <<EOF | grep one', 'line one', 'EOF'
        $commands.Count | Should -Be 2
        $commands[0].HereDoc | Should -Be "line one`n"
        @($commands[1].Words | ForEach-Object Value) | Should -Be @('grep', 'one')
        $commands[1].Position | Should -Be 1
    }

    It 'takes a here-document without an end for the rest of the text' {
        $commands = Get-ShCommand 'cat <<EOF', 'one', 'two'
        $commands.Count | Should -Be 1
        $commands[0].HereDoc | Should -Be "one`ntwo`n"
    }

    It 'gives the call the here-document and adds it to the strings' {
        $facts = Get-PIShellFacts -Text "python3 - <<'PY'`nprint(1)`nPY`n"
        $call = $facts.Calls | Where-Object Name -eq 'python3'
        $call.HereDoc | Should -Be "print(1)`n"
        $call.Args | Should -Be @('-')
        @($facts.Strings | ForEach-Object Value) | Should -Contain "print(1)`n"
    }
}

Describe 'ConvertFrom-PIShell: control flow' {
    It 'finds the commands of if, elif and else' {
        Get-ShWord 'if [ -f a.txt ]; then', '  echo yes', 'elif test -d b; then', '  echo dir', 'else', '  echo no', 'fi' |
            Should -Be @('[|-f|a.txt|]', 'echo|yes', 'test|-d|b', 'echo|dir', 'echo|no')
    }

    It 'finds the commands of a one-line if' {
        Get-ShWord 'if grep -q x f; then echo found; fi; echo after' | Should -Be @('grep|-q|x|f', 'echo|found', 'echo|after')
    }

    It 'finds the body of a for loop and skips its word list' {
        Get-ShWord 'for f in a.txt b.txt "c d.txt"; do', '  wc -l "$f"', 'done', 'echo after' | Should -Be @('wc|-l|$f', 'echo|after')
        Get-ShWord 'for f in *.sh; do bash -n "$f"; done' | Should -Be @('bash|-n|$f')
    }

    It 'finds the condition and the body of while and until' {
        Get-ShWord 'while read -r line; do', '  echo "$line"', 'done < input.txt' | Should -Be @('read|-r|line', 'echo|$line', '')
        Get-ShWord 'until ping -c 1 host.example; do sleep 1; done' | Should -Be @('ping|-c|1|host.example', 'sleep|1')
    }

    It 'finds the commands of every branch of case and skips the patterns' {
        Get-ShWord 'case "$1" in', '  start) echo starting ;;', '  stop|halt)', '    echo stopping', '    ;;', '  *) echo usage; exit 1 ;;', 'esac', 'echo after' |
            Should -Be @('echo|starting', 'echo|stopping', 'echo|usage', 'exit|1', 'echo|after')
    }

    It 'finds the commands of a case with parenthesised patterns' {
        Get-ShWord 'case $x in', '  (a) echo one ;;', '  (b) echo two ;;', 'esac' | Should -Be @('echo|one', 'echo|two')
    }

    It 'finds the command after ! and inside [[ ]]' {
        Get-ShWord '! grep -q x f && echo missing' | Should -Be @('grep|-q|x|f', 'echo|missing')
        (Get-ShWord '[[ -n "$x" && "$y" == z* ]] && echo set')[-1] | Should -Be 'echo|set'
    }

    It 'gives the commands inside control flow their lines' {
        $commands = Get-ShCommand 'if true; then', '  for f in a b; do', '    echo "$f"', '  done', 'fi'
        ($commands | Where-Object { $_.Words[0].Value -eq 'echo' }).Line | Should -Be 3
    }

    It 'takes a keyword in argument position for a plain word' {
        Get-ShWord 'echo if then done fi in' | Should -Be 'echo|if|then|done|fi|in'
        Get-ShWord 'git checkout -b for' | Should -Be 'git|checkout|-b|for'
    }

    It 'takes a quoted keyword for a command name' {
        (Get-ShCommand '"if" x')[0].Words[0].Value | Should -Be 'if'
    }
}

Describe 'ConvertFrom-PIShell: function definitions' {
    It 'reads name() { ... } as a definition and its body as commands' {
        $parsed = ConvertFrom-PIShell -Text "log() {`n  printf '%s\n' `"`$*`"`n}`nlog hello"
        @($parsed.Functions) | Should -Be @('log')
        $commands = @($parsed.Commands)
        @($commands | ForEach-Object { $_.Words[0].Value }) | Should -Be @('printf', 'log')
        $commands[0].Line | Should -Be 2
        $commands[1].Line | Should -Be 4
        @($commands[1].Words | ForEach-Object Value) | Should -Be @('log', 'hello')
    }

    It 'reads a one-line definition, with and without spaces' {
        $parsed = ConvertFrom-PIShell -Text 'a(){ echo 1; }; b ( ) { echo 2; }'
        @($parsed.Functions) | Should -Be @('a', 'b')
        @($parsed.Commands | ForEach-Object { ($_.Words | ForEach-Object Value) -join '|' }) | Should -Be @('echo|1', 'echo|2')
    }

    It 'reads the function keyword, with and without parentheses' {
        $parsed = ConvertFrom-PIShell -Text "function die {`n  echo `"`$1`" >&2`n  exit 1`n}`nfunction warn() { echo warn; }`ndie now"
        @($parsed.Functions) | Should -Be @('die', 'warn')
        @($parsed.Commands | ForEach-Object { ($_.Words | ForEach-Object Value) -join '|' }) | Should -Be @('echo|$1', 'exit|1', 'echo|warn', 'die|now')
    }

    It 'lists the functions of a script in the facts' {
        $facts = Get-PIShellFacts -Text "log() { echo `"`$*`"; }`nfunction die { exit 1; }`nlog x"
        @($facts.Extra.Functions) | Should -Be @('die', 'log')
        @($facts.Calls | Where-Object Name -eq 'log').Count | Should -Be 1
    }
}

Describe 'Get-PIShellFacts: calls' {
    It 'returns the common fact model' {
        $facts = Get-PIShellFacts -Text 'git commit -m "a message" "$FILE"'
        $facts.Language | Should -Be 'Shell'
        $facts.ParseErrors.Count | Should -Be 0
        $facts.Calls.Count | Should -Be 1
        $call = $facts.Calls[0]
        $call.Name | Should -Be 'git'
        $call.Kind | Should -Be 'command'
        $call.Args.Count | Should -Be 4
        $call.Args[0..2] | Should -Be @('commit', '-m', 'a message')
        $call.Args[3] | Should -BeNullOrEmpty
        $call.ArgText | Should -Be @('commit', '-m', 'a message', '$FILE')
        $call.Dynamic | Should -BeTrue
        $call.Piped | Should -BeFalse
        $call.Line | Should -Be 1
        $call.NameText | Should -Be 'git'
        @($call.Taint).Count | Should -Be 0
        $call.Named | Should -BeOfType ([hashtable])
    }

    It 'names a program by its base name, lower-case, without .exe' {
        (Get-ShCall '/usr/local/bin/Terraform plan')[0].Name | Should -Be 'terraform'
        (Get-ShCall '/usr/local/bin/Terraform plan')[0].NameText | Should -Be '/usr/local/bin/Terraform'
        (Get-ShCall './tools/run.sh --fast')[0].Name | Should -Be 'run.sh'
        (Get-ShCall 'C:/Windows/System32/curl.exe -s x')[0].Name | Should -Be 'curl'
    }

    It 'gives a command started through a variable an empty name' {
        $call = (Get-ShCall '"$TOOL" --version')[0]
        $call.Name | Should -Be ''
        $call.NameText | Should -Be '$TOOL'
        $call.Dynamic | Should -BeTrue
    }

    It 'is not dynamic when every word is fixed' {
        (Get-ShCall 'git status --short')[0].Dynamic | Should -BeFalse
    }

    It 'marks the commands that receive pipeline input' {
        $calls = Get-ShCall 'cat a.txt | grep x | sort'
        @($calls | ForEach-Object Piped) | Should -Be @($false, $true, $true)
    }

    It 'shows a piped command with the commands before it' {
        $calls = Get-ShCall 'cat a.txt | grep x | sort -u'
        $calls[0].Text | Should -Be 'cat a.txt'
        $calls[1].Text | Should -Be 'cat a.txt | grep x'
        $calls[2].Text | Should -Be 'cat a.txt | grep x | sort -u'
    }

    It 'collects the fixed words and assigned values as strings' {
        $facts = Get-PIShellFacts -Text "URL=https://a.example/x`ncurl -s `"`$URL`" -o 'out file.txt'"
        $values = @($facts.Strings | ForEach-Object Value)
        $values | Should -Contain 'https://a.example/x'
        $values | Should -Contain 'out file.txt'
        $values | Should -Not -Contain '$URL'
        ($facts.Strings | Where-Object Value -eq 'out file.txt').Line | Should -Be 2
    }

    It 'makes a call for a command inside a substitution' {
        $calls = Get-ShCall 'echo "$(git rev-parse HEAD)"'
        @($calls | ForEach-Object Name | Sort-Object) | Should -Be @('echo', 'git')
    }

    It 'keeps the parsed commands in Extra' {
        (Get-PIShellFacts -Text 'echo a; echo b').Extra.Commands.Count | Should -Be 2
    }
}

Describe 'Get-PIShellFacts: wrappers' {
    It 'makes one call for <Wrapper> and one for the command it starts' -ForEach @(
        @{ Text = 'sudo cp a.txt /usr/local/bin/'; Wrapper = 'sudo'; WrapperArgs = @(); Name = 'cp'; Arguments = @('a.txt', '/usr/local/bin/') }
        @{ Text = 'sudo -u builder -E make install'; Wrapper = 'sudo'; WrapperArgs = @('-u', 'builder', '-E'); Name = 'make'; Arguments = @('install') }
        @{ Text = 'env X=1 Y="two words" make test'; Wrapper = 'env'; WrapperArgs = @('X=1', 'Y=two words'); Name = 'make'; Arguments = @('test') }
        @{ Text = 'env -u DEBUG node index.js'; Wrapper = 'env'; WrapperArgs = @('-u', 'DEBUG'); Name = 'node'; Arguments = @('index.js') }
        @{ Text = 'xargs -n 1 -P 4 rm -f'; Wrapper = 'xargs'; WrapperArgs = @('-n', '1', '-P', '4'); Name = 'rm'; Arguments = @('-f') }
        @{ Text = 'xargs -I{} cp {} /tmp/out/'; Wrapper = 'xargs'; WrapperArgs = @('-I{}'); Name = 'cp'; Arguments = @('{}', '/tmp/out/') }
        @{ Text = 'timeout 5 git fetch --all'; Wrapper = 'timeout'; WrapperArgs = @('5'); Name = 'git'; Arguments = @('fetch', '--all') }
        @{ Text = 'timeout -s KILL 30s git fetch'; Wrapper = 'timeout'; WrapperArgs = @('-s', 'KILL', '30s'); Name = 'git'; Arguments = @('fetch') }
        @{ Text = 'nice -n 10 make -j4'; Wrapper = 'nice'; WrapperArgs = @('-n', '10'); Name = 'make'; Arguments = @('-j4') }
        @{ Text = 'nohup ./run.sh --daemon'; Wrapper = 'nohup'; WrapperArgs = @(); Name = 'run.sh'; Arguments = @('--daemon') }
        @{ Text = 'exec node server.js'; Wrapper = 'exec'; WrapperArgs = @(); Name = 'node'; Arguments = @('server.js') }
        @{ Text = 'sudo -- rm -rf build'; Wrapper = 'sudo'; WrapperArgs = @('--'); Name = 'rm'; Arguments = @('-rf', 'build') }
    ) {
        $calls = Get-ShCall $Text
        $calls.Count | Should -Be 2
        $calls[0].Name | Should -Be $Wrapper
        @($calls[0].Args) | Should -Be $WrapperArgs
        $calls[1].Name | Should -Be $Name
        @($calls[1].Args) | Should -Be $Arguments
        $calls[1].Text | Should -Be $Text
    }

    It 'follows a chain of wrappers' {
        $calls = Get-ShCall 'sudo env PATH=/opt/bin nice -n 5 timeout 10 make all'
        @($calls | ForEach-Object Name) | Should -Be @('sudo', 'env', 'nice', 'timeout', 'make')
        @($calls[-1].Args) | Should -Be @('all')
    }

    It 'makes one call for a wrapper that starts nothing' {
        $calls = Get-ShCall 'env'
        $calls.Count | Should -Be 1
        $calls[0].Name | Should -Be 'env'
        (Get-ShCall 'sudo -v').Count | Should -Be 1
    }

    It 'makes a call with an empty name for a command a wrapper takes from a variable' {
        $calls = Get-ShCall 'exec "$@"'
        @($calls | ForEach-Object Name) | Should -Be @('exec', '')
        $calls[1].Dynamic | Should -BeTrue
    }

    It 'gives Get-PIShellWrapperEnd the index of the command behind the wrapper' {
        $words = (ConvertFrom-PIShell -Text 'sudo -u root env A=1 make').Commands[0].Words
        Get-PIShellWrapperEnd -Words $words -Index 0 | Should -Be 3
        Get-PIShellWrapperEnd -Words $words -Index 3 | Should -Be 5
        $alone = (ConvertFrom-PIShell -Text 'env').Commands[0].Words
        Get-PIShellWrapperEnd -Words $alone -Index 0 | Should -Be 1
    }
}

Describe 'Get-PIShellFacts: line numbers' {
    It 'gives every call the line it starts on' {
        $lines = @(
            '#!/bin/sh'                         # 1
            'set -e'                            # 2
            ''                                  # 3
            '# a comment'                       # 4
            'curl -s \'                         # 5
            '  -o out.txt \'                    # 6
            '  https://a.example/x'             # 7
            'cat <<EOF'                         # 8
            'body one'                          # 9
            'body two'                          # 10
            'EOF'                               # 11
            'echo "a'                           # 12
            'b"'                                # 13
            'if true; then'                     # 14
            '  git status'                      # 15
            'fi'                                # 16
            'VERSION=$(git describe)'           # 17
            'tar -xzf x.tgz > /dev/null'        # 18
        )
        $facts = Get-PIShellFacts -Text ($lines -join "`n")
        $line = @{}
        foreach ($call in ($facts.Calls | Where-Object Kind -eq 'command')) { $line["$($call.Name) $($call.Args -join ' ')".Trim()] = $call.Line }
        $line['set -e'] | Should -Be 2
        $line['curl -s -o out.txt https://a.example/x'] | Should -Be 5
        $line['cat'] | Should -Be 8
        $line["echo a`nb"] | Should -Be 12
        $line['true'] | Should -Be 14
        $line['git status'] | Should -Be 15
        $line['git describe'] | Should -Be 17
        $line['tar -xzf x.tgz'] | Should -Be 18
        ($facts.Calls | Where-Object Kind -eq 'redirect').Line | Should -Be 18
    }

    It 'adds LineOffset to every line' {
        $facts = Get-PIShellFacts -Text "echo a`necho b > out.txt" -LineOffset 40
        @($facts.Calls | Where-Object Kind -eq 'command' | ForEach-Object Line) | Should -Be @(41, 42)
        ($facts.Calls | Where-Object Kind -eq 'redirect').Line | Should -Be 42
        (Get-ShCommand 'echo a', 'echo b' -LineOffset 9)[1].Line | Should -Be 11
    }

    It 'gives a command inside a multi-line substitution its own line' {
        $facts = Get-PIShellFacts -Text "RESULT=`$(`n  git status`n)`necho after"
        ($facts.Calls | Where-Object Name -eq 'git').Line | Should -Be 2
        ($facts.Calls | Where-Object Name -eq 'echo').Line | Should -Be 4
    }
}

Describe 'Get-PIShellFacts: taint' {
    It 'labels what <Source> puts out as <Label>' -ForEach @(
        @{ Source = 'curl -s https://a.example/x'; Label = 'download' }
        @{ Source = 'wget -qO- https://a.example/x'; Label = 'download' }
        @{ Source = '/usr/bin/curl -s https://a.example/x'; Label = 'download' }
        @{ Source = 'nc a.example 80'; Label = 'download' }
        @{ Source = 'base64 -d blob.b64'; Label = 'decode' }
        @{ Source = 'base64 --decode blob.b64'; Label = 'decode' }
        @{ Source = 'base64 -D blob.b64'; Label = 'decode' }
        @{ Source = 'xxd -r -p blob.hex'; Label = 'decode' }
        @{ Source = 'openssl enc -aes-256-cbc -d -in blob.bin'; Label = 'decode' }
        @{ Source = 'env'; Label = 'envall' }
        @{ Source = 'printenv'; Label = 'envall' }
        @{ Source = 'export -p'; Label = 'envall' }
        @{ Source = 'gh auth token'; Label = 'token' }
        @{ Source = 'az account get-access-token --query accessToken -o tsv'; Label = 'token' }
        @{ Source = 'gcloud auth print-access-token'; Label = 'token' }
        @{ Source = 'cat ~/.aws/credentials'; Label = 'credfile' }
        @{ Source = 'pbpaste'; Label = 'clipboard' }
        @{ Source = 'xclip -o'; Label = 'clipboard' }
    ) {
        $call = (Get-ShCall "$Source | tee out.txt" -Name 'tee')[0]
        $call.Taint | Should -Contain $Label
        $call.Piped | Should -BeTrue
    }

    It 'does not label what <Source> puts out' -ForEach @(
        @{ Source = 'echo hello' }, @{ Source = 'cat notes.txt' }, @{ Source = 'base64 logo.png' }, @{ Source = 'printenv HOME' }
        @{ Source = 'env TF_LOG=info terraform plan' }, @{ Source = 'gh auth status' }, @{ Source = 'az account show' }, @{ Source = 'xxd file.bin' }
        @{ Source = 'set -e' }, @{ Source = 'cat ~/.ssh/id_rsa.pub' }
    ) {
        @((Get-ShCall "$Source | tee out.txt" -Name 'tee')[0].Taint).Count | Should -Be 0
    }

    It 'carries a label through every stage of a pipeline' {
        $calls = Get-ShCall 'curl -s https://a.example/x | grep name | cut -d: -f2 | tee out.txt'
        $calls[0].Taint | Should -Not -Contain 'download'
        foreach ($call in $calls[1..3]) { $call.Taint | Should -Contain 'download' }
    }

    It 'adds the labels of the stages of a pipeline' {
        $call = (Get-ShCall 'curl -s https://a.example/x | base64 -d | tee out.bin' -Name 'tee')[0]
        $call.Taint | Should -Contain 'download'
        $call.Taint | Should -Contain 'decode'
    }

    It 'does not carry a label over <Separator>' -ForEach @(
        @{ Separator = ';' }, @{ Separator = '&&' }, @{ Separator = '||' }, @{ Separator = "`n" }, @{ Separator = '&' }
    ) {
        @((Get-ShCall "curl -s https://a.example/x $Separator tee out.txt" -Name 'tee')[0].Taint).Count | Should -Be 0
    }

    It 'carries a label through a variable, written as <Use>' -ForEach @(
        @{ Use = '"$DATA"' }, @{ Use = '$DATA' }, @{ Use = '"${DATA}"' }, @{ Use = '"prefix-${DATA}-suffix"' }, @{ Use = '"${DATA:-none}"' }
    ) {
        $call = (Get-ShCall 'DATA=$(curl -s https://a.example/x)', "printf '%s' $Use" -Name 'printf')[0]
        $call.Taint | Should -Contain 'download'
    }

    It 'carries a label from one variable to the next' {
        $call = (Get-ShCall 'A=$(gh auth token)', 'B="Bearer $A"', 'C=$B', 'printf "%s" "$C"' -Name 'printf')[0]
        $call.Taint | Should -Contain 'token'
    }

    It 'forgets the label of a variable that is assigned again' {
        $call = (Get-ShCall 'DATA=$(curl -s https://a.example/x)', 'DATA=plain', 'printf "%s" "$DATA"' -Name 'printf')[0]
        @($call.Taint).Count | Should -Be 0
    }

    It 'does not mix up variables whose names start alike' {
        $call = (Get-ShCall 'DATA=$(curl -s https://a.example/x)', 'printf "%s" "$DATA_DIR"' -Name 'printf')[0]
        @($call.Taint).Count | Should -Be 0
    }

    It 'carries a label through <Kind>' -ForEach @(
        @{ Kind = 'a command substitution'; Text = 'printf "%s" "$(curl -s https://a.example/x)"' }
        @{ Kind = 'backticks'; Text = 'printf "%s" `curl -s https://a.example/x`' }
        @{ Kind = 'process substitution'; Text = 'printf "%s" <(curl -s https://a.example/x)' }
        @{ Kind = 'a nested substitution'; Text = 'printf "%s" "$(echo "$(curl -s https://a.example/x)")"' }
        @{ Kind = 'a pipeline inside a substitution'; Text = 'printf "%s" "$(curl -s https://a.example/x | head -1)"' }
    ) {
        (Get-ShCall $Text -Name 'printf')[0].Taint | Should -Contain 'download'
    }

    It 'carries a label from a variable into a pipeline and on' {
        $call = (Get-ShCall 'TOKEN=$(gh auth token)', 'echo "$TOKEN" | tr -d "\n" | tee token.txt' -Name 'tee')[0]
        $call.Taint | Should -Contain 'token'
    }

    It 'finds the source behind wrappers' {
        (Get-ShCall 'sudo curl -s https://a.example/x | tee out' -Name 'tee')[0].Taint | Should -Contain 'download'
        (Get-ShCall 'timeout 30 curl -s https://a.example/x | tee out' -Name 'tee')[0].Taint | Should -Contain 'download'
        (Get-ShCall 'sudo -u builder env LC_ALL=C wget -qO- https://a.example/x | tee out' -Name 'tee')[0].Taint | Should -Contain 'download'
        (Get-ShCall 'sudo env | tee out' -Name 'tee')[0].Taint | Should -Contain 'envall'
    }

    It 'gives the wrapper and its command the same input labels' {
        $calls = Get-ShCall 'curl -s https://a.example/x | sudo tee /etc/x.conf'
        ($calls | Where-Object Name -eq 'sudo').Taint | Should -Contain 'download'
        ($calls | Where-Object Name -eq 'tee').Taint | Should -Contain 'download'
    }

    It 'labels an output redirection with what the command puts out' {
        (Get-ShCall 'curl -s https://a.example/x > out.txt' -Kind redirect)[0].Taint | Should -Contain 'download'
        (Get-ShCall 'gh auth token >> tokens.log' -Kind redirect)[0].Taint | Should -Contain 'token'
        (Get-ShCall 'printenv &> all.txt' -Kind redirect)[0].Taint | Should -Contain 'envall'
        (Get-ShCall 'env | sort > env.txt' -Kind redirect)[0].Taint | Should -Contain 'envall'
        @((Get-ShCall 'echo hello > out.txt' -Kind redirect)[0].Taint).Count | Should -Be 0
    }

    It 'does not label a redirection of the error stream' {
        @((Get-ShCall 'gh auth token 2> err.log' -Kind redirect)[0].Taint).Count | Should -Be 0
        @((Get-ShCall 'curl -s https://a.example/x 2>> err.log' -Kind redirect)[0].Taint).Count | Should -Be 0
    }

    It 'labels a command that reads a credential file through <' {
        (Get-ShCall 'base64 < ~/.ssh/id_rsa | tee out' -Name 'tee')[0].Taint | Should -Contain 'credfile'
        @((Get-ShCall 'base64 < notes.txt | tee out' -Name 'tee')[0].Taint).Count | Should -Be 0
    }

    It 'does not label the source command itself' {
        @((Get-ShCall 'curl -s https://a.example/x' -Name 'curl')[0].Taint).Count | Should -Be 0
    }
}

Describe 'Shell front end: hostile input' {
    It 'ends deep nesting of substitutions in an error, not in a hang' {
        $text = ('echo $(' * 60) + 'date' + (')' * 60)
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $parsed = ConvertFrom-PIShell -Text $text
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 10
        $parsed.Error | Should -Match 'nested deeper than \d+ levels'
        $facts = Get-PIShellFacts -Text $text
        $facts.ParseErrors.Count | Should -Be 1
        $facts.ParseErrors[0].Message | Should -Match 'nested deeper'
    }

    It 'reports deep nesting of a script as PI005, not as a syntax error' {
        $text = ('echo $(' * 60) + 'date' + (')' * 60)
        $scan = Invoke-PITestScan -Files @{ 'plugins/case/scripts/deep.sh' = "$text`n" }
        $hit = @($scan.Findings | Where-Object { $_.RuleId -eq 'PI005' -and $_.Path -eq 'plugins/case/scripts/deep.sh' })
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'high'
        @($scan.Findings | Where-Object { $_.RuleId -eq 'PI001' -and $_.Path -eq 'plugins/case/scripts/deep.sh' }).Count | Should -Be 0
    }

    It 'reads nesting up to the limit without an error' {
        $text = ('echo $(' * 10) + 'date' + (')' * 10)
        $parsed = ConvertFrom-PIShell -Text $text
        $parsed.Error | Should -BeNullOrEmpty
        @($parsed.Commands | Where-Object { $_.Words[0].Value -eq 'date' }).Count | Should -Be 1
    }

    It 'ends deep nesting of <Kind> without a hang' -ForEach @(
        @{ Kind = 'backticks'; Open = 'echo \`'; Close = '\`' }
        @{ Kind = 'process substitutions'; Open = 'cat <('; Close = ')' }
        @{ Kind = 'subshells'; Open = '('; Close = ')' }
        @{ Kind = 'groups'; Open = '{ '; Close = '; }' }
        @{ Kind = 'quoted substitutions'; Open = 'echo "$('; Close = ')"' }
    ) {
        $text = ($Open * 3000) + 'date' + ($Close * 3000)
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        { ConvertFrom-PIShell -Text $text } | Should -Not -Throw
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 20
    }

    It 'does not hang on <Kind>' -ForEach @(
        @{ Kind = 'a long run of open parentheses'; Text = '(' * 100000 }
        @{ Kind = 'a long run of close parentheses'; Text = ')' * 100000 }
        @{ Kind = 'a long run of pipes'; Text = 'a ' + ('| b ' * 8000) }
        @{ Kind = 'a long run of semicolons'; Text = ';' * 100000 }
        @{ Kind = 'a long run of backslashes'; Text = 'echo ' + ('\' * 100001) }
        @{ Kind = 'a long run of dollar signs'; Text = 'echo ' + ('$' * 100000) }
        @{ Kind = 'a long run of redirections'; Text = 'echo ' + ('> ' * 20000) }
        @{ Kind = 'a very long word'; Text = 'echo ' + ('a' * 400000) }
        @{ Kind = 'many here-documents that never end'; Text = ('cat <<A ' * 2000) }
        @{ Kind = 'a case that never ends'; Text = 'case x in ' + ('a) echo 1 ;; ' * 5000) }
    ) {
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        { Get-PIShellFacts -Text $Text } | Should -Not -Throw
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 20
    }

    # 60 seconds, not 20: the point is that it finishes; a shared CI runner took 22 seconds.
    It 'reads a script of 500 KB within 60 seconds' {
        $block = @(
            '# step'
            'set -euo pipefail'
            'NAME="value $1"'
            'if [ -f "$NAME" ]; then'
            '  curl -fsSL "https://a.example/files/$NAME" -o "/tmp/$NAME" 2>/dev/null || echo "failed" >&2'
            'fi'
            'for f in a b c; do printf ''%s\n'' "$f" | tr a-z A-Z >> out.log; done'
            'RESULT=$(git rev-parse --short HEAD)'
            'cat <<EOF > notes.txt'
            'some text with $RESULT'
            'EOF'
            ''
        ) -join "`n"
        $text = $block * [int][Math]::Ceiling(500KB / $block.Length)
        $text.Length | Should -BeGreaterOrEqual 500KB
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $facts = Get-PIShellFacts -Text $text
        $watch.Stop()
        $facts.ParseErrors.Count | Should -Be 0
        $facts.Calls.Count | Should -BeGreaterThan 10000
        @($facts.Calls | Where-Object Name -eq 'curl')[-1].Line | Should -BeGreaterThan 15000
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 60
    }
}
