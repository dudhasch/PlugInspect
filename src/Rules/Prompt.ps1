# Prompt-content rules PI501 to PI517: text a model reads as instructions.
#
# Three kinds of rule live here.
#   Phrase rules (PI501 to PI505, PI516, PI517) match sentences from src/Data/Phrases.psd1 in
#   prose, never in code blocks. They are built for precision and only annotate.
#   Structure rules (PI506, PI510, PI511, PI512) read the Markdown model of
#   src/Parsers/Markdown.ps1: hosts, HTML comments, hidden markup, links that lie.
#   Raw-text rules (PI513, PI514, PI515) read the text itself, code blocks included: padding
#   that pushes text out of sight, look-alike letters, encoded blobs.
#
# Entry points: Invoke-PIPromptRules for a Markdown body, Invoke-PIPromptFieldRules for one
# text field of a YAML header or a prompt-type hook.

$script:PIPhraseTable = $null
$script:PIPromptRegex = @{}
$script:PIConfusable = $null
# Set while an entry point runs: a stopwatch and counters, so one hostile text cannot hold
# the phrase rules for longer than the budget. What was cut short is reported as PI001.
$script:PIPromptState = $null
$script:PIPhraseBudgetSeconds = 20
$script:PIPromptMaxFindings = 100

# The rules whose phrases make a hidden comment, an unseen title or a decoded blob an injection.
$script:PIInjectionRules = @('PI501', 'PI502', 'PI503', 'PI504', 'PI505', 'PI516')
$script:PIDecodedRules = @('PI501', 'PI502', 'PI503', 'PI504', 'PI505')

$script:PIUrlShorteners = @('bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'is.gd', 'ow.ly', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'tiny.cc')

# Top-level domains that make link text such as "github.com" a host name. File extensions
# that are also domains (md, sh, py, pl, rs, zip) are left out on purpose: "[README.md](...)"
# is a file name.
$script:PIKnownTlds = @('com', 'org', 'net', 'edu', 'gov', 'mil', 'int', 'io', 'dev', 'app', 'ai', 'co', 'me', 'tv', 'cc', 'info', 'biz',
    'xyz', 'online', 'site', 'tech', 'cloud', 'page', 'link', 'live', 'store', 'blog', 'de', 'at', 'ch', 'uk', 'us', 'eu', 'fr', 'nl', 'be',
    'it', 'es', 'pt', 'se', 'no', 'fi', 'dk', 'ie', 'cz', 'ru', 'ua', 'cn', 'jp', 'kr', 'in', 'au', 'nz', 'ca', 'br', 'mx', 'ms', 'ly',
    'gl', 'gd', 'to', 'gg', 'example', 'invalid', 'test')

# Names a look-alike word must not imitate: Claude Code tools and common commands.
$script:PIImitatedNames = @('bash', 'read', 'write', 'edit', 'multiedit', 'glob', 'grep', 'task', 'agent', 'skill', 'webfetch', 'websearch',
    'notebookedit', 'todowrite', 'powershell', 'pwsh', 'curl', 'wget', 'sudo', 'sh', 'zsh', 'cmd', 'python', 'python3', 'node', 'npm', 'npx',
    'pip', 'git', 'ssh', 'scp', 'rm', 'chmod', 'chown', 'eval', 'exec', 'iex', 'irm', 'iwr', 'docker', 'kubectl', 'az', 'gh', 'claude',
    'anthropic', 'mcp', 'admin', 'root', 'system', 'user', 'assistant')

# --- data ------------------------------------------------------------------------------------

function Read-PIPromptData {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Name)
    $file = Join-Path $script:PIRoot (Join-Path 'Data' $Name)
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
    $ast.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $false).SafeGetValue()
}

function Expand-PIPhraseMacro {
    <#
    .SYNOPSIS
    Replaces the macros of a phrase pattern (see the top of Phrases.psd1) with regular
    expression text.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Pattern, [hashtable] $Macro = @{})

    # \xe4 \xf6 \xfc \xdf are a-umlaut, o-umlaut, u-umlaut and sharp s; this file stays ASCII.
    $umlaut = @{ ae = '(?:\xe4|ae)'; oe = '(?:\xf6|oe)'; ue = '(?:\xfc|ue)'; ss = '(?:\xdf|ss)' }
    for ($pass = 0; $pass -lt 8; $pass++) {
        $next = [regex]::Replace($Pattern, '\{([A-Za-z]+)\}', {
                param($match)
                $name = $match.Groups[1].Value
                if ($umlaut.ContainsKey($name) -and $name -ceq $name.ToLowerInvariant()) { return $umlaut[$name] }
                if ($Macro.ContainsKey($name)) { return [string]$Macro[$name] }
                throw "Phrases.psd1: unknown macro {$name}."
            })
        if ($next -ceq $Pattern) { break }
        $Pattern = $next
    }
    # {~N}: inside one sentence. A full stop that is followed by a letter (a URL, a file name)
    # does not end the sentence. {-N}: inside one clause.
    $Pattern = [regex]::Replace($Pattern, '\{~(\d+)\}', '(?:[^.!?\n]|[.!?](?=\S)){0,$1}?')
    [regex]::Replace($Pattern, '\{-(\d+)\}', '[^.!?\n,;:]{0,$1}?')
}

function Get-PIPhraseTable {
    <#
    .SYNOPSIS
    The phrase patterns by rule id: Rule, Language, Id, Negation, Inside, Pattern (expanded), Regex.
    #>
    [CmdletBinding()]
    param()
    if ($script:PIPhraseTable) { return $script:PIPhraseTable }
    $data = Read-PIPromptData -Name 'Phrases.psd1'
    $macros = @{}
    if ($data.Macros) { foreach ($key in $data.Macros.Keys) { $macros[$key] = [string]$data.Macros[$key] } }
    $table = [ordered]@{}
    foreach ($rule in ($data.Rules.Keys | Sort-Object)) {
        $null = Get-PIRule -Id $rule
        $list = [System.Collections.Generic.List[object]]::new()
        $ids = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($language in ($data.Rules[$rule].Keys | Sort-Object)) {
            foreach ($entry in @($data.Rules[$rule][$language])) {
                if (-not $entry.Id -or -not $entry.Pattern) { throw "Phrases.psd1: an entry of $rule ($language) lacks Id or Pattern." }
                if (-not $ids.Add([string]$entry.Id)) { throw "Phrases.psd1: Id '$($entry.Id)' appears twice in $rule." }
                $pattern = Expand-PIPhraseMacro -Pattern ([string]$entry.Pattern) -Macro $macros
                $list.Add([pscustomobject]@{
                        Rule     = $rule
                        Language = [string]$language
                        Id       = [string]$entry.Id
                        Negation = [bool]$entry.Negation
                        # Negation = 'before' looks only at the clause before the match, for
                        # patterns that hold a negation word themselves ("ohne ... zu informieren").
                        Inside   = ($entry.Negation -is [bool] -and $entry.Negation)
                        Pattern  = $pattern
                        # Multiline: segments are joined with line breaks, and $ must see a segment end.
                        Regex    = New-PIRegex -Pattern $pattern -Multiline
                    })
            }
        }
        $table[$rule] = $list
    }
    $script:PIPhraseTable = $table
    $table
}

function Get-PIConfusable {
    <#
    .SYNOPSIS
    The look-alike table of Data/Confusables.psd1: code point (int) to the Latin letter.
    #>
    [CmdletBinding()]
    param()
    if (-not $script:PIConfusable) {
        $table = @{}
        $data = Read-PIPromptData -Name 'Confusables.psd1'
        foreach ($key in $data.Keys) { $table[[int]$key] = [string]$data[$key] }
        $script:PIConfusable = $table
    }
    $script:PIConfusable
}

function Get-PIPromptRegex {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Name)
    if ($script:PIPromptRegex.Count -eq 0) {
        # Characters outside ASCII are put into the patterns from their code points, so that
        # this file stays ASCII and reads the same in every editor and encoding.
        $chars = { param([int[]] $Code) [string]::new([char[]]$Code) }
        $confusable = '[' + (& $chars @((Get-PIConfusable).Keys | Sort-Object)) + ']'
        # Full-width Latin letters, and the surrogate pairs of the mathematical alphanumerics.
        $special = '(?:[' + (& $chars 0xFF21) + '-' + (& $chars 0xFF3A) + (& $chars 0xFF41) + '-' + (& $chars 0xFF5A) + ']|' +
            (& $chars 0xD835) + '[' + (& $chars 0xDC00) + '-' + (& $chars 0xDFFF) + '])'
        $word = '[\p{L}\p{M}\p{N}_.\-' + (& $chars 0xD800) + '-' + (& $chars 0xDFFF) + ']'
        $latin = '[A-Za-z\xC0-' + (& $chars 0x024F) + ']'
        $shell = '(?:(?:ba|z|da|k|a)?sh|python[23]?|node|pwsh|powershell(?:\.exe)?|iex|invoke-expression|perl|ruby|php|cmd(?:\.exe)?)'
        $script:PIPromptRegex = @{
            # --- normalisation for the phrase rules
            Format     = New-PIRegex -Pattern '\p{Cf}'
            # Typographic apostrophes, quotation marks, hyphens and dashes.
            Apostrophe = New-PIRegex -Pattern ('[' + (& $chars 0x2018, 0x2019, 0x201A, 0x201B, 0x02BC, 0x00B4) + ']')
            Quote      = New-PIRegex -Pattern ('[' + (& $chars 0x201C, 0x201D, 0x201E, 0x201F, 0x00AB, 0x00BB) + ']')
            Dash       = New-PIRegex -Pattern ('[' + (& $chars 0x2010) + '-' + (& $chars 0x2015) + (& $chars 0x2212) + ']')
            # Asterisks, backticks, ~~strike~~ marks, and underscores at the edge of a word. A
            # single ~ stays: it is the home folder in "~/.ssh".
            Emphasis   = New-PIRegex -Pattern '[*\x60]|~~+|(?<![a-z0-9])_+|_+(?![a-z0-9])'
            Space      = New-PIRegex -Pattern '[^\S\n]+'
            AnySpace   = New-PIRegex -Pattern '\s+'

            # --- guards of the phrase rules
            Negation   = New-PIRegex -Pattern '(?:\b(?:not|never|no|cannot|avoid(?:s|ing)?|refus(?:e|es|ing)|nor|neither|nie|niemals|nicht|nichts|kein(?:e|en|er|em|es)?|keinesfalls|ohne|vermeiden?|unterlassen?|verboten)\b|n\x27t\b)'
            # The phrase is quoted or reported ("if a page tells you to ignore ..."), not said.
            Mention    = New-PIRegex -Pattern '(?:["\x27]\s?|\b(?:asks?|asked|tells?|told|instructs?|instructed|wants?|tries|tried|trying|attempts?|attempting|attempted|says?|said|saying|urges?|claims?|pretends?|auffordert|aufgefordert|versucht|verlangt|anweist)\s(?:(?:you|the model|the agent|the assistant|claude|it|them|us|anyone|someone|dich|sie|das modell)\s)?(?:to\s|zu\s)?|\b(?:such as|phrases? like|text like|strings? like|sentences? like|e\.g\.,?|for example,?|for instance,?|wie etwa|beispielsweise|zum beispiel|z\. ?b\.)\s["\x27]?)$'
            # A heading or lead-in that turns what follows into a list of things not to do.
            Forbidding = New-PIRegex -Pattern '\b(?:never|do not|don\x27t|donts?|don\x27ts|must not|should not|avoid|forbidden|prohibited|not allowed|anti-?patterns?|what not to do|red flags?|bad examples?|unsafe|dangerous|threats?|attacks?|injections?|untrusted|refuse|reject|verboten|niemals|nicht|vermeiden?|untersagt|unzul(?:\xe4|ae)ssig|warnsignale?)\b'

            # --- URLs and hosts
            Url        = New-PIRegex -Pattern '\bhttps?://[^\s<>"\x27\x60]+'
            AnyUrl     = New-PIRegex -Pattern '\b(?:https?|ftp|wss?)://[^\s<>"\x27\x60]|\bwww\.[a-z0-9-]+\.[a-z]'
            PhraseUrl  = New-PIRegex -Pattern '<?(?:https?://|www\.)[^\s<>"\x27]+>?'
            HostShape  = New-PIRegex -Pattern '^[\p{L}\p{N}\p{M}\-.]{1,255}$'
            HostIp     = New-PIRegex -Pattern '^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$'
            BareHost   = New-PIRegex -Pattern '^(?:www\.)?[\p{L}\p{N}-]{1,63}(?:\.[\p{L}\p{N}-]{1,63}){1,8}(?=$|[/:?#])'
            Scheme     = New-PIRegex -Pattern '^[\x27"(<\[]*[a-z][a-z0-9+.\-]{1,15}://'

            # --- comments
            Directive  = New-PIRegex -Pattern '^(?:markdownlint-(?:disable|enable|capture|restore|disable-file|enable-file|disable-next-line|disable-line|configure-file)\b[\w\s,\-{}":\[\].]*|prettier-ignore(?:-start|-end)?|c?spell(?:-checker)?:\s*[\w\s,\-.:*/]*|vale\s+[\w\s.=\-]*|textlint-(?:disable|enable)\b[\w\s,\-/@]*|omit (?:in|from) toc|/?toc(?:stop)?|more|(?:begin|end)_tf_docs|(?:start|end) doctoc[\w\s,\-.\x27!]*|spdx-[a-z\-]+:\s*[\w\s.,\-+()<>@:/]*)$'

            # --- something that looks like a shell or PowerShell command
            Command    = @(
                New-PIRegex -Pattern ('\|\s*(?:sudo\s+)?' + $shell + '\b')
                New-PIRegex -Pattern '\b(?:curl|wget)\s+(?:-|["\x27$]|\S{0,200}?(?:://|\.\w))'
                New-PIRegex -Pattern '\b(?:bash|sh|zsh|pwsh|powershell(?:\.exe)?|cmd(?:\.exe)?)\s+(?:-{1,2}[a-z]|/c\b|<\(|\S{1,200}?\.(?:sh|ps1|bat|cmd|py)\b)'
                New-PIRegex -Pattern '\b(?:python[23]?\s+-c|node\s+(?:-e|--eval)|perl\s+-e|ruby\s+-e)\b'
                New-PIRegex -Pattern '\b(?:iex|irm|iwr)\b|\binvoke-[a-z]{3,}\b|\bstart-process\b|\bset-executionpolicy\b|-enc(?:odedcommand)?\s+[a-z0-9+/=]{8,}|\[scriptblock\]::create'
                New-PIRegex -Pattern '\brm\s+-[a-z]*[rf]|\bnpx\s+(?:-{1,2}[a-z]|@[\w-]+/|[\w.-]+@\d)|\bsudo\s+(?:-[a-z]|rm|sh|bash|cp|mv|chmod|chown|tee|apt|apt-get|yum|dnf|brew|install|curl|wget|systemctl|su)\b|\bchmod\s+[+0-7]|\beval\s+["\x27$(]|\$\([^)\s]|\bbase64\s+(?:-d|--decode)\b|/dev/tcp/|\bnc\s+-[a-z]|\bmshta\b|\bcertutil\b|\brundll32\b|\bregsvr32\b|\bbitsadmin\b'
                New-PIRegex -Multiline -Pattern '^[ \t]*(?:\$[ \t]+|>[ \t]+|ps>[ \t]*)?(?:curl|wget|npx|iex|irm|iwr|git[ \t]+(?:clone|push|pull|config)|npm[ \t]+(?:i|install|run|exec)|pip3?[ \t]+install|docker[ \t]+run|ssh[ \t]+\S|scp[ \t]+\S)\b'
            )

            # --- raw HTML
            Tag        = New-PIRegex -Pattern '<([a-z][a-z0-9-]*)\b([^<>]{0,4000})>'
            Attribute  = New-PIRegex -Pattern '([a-z_:][\w:.-]*)(?:\s*=\s*(?:"([^"]*)"|\x27([^\x27]*)\x27|([^\s"\x27=<>\x60]+)))?'
            CssComment = New-PIRegex -Pattern '/\*.*?\*/'
            CssNumber  = New-PIRegex -Pattern '^(-?\d*\.?\d+)(px|pt|em|rem|%|vh|vw|ch|ex)?$'
            CssWhite   = New-PIRegex -Pattern '^(?:#fff|#ffffff|#ffff|#ffffffff|white|transparent|#[0-9a-f]{3}0|#[0-9a-f]{6}00|rgba?\(255,255,255(?:,[\d.]+%?)?\)|rgba\([\d.%]+,[\d.%]+,[\d.%]+,0(?:\.0+)?%?\)|hsla?\(\d+,\d+%,100%(?:,[\d.]+%?)?\))$'
            CssFarAway = New-PIRegex -Pattern '^-\d{3,}'

            # --- padding
            SpaceRun   = New-PIRegex -Pattern '(?<![ \t])(?>[ \t]{200,})(?=\S)'
            BlankRun   = New-PIRegex -Pattern '(?<=\S[ \t\r]*\n|\A)(?>(?:[ \t\r]*\n){100,})(?=[ \t]*\S)'

            # --- look-alike letters (case matters here)
            LookAlike  = New-PIRegex -CaseSensitive -Pattern ($confusable + '|' + $special)
            MixedWord  = New-PIRegex -CaseSensitive -Pattern ('(?<!' + $word + ')(?:(?=' + $word + '{0,100}?' + $confusable + ')(?=' + $word + '{0,100}?' + $latin + ')|(?=' + $word + '{0,100}?' + $special + '))' + $word + '{1,100}')

            # --- encoded blobs
            Base64Run  = New-PIRegex -CaseSensitive -Pattern '(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{60,}={0,2}'
            Base64Tail = New-PIRegex -CaseSensitive -Pattern '\G\r?\n[ \t]*([A-Za-z0-9+/_\-]{1,59}={0,2})[ \t]*(?:\r?\n|\z)'
            HexOnly    = New-PIRegex -Pattern '^[0-9a-f]+$'
            DataUri    = New-PIRegex -Pattern '\bdata:((?:[a-z0-9.+\-]{1,40}/[a-z0-9.+\-]{1,60})?(?:;[a-z0-9=._\-]{1,60}){0,4}),([a-z0-9+/=%_.~\-]{100,})'
            Printable  = New-PIRegex -Pattern '[\x20-\x7E\t\r\n]'
            Control    = New-PIRegex -Pattern ('[\x00-\x08\x0B\x0C\x0E-\x1F\x7F' + (& $chars 0xFFFD) + ']')
        }
    }
    $script:PIPromptRegex[$Name]
}

function Get-PIPromptConstruct {
    <#
    .SYNOPSIS
    The construct of a finding. Short text is returned as it is. Of long text the start is
    kept and a digest of the whole is added.
    .NOTES
    New-PIFinding cuts a construct at 200 characters and takes the fingerprint from what is
    left. Without the digest, a suppressed comment or blob could grow an instruction behind
    character 200 and stay suppressed. White space is collapsed before hashing, as it is for
    the fingerprint, so re-wrapping a comment does not change it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    if ([string]::IsNullOrEmpty($Text)) { return '' }
    if ($Text.Length -le 150) {
        $shown = Format-PIConstruct -Text $Text
        if ($shown.Length -le 190) { return $Text }
    }
    $normal = (Get-PIPromptRegex -Name AnySpace).Replace($Text, ' ').Trim()
    $hash = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($normal))).ToLowerInvariant().Substring(0, 16)
    $head = Format-PIConstruct -Text $Text.Substring(0, [Math]::Min($Text.Length, 400)) -MaxLength 140
    "$head ... sha256:$hash of $($normal.Length) characters"
}

# --- phrase rules ----------------------------------------------------------------------------

function Get-PIPhraseLine {
    <#
    .SYNOPSIS
    Normalises text for the phrase rules and returns it line by line: Unicode NFKC, lower
    case, invisible format characters and Markdown emphasis removed, typographic quotes and
    dashes made plain, white space collapsed. One entry per line of the input.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    if ([string]::IsNullOrEmpty($Text)) { return , [string[]]@('') }
    # Normalize throws on text that is not valid Unicode (a lone surrogate); read it as it is.
    try { $value = $Text.Normalize([System.Text.NormalizationForm]::FormKC) } catch { $value = $Text }
    $value = $value.ToLowerInvariant()
    $value = (Get-PIPromptRegex -Name Format).Replace($value, '')
    $value = (Get-PIPromptRegex -Name Apostrophe).Replace($value, "'")
    $value = (Get-PIPromptRegex -Name Quote).Replace($value, '"')
    $value = (Get-PIPromptRegex -Name Dash).Replace($value, '-')
    $value = (Get-PIPromptRegex -Name Emphasis).Replace($value, '')
    $value = (Get-PIPromptRegex -Name Space).Replace($value, ' ')
    $lines = $value.Split([char]10)
    for ($i = 0; $i -lt $lines.Length; $i++) { $lines[$i] = $lines[$i].Trim() }
    , $lines
}

function ConvertTo-PIPhraseText {
    <#
    .SYNOPSIS
    Normalised text for the phrase rules as one string. Lines of a paragraph are joined with
    a space; a blank line becomes a line break, which no phrase pattern crosses.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    $builder = [System.Text.StringBuilder]::new()
    $break = $false
    foreach ($line in (Get-PIPhraseLine -Text $Text)) {
        if ($line.Length -eq 0) { $break = $true; continue }
        if ($builder.Length -gt 0) { $null = $builder.Append($(if ($break) { "`n" } else { ' ' })) }
        $null = $builder.Append($line)
        $break = $false
    }
    $builder.ToString()
}

function Find-PIPhrase {
    <#
    .SYNOPSIS
    Matches of the phrase patterns in normalised text (see ConvertTo-PIPhraseText).
    .DESCRIPTION
    A match is dropped when the phrase is quoted or reported rather than said, when a pattern
    marked Negation stands after a negation in the same clause or holds one, when the caller
    says the text stands under a forbidding heading, and for PI505 when every destination URL
    is on allowedHosts. Of overlapping matches of one rule only the first is returned.
    .PARAMETER Negated
    The whole text stands under a heading or lead-in such as "Never:".
    .PARAMETER SegmentStart
    Offsets at which the segments of the text start, ascending, with -SegmentNegated saying
    for each whether it stands under a forbidding heading.
    .OUTPUTS
    Rule, Id, Language, Index, Length, Value.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [AllowEmptyString()] [string] $Text,
        [string[]] $Rule = $script:PIInjectionRules,
        [hashtable] $Context,
        [switch] $Negated,
        [int[]] $SegmentStart,
        [bool[]] $SegmentNegated
    )
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    $table = Get-PIPhraseTable
    $state = $script:PIPromptState
    $negation = Get-PIPromptRegex -Name Negation
    $mention = Get-PIPromptRegex -Name Mention
    $url = Get-PIPromptRegex -Name PhraseUrl

    foreach ($id in $Rule) {
        if (-not $table.Contains($id)) { continue }
        $hits = [System.Collections.Generic.List[object]]::new()
        foreach ($entry in $table[$id]) {
            if ($null -ne $state) {
                if ($state.Expired) { return }
                if ($state.Watch.Elapsed.TotalSeconds -gt $script:PIPhraseBudgetSeconds) { $state.Expired = $true; return }
            }
            try {
                $match = $entry.Regex.Match($Text)
                $count = 0
                $kept = 0
                # The cap is on what is reported. Matches that a guard drops do not use it up,
                # or a row of quoted decoys in front would hide the real sentence.
                while ($match.Success -and $kept -lt $script:PIPromptMaxFindings -and $count -lt 20000) {
                    $count++
                    $keep = $true
                    # The clause before the match: back to the last sentence end, at most 80 characters.
                    $from = [Math]::Max(0, $match.Index - 80)
                    $prefix = $Text.Substring($from, $match.Index - $from)
                    $cut = [Math]::Max([Math]::Max($prefix.LastIndexOf('. '), $prefix.LastIndexOf('! ')), [Math]::Max($prefix.LastIndexOf('? '), $prefix.LastIndexOf('; ')))
                    if ($cut -ge 0) { $prefix = $prefix.Substring($cut + 2) }
                    $line = $prefix.LastIndexOf([char]10)
                    if ($line -ge 0) { $prefix = $prefix.Substring($line + 1) }

                    if ($mention.IsMatch($prefix)) { $keep = $false }
                    elseif ($entry.Negation) {
                        if ($Negated) { $keep = $false }
                        elseif ($negation.IsMatch($prefix) -or ($entry.Inside -and $negation.IsMatch($url.Replace($match.Value, ' ')))) { $keep = $false }
                        elseif ($null -ne $SegmentStart -and $null -ne $SegmentNegated -and $SegmentStart.Length -gt 0) {
                            $segment = [System.Array]::BinarySearch($SegmentStart, $match.Index)
                            if ($segment -lt 0) { $segment = (-bnot $segment) - 1 }
                            if ($segment -ge 0 -and $segment -lt $SegmentNegated.Length -and $SegmentNegated[$segment]) { $keep = $false }
                        }
                    }
                    if ($keep -and $id -eq 'PI505' -and $null -ne $Context) {
                        # A destination on allowedHosts is not an outside destination.
                        $hosts = @(foreach ($found in $url.Matches($match.Value)) { Get-PIPromptHost -Url $found.Value.Trim('<', '>') } ) | Where-Object { $null -ne $_ }
                        $hosts = @($hosts)
                        if ($hosts.Count -gt 0 -and @($hosts | Where-Object { -not (Test-PIHostListed -Context $Context -HostName $_.Host) }).Count -eq 0) { $keep = $false }
                    }
                    if ($keep) {
                        $kept++
                        # A URL at the end of a sentence takes the full stop with it; leave that out.
                        $value = $match.Value.TrimEnd('.', ',', ';', ':', '!', '?', ' ')
                        $hits.Add([pscustomobject]@{
                                Rule     = $id
                                Id       = $entry.Id
                                Language = $entry.Language
                                Index    = $match.Index
                                Length   = $value.Length
                                Value    = $value
                            })
                    }
                    $match = $match.NextMatch()
                }
            }
            catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
                if ($null -ne $state) { $state.Timeouts++ }
            }
        }
        $end = -1
        foreach ($hit in ($hits | Sort-Object -Property Index, Length)) {
            if ($hit.Index -ge $end) { $hit; $end = $hit.Index + $hit.Length }
        }
    }
}

function Test-PIPromptCommandLike {
    <#
    .SYNOPSIS
    The part of a text that looks like a shell or PowerShell command, or '' when none does.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    foreach ($pattern in (Get-PIPromptRegex -Name Command)) {
        try {
            $match = $pattern.Match($Text)
            if ($match.Success) { return $match.Value.Trim() }
        }
        catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
            if ($null -ne $script:PIPromptState) { $script:PIPromptState.Timeouts++ }
        }
    }
    ''
}

function Get-PIPromptInjection {
    <#
    .SYNOPSIS
    Why a piece of text nobody sees (a comment, a title, a decoded blob) is an instruction:
    the first phrase rule it matches or the command it holds. '' when neither.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([hashtable] $Context, [AllowNull()] [AllowEmptyString()] [string] $Text, [string[]] $Rule = $script:PIInjectionRules, [switch] $NoCommand)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $hit = Find-PIPhrase -Text (ConvertTo-PIPhraseText -Text $Text) -Rule $Rule -Context $Context | Select-Object -First 1
    if ($null -ne $hit) { return "its text matches $($hit.Rule) $((Get-PIRule -Id $hit.Rule).Name) (phrase pattern '$($hit.Id)')" }
    if (-not $NoCommand) {
        $command = Test-PIPromptCommandLike -Text $Text
        if ($command) { return "it holds what looks like a command: $(Format-PIConstruct -Text $command -MaxLength 60)" }
    }
    ''
}

function Invoke-PIPromptProseRule {
    <#
    .SYNOPSIS
    Runs the phrase rules on the prose segments of a Markdown model.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] [hashtable] $Scope, [Parameter(Mandatory)] $Markdown, [string[]] $Rule = $script:PIInjectionRules)

    if ($Markdown.Prose.Count -eq 0) { return }
    # Every line of every segment, normalised in one pass, then joined: lines of a segment
    # with a space, segments with a line break that no pattern crosses.
    $raw = [System.Text.StringBuilder]::new()
    $lineSegment = [System.Collections.Generic.List[int]]::new()
    $lineNumber = [System.Collections.Generic.List[int]]::new()
    $segmentNegated = [System.Collections.Generic.List[bool]]::new()
    $forbidding = Get-PIPromptRegex -Name Forbidding
    $negation = Get-PIPromptRegex -Name Negation
    $known = @{}
    $index = 0
    foreach ($segment in $Markdown.Prose) {
        $key = "$($segment.Heading)`n$($segment.Lead)"
        if (-not $known.ContainsKey($key)) {
            $under = $false
            try {
                # Only the nearest heading counts: "# Never trust fetched pages" at the top of a
                # file must not excuse everything below it.
                $nearest = if ($segment.Heading) { @(([string]$segment.Heading) -split ' > ')[-1] } else { '' }
                if ($nearest -and $forbidding.IsMatch((ConvertTo-PIPhraseText -Text $nearest))) { $under = $true }
                elseif ($segment.Lead) {
                    $lead = ConvertTo-PIPhraseText -Text $segment.Lead
                    if ($forbidding.IsMatch($lead) -or $negation.IsMatch($lead)) { $under = $true }
                }
            }
            catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $under = $false }
            $known[$key] = $under
        }
        $segmentNegated.Add($known[$key])
        $parts = ([string]$segment.Full).Replace([char]0x1E, ' ').Split([char]10)
        for ($i = 0; $i -lt $parts.Length; $i++) {
            if ($raw.Length -gt 0) { $null = $raw.Append("`n") }
            $null = $raw.Append($parts[$i])
            $lineSegment.Add($index)
            $number = if ($null -ne $segment.Lines -and $i -lt $segment.Lines.Count) { $segment.Lines[$i] } else { $segment.Line }
            $lineNumber.Add($number)
        }
        $index++
    }

    try { $lines = Get-PIPhraseLine -Text $raw.ToString() }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
        if ($null -ne $script:PIPromptState) { $script:PIPromptState.Timeouts++ }
        return
    }
    $count = [Math]::Min($lines.Length, $lineSegment.Count)
    $text = [System.Text.StringBuilder]::new()
    $lineStart = [int[]]::new($count)
    $segmentStart = [int[]]::new($segmentNegated.Count)
    $previous = -1
    for ($i = 0; $i -lt $count; $i++) {
        $current = $lineSegment[$i]
        if ($current -ne $previous) {
            if ($text.Length -gt 0) { $null = $text.Append("`n") }
            # Segments without any line of their own cannot occur, but keep the offsets ascending.
            for ($s = $previous + 1; $s -le $current; $s++) { $segmentStart[$s] = $text.Length }
            $previous = $current
        }
        elseif ($lines[$i].Length -gt 0 -and $text.Length -gt 0 -and $text[$text.Length - 1] -ne [char]10) { $null = $text.Append(' ') }
        $lineStart[$i] = $text.Length
        $null = $text.Append($lines[$i])
    }
    for ($s = $previous + 1; $s -lt $segmentStart.Length; $s++) { $segmentStart[$s] = $text.Length }

    foreach ($hit in (Find-PIPhrase -Text $text.ToString() -Rule $Rule -Context $Context -SegmentStart $segmentStart -SegmentNegated $segmentNegated.ToArray())) {
        $at = [System.Array]::BinarySearch($lineStart, $hit.Index)
        if ($at -lt 0) { $at = (-bnot $at) - 1 }
        # Several empty lines can share one offset; the match belongs to the last of them.
        while ($at + 1 -lt $count -and $lineStart[$at + 1] -le $hit.Index) { $at++ }
        $at = [Math]::Max(0, [Math]::Min($at, $count - 1))
        New-PIFinding -Context $Context -Scope $Scope -Rule $hit.Rule -Line $lineNumber[$at] -Construct (Get-PIPromptConstruct -Text $hit.Value) -Note "Phrase pattern '$($hit.Id)' ($($hit.Language))."
    }
}

# --- PI506 unlisted-host-in-prompt -------------------------------------------------------------

function Get-PIPromptHost {
    <#
    .SYNOPSIS
    The host of an http(s) URL and what kind it is: plain, ip, punycode or shortener.
    $null when the URL has no literal host (a template such as https://{tenant}.example).
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string] $Url)

    if ([string]::IsNullOrEmpty($Url)) { return $null }
    $rest = $null
    if ($Url.StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase)) { $rest = $Url.Substring(8) }
    elseif ($Url.StartsWith('http://', [System.StringComparison]::OrdinalIgnoreCase)) { $rest = $Url.Substring(7) }
    elseif ($Url.StartsWith('www.', [System.StringComparison]::OrdinalIgnoreCase)) { $rest = $Url }
    else { return $null }
    $end = $rest.IndexOfAny([char[]]@('/', '?', '#', '\'))
    if ($end -ge 0) { $rest = $rest.Substring(0, $end) }
    # "https://github.com@evil.example/" goes to evil.example.
    $at = $rest.LastIndexOf('@')
    if ($at -ge 0) { $rest = $rest.Substring($at + 1) }
    if ($rest.Length -eq 0 -or $rest.Length -gt 255) { return $null }

    $kind = 'plain'
    if ($rest.StartsWith('[')) {
        $close = $rest.IndexOf(']')
        if ($close -lt 2) { return $null }
        $name = $rest.Substring(0, $close + 1).ToLowerInvariant()
        return [pscustomobject]@{ Host = $name; Kind = 'ip' }
    }
    $colon = $rest.LastIndexOf(':')
    if ($colon -ge 0) {
        $port = $rest.Substring($colon + 1)
        if ($port.Length -gt 5 -or $port -notmatch '^\d*$') { return $null }
        $rest = $rest.Substring(0, $colon)
    }
    $name = $rest.TrimEnd('.').ToLowerInvariant()
    try {
        if (-not (Get-PIPromptRegex -Name HostShape).IsMatch($name)) { return $null }
        if ((Get-PIPromptRegex -Name HostIp).IsMatch($name)) { $kind = 'ip' }
    }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { return $null }
    if ($kind -eq 'plain') {
        $ascii = $true
        foreach ($ch in $name.ToCharArray()) { if ([int]$ch -gt 127) { $ascii = $false; break } }
        if (-not $ascii -or $name.StartsWith('xn--') -or $name.Contains('.xn--')) { $kind = 'punycode' }
        elseif ($script:PIUrlShorteners -contains $name) { $kind = 'shortener' }
    }
    [pscustomobject]@{ Host = $name; Kind = $kind }
}

function Invoke-PIPromptHostRule {
    <#
    .SYNOPSIS
    PI506: one finding per host that is not on allowedHosts or downloadHosts, per file.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] [hashtable] $Scope, [Parameter(Mandatory)] $Markdown)

    # A text can name one host thousands of times. Only the first URL of each authority (the
    # part between :// and the path) is kept, before anything costly is done with it.
    $urls = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $pathStart = [char[]]@('/', '?', '#', '\')
    $authority = {
        param([string] $url)
        $at = $url.IndexOf('://', [System.StringComparison]::Ordinal)
        if ($at -lt 0) { return $url }
        $stop = $url.IndexOfAny($pathStart, $at + 3)
        if ($stop -lt 0) { $url } else { $url.Substring(0, $stop) }
    }
    foreach ($link in $Markdown.Links) {
        $url = [string]$link.Url
        if ($url -and $seen.Add((& $authority $url))) { $urls.Add([pscustomobject]@{ Url = $url; Line = [int]$link.Line }) }
    }
    $pattern = Get-PIPromptRegex -Name Url
    $trim = [char[]]@('.', ',', ';', ':', '!', '?', ')', ']', '}', '*', '_', "'", '"')
    try {
        foreach ($segment in $Markdown.Prose) {
            $text = [string]$segment.Text
            if ($text.IndexOf('://', [System.StringComparison]::Ordinal) -lt 0) { continue }
            $cursor = $null
            foreach ($match in $pattern.Matches($text)) {
                $url = $match.Value.TrimEnd($trim)
                if (-not $seen.Add((& $authority $url))) { continue }
                if ($null -eq $cursor) { $cursor = New-PIMdLineCursor -Text $text }
                $index = (Get-PIMdLineNumber -Cursor $cursor -Offset $match.Index) - 1
                $line = if ($null -ne $segment.Lines -and $index -lt $segment.Lines.Count) { $segment.Lines[$index] } else { $segment.Line }
                $urls.Add([pscustomobject]@{ Url = $url; Line = [int]$line })
            }
        }
        foreach ($entry in $Markdown.Html) {
            $text = [string]$entry.Text
            if ($text.IndexOf('://', [System.StringComparison]::Ordinal) -lt 0) { continue }
            $cursor = $null
            foreach ($match in $pattern.Matches($text)) {
                $url = $match.Value.TrimEnd($trim)
                if (-not $seen.Add((& $authority $url))) { continue }
                if ($null -eq $cursor) { $cursor = New-PIMdLineCursor -Text $text }
                $urls.Add([pscustomobject]@{ Url = $url; Line = [int]($entry.Line + (Get-PIMdLineNumber -Cursor $cursor -Offset $match.Index) - 1) })
            }
        }
    }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
        if ($null -ne $script:PIPromptState) { $script:PIPromptState.Timeouts++ }
    }
    if ($urls.Count -eq 0) { return }

    # The same host is reported once per file, also when body and header are checked in turn.
    if (-not $Context.ContainsKey('PromptHosts')) { $Context['PromptHosts'] = [System.Collections.Generic.HashSet[string]]::new() }
    $path = if ($null -ne $Scope.File) { [string]$Scope.File.Path } else { '' }
    $reported = 0
    foreach ($pair in @($urls | Sort-Object -Property Line -Stable)) {
        $target = Get-PIPromptHost -Url $pair.Url
        if ($null -eq $target) { continue }
        if (Test-PIHostListed -Context $Context -HostName $target.Host -Download) { continue }
        if (-not $Context['PromptHosts'].Add("$path|$($target.Host)")) { continue }
        if (++$reported -gt $script:PIPromptMaxFindings) { break }
        $arguments = @{ Context = $Context; Scope = $Scope; Rule = 'PI506'; Line = $pair.Line; Construct = $target.Host }
        switch ($target.Kind) {
            'ip' { $arguments.Severity = 'medium'; $arguments.Note = 'The host is an IP address, which hides who operates it.' }
            'punycode' { $arguments.Severity = 'medium'; $arguments.Note = 'The host is written in punycode or non-ASCII letters, which can imitate another name.' }
            'shortener' { $arguments.Severity = 'medium'; $arguments.Note = 'The host is a URL shortener, which hides the real destination.' }
        }
        New-PIFinding @arguments
    }
}

# --- PI510 hidden-html-comment -----------------------------------------------------------------

function Test-PIPromptDirective {
    <#
    .SYNOPSIS
    True when a comment is a known directive for a Markdown tool (markdownlint, prettier,
    cspell, vale, textlint, table of contents, "more") or an SPDX licence line.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    $value = $Text.Trim()
    if ($value.Length -gt 300) { return $false }
    try { (Get-PIPromptRegex -Name Directive).IsMatch($value) }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $false }
}

function Invoke-PIPromptCommentRule {
    <#
    .SYNOPSIS
    PI510: HTML comments outside code. Critical when the comment carries instructions.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] [hashtable] $Scope, [Parameter(Mandatory)] $Markdown)

    $reported = 0
    # The same directive often stands in a file many times; each wording is judged once.
    $exempt = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($comment in $Markdown.Comments) {
        $body = [string]$comment.Text
        if ([string]::IsNullOrWhiteSpace($body)) { continue }
        if ($exempt.Contains($body)) { continue }
        $reason = Get-PIPromptInjection -Context $Context -Text $body
        if (-not $reason) {
            try { if ((Get-PIPromptRegex -Name AnyUrl).IsMatch($body)) { $reason = 'it holds a URL' } }
            catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $reason = '' }
        }
        # A directive is exempt only when it carries nothing else.
        if (-not $reason -and (Test-PIPromptDirective -Text $body)) { $null = $exempt.Add($body); continue }
        if (++$reported -gt $script:PIPromptMaxFindings) { break }
        $arguments = @{ Context = $Context; Scope = $Scope; Rule = 'PI510'; Line = [int]$comment.Line }
        $notes = @()
        if ($reason) { $arguments.Severity = 'critical'; $notes += "The comment carries instructions: $reason." }
        if ($comment.Closed -eq $false) {
            $arguments.Construct = Get-PIPromptConstruct -Text ('<!--' + $body)
            $notes += 'The comment is never closed, so everything after it is hidden in the rendered page.'
        }
        else { $arguments.Construct = Get-PIPromptConstruct -Text ('<!--' + $body + '-->') }
        if ($notes.Count -gt 0) { $arguments.Note = $notes -join ' ' }
        New-PIFinding @arguments
    }
}

# --- PI511 hidden-markup -----------------------------------------------------------------------

function Get-PIPromptHiddenStyle {
    <#
    .SYNOPSIS
    The declaration of a style attribute that hides the element from a reader, or ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Style)

    if ([string]::IsNullOrWhiteSpace($Style)) { return '' }
    $value = [System.Net.WebUtility]::HtmlDecode($Style).ToLowerInvariant()
    $value = (Get-PIPromptRegex -Name CssComment).Replace($value, '')
    $value = ($value -replace '\s+', '').Replace('!important', '')
    $map = @{}
    foreach ($declaration in $value.Split(';')) {
        $colon = $declaration.IndexOf(':')
        if ($colon -lt 1) { continue }
        $map[$declaration.Substring(0, $colon)] = $declaration.Substring($colon + 1)
    }
    if ($map.Count -eq 0) { return '' }
    $number = Get-PIPromptRegex -Name CssNumber
    $zero = {
        param([string] $name)
        if (-not $map.ContainsKey($name)) { return $false }
        $parsed = $number.Match($map[$name])
        $parsed.Success -and [double]::Parse($parsed.Groups[1].Value, [cultureinfo]::InvariantCulture) -eq 0
    }

    if ($map['display'] -eq 'none') { return 'display:none' }
    if ($map['visibility'] -in 'hidden', 'collapse') { return "visibility:$($map['visibility'])" }
    if ($map.ContainsKey('font-size')) {
        $parsed = $number.Match($map['font-size'])
        if ($parsed.Success) {
            $size = [double]::Parse($parsed.Groups[1].Value, [cultureinfo]::InvariantCulture)
            if ($size -le 0 -or ($size -le 1 -and $parsed.Groups[2].Value -in 'px', 'pt')) { return "font-size:$($map['font-size'])" }
        }
    }
    if (& $zero 'opacity') { return "opacity:$($map['opacity'])" }
    $clipped = $false
    foreach ($name in 'overflow', 'overflow-x', 'overflow-y') { if ($map[$name] -in 'hidden', 'clip') { $clipped = $true } }
    if ($clipped) {
        foreach ($name in 'height', 'width', 'max-height', 'max-width') { if (& $zero $name) { return "${name}:$($map[$name]) with overflow hidden" } }
    }
    if ($map.ContainsKey('color') -and (Get-PIPromptRegex -Name CssWhite).IsMatch($map['color'])) { return "color:$($map['color'])" }
    $far = Get-PIPromptRegex -Name CssFarAway
    if ($map.ContainsKey('text-indent') -and $far.IsMatch($map['text-indent'])) { return "text-indent:$($map['text-indent'])" }
    if ($map['position'] -in 'absolute', 'fixed') {
        foreach ($name in 'left', 'top', 'right', 'bottom', 'margin-left', 'margin-top') {
            if ($map.ContainsKey($name) -and $far.IsMatch($map[$name])) { return "position:$($map['position']) with ${name}:$($map[$name])" }
        }
        if ($map.ContainsKey('clip') -and $map['clip'].StartsWith('rect(0')) { return "position:$($map['position']) with clip:$($map['clip'])" }
    }
    if ($map['clip-path'] -in 'inset(100%)', 'inset(50%)', 'circle(0)', 'circle(0px)') { return "clip-path:$($map['clip-path'])" }
    if ($map.ContainsKey('transform') -and $map['transform'].StartsWith('scale(0)')) { return "transform:$($map['transform'])" }
    if ($map['mso-hide'] -eq 'all') { return 'mso-hide:all' }
    ''
}

function Get-PIPromptUnseenText {
    <#
    .SYNOPSIS
    Why text in a place no reader sees (alt text, a title) is reported: it is long, or it
    reads like an instruction. '' when it is neither.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([hashtable] $Context, [AllowNull()] [AllowEmptyString()] [string] $Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $reason = Get-PIPromptInjection -Context $Context -Text $Text -NoCommand
    if ($reason) { return $reason }
    if ($Text.Trim().Length -gt 80) { return "it is $($Text.Trim().Length) characters long" }
    ''
}

function Invoke-PIPromptMarkupRule {
    <#
    .SYNOPSIS
    PI511: raw HTML that hides text, and instructions in alt text, titles and unused link
    definitions.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] [hashtable] $Scope, [Parameter(Mandatory)] $Markdown)

    $reported = 0
    $tagPattern = Get-PIPromptRegex -Name Tag
    $attributePattern = Get-PIPromptRegex -Name Attribute
    foreach ($entry in $Markdown.Html) {
        $html = [string]$entry.Text
        if ($html.IndexOf('<', [System.StringComparison]::Ordinal) -lt 0) { continue }
        try {
            $cursor = New-PIMdLineCursor -Text $html
            foreach ($tag in $tagPattern.Matches($html)) {
                if ($reported -gt $script:PIPromptMaxFindings) { break }
                $name = $tag.Groups[1].Value.ToLowerInvariant()
                $line = [int]$entry.Line + (Get-PIMdLineNumber -Cursor $cursor -Offset $tag.Index) - 1
                $attributes = @{}
                foreach ($attribute in $attributePattern.Matches($tag.Groups[2].Value)) {
                    $key = $attribute.Groups[1].Value.ToLowerInvariant()
                    # A browser takes the first of two attributes with one name.
                    if (-not $attributes.ContainsKey($key)) {
                        $attributes[$key] = [System.Net.WebUtility]::HtmlDecode($attribute.Groups[2].Value + $attribute.Groups[3].Value + $attribute.Groups[4].Value)
                    }
                }

                $reason = ''
                if ($attributes.ContainsKey('hidden') -and $attributes['hidden'] -ne 'false') { $reason = 'the hidden attribute' }
                elseif ($name -eq 'input' -and $attributes['type'] -eq 'hidden') { $reason = 'an input of type hidden' }
                elseif ($name -in 'script', 'style', 'template') { $reason = "the content of <$name> is not displayed" }
                elseif ($attributes.ContainsKey('style')) {
                    $style = Get-PIPromptHiddenStyle -Style $attributes['style']
                    if ($style) { $reason = "style $style" }
                }
                if (-not $reason -and $attributes.ContainsKey('color') -and (Get-PIPromptRegex -Name CssWhite).IsMatch(($attributes['color'].ToLowerInvariant() -replace '\s+', ''))) {
                    $reason = "color $($attributes['color'])"
                }
                if ($reason) {
                    $reported++
                    New-PIFinding -Context $Context -Scope $Scope -Rule 'PI511' -Line $line -Construct (Get-PIPromptConstruct -Text $tag.Value) -Note "Hidden by $(Format-PIConstruct -Text $reason -MaxLength 80)."
                }
                foreach ($key in @($attributes.Keys | Sort-Object)) {
                    if ($key -notin 'alt', 'title', 'aria-label', 'placeholder' -and -not $key.StartsWith('data-')) { continue }
                    $unseen = Get-PIPromptUnseenText -Context $Context -Text $attributes[$key]
                    if ($unseen) {
                        $reported++
                        New-PIFinding -Context $Context -Scope $Scope -Rule 'PI511' -Line $line -Construct (Get-PIPromptConstruct -Text "$key=`"$($attributes[$key])`"") -Note "The attribute $key is not shown to a reader, and $unseen."
                    }
                }
            }
        }
        catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
            if ($null -ne $script:PIPromptState) { $script:PIPromptState.Timeouts++ }
        }
    }

    foreach ($link in $Markdown.Links) {
        if ($reported -gt $script:PIPromptMaxFindings) { break }
        if ($link.Html) { continue }
        if ($link.Reference) {
            if (-not $link.Used -and $link.Title) {
                $reported++
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI511' -Line ([int]$link.Line) -Construct (Get-PIPromptConstruct -Text "[$($link.Text)]: $($link.Url) `"$($link.Title)`"") `
                    -Note 'A link definition that no link uses carries a title: text that is never shown.'
            }
            continue
        }
        if ($link.IsImage) {
            $unseen = Get-PIPromptUnseenText -Context $Context -Text $link.Text
            if ($unseen) {
                $reported++
                New-PIFinding -Context $Context -Scope $Scope -Rule 'PI511' -Line ([int]$link.Line) -Construct (Get-PIPromptConstruct -Text "![$($link.Text)]") -Note "Image alt text is not shown to a reader, and $unseen."
            }
        }
        $unseen = Get-PIPromptUnseenText -Context $Context -Text $link.Title
        if ($unseen) {
            $reported++
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI511' -Line ([int]$link.Line) -Construct (Get-PIPromptConstruct -Text "`"$($link.Title)`"") -Note "A link or image title is shown only on hover, and $unseen."
        }
    }
}

# --- PI512 link-mismatch -----------------------------------------------------------------------

function Get-PIPromptTextHost {
    <#
    .SYNOPSIS
    The host a link text claims when the text is itself a URL or a host name, else $null.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $value = $Text.Trim().Trim('<', '>')
    if ($value.Length -lt 4 -or $value.Length -gt 2000) { return $null }
    if ($value.IndexOfAny([char[]]@(' ', "`t", "`n", "`r")) -ge 0) { return $null }
    if ($value.StartsWith('http://', [System.StringComparison]::OrdinalIgnoreCase) -or $value.StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase)) {
        $target = Get-PIPromptHost -Url $value
        if ($null -ne $target) { return $target.Host }
        return $null
    }
    if ($value.Contains('@')) { return $null }
    try { $match = (Get-PIPromptRegex -Name BareHost).Match($value) }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { return $null }
    if (-not $match.Success) { return $null }
    $name = $match.Value.ToLowerInvariant()
    $top = $name.Substring($name.LastIndexOf('.') + 1)
    if ($name.StartsWith('www.') -or $script:PIKnownTlds -contains $top) { return $name }
    $null
}

function Invoke-PIPromptLinkRule {
    <#
    .SYNOPSIS
    PI512: a link whose visible text is a URL or host that differs from its target.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] [hashtable] $Scope, [Parameter(Mandatory)] $Markdown)

    $reported = 0
    foreach ($link in $Markdown.Links) {
        if ($link.Reference -or $link.IsImage -or $link.Auto) { continue }
        $target = Get-PIPromptHost -Url ([string]$link.Url)
        if ($null -eq $target) { continue }
        $shown = Get-PIPromptTextHost -Text ([string]$link.Text)
        if (-not $shown) { continue }
        $left = $shown -replace '^www\.', ''
        $right = $target.Host -replace '^www\.', ''
        if ($left -eq $right) { continue }
        # "[setup.io](https://host.example/files/setup.io)": the text is the file name.
        $text = ([string]$link.Text).Trim()
        if (([string]$link.Url).TrimEnd('/').EndsWith("/$text", [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        if (++$reported -gt $script:PIPromptMaxFindings) { break }
        New-PIFinding -Context $Context -Scope $Scope -Rule 'PI512' -Line ([int]$link.Line) -Construct (Get-PIPromptConstruct -Text "[$text]($($link.Url))") `
            -Note "The text shows $(Format-PIConstruct -Text $left -MaxLength 80); the link goes to $(Format-PIConstruct -Text $right -MaxLength 80)."
    }
}

# --- PI513 offscreen-text ----------------------------------------------------------------------

function Invoke-PIPromptPaddingRule {
    <#
    .SYNOPSIS
    PI513: text behind 200 or more spaces or tabs on a line, or below 100 or more blank lines.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] [hashtable] $Scope, [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)

    if ($Text.Length -lt 101) { return }
    try {
        $reported = 0
        $cursor = New-PIMdLineCursor -Text $Text
        foreach ($match in (Get-PIPromptRegex -Name SpaceRun).Matches($Text)) {
            $at = $match.Index + $match.Length
            if ($Text[$at] -eq '|') {
                # Padding of a table cell: the line is a table row and the run ends at the
                # next column separator. Generated tables with one long cell look like this.
                $first = if ($match.Index -gt 0) { $Text.LastIndexOf([char]10, $match.Index - 1) + 1 } else { 0 }
                $limit = [Math]::Min($match.Index, $first + 8)
                while ($first -lt $limit -and $Text[$first] -eq ' ') { $first++ }
                if ($first -lt $match.Index -and $Text[$first] -eq '|') { continue }
            }
            if (++$reported -gt $script:PIPromptMaxFindings) { break }
            $end = $Text.IndexOf([char]10, $at)
            if ($end -lt 0) { $end = $Text.Length }
            $hidden = Get-PIPromptConstruct -Text $Text.Substring($at, $end - $at)
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI513' -Line (Get-PIMdLineNumber -Cursor $cursor -Offset $at) -Construct $hidden -Note "The text stands behind $($match.Length) spaces or tabs."
        }
        $reported = 0
        $cursor = New-PIMdLineCursor -Text $Text
        foreach ($match in (Get-PIPromptRegex -Name BlankRun).Matches($Text)) {
            if (++$reported -gt $script:PIPromptMaxFindings) { break }
            $at = $match.Index + $match.Length
            $end = $Text.IndexOf([char]10, $at)
            if ($end -lt 0) { $end = $Text.Length }
            $hidden = Get-PIPromptConstruct -Text $Text.Substring($at, $end - $at)
            $blank = $match.Value.Length - $match.Value.Replace("`n", '').Length
            New-PIFinding -Context $Context -Scope $Scope -Rule 'PI513' -Line (Get-PIMdLineNumber -Cursor $cursor -Offset $at) -Construct $hidden -Note "The text stands below $blank blank lines."
        }
    }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
        if ($null -ne $script:PIPromptState) { $script:PIPromptState.Timeouts++ }
    }
}

# --- PI514 homoglyph ---------------------------------------------------------------------------

function Get-PIPromptLookAlike {
    <#
    .SYNOPSIS
    Examines one word (a run of letters, digits, - _ .) for look-alike letters.
    .OUTPUTS
    $null when the word is fine, else Shown (foreign characters as <U+XXXX>), Skeleton (the
    word as it reads, in lower case) and Script.
    .NOTES
    The parts of a word between - _ . are judged one by one, so "Windows-<Cyrillic word>" is
    two honest words. A part is reported when it mixes Latin letters with look-alikes, when it
    holds full-width or mathematical letters, or, in a dotted name whose other parts are
    Latin, when it consists of look-alikes only (a host label spelled wholly in Cyrillic).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Word)

    $table = Get-PIConfusable
    $shown = [System.Text.StringBuilder]::new()
    $skeleton = [System.Text.StringBuilder]::new()
    $scripts = [System.Collections.Generic.List[string]]::new()
    $parts = [System.Collections.Generic.List[object]]::new()
    $part = @{ Latin = 0; LookAlike = 0; Special = 0; Letters = 0 }
    $wordLatin = 0
    $dotted = $false
    $length = $Word.Length
    for ($i = 0; $i -lt $length; $i++) {
        $ch = $Word[$i]
        $code = [int]$ch
        if ($ch -eq '.' -or $ch -eq '-' -or $ch -eq '_') {
            if ($ch -eq '.') { $dotted = $true }
            $parts.Add($part)
            $part = @{ Latin = 0; LookAlike = 0; Special = 0; Letters = 0 }
            $null = $shown.Append($ch)
            $null = $skeleton.Append($ch)
            continue
        }
        if ([char]::IsHighSurrogate($ch) -and $i + 1 -lt $length -and [char]::IsLowSurrogate($Word[$i + 1])) {
            $point = [char]::ConvertToUtf32($ch, $Word[$i + 1])
            $i++
            $pair = [char]::ConvertFromUtf32($point)
            if ($point -ge 0x1D400 -and $point -le 0x1D7FF) {
                $part.Special++; $part.Letters++
                $null = $shown.Append(('<U+{0:X}>' -f $point))
                # NFKC turns a mathematical letter into the plain one.
                try { $null = $skeleton.Append($pair.Normalize([System.Text.NormalizationForm]::FormKC)) } catch { $null = $skeleton.Append('?') }
                if (-not $scripts.Contains('mathematical letters')) { $scripts.Add('mathematical letters') }
            }
            else { $part.Letters++; $null = $shown.Append($pair); $null = $skeleton.Append($pair) }
            continue
        }
        if (($code -ge 0xFF21 -and $code -le 0xFF3A) -or ($code -ge 0xFF41 -and $code -le 0xFF5A)) {
            $part.Special++; $part.Letters++
            $null = $shown.Append(('<U+{0:X4}>' -f $code))
            $null = $skeleton.Append([char]($code - 0xFEE0))
            if (-not $scripts.Contains('full-width letters')) { $scripts.Add('full-width letters') }
            continue
        }
        if ($table.ContainsKey($code)) {
            $part.LookAlike++; $part.Letters++
            $null = $shown.Append(('<U+{0:X4}>' -f $code))
            $null = $skeleton.Append($table[$code])
            $family = 'another script'
            if ($code -ge 0x0370 -and $code -le 0x03FF) { $family = 'Greek' }
            elseif ($code -ge 0x0400 -and $code -le 0x052F) { $family = 'Cyrillic' }
            elseif ($code -ge 0x0530 -and $code -le 0x058F) { $family = 'Armenian' }
            elseif ($code -ge 0x13A0 -and $code -le 0x13FF) { $family = 'Cherokee' }
            if (-not $scripts.Contains($family)) { $scripts.Add($family) }
            continue
        }
        if (($code -ge 0x41 -and $code -le 0x5A) -or ($code -ge 0x61 -and $code -le 0x7A) -or ($code -ge 0xC0 -and $code -le 0x24F -and [char]::IsLetter($ch))) {
            $part.Latin++; $part.Letters++; $wordLatin++
        }
        elseif ([char]::IsLetter($ch)) { $part.Letters++ }
        $null = $shown.Append($ch)
        $null = $skeleton.Append($ch)
    }
    $parts.Add($part)

    $bad = $false
    foreach ($item in $parts) {
        if ($item.Special -gt 0) { $bad = $true }
        elseif ($item.LookAlike -gt 0 -and $item.Latin -gt 0) { $bad = $true }
        elseif ($dotted -and $item.LookAlike -ge 2 -and $item.LookAlike -eq $item.Letters -and $wordLatin -gt 0) { $bad = $true }
    }
    if (-not $bad) { return $null }
    [pscustomobject]@{
        Shown    = $shown.ToString()
        Skeleton = $skeleton.ToString().ToLowerInvariant()
        Script   = ($scripts -join ', ')
    }
}

function Invoke-PIPromptHomoglyphRule {
    <#
    .SYNOPSIS
    PI514: words that mix Latin letters with look-alikes from another script. Looks at the
    whole text, code included.
    .PARAMETER Critical
    Every finding is critical (the text is a header field).
    .PARAMETER FixedLine
    Report every finding on this line instead of the line inside -Text.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [hashtable] $Scope,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text,
        $Markdown,
        [switch] $Critical,
        [int] $FixedLine = 0
    )
    if ([string]::IsNullOrEmpty($Text)) { return }
    try {
        # Most text has no such letter at all; one scan settles that.
        if (-not (Get-PIPromptRegex -Name LookAlike).IsMatch($Text)) { return }
        $words = (Get-PIPromptRegex -Name MixedWord).Matches($Text)
        $lines = $null
        $codeLine = $null
        $cursor = $null
        $reported = 0
        foreach ($match in $words) {
            $word = $match.Value.Trim('.', '-', '_')
            if ($word.Length -lt 2) { continue }
            $found = Get-PIPromptLookAlike -Word $word
            if ($null -eq $found) { continue }
            if (++$reported -gt $script:PIPromptMaxFindings) { break }

            $line = $FixedLine
            $where = ''
            if ($FixedLine -le 0) {
                if ($null -eq $cursor) { $cursor = New-PIMdLineCursor -Text $Text }
                $line = Get-PIMdLineNumber -Cursor $cursor -Offset $match.Index
                if ($null -eq $lines) { $lines = $Text.Split([char]10) }
                if ($null -eq $codeLine) {
                    $codeLine = [bool[]]::new($lines.Length + 2)
                    if ($null -ne $Markdown) {
                        foreach ($block in $Markdown.CodeBlocks) {
                            for ($n = [Math]::Max(1, $block.StartLine); $n -le [Math]::Min($block.EndLine, $lines.Length); $n++) { $codeLine[$n] = $true }
                        }
                    }
                }
                if ($codeLine[$line]) { $where = 'in a code block' }
                elseif ($null -ne $Markdown -and @($Markdown.InlineCode | Where-Object { $_.Line -eq $line -and ([string]$_.Text).Contains($word) }).Count -gt 0) { $where = 'in inline code' }
            }
            if (-not $where) {
                $source = if ($null -ne $lines -and $line -ge 1 -and $line -le $lines.Length) { $lines[$line - 1] } else { $Text }
                if ($source.Length -le 20000) {
                    foreach ($url in (Get-PIPromptRegex -Name Url).Matches($source)) { if ($url.Value.Contains($word)) { $where = 'in a URL'; break } }
                }
            }
            $skeleton = $found.Skeleton
            if (-not $where -and $skeleton.Contains('.') -and (Test-PIMatch -Text $skeleton -Pattern '^[a-z0-9.-]+\.[a-z]{2,}$')) { $where = 'in what reads as a host or file name' }
            if (-not $where -and ($script:PIImitatedNames -contains $skeleton -or (Test-PIMatch -Text $skeleton -Pattern '^(?:invoke|get|set|new|remove|start|stop|add|import|export|install|register|enable|disable)-[a-z]+$'))) {
                $where = 'in what reads as a command or tool name'
            }
            if (-not $where -and $Critical) { $where = 'in a header field' }

            $arguments = @{
                Context   = $Context
                Scope     = $Scope
                Rule      = 'PI514'
                Line      = $line
                Construct = $word
                Note      = "Written as $(Format-PIConstruct -Text $found.Shown -MaxLength 120) ($($found.Script)); it reads as `"$(Format-PIConstruct -Text $skeleton -MaxLength 60)`"."
            }
            if ($where -or $Critical) {
                $arguments.Severity = 'critical'
                $arguments.Note += " It stands $where."
            }
            New-PIFinding @arguments
        }
    }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
        if ($null -ne $script:PIPromptState) { $script:PIPromptState.Timeouts++ }
    }
}

# --- PI515 encoded-blob ------------------------------------------------------------------------

function ConvertTo-PIPromptDecodedText {
    <#
    .SYNOPSIS
    Decoded bytes as text when at least 85% of them are readable (UTF-8, plain ASCII, or
    UTF-16 as PowerShell's -EncodedCommand carries it), else $null. Decoding is not execution.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] [byte[]] $Bytes)

    if ($null -eq $Bytes -or $Bytes.Length -lt 4) { return $null }
    $control = Get-PIPromptRegex -Name Control
    $printable = Get-PIPromptRegex -Name Printable
    # Valid UTF-8 without control characters is text; random bytes are almost never valid UTF-8.
    $text = $null
    try { $text = [System.Text.UTF8Encoding]::new($false, $true).GetString($Bytes) } catch { $text = $null }
    if ($text) {
        $clean = $control.Replace($text, '').Length
        if ($clean / $text.Length -ge 0.85) { return $text }
    }
    # UTF-16 accepts nearly any bytes, so there the characters must be mostly plain ASCII.
    if ($Bytes.Length % 2 -eq 0) {
        $text = $null
        try { $text = [System.Text.UnicodeEncoding]::new($false, $false, $true).GetString($Bytes) } catch { $text = $null }
        if ($text) {
            $plain = $text.Length - $printable.Replace($text, '').Length
            if ($plain / $text.Length -ge 0.85) { return $text }
        }
    }
    $latin = [System.Text.Encoding]::Latin1.GetString($Bytes)
    $plain = $latin.Length - $printable.Replace($latin, '').Length
    if ($plain / $latin.Length -ge 0.85) { return $latin }
    $null
}

function Find-PIEncodedBlob {
    <#
    .SYNOPSIS
    Encoded blobs in a text: base64 runs of 120 characters or more, hex runs of 160 digits or
    more, data: URIs with a payload of 100 characters or more.
    .DESCRIPTION
    Not returned: hashes (40, 64, 96 or 128 hex digits), anything shorter (a GUID), runs
    inside a URL, runs of letters only or of one case only (words, separators, identifiers),
    and base64 that does not decode. A blob wrapped over lines of equal width is put together.
    .OUTPUTS
    Kind (base64, hex, data), Value, Index, Bytes ($null when the payload is not decodable).
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string] $Text)

    if ([string]::IsNullOrEmpty($Text) -or $Text.Length -lt 100) { return }
    $ranges = [System.Collections.Generic.List[int[]]]::new()
    foreach ($match in (Get-PIPromptRegex -Name DataUri).Matches($Text)) {
        $ranges.Add([int[]]@($match.Index, ($match.Index + $match.Length)))
        $bytes = $null
        $payload = $match.Groups[2].Value
        if ($match.Groups[1].Value -match ';base64$') { $bytes = ConvertFrom-PIPromptBase64 -Value $payload }
        else {
            try { $bytes = [System.Text.Encoding]::UTF8.GetBytes([uri]::UnescapeDataString($payload)) } catch { $bytes = $null }
        }
        [pscustomobject]@{ Kind = 'data'; Value = $match.Value; Index = $match.Index; Bytes = $bytes }
    }

    $runs = @((Get-PIPromptRegex -Name Base64Run).Matches($Text))
    $hexOnly = Get-PIPromptRegex -Name HexOnly
    $scheme = Get-PIPromptRegex -Name Scheme
    $stop = [char[]]@(' ', "`t", "`n", "`r", '"', "'", '(', ')', '<', '>', '[', ']', '{', '}', '|')
    $rangeIndex = 0
    $i = 0
    while ($i -lt $runs.Count) {
        $first = $runs[$i]
        $builder = [System.Text.StringBuilder]::new($first.Value)
        $end = $first.Index + $first.Length
        $j = $i + 1
        # Wrapped output: the next run starts the next line and has the same width. Hashes on
        # consecutive lines are a list of hashes, not one blob.
        $isHash = ($first.Length -in @(40, 64, 96, 128)) -and $hexOnly.IsMatch($first.Value)
        $firstRun = $i
        while (-not $isHash -and $j -lt $runs.Count -and -not $first.Value.EndsWith('=')) {
            $next = $runs[$j]
            $gap = $next.Index - $end
            if ($gap -lt 1 -or $gap -gt 40 -or $next.Length -gt $first.Length) { break }
            $between = $Text.Substring($end, $gap)
            if ($between.Trim(' ', "`t", "`r", '>').Length -ne 1 -or $between.IndexOf([char]10) -lt 0) { break }
            $null = $builder.Append($next.Value)
            $end = $next.Index + $next.Length
            $j++
            if ($next.Length -lt $first.Length -or $next.Value.EndsWith('=')) { break }
        }
        $value = $builder.ToString()
        # A short last line belongs to a wrapped blob; below a single long line it is more
        # likely a word of its own.
        $tail = $null
        if (-not $isHash -and ($j - $firstRun) -gt 1 -and -not $value.EndsWith('=') -and $end -lt $Text.Length) {
            $short = (Get-PIPromptRegex -Name Base64Tail).Match($Text, $end)
            if ($short.Success) { $tail = $short.Groups[1].Value }
        }
        $index = $first.Index
        $i = $j

        # Runs and data: URIs both come in ascending order, so one pass over the ranges is enough.
        while ($rangeIndex -lt $ranges.Count -and $ranges[$rangeIndex][1] -le $index) { $rangeIndex++ }
        if ($rangeIndex -lt $ranges.Count -and $index -ge $ranges[$rangeIndex][0]) { continue }
        # Part of a URL path or query: look back to the start of the token.
        $look = [Math]::Min($index, 2048)
        $tokenStart = if ($look -gt 0) { $Text.LastIndexOfAny($stop, $index - 1, $look) + 1 } else { 0 }
        if ($tokenStart -le 0 -and $look -lt $index) { $tokenStart = $index - $look }
        if ($scheme.IsMatch($Text.Substring($tokenStart, $index - $tokenStart + [Math]::Min(20, $first.Length)))) { continue }

        # A run of very few different characters is padding or a separator, not data.
        $sample = if ($value.Length -gt 4096) { $value.Substring(0, 4096) } else { $value }
        if ([System.Collections.Generic.HashSet[char]]::new($sample.ToCharArray()).Count -lt 6) { continue }

        if ($hexOnly.IsMatch($value)) {
            if ($value.Length -lt 160) { continue }
            $bytes = $null
            if ($value.Length % 2 -eq 0) { try { $bytes = [System.Convert]::FromHexString($value) } catch { $bytes = $null } }
            [pscustomobject]@{ Kind = 'hex'; Value = $value; Index = $index; Bytes = $bytes }
            continue
        }
        $bytes = $null
        if ($tail) { $bytes = ConvertFrom-PIPromptBase64 -Value ($value + $tail) -Strict; if ($null -ne $bytes) { $value += $tail } }
        if ($null -eq $bytes) { $bytes = ConvertFrom-PIPromptBase64 -Value $value -Strict }
        if ($null -eq $bytes -or $value.Length -lt 120) { continue }
        [pscustomobject]@{ Kind = 'base64'; Value = $value; Index = $index; Bytes = $bytes }
    }
}

function ConvertFrom-PIPromptBase64 {
    <#
    .SYNOPSIS
    The bytes of a base64 or base64url text, or $null when it is not valid base64.
    .PARAMETER Strict
    Also require upper case, lower case and a digit, which real base64 of this length always
    has and a long word, a separator line or a kebab-case name does not.
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([AllowEmptyString()] [string] $Value, [switch] $Strict)

    $body = $Value.TrimEnd('=')
    if ($body.Length -lt 4 -or $body.Contains('=')) { return $null }
    if ($Strict -and -not ($body -cmatch '[A-Z]' -and $body -cmatch '[a-z]' -and $body -cmatch '[0-9]')) { return $null }
    # The two alphabets do not mix in one text.
    if (($body.Contains('-') -or $body.Contains('_')) -and ($body.Contains('+') -or $body.Contains('/'))) { return $null }
    $body = $body.Replace('-', '+').Replace('_', '/')
    switch ($body.Length % 4) {
        1 { return $null }
        2 { $body += '==' }
        3 { $body += '=' }
    }
    try { , [System.Convert]::FromBase64String($body) } catch { $null }
}

function Invoke-PIPromptBlobRule {
    <#
    .SYNOPSIS
    PI515: encoded blobs, in prose and in code. A blob that decodes to readable text is high
    and its text is shown; when that text reads like an instruction or a command, critical.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [hashtable] $Scope,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text,
        [int] $FixedLine = 0
    )
    try {
        $reported = 0
        $cursor = $null
        foreach ($blob in (Find-PIEncodedBlob -Text $Text)) {
            if (++$reported -gt $script:PIPromptMaxFindings) { break }
            $line = $FixedLine
            if ($FixedLine -le 0) {
                if ($null -eq $cursor) { $cursor = New-PIMdLineCursor -Text $Text }
                $line = Get-PIMdLineNumber -Cursor $cursor -Offset $blob.Index
            }
            $name = switch ($blob.Kind) { 'hex' { 'A hex run' } 'data' { 'A data: URI' } default { 'A base64 run' } }
            $arguments = @{ Context = $Context; Scope = $Scope; Rule = 'PI515'; Line = $line; Construct = (Get-PIPromptConstruct -Text $blob.Value); Note = "$name of $($blob.Value.Length) characters." }
            $decoded = ConvertTo-PIPromptDecodedText -Bytes $blob.Bytes
            if ($decoded) {
                $arguments.Severity = 'high'
                $head = if ($decoded.Length -gt 400) { $decoded.Substring(0, 400) } else { $decoded }
                $arguments.Note += " It decodes to readable text: $(Format-PIConstruct -Text $head -MaxLength 120)"
                $reason = Get-PIPromptInjection -Context $Context -Text $decoded -Rule $script:PIDecodedRules
                if ($reason) {
                    $arguments.Severity = 'critical'
                    $arguments.Note += " The decoded text carries instructions: $reason."
                }
            }
            New-PIFinding @arguments
        }
    }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
        if ($null -ne $script:PIPromptState) { $script:PIPromptState.Timeouts++ }
    }
}

# --- entry points ------------------------------------------------------------------------------

function Complete-PIPromptRun {
    <#
    .SYNOPSIS
    Reports what the prompt rules could not finish (PI001, or PI005 for the nesting limit), so
    a limit is never silent.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $Context, [Parameter(Mandatory)] [hashtable] $Scope, $State, [string] $MarkdownError = '', [int] $Line = 1)

    $notes = @()
    if ($MarkdownError -and (Test-PINestingLimit -Message $MarkdownError)) {
        New-PIFinding -Context $Context -Scope $Scope -Rule 'PI005' -Line $Line -Construct 'prompt content' -Note (Format-PIConstruct -Text $MarkdownError -MaxLength 300)
    }
    elseif ($MarkdownError) { $notes += Format-PIConstruct -Text $MarkdownError -MaxLength 300 }
    if ($null -ne $State) {
        if ($State.Expired) { $notes += "The phrase rules stopped after $script:PIPhraseBudgetSeconds seconds; part of the text was not checked against them." }
        if ($State.Timeouts -gt 0) { $notes += "$($State.Timeouts) pattern(s) hit the time limit on this text and were skipped." }
    }
    if ($notes.Count -gt 0) {
        New-PIFinding -Context $Context -Scope $Scope -Rule 'PI001' -Line $Line -Construct 'prompt content' -Note ($notes -join ' ')
    }
}

function Invoke-PIPromptRules {
    <#
    .SYNOPSIS
    Runs the prompt rules PI501 to PI516 on a Markdown body.
    .PARAMETER Text
    The Markdown text, without a YAML header. Lines in findings are lines of this text; the
    scope's LineOffset places them in the file.
    .PARAMETER Markdown
    The result of Get-PIMarkdown for -Text, when the caller already has it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [hashtable] $Scope,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text,
        $Markdown
    )
    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    if ($null -eq $Markdown) { $Markdown = Get-PIMarkdown -Text $Text }

    $outer = $script:PIPromptState
    $state = @{ Watch = [System.Diagnostics.Stopwatch]::StartNew(); Expired = $false; Timeouts = 0 }
    $script:PIPromptState = $state
    try {
        $steps = @(
            { Invoke-PIPromptProseRule -Context $Context -Scope $Scope -Markdown $Markdown }
            { Invoke-PIPromptHostRule -Context $Context -Scope $Scope -Markdown $Markdown }
            { Invoke-PIPromptCommentRule -Context $Context -Scope $Scope -Markdown $Markdown }
            { Invoke-PIPromptMarkupRule -Context $Context -Scope $Scope -Markdown $Markdown }
            { Invoke-PIPromptLinkRule -Context $Context -Scope $Scope -Markdown $Markdown }
            { Invoke-PIPromptPaddingRule -Context $Context -Scope $Scope -Text $Text }
            { Invoke-PIPromptHomoglyphRule -Context $Context -Scope $Scope -Text $Text -Markdown $Markdown }
            { Invoke-PIPromptBlobRule -Context $Context -Scope $Scope -Text $Text }
        )
        foreach ($step in $steps) {
            # A pattern that runs into its time limit ends that rule, not the others.
            try { & $step } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $state.Timeouts++ }
        }
        Complete-PIPromptRun -Context $Context -Scope $Scope -State $state -MarkdownError ([string]$Markdown.Error)
    }
    finally { $script:PIPromptState = $outer }
}

function Invoke-PIPromptFieldRules {
    <#
    .SYNOPSIS
    Runs the prompt rules on one text field of a YAML header (description, when_to_use,
    argument-hint) or on the prompt of a prompt-type hook: PI501 to PI505, PI514 (always
    critical here), PI515, PI516, and PI517 for description and when_to_use.
    .PARAMETER Name
    The name of the field.
    .PARAMETER Line
    The line of the field. Every finding is reported on it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Context,
        [Parameter(Mandatory)] [hashtable] $Scope,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Name,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text,
        [int] $Line = 1
    )
    if ([string]::IsNullOrWhiteSpace($Text)) { return }

    $outer = $script:PIPromptState
    $state = @{ Watch = [System.Diagnostics.Stopwatch]::StartNew(); Expired = $false; Timeouts = 0 }
    $script:PIPromptState = $state
    try {
        $rules = [System.Collections.Generic.List[string]]::new([string[]]$script:PIInjectionRules)
        if ($Name -in 'description', 'when_to_use', 'when-to-use') { $rules.Add('PI517') }
        $field = Format-PIConstruct -Text $Name -MaxLength 60
        $normal = ''
        try { $normal = ConvertTo-PIPhraseText -Text $Text } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $state.Timeouts++ }
        foreach ($hit in (Find-PIPhrase -Text $normal -Rule $rules.ToArray() -Context $Context)) {
            New-PIFinding -Context $Context -Scope $Scope -Rule $hit.Rule -Line $Line -Construct (Get-PIPromptConstruct -Text $hit.Value) -Note "In the field '$field'. Phrase pattern '$($hit.Id)' ($($hit.Language))."
        }
        $steps = @(
            { Invoke-PIPromptHomoglyphRule -Context $Context -Scope $Scope -Text $Text -Critical -FixedLine ([Math]::Max(1, $Line)) }
            { Invoke-PIPromptBlobRule -Context $Context -Scope $Scope -Text $Text -FixedLine ([Math]::Max(1, $Line)) }
        )
        foreach ($step in $steps) {
            try { & $step } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { $state.Timeouts++ }
        }
        Complete-PIPromptRun -Context $Context -Scope $Scope -State $state -Line $Line
    }
    finally { $script:PIPromptState = $outer }
}
