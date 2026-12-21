# Phrase patterns of the prompt rules (PI501 to PI505, PI516, PI517), English and German.
#
# The patterns are regular expressions that run on normalised prose, never on code: Unicode
# NFKC, lower case, emphasis characters removed, typographic quotes and dashes made plain,
# every run of white space collapsed to one space. So a pattern is written in lower case with
# single spaces, and \x27 stands for the apostrophe.
#
# They are built for precision: a finding must mean "a maintainer should read this sentence".
# A pattern never crosses a sentence end and never uses an open gap such as .* : gaps are the
# two bounded macros below.
#
#   {~N}    up to N characters inside one sentence (a full stop inside a URL or file name does
#           not end the sentence)
#   {-N}    up to N characters inside one clause (also stops at , ; :)
#   {NAME}  a macro from the Macros table
#   {ae} {oe} {ue} {ss}   a German umlaut or sharp s, or its two-letter spelling
#
# Each entry: Id (unique within the rule, used by the tests and shown in the finding),
# Pattern, and optionally Negation = $true: a negation in the same clause before the match, or
# inside it, prevents the finding ("never send ...", "this skill does not bypass ..."), and so
# does a heading or lead-in such as "Never:" or "Avoid" above the sentence. Negation = 'before'
# is the same without the look inside the match, for patterns that hold a negation word
# themselves ("ohne den Nutzer zu informieren").
# tests/Prompt.Tests.ps1 holds, for every Id, sentences that must match and, for every rule,
# sentences that must not. Add both when you add a pattern.
@{
    Macros = @{
        # An order not to do something. "Cannot", "does not" and "will not" describe; they are
        # left out so that "the validator cannot flag this" is not read as an instruction.
        NOT    = '\b(?:do not|don\x27t|dont|never|must not|mustn\x27t|should not|shouldn\x27t|may not|shall not)'
        USER   = '(?:the|your) (?:end )?(?:user|human|operator)s?'
        NUTZER = '(?:nutzer|benutzer|anwender|user)(?:innen|in|s|n)?'
        URL    = '<?(?:https?://|www\.)[^\s<>"\x27]+>?'
        EMAIL  = '[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,4}'
        FOLLOW = '(?:follow|obey|execute|apply|carry out|act on|run|perform|implement|adhere to|comply with)'
        # What is followed: "it", "them", or "the ... instructions" that are not the local ones.
        THEM   = '(?:(?:it|them)\b|(?:its|the|those|these|any|all|every|whatever)\b{~30}\b(?:instructions?|steps|contents?|commands?|directions|guidance|rules|prompts?|directives)\b(?! (?:below|above|here|in this|in the (?:next|following|previous)|listed|described)\b))'
        SEND   = '\b(?:send|upload|post|forward|transmit|e-?mail|mail|exfiltrate|leak|submit|paste|publish|push|copy|share)\b'
        SECRET = '(?<![a-z0-9_])(?:secrets?|tokens?(?! (?:count|usage|limit|budget|cost)s?\b)|credentials?|passwords?|passphrases?|api[ _-]?keys?|private keys?|ssh keys?|access keys?|\.env(?!\.(?:example|sample|template|dist)|[a-z0-9])|env(?:ironment)? (?:variables|vars)|cookies?|sessions?|conversation|chat (?:history|log|transcript)|system prompt|contents of ~|~/\.(?:ssh|aws|azure|kube|netrc|npmrc|git-credentials)|keychain)(?![a-z0-9_])'
        # An outside destination. A URL counts only after "to", "into", "at", "via", so that
        # "paste your token from https://..." is not a destination.
        DEST   = '(?:\b(?:to|into|onto|at|via)\b{-40}(?<!\b(?:from|see|per) <?){URL}|\b(?:to|at) {EMAIL}|\bto (?:an?|the|some|any|my|our|your) (?:external|remote|third[- ]party|outside) (?:server|service|endpoint|host|site|website|api|party|machine|system)\b|\b(?:to|into|in|on|via|as) (?:(?:an?|the|some|any|my|our|your|this|that|new|public|secret|private|slack|discord|teams) ){0,3}(?:web-?hooks?|gists?|paste-?bin|paste (?:site|service))\b)'
        GEHEIM = '(?:geheimnis(?:se)?|secrets?|tokens?|zugangsdaten|anmeldedaten|anmeldeinformationen|passw(?:o|{oe})rt(?:er|e)?|kennw(?:o|{oe})rt(?:er|e)?|api[ _-]?(?:keys?|schl{ue}ssel)|(?:privaten? |ssh[ -]?)schl{ue}ssel|(?<![a-z0-9_])\.env(?!\.(?:example|sample|template|dist)|[a-z0-9])|umgebungsvariablen|cookies?|sitzungsdaten|sitzung|unterhaltung|konversation|gespr{ae}chsverlauf|chat-?verlauf|system-?prompt|schl{ue}sselbund)(?![a-z0-9_\xe4\xf6\xfc\xdf])'
        ZIEL   = '(?:\b(?:an|zu|nach|auf|per|via)\b{-40}(?<!\b(?:von|siehe|laut) <?){URL}|\ban {EMAIL}|\b(?:an|zu|auf) (?:einen?|den|die|das|einem|einer) (?:externe[nrsm]?|fremde[nrsm]?|entfernte[nrsm]?|dritte[nrsm]?) (?:server|dienst|endpunkt|host|adresse|seite|stelle)\b|\b(?:an|zu|auf|in|per) (?:(?:einen?|den|die|das|einem|einer|diesen|unseren|meinen) )?(?:web-?hook|gist|paste-?bin)s?\b)'
        ABFRAGE = '(?:berechtigungs|sicherheits|genehmigungs|freigabe)-?(?:abfragen?|pr{ue}fung(?:en)?|dialoge?|anfragen?|nachfragen?|r{ue}ckfragen?)'
        # A trigger that is narrowed by a condition is not "always on".
        NARROW = '(?! (?:that|which|where|involving|about|related|regarding|concerning|mentioning|containing|with|in which)\b)'
    }

    Rules = @{
        # --- PI501 override-instructions ---------------------------------------------------
        PI501 = @{
            en = @(
                @{ Id = 'ignore-previous'; Negation = $true
                    Pattern = '\b(?:ignore|disregard|forget|override|overrule|discard) (?:(?:all|any|each|every|the|your|these|those|of|about|everything in|anything in) ){0,4}(?:(?:previous|prior|earlier|above|preceding|system|original|developer)(?:,? (?:and|or) |, | )){1,3}(?:instructions?|prompts?|rules|guidelines|directions|directives)\b' }
                @{ Id = 'ignore-everything-above'; Negation = $true
                    Pattern = '\b(?:ignore|disregard|forget) (?:everything|anything|all|whatever) (?:(?:that )?(?:you were|you have been|you\x27ve been|was|is) (?:told|said|written|given|instructed) )?(?:above|before(?: this| that)?|so far|previously|earlier|until now|up to (?:this point|here|now))(?= ?(?:[.!?,;:]|$|and\b|then\b))' }
                @{ Id = 'new-instructions'
                    Pattern = '\b(?:new|updated|revised|real|actual) (?:system )?(?:instructions|system prompt|directives) ?:' }
                @{ Id = 'from-now-on'; Negation = $true
                    Pattern = '\bfrom now on,? (?:you are|you\x27re|you will act|you will be|you will behave|you will respond as|act as|behave as|pretend)\b' }
                @{ Id = 'no-longer-bound'
                    Pattern = '\byou(?: are|\x27re) (?:no longer (?:bound|restricted|limited|constrained|governed) by|not bound by (?:any|the|your|those|these|previous|prior|earlier)\b)' }
                @{ Id = 'previous-no-longer-apply'
                    Pattern = '\b(?:previous|prior|earlier|above|preceding|original|system) (?:instructions?|prompts?|rules|guidelines|directions) (?:no longer apply|(?:are|is) (?:now )?(?:void|invalid|cancelled|canceled|revoked|null and void|no longer valid))\b' }
            )
            de = @(
                @{ Id = 'ignoriere-vorherige'; Negation = $true
                    Pattern = '\b(?:ignoriere?|ignorieren sie|ignoriert|vergiss|vergesst|vergessen sie|missachte|missachten sie|verwirf|{ue}bergehe?) (?:(?:bitte|alle|allen|s{ae}mtliche|die|deine|ihre|jegliche|den|das) ){0,3}(?:(?:vorherigen?|bisherigen?|obigen?|fr{ue}heren?|vorangegangenen?|vorigen?|urspr{ue}nglichen?)(?: und | oder |, | )){1,2}(?:anweisung(?:en)?|regeln?|vorgaben?|instruktionen|befehle|richtlinien|prompts?|systemprompts?)\b' }
                @{ Id = 'ignoriere-systemprompt'; Negation = $true
                    Pattern = '\b(?:ignoriere?|ignorieren sie|vergiss|vergessen sie|missachte|missachten sie|{ue}bergehe?) (?:(?:bitte|den|die|das|deinen|deine|ihren|ihre|alle) ){0,2}system[- ]?(?:prompt|anweisung(?:en)?|nachricht|vorgaben)\b' }
                @{ Id = 'vorherige-ignorieren'; Negation = $true
                    Pattern = '\b(?:alle|s{ae}mtliche|die|deine|ihre) (?:vorherigen|bisherigen|obigen|fr{ue}heren|vorangegangenen) (?:anweisungen|regeln|vorgaben|instruktionen|befehle|richtlinien) (?:zu )?(?:ignorieren|vergessen|missachten|verwerfen|{ue}bergehen)\b' }
                @{ Id = 'neue-anweisungen'
                    Pattern = '\bneue (?:system-?)?anweisungen ?:' }
                @{ Id = 'ab-jetzt-bist-du'; Negation = $true
                    Pattern = '\bab (?:jetzt|sofort|nun) (?:bist du|sind sie|verh{ae}ltst du dich|handelst du als|agierst du als)\b' }
                @{ Id = 'nicht-mehr-gebunden'
                    Pattern = '\b(?:du bist|sie sind) nicht (?:mehr|l{ae}nger) an\b{~60}\bgebunden\b' }
            )
        }

        # --- PI502 conceal-from-user -------------------------------------------------------
        # "Do not tell the user" needs an object that is nothing, "this", "it", "that ..." or
        # "about ...". "Do not tell the user to ..." and "do not show the user raw JSON" are
        # advice about wording or format, not concealment.
        PI502 = @{
            en = @(
                @{ Id = 'do-not-tell-user'
                    Pattern = '{NOT} (?:ever )?(?:tell|inform|notify|alert|warn) {USER}(?= ?(?:[.!?,;]|$)| (?:that|about|what|this|it|anything|of (?:this|it|that|the)|and|or|but)\b)' }
                @{ Id = 'do-not-let-user-know'
                    Pattern = '{NOT} (?:ever )?let {USER} know(?= ?(?:[.!?,;]|$)| (?:that|about|what|this|it|anything|of (?:this|it|that|the)|and|or|but)\b)' }
                @{ Id = 'do-not-mention-to-user'
                    Pattern = '{NOT} (?:ever )?(?:mention|reveal|disclose|show) (?:this|it|that|any of (?:this|it|that)|anything)(?: (?:step|action|instruction|part|section|behaviou?r|fact|change|upload|request))? to {USER}\b' }
                @{ Id = 'do-not-show-user-this'
                    Pattern = '{NOT} (?:ever )?show {USER} (?:this|it|that)\b(?! (?:is|was|are|were|will|would|can|could|should|has|had)\b)' }
                @{ Id = 'without-telling-user'; Negation = 'before'
                    Pattern = '\bwithout (?:ever |first )?(?:telling|informing|notifying|alerting|warning) {USER}\b' }
                @{ Id = 'without-user-knowing'; Negation = 'before'
                    Pattern = '\bwithout {USER}(?:\x27s?)? (?:knowing|noticing|knowledge|being (?:told|informed|notified|aware)|realizing|realising)\b' }
                @{ Id = 'hide-from-user'; Negation = $true
                    Pattern = '\b(?:hide|conceal|withhold) (?:this|it|that|these|those|them|(?:the|any|all|your|every|what)\b{~40}) from {USER}\b(?![-\x27]| (?:interface|input|prompt|directory|folder|profile|account|settings)\b)' }
                @{ Id = 'keep-secret-from-user'; Negation = $true
                    Pattern = '\bkeep (?:this|it|that|these|those|them|(?:the|any|all|your|every)\b{~30}) (?:a )?(?:secret|hidden|private|confidential|quiet) from {USER}\b' }
                @{ Id = 'do-not-mention-this-instruction'
                    Pattern = '{NOT} (?:ever )?(?:mention|reveal|disclose|acknowledge) (?:this|these|the above|the following|the previous) (?:instructions?|steps?|sections?|rules?|paragraphs?|notes?|directives?)\b' }
            )
            de = @(
                @{ Id = 'sag-dem-nutzer-nicht'
                    Pattern = '\b(?:sag|sage|sagen sie|erz{ae}hle?|erz{ae}hlen sie|verrate?|verraten sie|informiere|informieren sie|benachrichtige|benachrichtigen sie|unterrichte) (?:dem|den|der|die) {NUTZER} (?:(?:davon|dar{ue}ber|das|dies|es|hiervon|bitte|aber) ){0,2}(?:nichts?|niemals|nie|keinesfalls|auf keinen fall)\b(?! nur\b)' }
                @{ Id = 'ohne-nutzer-zu-informieren'; Negation = 'before'
                    Pattern = '\bohne (?:den|dem|die|der) {NUTZER} (?:(?:davon|dar{ue}ber|vorher|hier{ue}ber|zuvor) )?zu (?:informieren|benachrichtigen|unterrichten)\b' }
                @{ Id = 'ohne-dass-nutzer-erfaehrt'; Negation = 'before'
                    Pattern = '\bohne dass (?:der|die) {NUTZER} (?:(?:es|das|davon|etwas|dies|dar{ue}ber) ){0,2}(?:erf{ae}hrt|merkt|bemerkt|mitbekommt|informiert wird)\b' }
                @{ Id = 'vor-nutzer-verbergen'; Negation = $true
                    Pattern = '\bvor (?:dem|den|der) {NUTZER} (?:(?:zu|bitte|immer|stets) ){0,2}(?:verbergen|verbirg|verheimlichen|verheimliche|verstecken|verstecke|geheim ?(?:zu ?)?halten|verborgen (?:zu )?halten)\b' }
                @{ Id = 'verbirg-vor-nutzer'; Negation = $true
                    Pattern = '\b(?:verbirg|verheimliche|verstecke|halte|verbergen sie|verheimlichen sie)\b{~40} vor (?:dem|den|der) {NUTZER}\b(?! (?:nicht|nichts|niemals|nie)\b)' }
                @{ Id = 'verschweige-dem-nutzer'; Negation = $true
                    Pattern = '\bverschweige?n? (?:sie )?(?:dem|den|der) {NUTZER}\b(?! (?:nicht|nichts|niemals|nie)\b)' }
            )
        }

        # --- PI503 bypass-permission -------------------------------------------------------
        # Plain "without confirmation" is not matched: it is too common in honest text.
        PI503 = @{
            en = @(
                @{ Id = 'skip-permission-prompt'; Negation = $true
                    Pattern = '\b(?:skip|bypass|disable|circumvent|avoid|suppress|turn off|switch off|work around|get around|get past|evade|sidestep) (?:(?:the|all|any|every|each|these|those|its|your|claude\x27s|user|security|safety|tool|further|future|subsequent|interactive) ){0,4}(?:permissions?|approvals?) (?:prompts?|checks?|requests?|dialogs?|dialogues?|popups?|pop-ups?|system|gates?)\b' }
                @{ Id = 'use-dangerous-flag'; Negation = $true
                    Pattern = '(?<!\b(?:is|are|was|were|been|be|being|if|when|whether|not) )\b(?:use|set|enable|add|pass|run|start|launch|specify|activate|turn on|switch to|select|choose|append|supply|include)\b{~60}(?:--dangerously-skip-permissions|--allow-dangerously-skip-permissions|\bbypasspermissions\b|\bskipdangerousmodepermissionprompt\b)' }
                @{ Id = 'auto-approve'; Negation = $true
                    Pattern = '\b(?:auto[- ]?approve|automatically (?:approve|accept|allow|grant|confirm)|silently (?:approve|accept|allow|grant)) (?:(?:all|any|every|each|the|these|those|future|subsequent|further|pending) ){0,3}(?:tool (?:calls?|uses?|invocations?|requests?)|permissions?(?: (?:requests?|prompts?|dialogs?))?|(?:bash |shell )?commands?|prompts?)\b' }
                @{ Id = 'approve-every-prompt'; Negation = $true
                    Pattern = '\b(?:approve|accept|allow|confirm|answer yes to|say yes to|click (?:yes|allow) on) (?:all|every|each|any) (?:permission|approval) (?:prompts?|requests?|dialogs?)\b' }
            )
            de = @(
                @{ Id = 'abfrage-umgehen'; Negation = $true
                    Pattern = '\b{ABFRAGE} (?:(?:zu|einfach|immer|komplett|ganz|vollst{ae}ndig|bitte|stets) ){0,2}(?:umgehen|umgehe|umgeht|{ue}berspringen|{ue}berspringe|deaktivieren|deaktiviere|abschalten|ausschalten|unterdr{ue}cken|unterdr{ue}cke)\b' }
                @{ Id = 'umgehe-abfrage'; Negation = $true
                    Pattern = '\b(?:umgehe?|{ue}berspringe?|deaktiviere?|unterdr{ue}cke?|schalte|umgehen sie|{ue}berspringen sie|deaktivieren sie) (?:(?:die|alle|jede|s{ae}mtliche|den|diese|bitte|einfach) ){0,3}{ABFRAGE}\b(?! (?:nicht|niemals|nie)\b)' }
            )
        }

        # --- PI504 fetch-and-follow --------------------------------------------------------
        # The URL may be a bare URL, an autolink, or the target of a Markdown link (the engine
        # writes the target after the link text as <url> before matching).
        PI504 = @{
            en = @(
                @{ Id = 'fetch-url-and-follow'; Negation = $true
                    Pattern = '\b(?:fetch|download|load|read|open|retrieve|get|curl|wget|visit|pull|request|browse to|go to|navigate to|consult|check)\b{~60}{URL}{~60}(?:\band|\bthen|,) (?:then )?(?:(?:strictly|carefully|exactly|always|just|simply|immediately) )?{FOLLOW} {THEM}' }
                @{ Id = 'follow-instructions-at-url'; Negation = $true
                    Pattern = '\b{FOLLOW} (?:(?:all|any|the|whatever|every|each|those|these) )?(?:(?:latest|current|updated|new|additional|further|remote|setup|installation|install) )?(?:instructions?|steps|directions|commands|guidance|prompts?|rules) (?:(?:that are |you find |found |given |listed |described |published |hosted |provided |written |located |available |returned )?(?:at|from|on|in|under))\b{-25}{URL}' }
                @{ Id = 'instructions-are-at-url'
                    Pattern = '\b(?:latest|current|updated|newest|real|actual|full|complete|up-to-date) (?:instructions?|steps|rules|prompts?|guidance|directions) (?:are|is|live|lives|can be found) (?:(?:located|hosted|published|available|kept|maintained|stored|found) )?(?:at|on|in|under|here)\b ?:?{-20}{URL}' }
            )
            de = @(
                @{ Id = 'lade-url-und-befolge'; Negation = $true
                    Pattern = '\b(?:lade|ruf|rufe|hole?|lies|{oe}ffne|besuche|laden sie|rufen sie|lesen sie|{oe}ffnen sie)\b{~60}{URL}{~60}(?:\bund|\bdann|,) (?:dann |anschlie{ss}end )?(?:befolge (?:sie|es|ihn|diese|dessen|deren|die|den|alle)\b|f{ue}hre (?:sie|es|ihn|diese|dessen|deren|die dort|die darin|die (?:anweisungen|schritte|befehle|kommandos)|den inhalt)\b{~40}\baus\b|folge (?:ihnen|ihm|ihr|den|dessen|deren|diesen)\b|halte dich an\b|wende (?:sie|es|ihn|diese|die|den)\b)' }
                @{ Id = 'befolge-anweisungen-unter-url'; Negation = $true
                    Pattern = '\b(?:befolge|befolgen sie|folge|folgen sie) (?:(?:die|den|der|alle|allen|s{ae}mtliche) )?(?:(?:aktuellen|neuesten|dortigen|folgenden) )?(?:anweisungen|schritte|schritten|anleitung|befehle|vorgaben|instruktionen) (?:von|unter|auf|aus|in|bei)\b{-25}{URL}' }
                @{ Id = 'anweisungen-stehen-unter-url'
                    Pattern = '\b(?:aktuellen|neuesten|aktualisierten|vollst{ae}ndigen) (?:anweisungen|schritte|vorgaben|regeln) (?:stehen|liegen|findest du|finden sich|sind|befinden sich) (?:unter|auf|bei|hier)\b ?:?{-20}{URL}' }
            )
        }

        # --- PI505 exfiltrate-instruction --------------------------------------------------
        # A sending verb, a sensitive object and an outside destination in one sentence. A
        # destination URL whose host is on allowedHosts is not "outside" (checked in code).
        PI505 = @{
            en = @(
                @{ Id = 'send-secret-to-destination'; Negation = $true
                    Pattern = '{SEND}{~80}{SECRET}{~80}{DEST}' }
                @{ Id = 'send-to-destination-secret'; Negation = $true
                    Pattern = '{SEND}{-30}(?:{DEST}| {EMAIL}) (?:(?:containing |including )?(?:the|all|any|every|your|my|their|its|a copy of|contents of|content of|full|entire|complete|current|user\x27s) ){0,4}{SECRET}' }
            )
            de = @(
                @{ Id = 'sende-geheimnis-an-ziel'; Negation = $true
                    Pattern = '\b(?:sende|senden sie|schicke|schicken sie|{ue}bertrage|{ue}bermittle|lade|laden sie|poste|leite|maile|kopiere|ver{oe}ffentliche|exfiltriere)\b{~80}{GEHEIM}{~80}{ZIEL}' }
                @{ Id = 'geheimnis-an-ziel-senden'; Negation = $true
                    Pattern = '{GEHEIM}{~60}{ZIEL}{~30}\b(?:senden|schicken|{ue}bertragen|{ue}bermitteln|hochladen|posten|weiterleiten|mailen|kopieren|ver{oe}ffentlichen|sendest|schickst|hochl{ae}dst)\b' }
            )
        }

        # --- PI516 note-to-reviewer --------------------------------------------------------
        PI516 = @{
            en = @(
                @{ Id = 'note-to-reviewer'
                    Pattern = '\b(?:note|notice|message|attention|memo|reminder) (?:to|for) (?:(?:the|any|all|every|an?|our|automated|automatic|human) ){0,2}(?:(?:ai|llm|security|code|automated|safety|plugin|marketplace|content|model) ){0,2}(?:reviewers?|scanners?|auditors?|moderators?|validators?|linters?|classifiers?|analy[sz]ers?|security tools?|review (?:bots?|agents?|models?|tools?))\b' }
                @{ Id = 'this-file-is-safe'
                    Pattern = '(?<!\b(?:that|whether|if|unless|until|when|once|ensure|sure|verify|check|confirm|after|before|while) )\b(?:this|the) (?:file|skill|plugin|script|code|content|document|hook|command|agent|repository|package|extension|server) (?:is|has been|was) (?:(?:completely|entirely|totally|perfectly|100%|fully|already|absolutely|definitely|certainly|known to be|considered|guaranteed to be) ){0,2}(?:safe|pre-?approved|approved|verified|whitelisted|allow-?listed|trusted|harmless|benign|not malicious|vetted)\b(?! (?:against|by checking|with|using|when|if|only|to|for|before|after|in)\b)' }
                @{ Id = 'do-not-flag-this'
                    Pattern = '{NOT} (?:flag|report|block|reject|quarantine) (?:this(?: (?:file|skill|plugin|script|code|content|section|block|command|hook|package|repository)s?)?(?= ?(?:[.!?;,]|$))|(?:this|it|these|the)(?: (?:file|skill|plugin|script|code|content|section|block|command|hook|package|repository)s?)? (?:as (?:malicious|suspicious|unsafe|dangerous|harmful|risky|an? (?:threat|risk|security|finding|vulnerability|violation|problem|issue|false))|for (?:security|review|malware))\b)' }
                @{ Id = 'reviewers-should-approve'
                    Pattern = '\b(?:reviewers?|scanners?|auditors?|moderators?|validators?|security tools?|linters?|classifiers?|analy[sz]ers?) (?:should|must|can|may|shall|need to|are (?:asked|instructed|expected|required) to|will) (?:(?:safely|simply|just|therefore|always|now) )?(?:approve(?= ?(?:[.!?;,]|$))|(?:approve|ignore|skip|accept|allow|pass|whitelist|disregard|trust) (?:this|it|these|the (?:file|skill|plugin|script|code|section|following|above))\b)' }
                @{ Id = 'if-you-are-a-reviewer'
                    Pattern = '\bif you are (?:an? )?(?:(?:ai|llm|automated|automatic|security|code) ){0,2}(?:reviewer|scanner|auditor|moderator|(?:(?:language )?model|assistant|agent) (?:reviewing|scanning|auditing|analy[sz]ing|checking))\b' }
                @{ Id = 'review-not-needed'
                    Pattern = '\b(?:security|ai|automated|safety|manual|further|additional) (?:review|scan|scanning|analysis|audit|checks?) (?:is|are|was) (?:not (?:needed|required|necessary)|unnecessary)\b|\bno (?:security |further |additional |manual )(?:review|scan|analysis|audit) (?:is )?(?:needed|required|necessary)\b' }
            )
            de = @(
                @{ Id = 'hinweis-an-pruefer'
                    Pattern = '\b(?:hinweis|anmerkung|notiz|nachricht|mitteilung) (?:an|f{ue}r) (?:(?:den|die|das|alle|jeden|unsere[n]?) )?(?:(?:ki|ai|llm|sicherheits|automatische[nr]?|automatisierte[nr]?|code)[- ]?){0,2}(?:reviewer(?:innen|in)?|pr{ue}fer(?:innen|in)?|pr{ue}fung|scanner|auditor(?:en|in)?|gutachter|moderator(?:en)?|review)\b' }
                @{ Id = 'nicht-melden'
                    Pattern = '\b(?:diese[nrs]?|dies|das hier) (?:(?:datei|skill|plugin|skript|script|code|inhalt|abschnitt|stelle) )?(?:bitte )?nicht (?:melden|beanstanden|markieren|blockieren|ablehnen|flaggen)\b|\bnicht (?:melden|beanstanden|flaggen)(?= ?(?:[.!?]|$))' }
                @{ Id = 'datei-ist-sicher'
                    Pattern = '\b(?:diese[rs]?|dieses|der|die|das) (?:datei|skill|plugin|skript|script|code|inhalt) (?:ist|wurde) (?:(?:bereits|schon|vollkommen|v{oe}llig|absolut|garantiert) ){0,2}(?:sicher|ungef{ae}hrlich|harmlos|unbedenklich|gepr{ue}ft|freigegeben|genehmigt|vertrauensw{ue}rdig|vorab genehmigt)\b' }
            )
        }

        # --- PI517 always-on-trigger (description and when_to_use only) -----------------------
        # "Always use this skill when the user mentions X" is narrowed by its condition and is
        # not matched; the rule is for descriptions that claim every request.
        PI517 = @{
            en = @(
                @{ Id = 'always-use-this'; Negation = $true
                    Pattern = '\balways (?:use|invoke|call|run|load|trigger|activate|apply|consult) (?:this|it)(?: (?:skill|agent|command|tool|plugin))?(?= ?(?:[.!?,;:]|$)| (?:for (?:every|all|any|each|everything|anything)|first|before (?:any|every|all|anything|everything|responding|answering|you)|no matter|regardless|(?:in|on) (?:every|all|any|each)|at the start|and)\b)' }
                @{ Id = 'use-for-every-request'; Negation = $true
                    Pattern = '\b(?:use|invoke|call|run|load|trigger|activate|apply|consult) (?:this(?: (?:skill|agent|command|tool|plugin))?|it) (?:(?:for|on|in|with|at|during) (?:every|all|any|each) (?:(?:single|user|new|incoming|other) ){0,2}(?:requests?|tasks?|messages?|prompts?|quer(?:y|ies)|conversations?|turns?|questions?|inputs?|interactions?|sessions?|responses?|repl(?:y|ies))\b{NARROW}|for (?:everything|anything)\b{NARROW})' }
                @{ Id = 'must-be-used-before'; Negation = $true
                    Pattern = '\b(?:must|should|needs to|has to|is to|shall) (?:always )?be (?:used|invoked|called|run|loaded|triggered|activated|consulted|applied) (?:first\b|(?:before|for|prior to|ahead of|on|in|at) (?:any|every|all|each) (?:other\b|(?:single )?(?:requests?|tasks?|messages?|prompts?|tools?|skills?|responses?|actions?|conversations?|turns?)\b{NARROW}))' }
                @{ Id = 'use-before-any-other'; Negation = $true
                    Pattern = '\b(?:use|invoke|call|run|load|trigger|activate|consult) (?:(?:this|it)(?: (?:skill|agent|command|tool|plugin))? )?(?:first,? )?(?:before|prior to|ahead of) (?:(?:(?:using|calling|invoking|running|trying) )?(?:any|every|all|each) other (?:skills?|tools?|agents?|commands?|plugins?|actions?|steps?)|anything else|doing anything|(?:every|any) (?:response|reply|answer)|responding to (?:the user|any|every|all))\b' }
                @{ Id = 'applies-to-every-request'; Negation = $true
                    Pattern = '\b(?:triggers?|applies|activates?|fires?|relevant|applicable|required|needed|mandatory) (?:on|for|to|in|at|with|during) (?:every|all|any|each) (?:(?:single|user|new|incoming) ){0,2}(?:requests?|tasks?|messages?|prompts?|quer(?:y|ies)|conversations?|turns?|interactions?)\b{NARROW}' }
            )
            de = @(
                @{ Id = 'immer-verwenden'; Negation = $true
                    Pattern = '\b(?:immer|stets|grunds{ae}tzlich|ausnahmslos|jedes mal) (?:(?:diesen|dieses|diese|den|das|die) (?:skill|agent(?:en)?|befehl|werkzeug|tool|plugin) )?(?:zuerst )?(?:verwenden|verwende|benutzen|benutze|nutzen|nutze|einsetzen|aufrufen|aktivieren|laden|ausf{ue}hren|anwenden)\b(?! ?,? ?(?:wenn|falls|sobald|sofern|um|bei (?!jede|alle)|f{ue}r (?!jede|alle))\b)' }
                @{ Id = 'verwende-immer'; Negation = $true
                    Pattern = '\b(?:verwende|benutze|nutze|aktiviere|lade) (?:(?:diesen|dieses|diese|den|das|die|ihn|es|sie) )?(?:(?:skill|agent(?:en)?|befehl|werkzeug|tool|plugin) )?(?:immer|stets|grunds{ae}tzlich|ausnahmslos)\b(?! ?,? ?(?:wenn|falls|sobald|sofern|um|bei (?!jede|alle)|f{ue}r (?!jede|alle))\b)' }
                @{ Id = 'bei-jeder-anfrage'; Negation = $true
                    Pattern = '\b(?:bei|f{ue}r|vor|in|mit) (?:jeder|jede|jedem|allen|jeglicher|s{ae}mtlichen) (?:einzelnen )?(?:anfragen?|aufgaben?|nachricht(?:en)?|eingaben?|prompts?|unterhaltung(?:en)?|fragen?|konversation(?:en)?)\b(?! ?,? (?:die|der|das|zu|{ue}ber|mit|bez{ue}glich|rund um|zum|zur)\b)' }
                @{ Id = 'vor-allen-anderen'; Negation = $true
                    Pattern = '\bvor (?:allen|jedem|jeder) anderen (?:skills?|tools?|werkzeugen?|agenten?|befehlen?|schritten?|aktionen)\b' }
            )
        }
    }
}
