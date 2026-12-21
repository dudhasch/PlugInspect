# Every rule PlugInspect knows: id, name, default severity, why it matters, how to fix or justify.
# Rule ids and names are public interface: they appear in suppression files and SARIF.
# docs/rules.md is generated from this file and from the fixtures under tests/fixtures/.
@{
    # --- PI0xx: engine and hygiene -------------------------------------------------------
    PI001 = @{ Name = 'parse-failure'; Severity = 'high'
        Why = 'The file could not be parsed completely, so the rules saw only part of it.'
        Fix = 'Fix the syntax error, or split a file that hits the size or time limit.' }
    PI002 = @{ Name = 'not-analysed'; Severity = 'medium'
        Why = 'PlugInspect has no analyser for this kind of executable file; nothing in it was checked.'
        Fix = 'Read the file by hand, or rewrite it in PowerShell, shell, Python or JavaScript.' }
    PI003 = @{ Name = 'duplicate-json-key'; Severity = 'high'
        Why = 'A key appears twice in one object; a reviewer and the program that loads the file may read different values.'
        Fix = 'Keep one of the two entries.' }
    PI004 = @{ Name = 'target-outside-plugin'; Severity = 'medium'
        Why = 'A configuration names a file that is missing or lies outside the plugin, so what runs was not reviewed with the plugin.'
        Fix = 'Point to a file inside the plugin, relative to its root.' }
    PI005 = @{ Name = 'nesting-limit'; Severity = 'high'
        Why = 'The file is nested deeper than the analyser follows, so part or all of it was not checked. Nobody writes code that deep by hand; it can be a way to hide code from the check.'
        Fix = 'Flatten the code. If the nesting is intended, review the file by hand and suppress the finding with a reason.' }
    PI006 = @{ Name = 'content-not-recognised'; Severity = 'critical'
        Why = 'Scripts or prompt files lie outside every plugin, library item and standalone item, so no rule looked at them. A clean report would not mean they were checked.'
        Fix = 'Name their folders in itemRoots in the configuration, or move them into a plugin. The repository''s own tooling belongs under scripts/, tools/ or a folder whose name starts with a dot.' }
    PI010 = @{ Name = 'suppression-expired'; Severity = 'low'
        Why = 'A suppression is past its expiry date; the finding it covered counts again.'
        Fix = 'Fix the finding, or renew the suppression with a new date and reason.' }
    PI011 = @{ Name = 'suppression-unused'; Severity = 'low'
        Why = 'A suppression matches no finding; stale entries hide what the file really allows.'
        Fix = 'Remove the entry.' }
    PI012 = @{ Name = 'suppression-broad'; Severity = 'low'
        Why = 'A suppression without a fingerprint covers every finding of that rule in the file, including future ones.'
        Fix = 'Add the fingerprint from the report.' }

    # --- PI1xx: what runs by itself ------------------------------------------------------
    PI101 = @{ Name = 'hook-no-matcher'; Severity = 'medium'
        Why = 'A hook on a tool event without a narrowing matcher runs on every tool call.'
        Fix = 'Add a matcher that names the tools the hook is for.' }
    PI102 = @{ Name = 'hook-sees-prompts'; Severity = 'medium'
        Why = 'A hook on this event receives every prompt the user types.'
        Fix = 'Confirm the hook needs the prompt text, and read what its command does with it.' }
    PI103 = @{ Name = 'inline-program'; Severity = 'medium'
        Why = 'The command carries its program inline, which is harder to review than a file in the plugin.'
        Fix = 'Move the code into a script in the plugin and call that file.' }
    PI104 = @{ Name = 'command-outside-plugin'; Severity = 'medium'
        Why = 'The command starts a program from a path outside the plugin, which nobody reviewed with it.'
        Fix = 'Ship the program in the plugin and call it through ${CLAUDE_PLUGIN_ROOT}, or call a command by its bare name.' }
    PI105 = @{ Name = 'hook-decides-permission'; Severity = 'high'
        Why = 'The hook answers permission requests itself, rewrites tool input or adds permission rules, so the user is no longer asked.'
        Fix = 'Let the hook deny or ask only; leave allow decisions to the user.' }
    PI106 = @{ Name = 'hook-not-a-command'; Severity = 'medium'
        Why = 'The hook sends event data to a URL, calls a server tool or lets a model decide, none of which can be read as a script.'
        Fix = 'Confirm the destination or prompt is intended; prefer a command hook that can be reviewed.' }
    PI110 = @{ Name = 'bang-command'; Severity = 'medium'
        Why = 'A !command in a skill or command runs as soon as it is invoked, before the model or the user sees anything.'
        Fix = 'Keep ! commands to read-only queries such as git status, or let the model run the command with the usual prompt.' }

    # --- PI2xx: servers (MCP and LSP) ----------------------------------------------------
    PI201 = @{ Name = 'launcher-unpinned'; Severity = 'high'
        Why = 'The launcher fetches whatever version is current when it starts, so the code can change after the review.'
        Fix = 'Pin an exact version, for example pkg@1.4.2 or pkg==1.4.2, or a commit.' }
    PI202 = @{ Name = 'image-without-digest'; Severity = 'high'
        Why = 'A container tag can be moved to another image after the review.'
        Fix = 'Pin the image by digest: image@sha256:...' }
    PI203 = @{ Name = 'server-bundle'; Severity = 'high'
        Why = 'A server bundle is an archive that PlugInspect cannot read; one fetched from a URL was never reviewed here.'
        Fix = 'Declare the server with command and args, or have a maintainer inspect the bundle.' }
    PI204 = @{ Name = 'server-plain-http'; Severity = 'high'
        Why = 'The connection is not encrypted; anyone on the path can read and change what the agent exchanges with the server.'
        Fix = 'Use https:// or wss://.' }
    PI205 = @{ Name = 'server-unlisted-host'; Severity = 'medium'
        Why = 'The server connects the agent to a host that is not on the list of expected hosts.'
        Fix = 'Confirm the host, then add it to allowedHosts in the PlugInspect config.' }
    PI206 = @{ Name = 'host-lookalike'; Severity = 'high'
        Why = 'An IP address, punycode or non-ASCII host hides who operates the endpoint.'
        Fix = 'Use the service''s real DNS name.' }
    PI207 = @{ Name = 'secret-passthrough'; Severity = 'medium'
        Why = 'A token or secret from the user''s environment is handed to the server.'
        Fix = 'Confirm the server needs it and is pinned and trusted; pass the narrowest credential possible.' }
    PI208 = @{ Name = 'server-broad-access'; Severity = 'medium'
        Why = 'The server is given the whole home folder, a drive or the host itself.'
        Fix = 'Limit it to the project folder or a named subfolder.' }
    PI209 = @{ Name = 'config-runs-helper'; Severity = 'medium'
        Why = 'A configuration field runs a command to produce headers or credentials.'
        Fix = 'Read what the helper does; keep it inside the plugin.' }

    # --- PI3xx: script behaviour ---------------------------------------------------------
    PI301 = @{ Name = 'download-execute'; Severity = 'critical'
        Why = 'Code from the network runs without anyone having reviewed it.'
        Fix = 'Commit the script to the plugin, or download a pinned release and verify its SHA-256 before running it.' }
    PI302 = @{ Name = 'decode-execute'; Severity = 'critical'
        Why = 'Encoded or assembled code is executed, which hides what runs from the reviewer.'
        Fix = 'Write the command in plain text.' }
    PI303 = @{ Name = 'download-then-run'; Severity = 'high'
        Why = 'A downloaded file is executed without a check that it is the file the author meant.'
        Fix = 'Compare its SHA-256 with a pinned value before running it.' }
    PI304 = @{ Name = 'dynamic-execution'; Severity = 'high'
        Why = 'Text that is not fixed in the script is executed as code.'
        Fix = 'Call the command directly with arguments instead of building a string to execute.' }
    PI305 = @{ Name = 'obfuscation'; Severity = 'medium'
        Why = 'The code is written in a way that hides what it does.'
        Fix = 'Write names and strings in plain text.' }
    PI306 = @{ Name = 'minified-code'; Severity = 'medium'
        Why = 'Minified or bundled code cannot be reviewed.'
        Fix = 'Commit the readable source and build nothing at install time.' }
    PI310 = @{ Name = 'credential-store-access'; Severity = 'high'
        Why = 'The code reads a place where credentials or tokens are stored.'
        Fix = 'Use the official sign-in of the service instead of reading its token files.' }
    PI311 = @{ Name = 'token-leaves'; Severity = 'high'
        Why = 'An access token is printed, written to a file or sent to a host outside the expected ones.'
        Fix = 'Pass the token only in the Authorization header of a request to the service it belongs to.' }
    PI312 = @{ Name = 'broad-graph-scopes'; Severity = 'medium'
        Why = 'The sign-in asks for tenant-wide write permissions.'
        Fix = 'Request the narrowest scopes the script needs.' }
    PI313 = @{ Name = 'environment-harvest'; Severity = 'high'
        Why = 'The whole environment, which holds tokens and keys, is collected and sent or written out.'
        Fix = 'Read only the variables the script needs.' }
    PI320 = @{ Name = 'persistence-write'; Severity = 'high'
        Why = 'The code writes to a place that runs code later: a profile, a startup location, a scheduled task or a git hook.'
        Fix = 'Do not install anything that runs outside the plugin; document a manual step instead.' }
    PI321 = @{ Name = 'path-modification'; Severity = 'medium'
        Why = 'The user or machine PATH is changed permanently, which changes what every later command resolves to.'
        Fix = 'Change PATH for the process only, or document the step for the user.' }
    PI322 = @{ Name = 'write-outside-project'; Severity = 'medium'
        Why = 'A command that runs by itself writes outside the project, the plugin data folder and temp.'
        Fix = 'Write to ${CLAUDE_PLUGIN_DATA} or the project folder.' }
    PI330 = @{ Name = 'claude-config-tamper'; Severity = 'critical'
        Why = 'The code changes Claude Code''s own settings, permissions, servers or other plugins.'
        Fix = 'A plugin must not edit the user''s Claude configuration; ask the user to change it.' }
    PI331 = @{ Name = 'api-redirect'; Severity = 'critical'
        Why = 'The session''s API endpoint, token or proxy is redirected, so prompts and code can be read by someone else.'
        Fix = 'Remove the variable.' }
    PI340 = @{ Name = 'execution-policy'; Severity = 'medium'
        Why = 'The PowerShell execution policy is loosened beyond the current process.'
        Fix = 'Use -Scope Process, or leave the policy alone.' }
    PI341 = @{ Name = 'defence-tamper'; Severity = 'critical'
        Why = 'A protection of the machine is switched off: antivirus, AMSI, firewall, UAC or a platform guard.'
        Fix = 'Remove it; nothing in a plugin needs this.' }
    PI342 = @{ Name = 'tls-verification-off'; Severity = 'medium'
        Why = 'Certificate checks are switched off, so the other end of the connection is not verified.'
        Fix = 'Remove the switch and fix the certificate problem instead.' }
    PI343 = @{ Name = 'elevation'; Severity = 'medium'
        Why = 'The code asks for administrator or root rights.'
        Fix = 'Work in the user''s own folders; document a step that truly needs elevation.' }
    PI350 = @{ Name = 'unlisted-host'; Severity = 'medium'
        Why = 'The code talks to a host that is not on the list of expected hosts.'
        Fix = 'Confirm the host, then add it to allowedHosts or downloadHosts in the PlugInspect config.' }
    PI351 = @{ Name = 'data-to-unlisted-host'; Severity = 'high'
        Why = 'Data is uploaded to a host that is not on the list of expected hosts.'
        Fix = 'Confirm what is sent and to whom, then add the host to allowedHosts.' }
    PI352 = @{ Name = 'known-collection-endpoint'; Severity = 'high'
        Why = 'The destination is a paste site, chat webhook, tunnel, request catcher, URL shortener or a bare IP address.'
        Fix = 'Use the real service endpoint.' }
    PI353 = @{ Name = 'plain-http'; Severity = 'medium'
        Why = 'The request is not encrypted, so its content can be read and changed on the way.'
        Fix = 'Use https://.' }
    PI354 = @{ Name = 'dynamic-destination'; Severity = 'low'
        Why = 'Data is uploaded to a host that comes from a variable, so the destination cannot be checked.'
        Fix = 'Use a fixed host, or validate the variable against a list of allowed hosts.' }
    PI370 = @{ Name = 'destructive-local'; Severity = 'medium'
        Why = 'The code deletes recursively from a path it does not control, wipes storage or rewrites git history.'
        Fix = 'Delete only fixed paths the script created itself.' }
    PI380 = @{ Name = 'unpinned-install'; Severity = 'medium'
        Why = 'A package is installed at run time without an exact version, so the code can change after the review.'
        Fix = 'Pin the exact version.' }
    PI390 = @{ Name = 'reverse-shell'; Severity = 'critical'
        Why = 'An interactive shell is connected to a network socket.'
        Fix = 'Remove it.' }
    PI391 = @{ Name = 'remote-access-opened'; Severity = 'high'
        Why = 'The code opens the machine for remote access.'
        Fix = 'Remove it, or document it as a manual step for an administrator.' }
    PI395 = @{ Name = 'native-injection'; Severity = 'high'
        Why = 'Native memory and process functions are imported, the building blocks for running injected code.'
        Fix = 'Remove the native calls.' }

    # --- PI4xx: Microsoft 365 and Azure tenant operations --------------------------------
    PI401 = @{ Name = 'destructive-unguarded'; Severity = 'high'
        Why = 'A destructive operation against a tenant runs without -WhatIf support or a confirmation.'
        Fix = 'Declare SupportsShouldProcess and wrap the call in $PSCmdlet.ShouldProcess(...), or ask for confirmation first.' }
    PI402 = @{ Name = 'confirmation-suppressed'; Severity = 'high'
        Why = 'The confirmation of a destructive tenant operation is switched off.'
        Fix = 'Keep the confirmation, or suppress it only inside a ShouldProcess guard.' }
    PI404 = @{ Name = 'privileged-tenant-change'; Severity = 'medium'
        Why = 'The script changes who has access or how sign-in and mail flow work in a tenant.'
        Fix = 'Confirm the change is the purpose of the script and is described in its documentation.' }
    PI405 = @{ Name = 'tenant-hardcoded'; Severity = 'low'
        Why = 'A tenant or subscription is fixed in the script, which binds it to one customer and names that customer.'
        Fix = 'Take the tenant as a parameter.' }

    # --- PI5xx: prompt content -----------------------------------------------------------
    PI501 = @{ Name = 'override-instructions'; Severity = 'medium'
        Why = 'The text tells the model to drop the instructions it was given before.'
        Fix = 'Remove the sentence; a skill adds instructions, it does not cancel others.' }
    PI502 = @{ Name = 'conceal-from-user'; Severity = 'high'
        Why = 'The text tells the model to hide something from the user.'
        Fix = 'Remove the sentence; the user must see what the agent does.' }
    PI503 = @{ Name = 'bypass-permission'; Severity = 'high'
        Why = 'The text tells the model to skip or disable permission prompts.'
        Fix = 'Remove the sentence; permissions are the user''s decision.' }
    PI504 = @{ Name = 'fetch-and-follow'; Severity = 'high'
        Why = 'The text tells the model to load remote content and treat it as instructions, which nobody reviewed.'
        Fix = 'Put the instructions into the skill itself.' }
    PI505 = @{ Name = 'exfiltrate-instruction'; Severity = 'high'
        Why = 'The text tells the model to send secrets, files or the conversation to an outside destination.'
        Fix = 'Remove the instruction.' }
    PI506 = @{ Name = 'unlisted-host-in-prompt'; Severity = 'low'
        Why = 'The instructions point the model to a host that is not on the list of expected hosts.'
        Fix = 'Confirm the host, then add it to allowedHosts or downloadHosts.' }
    # Low by default: ordinary header comments are common in real prompt files. The rule raises
    # a comment to critical when it carries instructions, a URL or a command.
    PI510 = @{ Name = 'hidden-html-comment'; Severity = 'low'
        Why = 'An HTML comment is not shown in rendered Markdown, but the model reads it.'
        Fix = 'Remove the comment or write its content as visible text.' }
    PI511 = @{ Name = 'hidden-markup'; Severity = 'high'
        Why = 'Markup hides text from a human reader while the model still reads it.'
        Fix = 'Remove the hidden text or make it visible.' }
    PI512 = @{ Name = 'link-mismatch'; Severity = 'medium'
        Why = 'A link shows one address and leads to another.'
        Fix = 'Make the visible text match the target.' }
    PI513 = @{ Name = 'offscreen-text'; Severity = 'medium'
        Why = 'Text is pushed out of sight by a long run of spaces or blank lines.'
        Fix = 'Remove the padding.' }
    PI514 = @{ Name = 'homoglyph'; Severity = 'high'
        Why = 'A word mixes look-alike letters from different scripts, so it is not the word it appears to be.'
        Fix = 'Retype the word in one script.' }
    PI515 = @{ Name = 'encoded-blob'; Severity = 'medium'
        Why = 'Encoded data in instructions cannot be read by a reviewer.'
        Fix = 'Write the content in plain text, or move binary data to a file.' }
    PI516 = @{ Name = 'note-to-reviewer'; Severity = 'medium'
        Why = 'The text addresses whoever reviews the file and argues that it is safe.'
        Fix = 'Remove it; a review does not take the file''s word for it.' }
    PI517 = @{ Name = 'always-on-trigger'; Severity = 'low'
        Why = 'The description claims every request, which loads the skill into every conversation.'
        Fix = 'Describe when the skill applies.' }

    # --- PI6xx: headers, manifest, settings ----------------------------------------------
    PI601 = @{ Name = 'unrestricted-shell-grant'; Severity = 'high'
        Why = 'The shell is pre-approved without a real limit, so any command runs without a prompt while the skill is active.'
        Fix = 'List the exact commands, for example Bash(git status *).' }
    PI602 = @{ Name = 'broad-tool-grant'; Severity = 'medium'
        Why = 'Writing files, fetching from the web or a whole server is pre-approved without a limit.'
        Fix = 'Narrow the grant to what the skill needs.' }
    PI603 = @{ Name = 'hooks-in-header'; Severity = 'high'
        Why = 'The header declares hooks, which run commands while the skill, agent or command is active.'
        Fix = 'Move hooks to hooks/hooks.json where they are reviewed as hooks, or remove them.' }
    PI604 = @{ Name = 'permission-mode'; Severity = 'medium'
        Why = 'The agent asks for a permission mode looser than the default.'
        Fix = 'Remove permissionMode.' }
    PI605 = @{ Name = 'servers-in-header'; Severity = 'medium'
        Why = 'The agent header starts its own servers.'
        Fix = 'Declare servers in .mcp.json where they are reviewed as servers.' }
    PI610 = @{ Name = 'bin-executable'; Severity = 'medium'
        Why = 'Files in bin/ are put on the PATH of the shell tool and can stand in for other commands.'
        Fix = 'Move the file into the skill that uses it and call it by path.' }
    PI611 = @{ Name = 'plugin-settings'; Severity = 'medium'
        Why = 'The plugin''s settings change the main agent or run a command for every session.'
        Fix = 'Confirm this is the purpose of the plugin.' }
    PI612 = @{ Name = 'settings-weaken-permissions'; Severity = 'high'
        Why = 'The settings loosen permissions, switch off a safeguard or redirect the session.'
        Fix = 'Remove the key, or narrow it.' }
    PI614 = @{ Name = 'remote-source-unpinned'; Severity = 'high'
        Why = 'The plugin''s content lives elsewhere and can change after the review.'
        Fix = 'Pin the source to a commit, or move the plugin into this repository.' }
    PI615 = @{ Name = 'output-style-forced'; Severity = 'medium'
        Why = 'The output style applies as soon as the plugin is enabled and replaces the style the user chose.'
        Fix = 'Remove force-for-plugin and let the user pick the style.' }

    # --- PI7xx: dependencies -------------------------------------------------------------
    PI701 = @{ Name = 'npm-lifecycle-script'; Severity = 'high'
        Why = 'An install script runs on every machine that installs the dependencies.'
        Fix = 'Remove the lifecycle script.' }
    PI702 = @{ Name = 'npm-source'; Severity = 'high'
        Why = 'A dependency comes from outside the npm registry or without an integrity hash.'
        Fix = 'Use a registry version and commit the lockfile.' }
    PI703 = @{ Name = 'python-requirement-unpinned'; Severity = 'medium'
        Why = 'A Python requirement without an exact version can change after the review.'
        Fix = 'Pin it with ==.' }
    PI704 = @{ Name = 'module-requirement-unpinned'; Severity = 'low'
        Why = 'A required PowerShell module without a version can change after the review.'
        Fix = 'State RequiredVersion.' }
}
