# PlugInspect: static security check for Claude plugin marketplaces.
# It reads files and never runs them. See docs/design.md and docs/internals.md.

$script:PIRoot = $PSScriptRoot

foreach ($folder in 'Engine', 'Parsers', 'Rules', 'Output') {
    $path = Join-Path $PSScriptRoot $folder
    if (Test-Path -LiteralPath $path) {
        foreach ($file in Get-ChildItem -LiteralPath $path -Filter '*.ps1' | Sort-Object Name) {
            . $file.FullName
        }
    }
}

Export-ModuleMember -Function 'Invoke-PlugInspect', '*-PI*'
