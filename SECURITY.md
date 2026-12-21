# Security

## What PlugInspect promises

PlugInspect reads the files of a repository and never runs, imports or loads any of them. A
scanned file must not be able to:

- make PlugInspect execute code or open a network connection,
- make it read files outside the scanned tree,
- inject GitHub workflow commands, mentions or markup into its reports, annotations or logs,
- hang or crash the scan instead of being reported.

Anything that breaks one of these is a vulnerability in PlugInspect.

A rule that fails to report something dangerous is a bug, and it is not a vulnerability by
itself: PlugInspect is an aid for reviewers, not a defence against an author who builds code
to evade it. Please open a normal issue for missed detections, with the smallest example that
shows the miss (defanged, with placeholder hosts).

## Reporting a vulnerability

Report it privately through "Report a vulnerability" on the repository's Security tab
(GitHub private vulnerability reporting). Please include the input that triggers it and what
happens. Do not open a public issue for it.

## Supply chain

- The action runs the PowerShell in this repository. Pin it by commit SHA.
- Two parser assemblies are downloaded from nuget.org at set-up and verified against the
  SHA-512 pinned in `src/RequiredAssemblies.psd1`. A mismatch stops the run.
- Releases are immutable once published.
