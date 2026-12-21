# Contributing to PlugInspect

How the code is organised is in [docs/internals.md](docs/internals.md); why it is built this
way is in [docs/design.md](docs/design.md).

## Making a change

1. **Start with a test.** Every rule, every exception and every bypass found later begins as
   a fixture under `tests/fixtures/<RuleId>/` or a test in `tests/`. Add the cases that must
   be reported and the ones that must not be: false positives are what make people ignore a
   scanner.
2. **Keep rules generic.** A rule must not depend on one repository, its paths or its
   conventions. What differs between repositories belongs in the configuration.
3. **Mind the scope.** PlugInspect tells a reviewer where to look. It is not a defence against
   an author who builds code to evade it (see the README). Fix a bypass when the technique is
   simple and common; do not chase constructions made only to beat the rule.
4. **Stay static.** Nothing in a scanned file is ever run, imported, dot-sourced or compiled.
   Read "Ground rules" in `docs/internals.md` before touching a parser.
5. **Run the checks:**

   ```powershell
   Invoke-Pester -Path tests -Output Detailed
   ./tools/Update-RuleCatalogue.ps1
   ./src/Invoke-PlugInspect.ps1 -Path demo -Config pluginspect.json -Suppressions pluginspect-suppressions.json -FailOn none
   ```

### Test data and antivirus software

Fixtures hold patterns that look like attacks. Three rules keep them from setting off
antivirus software on a contributor's machine, and from ever running:

- Fixture files end in `.fixture`, start with `PLUGINSPECT TEST FIXTURE: INERT, DO NOT RUN`,
  stop on their first statement and name placeholder hosts only.
- Words that antivirus products match by signature are written defanged,
  `Set-Mp{{pi:Prefer|ence}}`; the fixture loader joins the parts in memory. Do not write such
  words into a `.ps1` file at all, not even in pieces.
- Do not paste sample payloads into a command line; write them to a file.

## Public interface

Other repositories depend on these, so a change to any of them is breaking:

- **Rule ids** (`PI301`): they appear in suppression files, configurations and SARIF. A rule
  may be renamed; its id never changes and is never reused.
- **Fingerprints**: the way a fingerprint is computed. Changing it invalidates every
  suppression that carries one.
- **Action inputs and outputs**, for both actions.
- **Configuration and suppression file formats.**
- **Report marker** `<!-- pluginspect-report -->`: it identifies the sticky comment.
- **Runner parameters and exit codes** of `src/Invoke-PlugInspect.ps1`.

Report wording, severities, the layout of the report and internal functions are not part of
the interface.

## Versioning

Releases follow `MAJOR.MINOR.PATCH`, and the rules below apply from `0.x` on.

| Bump | When |
| --- | --- |
| **Major** | A redesign. |
| **Minor** | A breaking change to the public interface. A new rule, or a rule that reports more than before or at a higher severity, because that can turn a required check red. A parser assembly update. |
| **Patch** | Fewer false positives, bug fixes that do not report more, documentation. |

Release notes list breaking changes first, with what users must change. Users pin the action
by commit SHA; do not maintain moving tags such as `v1`.

## Dependencies

Two NuGet assemblies, pinned by version and SHA-512 in `src/RequiredAssemblies.psd1`. Pin a
new version only once it has been published for at least 30 days, and take the hash from the
package's catalogue entry on nuget.org. Pester is pinned in `src/RequiredModules.psd1`.
