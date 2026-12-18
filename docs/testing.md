# Validation and release guide

Use Windows x64 and synthetic data. The only executables under isolation in this test suite are compiled from [Probe.c](../tests/Probe.c) and [Note.c](../samples/Note.c). Never replace the fixture paths with installed applications. The normal scan is read-only.

## Reproduce

| Command | Requirements and scope |
| --- | --- |
| `.\scripts\verify.ps1` | .NET 10 SDK, builds both C# projects and runs policy checks. Store tests use a temporary directory and run only as administrator. |
| `.\scripts\verify.ps1 -Lab` | Adds Visual Studio C++ x64 tools and Windows SDK libraries. Creates fresh packages, uses synthetic data and listens only on loopback. |
| `.\scripts\verify.ps1 -Lab -Wfp` | Adds a temporary WFP transaction on the fixture package. Requires administrator access to the filtering engine. No filters are committed. |
| `.\scripts\verify.ps1 -Studio` | Requires Node.js, the Playwright package and Edge. Drives a demo-only editor session, regenerates screenshots and renders the ICO and PNG from the SVG. |

For browser tests, install Playwright with `npm install --no-save --package-lock=false playwright@1.61.0` in the checkout, or set `SILLGUARD_PLAYWRIGHT` to a local Playwright module. Run the tests without live inventory in the browser. Never upload logs that include Studio links.

## Recorded on the development host

Windows x64 build 26300, .NET 10.0.13 runtime, .NET SDK 11 release candidate targeting .NET 10. The full test run passed **42 checks** with temporary store and WFP checks enabled. Windows accepted the staged six-filter test and the transaction was discarded. The scanner was exercised separately without saving the inventory. The learning test observed a loopback connection owned by the test runner.

Note succeeded with its explicit output and returned the expected error without that permission. Probe first ran as a normal fixture and then under the launcher. Both instances targeted synthetic files, a harmless copy of themselves and a disposable local relay. The test requires both the positive control and the restricted result.

| Attempt | Control | AppContainer |
| --- | --- | --- |
| Read own image | Succeeded | Succeeded |
| Write precreated report | Succeeded | Succeeded |
| Open private file for read | Succeeded | Failed |
| Open private file for modification | Succeeded | Failed |
| Open synthetic policy for modification | Succeeded | Failed |
| Start a harmless child | Succeeded | Failed |
| Connect to the local TCP listener | Succeeded | Failed |
| Open the relay's local named pipe | Succeeded | Failed |

The probe returns a bitmask. Expected values are 383 and 3. The synthetic policy is a lab file. The store separately tests digest mismatch, stale revisions, recorded identity and recovery. These probes establish the observed outcomes for this fixture. They do not identify the precise subsystem responsible for every failure. A blocked local TCP connect may take roughly 20 seconds.

Studio checks cover missing session credentials, wrong origin, absent live routes in demo mode, responsive layouts, both themes, component selection, search, bad rule rejection, approving a suggestion, removing it again, adding a service rule and exporting JSON. Screenshots use a fictional suite and documentation address ranges.

## VM validation still needed

| Experiment | Required evidence |
| --- | --- |
| Approved outbound connection | A permitted static peer works and neighboring ports and addresses fail in both IP families under active filters |
| Network lifecycle | Restart the filtering engine, change policy during a connection and reboot. Verify closed failure and recovery. |
| Service boundary | Dedicated test SCM service, shared-host refusal, authenticated client identity, permitted and denied operations |
| Indirect access | Explicit tests for proxies, RPC/COM, shared memory, scheduled work, brokers and existing handles |
| Compatibility | Non-admin sessions, other Windows builds, signed updates, side-by-side DLLs, symlinks, junctions and writable parent paths |
| Failure recovery | Interrupt launcher and approval writes, restore backups, check ACLs and revalidate policy after reboot |
| Mandatory launch | Prove an alternate entry point cannot avoid containment under separately deployed application control |

## Package a private preview

Run source checks, then the optional lab checks in a disposable Windows environment. Review the screenshots for sensitive data. Run `.\scripts\package.ps1` to publish the self-contained CLI, static editor, Note fixture, operator documentation and schema into a versioned ZIP with a SHA-256 sidecar. The script refuses to overwrite an existing ZIP. Run `.\scripts\check-package.ps1 -Studio` to verify the checksum, extract to a fresh folder, check documentation links and exercise demo mode in the packaged editor.

For a private prerelease, verify the repository owner and private visibility, push reviewed source, tag the verified commit and upload the ZIP and digest to the private release. Never publish live evidence, credentials, local machine reports or the lab probe as a release executable.
