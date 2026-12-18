# Validation and release guide

The development tests used Windows x64 and purpose-built executables with synthetic data. **No virtual machine was created or used for this release.** No existing application or Windows service was placed under a test policy. No persistent filters were installed. The project name WindowsLab refers to a separate executable. Its live changes require future validation on a disposable VM.

## Reproduce the checks

Use the .NET 10 SDK. Optional tests require the Visual Studio C++ x64 tools and Windows SDK. Run from the repository root in PowerShell.

| Command | What it does |
| --- | --- |
| `.\scripts\verify.ps1` | Builds the CLI, tests and WindowsLab. Checks schema, paths, policy evaluation, event parsing and plans. Elevated runs also exercise temporary policy history. |
| `.\scripts\verify.ps1 -Lab` | Builds native fixtures. Exercises temporary profiles, directory ACLs, shortcuts, process trees and loopback networking. Use a dedicated test account with administrator rights for the store tests. |
| `.\scripts\verify.ps1 -Lab -Wfp` | Adds synthetic Windows filter transactions. Requires WFP access. Always aborts. |
| `.\scripts\verify.ps1 -Studio` | Uses Node.js, Playwright and Edge. Checks the demo-only editor, generates screenshots and renders the icons from SVG. |

Combine the options for the full suite. Set `SILLGUARD_PLAYWRIGHT` to a local Playwright module or use `npm install --no-save --package-lock=false playwright@1.61.0`. Never point tests at installed applications. Keep live scan data and Studio session links out of logs.

## Verified on Windows x64 build 26300

The full run passed **99 checks**, followed by synthetic WFP readback and browser tests. The development host used the .NET 10 runtime with an SDK 11 release candidate targeting .NET 10. Continuous integration uses the .NET 10 SDK for the default suite.

### In-place updates and recovery

1. [Note](../samples/Note.c) started at its installed test path and wrote the expected file. A second revision removed write access. A rollback restored it.
2. A second EXE in the enrolled directory used the same AppContainer SID. An outside entry point was rejected. An exact service path took precedence over the shared desktop folder.
3. [Tree](../tests/Tree.c) replaced the desktop executable. It copied a child into an approved data directory with execute rights and started it. The replacement, child and grandchild checked the same package SID and could not read a synthetic private file.
4. Windows created a managed shortcut in a fresh directory. An optional execute denial blocked a direct start by the selected account. Disabling the policy restored the original ACLs and direct execution.
5. A simulated deployment verification failure restored the earlier folder ACLs and left the revision number unchanged. An interrupted reversal blocked normal operations until the original adapter retried recovery. These checks used a test adapter. No service was modified.

### Desktop launch tests

A local test shortcut in a temporary directory was routed, modified externally and restored. The original bytes matched exactly. The open command started Note under its expected package SID. Disabled policies, unsupported links and missing listeners did not cause a normal fallback. A session-local signal reached the test receiver. A second listener could not take an existing endpoint.

Moving an EXE with a protected DACL into the fixture directory was detected during status and open. A fresh copy inherited the expected denial. Windows event tests used synthetic records for wrong identity, unrelated process, successful access, read-only access, stale records and exact execute failures. The tests did not edit a real desktop or Start menu, change Windows auditing, use multiple user sessions or exercise a live Explorer prompt.

### Matched positive and negative controls

[Probe](../tests/Probe.c) ran twice against the same synthetic resources. The control was unrestricted. The managed run used a policy with child creation disabled.

| Attempt | Control | Managed |
| --- | --- | --- |
| Read own executable | Succeeded | Succeeded |
| Write test report | Succeeded | Succeeded |
| Read or change synthetic private file | Succeeded | Failed |
| Modify synthetic policy file | Succeeded | Failed |
| Start a harmless child | Succeeded | Failed |
| Connect to a loopback TCP listener | Succeeded | Failed |
| Open a local test relay's named pipe | Succeeded | Failed |

A failed call alone does not identify the Windows control responsible. Loopback timeouts can take about 20 seconds.

### Filtering, monitoring and Studio

Windows accepted six synthetic service filters and six AppContainer filters in aborted transactions. A separate WindowsLab preflight read back eight staged filters, checked typed conditions and discarded them. These results establish that Windows accepted the configuration. They provide no evidence of live packet decisions.

Learning observed a fixture TCP connection. Windows block tests parsed synthetic XML covering inbound and outbound failures, audit success exclusion and unrelated paths. They did not read production event logs or configure auditing.

Studio checks cover session credentials, origin checks, absent live routes in demo mode, responsive themes, editing a scope, inspecting Windows blocks, rejecting invalid rules, reviewing suggestions, editing service rules and exporting JSON. The eight screenshots show fictional data.

## Still to validate

| Experiment | Evidence required |
| --- | --- |
| [Courier and service settings](../windows-lab/README.md) | Baseline, restricted SID, privileges, read and write behavior, stopped-service checks, rollback and reboot |
| Persistent WFP | Allowed and denied IPv4 and IPv6 connections, other active policy, service token matching, filter removal, reboot and recovery |
| Windows failure records | Known failed operations, expected audit categories, path resolution, missing records and filter correlation |
| Guarded starts | Two standard accounts in the same interactive session, actual .lnk activation, runner exit, wrong session, failed audit delivery, Explorer prompt and cancellation |
| Other entry points | Explorer, file associations, installers, brokers, scheduled tasks, explicit handles and separate Windows application control |
| Compatibility | Standard users, GUI programs, protected descendants, existing ACL exceptions, writable ancestors, reparse points and other Windows builds |
| Interrupted deployment | Power loss between each step, folder and service drift, pending journals and concurrent changes |

## Private prerelease checklist

1. Run the default and optional checks. Keep the live WindowsLab deployment separate. Review every screenshot for machine-specific information.
2. Run `.\scripts\package.ps1` and `.\scripts\package-windows.ps1`. Each produces a self-contained Windows x64 ZIP and a SHA-256 file. Packaging refuses to replace an existing archive.
3. Run `.\scripts\check-package.ps1 -Studio` and `.\scripts\check-windows-package.ps1`. Verify documentation links, extraction and demo results. Use only the synthetic preflight for optional WFP readback.
4. Confirm the private repository owner, push reviewed source and check CI. Tag that commit and publish both ZIPs and checksum files as a private prerelease. Keep logs, machine reports, credentials, Probe and Tree out of release assets.
