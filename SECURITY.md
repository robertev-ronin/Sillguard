# Security guidance

Sillguard is a containment research prototype. Use disposable data and test executables. Keep valuable data, personal profiles and production services outside the lab.

## Trust boundaries

- Trust the Windows kernel, administrators, installed Sillguard files, controller account and staging volume. An administrator can replace both policy and tool. A digest confirms the reviewed content and provides no independent signature.
- Keep the launcher and policy source in an administrator-controlled directory when approving a revision. Use a standard account for Studio, scanning and ordinary test launches. Never elevate Studio to make a scan more complete.
- The token in the Studio URL grants access to that session's inventory and editing functions. Keep it out of chat, screenshots, shell transcripts and logs. Close the console when finished. An untrusted browser extension or another process running as the controller can compromise the session.
- The machine policy history is readable by local Users. Never store secrets, credentials, personal file content, sensitive connection strings or keys in policy fields. Protect inventory, CSV, learned endpoints, exported JSON and run results separately.
- Treat a staged output as hostile data. Never execute, interpret or automatically import it. Runs of one application share its identity and may retain access to earlier granted output files or profile data.
- A launch does not prevent another launch through Explorer, an installer, the Service Control Manager or an interpreter. The product has no general policy hook, broker, domain proxy or mandatory application control.
- Existing grants to AppContainers, broad package groups, system facilities, exposed COM/RPC endpoints and network exemptions can change effective access. Low integrity alone does not ensure read isolation. Test each boundary on every target build.
- The Windows Filtering Platform tool validates an aborted transaction only. Positive network grants, unrestricted IPC, service migration, arbitrary user-file ACL changes and extra privileges are unavailable to the launcher.

## Report a problem privately

Contact the private repository owner through an approved private channel. Include the tool version, Windows build, synthetic reproducer and expected versus observed result. Remove machine paths, identifiers, access tokens, dumps and live inventory. If a check fails, stop the test, keep the failure receipt private and use the [recovery procedure](docs/operator.md#recovery).
