# Learning and Windows failures

**Learning** models requests. **Windows blocks** shows failures recorded by Windows. Neither feature adds permissions automatically.

![Inspect synthetic Windows events](screens/blocks.png)

| Evidence | Useful for | Important limitation |
| --- | --- | --- |
| TCP sampling | Established IPv4 and IPv6 peers | The initiating direction is uncertain. Counts reflect samples. |
| Process Monitor CSV | File, registry, process, named pipe and image activity | PID and basename cannot authenticate the caller. Use one process lifetime. |
| Security log | Windows filtering and object-access failures | A path does not prove the token identity, originating caller or responsible policy. |

## Collect and inspect

Use a controlled fixture. Replace the illustrative PID and CSV path with your test values. Store reports privately.

```powershell
$sg = (Resolve-Path .\sillguard.exe).Path
& $sg learn suite.json main 4820 15 | Set-Content -Encoding utf8 peers.json
& $sg import suite.json main 4820 fixture.csv | Set-Content -Encoding utf8 trace.json
& $sg explain suite.json trace.json
& $sg events suite.json 60 | Set-Content -Encoding utf8 failures.json
& $sg watch suite.json 300
```

Open the same policy in Studio. In **Learning**, load a TCP or CSV-derived evidence array. In **Windows blocks**, load the failures report or read the past hour with an authorized account. Use **Inspect** to see the image, target and event record. A representable TCP or UDP failure offers **Review candidate**. Verify the peer, direction, port and business need before adding it to a draft.

A historical report can refer to an earlier revision. Check dates and revision before diagnosing. If Security log access is denied, use an authorized reader or an offline report. Keep Studio unelevated.

## Interpret events

| Windows Security event | Meaning | Evidence |
| --- | --- | --- |
| [5157](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5157) | Connection blocked | Peer, direction, protocol, port and filter runtime ID |
| [5152](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5152) | Packet dropped | Packet fields and filtering context |
| [5155](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5155) | Listening blocked | Local address and port |
| [5031](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5031) | Inbound application acceptance blocked | Application and network profile |
| [4656](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4656) | Failed request for an object handle | Process, object type, requested mask and object name. Success audits are excluded. |

Check the Windows failure auditing settings for Filtering Platform Connection, Filtering Platform Packet Drop and object access. File and registry evidence generally also needs a matching auditing entry on the object. See [Windows advanced audit policy](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings). Sillguard does not change auditing, clear logs or attach audit entries.

The reader resolves local device paths and filters them against current policy roots. A runtime filter ID can change. Unresolved paths and delegated work outside the roots may be absent. No results do not establish that all actions succeeded.

`events` accepts 1–10,080 minutes, inspects up to 10,000 recent events and returns up to 500 matching records. Check `truncated`. `watch` accepts 1–86,400 seconds, polls about every three seconds and emits JSON lines. High event volume, log clearance, retention or audit gaps can cause loss.

## Compatibility learning

TCP sampling lasts 1–300 seconds at roughly four samples per second. The path must resolve to the selected role. A query and synchronize handle detects exit. A shared host or mismatched service is refused. Review each inferred outbound direction. Short connections and UDP may be missed.

For CSV import use a filtered [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) export with English columns `Process Name`, `PID`, `Operation`, `Path` and `Result`. The importer recognizes successful file reads and writes, image loads, registry queries, opens and writes, child creation and local named-pipe operations. Other rows are skipped. Inspect denied activity separately.
