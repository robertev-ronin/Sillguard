# Operator guide

## Launch Studio

Run `Start Studio.cmd` from the extracted release, or run `sillguard.exe studio --open` in a standard Windows shell. Without `--open`, the CLI prints a private browser link. Use `studio --demo` to work only with synthetic examples. The editor binds to IPv4 loopback. Closing a browser tab leaves the server running. Ctrl+C in its console ends the session.

**Inventory** refreshes on demand. Search by PID, process, path or service name. Select the main program, then attach an individually hosted service. Shared hosts are visible but cannot be automatically attributed. If Windows hides a path, the Select button is omitted. CLI inventory also includes inactive services.

**Permissions** groups grants by executable. Use **Settings** for revision and mode, **Edit JSON** for all fields and **Add rule** for individual targets. Open an existing rule to remove it. Selecting a new application replaces the current draft. Save first.

**Learning** accepts CLI evidence arrays or samples a matching running component for 1–300 seconds. Confirm the purpose, ownership, target and direction before accepting an entry. Sampling or loading another file replaces the current evidence. The evidence stays separate from saved policy JSON.

**Review plan** displays missing controls and the canonical digest. Check the entire draft in a trusted shell before approving. Studio has no machine-write or application-launch endpoint.

## CLI conventions

Examples assume PowerShell in the extracted release directory. Use a private working directory for output. Save JSON with UTF-8 encoding, especially on Windows PowerShell 5.1. Avoid redirecting over an input file.

```powershell
$sg = (Resolve-Path .\sillguard.exe).Path
New-Item -ItemType Directory -Path .\local -Force | Out-Null
& $sg --help
& $sg scan | Set-Content -Encoding utf8 .\local\inventory.json
& $sg new sillguard-note .\Note.exe | Set-Content -Encoding utf8 .\local\note-audit.json
& $sg plan .\local\note-audit.json
```

`scan` collects process names, executable paths where readable, service names, accounts, host information and established TCP endpoints. It does not read process memory contents for inspection, collect command lines, capture packets or persist inventory itself. Results can race process exit. Every unreadable path stays unset.

### Learn from a controlled fixture

Choose an existing **test** executable and the PID of its running instance. These are example paths and PIDs to replace with your lab values.

```powershell
& $sg new atlas C:\Lab\Atlas.exe | Set-Content -Encoding utf8 .\local\app.json
& $sg service .\local\app.json worker AtlasWorker C:\Lab\Worker.exe |
  Set-Content -Encoding utf8 .\local\suite.json
& $sg learn .\local\suite.json main 4820 15 | Set-Content -Encoding utf8 .\local\tcp.json
& $sg import .\local\suite.json worker 9752 .\local\worker.csv |
  Set-Content -Encoding utf8 .\local\observations.json
& $sg explain .\local\suite.json .\local\observations.json
& $sg wfp-plan .\local\suite.json
```

Live learning checks the disk path and hash, the selected service mapping and process lifetime. It polls IPv4 and IPv6 TCP tables approximately four times per second. Counts describe samples, not bytes or distinct connections. Peers are provisionally labeled outbound. Short-lived connections, scoped link-local IPv6 peers, UDP, DNS names, tunnels and work delegated to other processes can be missed. A hash of a file on disk cannot authenticate already-loaded memory.

For offline learning, export a short filtered CSV from [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon). Use English headers `Process Name`, `PID`, `Operation`, `Path`, `Result`. The importer selects the specified PID and basename and maps successful file reads and writes, image loads, registry opens, queries, creates and sets, process creates and local named-pipe operations. Unrecognized, unsuccessful and unrepresentable rows are skipped. Inspect the original trace separately for denials. Keep the recording inside one PID lifetime. CSV evidence cannot prove identity or service attribution.

### Inspect proposed network filters

Use `wfp-plan POLICY` to print the proposed AppContainer filters. Service rows are hypothetical. For an administrator-run, single-application test in an isolated VM, `wfp-check POLICY` stages up to 128 filters inside a transaction and immediately aborts. The result must say `committed: false`. No application is started and no allowlist is installed. A successful check does not enable network grants in enforce mode.

### Approve a Note launch in a disposable lab

1. Keep `Note.exe` at its enrolled absolute path. Open `note-audit.json` in Studio. Add a **File** rule with **write** access to `work:note.txt`. Set mode to **enforce** and leave revision at 1 for a fresh application ID. Export the draft to `local\sillguard-note.json`.
2. From a trusted administrator shell run the following plan. Inspect all fields, confirm the hash against the actual executable and verify that the plan supports enforcement. Type or paste the digest from your review into the approval prompt. Never automatically pipe the output of plan into apply.

```powershell
$sg = (Resolve-Path .\sillguard.exe).Path
Get-Content -Raw .\local\sillguard-note.json
Get-FileHash .\Note.exe -Algorithm SHA256
& $sg plan .\local\sillguard-note.json
$digest = Read-Host 'Reviewed SHA-256 digest'
& $sg apply .\local\sillguard-note.json --approve $digest
```

3. Return to a standard shell. Launch the test program with a ten-second limit.

```powershell
$sg = (Resolve-Path .\sillguard.exe).Path
$result = & $sg run sillguard-note 10 | ConvertFrom-Json
$result
if ($result.exitCode -eq 0) {
    Get-Content -LiteralPath (Join-Path $result.directory 'note.txt')
}
```

Note writes one fixed message. It refuses ordinary uncontained execution. Removing the grant in a later enforce revision makes Note return 3. Sillguard never starts the source EXE in place. It stages one copy as `app.exe` with no arguments, no adjacent libraries and a reduced environment. Many desktop applications will fail in this profile.

### Recovery

Use `history ID` to inspect revision numbers, timestamps, approver SIDs and digests. `show ID` exports the current policy. A rollback creates a **draft** with the next revision number. Previous revisions are retained.

```powershell
& $sg history sillguard-note
& $sg show sillguard-note
& $sg rollback sillguard-note 1 | Set-Content -Encoding utf8 .\local\rollback.json
& $sg plan .\local\rollback.json
```

Review and approve with the same procedure. To suspend future launches, apply a higher audit revision. A restored executable must still match its pin. A new policy cannot revoke previously issued handles or stop an ongoing run. End an active lab run by closing its launcher and check that the job exited.

If history is corrupt or non-contiguous, stop launches and restore the complete policy directory from a trusted administrator backup with its permissions. Never delete a revision to roll back. No system service or firewall cleanup is needed for this preview. Inspect and remove only your own obsolete run folders under `%LOCALAPPDATA%\Sillguard\Runs`. AppContainer profiles can persist between ordinary launches. Use a disposable lab profile or restore the VM snapshot after testing.

CLI exit codes are 0 for success, 1 for invalid input or a failed operation, 2 for an unsupported enforce plan and 3 when a launched process returns nonzero. Inspect the JSON exitCode for the application's status.
