# WindowsLab

WindowsLab is a separate Windows configuration executable. It contains the code that changes service settings and commits persistent Windows Filtering Platform (WFP) filters. The desktop package omits those operations.

**This is an unverified experiment for a disposable Windows VM.** The `--disposable-vm` flag acknowledges that requirement. It cannot detect, create, snapshot or manage a VM. No VM was provisioned for the development checks. The automated filter test stages synthetic entries, reads them back and aborts the transaction.

## What would change

The [example policy](sample.json) groups Note and Courier in one directory. Note is a tiny desktop test program. Courier is a short-lived test Windows service. Neither is a commercial product.

| Resource | Intended change |
| --- | --- |
| Note | Read and execute under its AppContainer in `Bin` and write in `Data` |
| Courier | Restricted service SID, required privilege list limited to `SeChangeNotifyPrivilege` and read/execute access in `Bin` |
| WFP | One exact outbound TCP permit for Courier to `192.0.2.20:42100` and four fallback blocks per identity covering IPv4 and IPv6 connect and receive/accept |
| Original state | Directory identities and DACLs, service SID type, required privileges and filter manifest recorded for reversal |

The controller refuses to edit a running service. It requires demand start, own process, LocalService or the corresponding virtual service account, and an unambiguous executable path without arguments. It leaves the executable and startup mode alone. Optional `runAs` selects `localService` or `virtualAccount`. Omit it to keep the original service logon. No passwords are accepted. The original account is restored on disable. A [virtual service account](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts) can use the computer's network credentials. The restricted service token has different read semantics from Note's AppContainer. Test each independently.

## Read-only planning and aborted preflight

From the extracted WindowsLab ZIP on Windows x64, use a trusted directory separate from the fixture. Inspect the nine proposed filters. Planning does not require an installed service. The second command requires access to WFP and tests a different synthetic set of eight filters without committing them.

```powershell
$lab = (Resolve-Path .\Sillguard.WindowsLab.exe).Path
& $lab --disposable-vm plan .\sample.json
& $lab preflight-fixture
```

## Disposable VM procedure for future validation

Use a fresh snapshot with out-of-band console access. Use a private, disconnected virtual network with a separate test peer at `192.0.2.20` listening on TCP ports 42100 and 42101. Verify both listeners independently before and after every negative test. Use no production services or data. Stop on any unexpected result. Do not weaken the host firewall to obtain a pass.

### 1. Establish an existing installation

In an elevated shell inside the disposable VM only, create the fixture before applying any policy. Abort if the name, directory or policy ID is already in use.

```powershell
$lab = (Resolve-Path .\Sillguard.WindowsLab.exe).Path
if ((Test-Path C:\SillguardLab) -or (Get-Service SillguardCourier -ErrorAction SilentlyContinue) -or
    (Test-Path "$env:ProgramFiles\Sillguard Policies v2\sillguard-courier")) {
    throw 'Use a fresh VM snapshot.'
}
New-Item -ItemType Directory -Path C:\SillguardLab\Bin,C:\SillguardLab\Data | Out-Null
Copy-Item .\Fixtures\Note.exe,.\Fixtures\Courier.exe C:\SillguardLab\Bin
sc.exe create SillguardCourier type= own start= demand obj= "NT AUTHORITY\LocalService" binPath= C:\SillguardLab\Bin\Courier.exe
if ($LASTEXITCODE) { throw 'Fixture installation failed.' }
sc.exe qsidtype SillguardCourier
sc.exe qprivs SillguardCourier
sc.exe start SillguardCourier baseline
sc.exe query SillguardCourier
```

Repeat `sc.exe query` until STOPPED. Require zero Win32 and service-specific exit codes. The baseline connects to both ports without sending application data. Preserve the original settings and permissions. Ensure the ordinary Note test account has underlying write access to `Data`.

### 2. Review and apply

```powershell
& $lab --disposable-vm plan .\sample.json
& $lab --disposable-vm apply .\sample.json --approve (Read-Host 'Reviewed plan digest')
if ($LASTEXITCODE) { throw 'Inspect the error before proceeding.' }
& $lab --disposable-vm status sillguard-courier
sc.exe qsidtype SillguardCourier
sc.exe qprivs SillguardCourier
```

Use `sc.exe qc SillguardCourier` to verify the logon account. Verify the SID type, privilege list, folder permissions and filter conditions. The tool never starts, stops or restarts a service. Windows documents the [service SID setting](https://learn.microsoft.com/en-us/windows/desktop/api/winsvc/ns-winsvc-service_sid_info) as taking effect at system startup. Reboot the VM to exercise persistence and ensure service SID settings have taken effect. Reopen the shell in the package directory. Recheck status before testing.

```powershell
$lab = (Resolve-Path .\Sillguard.WindowsLab.exe).Path
& $lab --disposable-vm status sillguard-courier
sc.exe start SillguardCourier
sc.exe query SillguardCourier
```

Wait for STOPPED again. Courier now checks service SID membership, connects to port 42100 and expects 42101 to fail. A failure returns Win32 1066 and a service-specific error. Code 10 means SID verification failed, 11 means Winsock startup failed, 12 means the allowed peer was unreachable and 13 means the second connection had an unexpected result. Verify Windows block evidence independently. A connection failure alone does not attribute the block to a particular filter.

For Note, in a standard shell in the package directory run `.\Sillguard.WindowsLab.exe --disposable-vm run sillguard-courier 10`. Check `Data\note.txt`. Record any inability to verify WFP or service settings as a compatibility failure. Never elevate the target to bypass a failed check.

### 3. Restore

While the service is stopped and Note has exited, review and apply the disable revision.

```powershell
& $lab --disposable-vm disable sillguard-courier | Set-Content -Encoding utf8 off.json
& $lab --disposable-vm plan .\off.json
& $lab --disposable-vm disable sillguard-courier --approve (Read-Host 'Reviewed disable digest')
& $lab --disposable-vm status sillguard-courier
sc.exe qsidtype SillguardCourier
sc.exe qprivs SillguardCourier
```

Compare baseline settings and permissions. Check for residual WFP entries, reboot and repeat the two-port baseline. Use `rollback ID REVISION` followed by the same command with `--approve DIGEST` for a previously active configuration. Use `recover ID` only after inspecting a pending journal and stopping affected services. Revert the snapshot after each experiment, including failed runs.

See [Windows controls](https://github.com/robertev-ronin/Sillguard/blob/v0.3.0/docs/architecture.md), [failure monitoring](https://github.com/robertev-ronin/Sillguard/blob/v0.3.0/docs/monitoring.md) and [security guidance](https://github.com/robertev-ronin/Sillguard/blob/v0.3.0/SECURITY.md).
