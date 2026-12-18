# Operator guide

## Select the right tool

The desktop ZIP includes a self-contained CLI, browser editor and Note fixture. The optional WindowsLab ZIP contains a separate configuration program for service settings and persistent filtering. Use WindowsLab only in a disposable Windows test environment. Do not mix tools on one active installation.

An **audit** revision records a proposed configuration. An **enforce** revision makes supported Windows changes. A **disabled** revision restores the recorded baseline. Applying a policy never starts, stops or replaces the target executable.

Start Studio in a standard shell with `.\sillguard.exe studio --open`. The server listens on IPv4 loopback. Without `--open` it prints a private session link. Keep this link confidential. Ctrl+C ends the session.

## Discover existing applications

Use these examples with a dedicated test installation. Replace the paths and IDs with your test values. PowerShell output should be saved as UTF-8. Never redirect over an input file.

```powershell
$sg = (Resolve-Path .\sillguard.exe).Path
& $sg scan | Set-Content -Encoding utf8 inventory.json
& $sg discover editor C:\Lab\Editor\Editor.exe | Set-Content -Encoding utf8 suite.json
& $sg resolve suite.json C:\Lab\Editor\NewHelper.exe
& $sg plan suite.json
```

`discover` builds an audit draft from one main EXE, sibling and nested EXEs, and matching Windows service paths. It looks up to 16 levels deep and skips reparse points. It rejects ambiguous shared service hosts. Review the grouping before approval. A coincidental location does not establish ownership. Unquoted service paths containing spaces may be omitted.

For a minimal draft use `new`. For additional entries use `associate` inside a registered root or `service` with the real SCM service name. Use a different output file for every step.

```powershell
& $sg new editor C:\Lab\Editor\Editor.exe | Set-Content -Encoding utf8 app.json
& $sg associate app.json C:\Lab\Editor\Renderer.exe | Set-Content -Encoding utf8 desktop.json
& $sg service desktop.json updates EditorUpdater C:\Lab\Updater\Updater.exe |
  Set-Content -Encoding utf8 suite.json
```

In Studio, **Inventory** can group related files when you select a main process. **Attach** adds an individually hosted running service. **Permissions → Edit scope** changes the primary image, install directories, associated EXEs and child setting. **Edit JSON** exposes all fields. **Review plan** identifies unsupported settings. The browser cannot approve or run programs.

## First in-place test

Use the packaged Note example with synthetic data. The first copy below creates a test installation. After enrollment Sillguard starts the EXE in place. The sample paths assume a fresh `C:\SillguardLab` on a fixed NTFS disk. Keep the tool itself in a separate, trusted folder. If using source, build the native fixtures and place `artifacts\lab\Note.exe` in the same test layout as the packaged example.

### 1. Install the fixture and review the plan

From an administrator shell in the extracted desktop ZIP, check that the lab path is unused. The account running Note also needs ordinary write permission to its test data directory. The AppContainer grant cannot add rights missing from the underlying user.

```powershell
$sg = (Resolve-Path .\sillguard.exe).Path
if (Test-Path C:\SillguardLab) { throw 'Choose a fresh lab and adjust the sample JSON.' }
New-Item -ItemType Directory -Path C:\SillguardLab\Bin,C:\SillguardLab\Data | Out-Null
Copy-Item .\Sample\Bin\Note.exe C:\SillguardLab\Bin\Note.exe
Get-Content -Raw .\Sample\note.json
& $sg plan .\Sample\note.json
```

Inspect both the JSON and the plan. The role gets read and execute in `Bin` and a write grant in `Data`. The digest identifies the reviewed JSON. It does not measure Note.exe. Enter the digest only after checking the scope.

```powershell
$digest = Read-Host 'Reviewed policy digest'
& $sg apply .\Sample\note.json --approve $digest
& $sg status sillguard-note
```

### 2. Start the test under its Windows identity

Use a standard Windows account with the required underlying access. If a directory was created with administrator-only write access, use a dedicated test directory belonging to the test user and update both paths in the sample before applying. Avoid weakening unrelated directories.

```powershell
$sg = (Resolve-Path .\sillguard.exe).Path
& $sg run sillguard-note 10
Get-Content C:\SillguardLab\Data\note.txt
& $sg shortcuts sillguard-note "$env:USERPROFILE\Desktop\Note managed"
```

For existing Start menu links and blocked direct starts, use the [launch guide](launches.md). Review and restore each changed link separately.

The optional shortcut command needs a **new** folder with an existing parent. It leaves original shortcuts alone. The generated shortcuts call the installed CLI, reload the active policy and allow up to 24 hours for the job. Keep the CLI in place. A disabled policy refuses managed starts. Delete obsolete shortcuts separately.

`run ID SECONDS [EXE]` accepts a registered or newly discovered executable under a matching root. An existing child process uses the parent's Windows token independently of this path selection. AppContainer creation can fail for programs requiring a full desktop environment. There is no unrestricted retry.

### 3. Change permissions and roll back

Open the applied policy in Studio by saving the result of `show`. Remove the data write grant, set revision 2 and export to a fresh file. Apply it with its own reviewed digest. Note should now report application exit code 3. Existing data remains on disk.

```powershell
& $sg show sillguard-note | Set-Content -Encoding utf8 current.json
& $sg history sillguard-note
& $sg rollback sillguard-note 1 | Set-Content -Encoding utf8 restore.json
& $sg plan restore.json
& $sg rollback sillguard-note 1 --approve (Read-Host 'Reviewed restoration digest')
```

Restoring active revision 1 after revision 2 creates revision 3. Rolling an active configuration back to an inactive revision prepares a disable operation. A newer change invalidates an older approval.

### 4. Disable and verify

```powershell
& $sg disable sillguard-note | Set-Content -Encoding utf8 off.json
& $sg plan off.json
& $sg disable sillguard-note --approve (Read-Host 'Reviewed removal digest')
& $sg status sillguard-note
```

![Application, rollback, disable and recovery](diagrams/recovery.svg)

## Recovery

Close managed jobs and stop affected test services before maintenance. The CLI holds a store lock while a managed process tree runs. Windows cannot revoke data already read or open handles merely by changing folder permissions.

A failed apply attempts to restore prior state. If restoration fails or the controller exits unexpectedly, Sillguard leaves a recovery journal. Review the error and Windows permissions first. Run `recover ID` from the same deployment tool as administrator, then `status ID` and `history ID`. If the directory object changed or another administrator edited its ACL, automatic restoration stops. Resolve the conflict using an independent backup or revert the disposable VM. Never delete a journal to bypass the check.

The machine store is under `%ProgramFiles%\Sillguard Policies v2`. Disable restores recorded directory permissions and, with WindowsLab, service settings and filter state. It retains revision history, per-user AppContainer profiles, generated output and user-created shortcuts.

CLI exit codes are 0 for tool success, 1 for errors, 2 for an unsupported active plan and 3 for a nonzero program exit. Check the returned `exitCode` for the target's own result.
