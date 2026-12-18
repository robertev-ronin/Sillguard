# Opening an installed desktop app

**Shortcut routing** changes a reviewed Start menu or desktop shortcut to request a managed start. **Direct-start protection** asks Windows to deny selected accounts permission to execute files under the installation folders. The two settings are independent.

A double-click on a raw EXE does not go through a shortcut. With the denial in place Windows can reject that start. The optional listener can offer a new managed start after a matching Windows failure audit. You may still see the Windows access-denied dialog. There is no general interception of process creation or automatic replacement of a token on a running program.

```mermaid
flowchart TD
  L[Reviewed Start menu or desktop link] --> O[Sillguard open]
  O --> G{Separate runner configured?}
  G -->|No| R[Create restricted AppContainer process]
  G -->|Yes| E[Signal one approved entry in this session]
  E --> A{Runner available and policy current?}
  A -->|Yes| R
  A -->|No| F[No managed start]
  D[Double-click the original EXE] --> W{Windows denies execute?}
  W -->|No| U[Ordinary user start remains possible]
  W -->|Yes| B[Windows blocks the original attempt]
  B --> Q{Matching Explorer failure audit?}
  Q -->|No| F
  Q -->|Yes| C{Approve a new start?}
  C -->|No| F
  C -->|Yes| A
  R --> V{Token and job checks pass?}
  V -->|Yes| X[Resume the application]
  V -->|No| F
```

## 1. Choose an application

Enroll a dedicated third-party installation with [the operator workflow](operator.md). Keep Windows components and Microsoft applications outside your enrollment list. Sillguard excludes Windows and several common Microsoft directories. It does not infer the vendor from an executable signature. Review every root, including shared product folders, before applying inheritable permissions.

Register each desktop EXE that users should open. Direct requests to `open` and the session listener accept only these entries. A new helper can still inherit its parent's context. A service registered at the same location has its own role. Service startup stays with Windows Service Control Manager.

## 2. Route an existing shortcut

Try this first on a test installation of Note with a simple existing Windows shortcut. Use the trusted, installed CLI outside the managed directories. Personal links require a standard shell. Common Start menu and desktop links require an administrator shell. Review who can modify the controller, link and installation directories.

```powershell
$sg = (Resolve-Path .\sillguard.exe).Path
$link = Join-Path ([Environment]::GetFolderPath('Programs')) 'Note.lnk'
& $sg link-plan sillguard-note $link
& $sg link-apply sillguard-note $link --approve (Read-Host 'Reviewed link digest')
```

The plan names the registered target, controller, arguments and current policy revision. Its approval includes the exact original shortcut bytes. Replacing a program at the same path does not change its identity. Link changes do require a fresh review. Each eligible link is backed up beside the original as `.lnk.sillguard-backup` before replacement. The tool verifies the result.

Only simple local `.lnk` files are supported. Arguments, custom working directories, hotkeys, advertised installers, elevation, indirect shell targets and unregistered executables are refused. Keep Office, Windows and unrelated vendor shortcuts out of the workflow. Pinned taskbar copies, file associations, packaged app entries, scheduled tasks and URI handlers are separate activation paths.

For a new set of shortcuts use `shortcuts ID NEW_FOLDER`. Both forms call `open ID IMAGE`. Managed jobs have a 24-hour maximum lifetime.

## 3. Restrict direct starts

Use a disposable test environment with **two different standard Windows accounts**. One account uses the desktop. The other is a dedicated runner for this policy with only the underlying file rights the application needs. Avoid sharing a runner across unrelated products. A folder grant for the AppContainer does not give the underlying account rights it lacks. The runner's profile and environment can differ from the desktop user's.

In each account, `whoami /user` shows the Windows account SID. These two SIDs are distinct from the AppContainer SID. In **Permissions → Launches**, list the desktop user's SID under denied accounts and the other SID under the separate launch account. The example uses fictional SIDs.

![A dedicated runner and one account denied direct execution](screens/launches.png)

```json
{
  "denyExecuteFor": ["S-1-5-21-100-200-300-1010"],
  "launchRunnerSid": "S-1-5-21-100-200-300-1011"
}
```

Set the revision and review and apply the complete JSON as described in [the operator guide](operator.md). The inherited file execute denial also affects libraries. Sillguard checks the current registered desktop files for the denial before completing apply, reporting status or handling a managed start. A missing entry or an earlier allow fails the check. This is a point-in-time check. An installer that moves in a file with a protected DACL may bypass inheritance before the next check.

The runner account must already exist. In the **same interactive desktop session**, open a console as that account using Windows **Run as different user**. Start the listener from the trusted package directory.

```powershell
.\sillguard.exe listen sillguard-note
```

The listener refuses admin accounts. It stays in the foreground and accepts one [Windows session-local event](https://learn.microsoft.com/en-us/windows/win32/termserv/kernel-object-namespaces) per approved desktop entry. Its permission list grants the specified desktop users only the right to signal an event. Each request identifies a known entry through the current policy digest and entry number. No path, document, arguments, credentials or caller environment are transmitted.

An accepted request confirms delivery of a signal. Check the runner console for the actual result. The listener checks the active policy again, starts with its own restricted token and the role's AppContainer SID, and verifies the token before resuming. Duplicate requests while that entry is running are ignored. Up to eight entries may run concurrently. A missing runner never causes an unrestricted retry. Close test jobs before changing policy. Restart the listener after every revision. Stopping its console also closes its active jobs.

## 4. Offer a managed start after a direct denial

For this optional experiment, use an existing authorized Security log reader with the dedicated standard runner identity. The test environment must already audit **File System failures** and have a matching failure audit entry for **Execute file** on the test EXE or inheriting files for the desktop user. Sillguard does not change machine auditing, grant event log rights or configure audit entries. Security log access is sensitive. Leave this option off if it would give the account inappropriate access.

```powershell
.\sillguard.exe listen sillguard-note --explorer
```

The listener considers fresh [Windows Security event 4656 failures](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4656) with file execute access, the current session's Explorer PID and image, an explicitly denied account and an exact enrolled EXE. It ignores other readers, stale events and success audits. A **No**-by-default prompt asks whether to start a separate managed instance. Approval expires after 30 seconds. A file access attempt by itself cannot establish a person's intent.

The prompt depends on Windows emitting the expected record and the listener being able to read it. Other activation paths, missing audits and different Windows versions can leave only an access-denied result. Do not promise seamless redirection. No audit record is treated as an executable command.

## 5. Restore and verify

```powershell
& $sg link-restore $link
```

Restore each changed link separately. The saved original is verified and returned byte for byte. If the vendor changed the managed link, restoration stops and retains the backup. Review the difference before proceeding. Disable or roll back the policy with the same configuration tool that applied it. Disable restores recorded folder permissions. It does not edit shortcuts in another user's profile. A managed shortcut refuses a disabled policy.

For a WindowsLab deployment, use `Sillguard.WindowsLab.exe --disposable-vm` in place of `sillguard.exe` for all launch and shortcut commands. The account also needs to be able to verify that deployment. See [WindowsLab](../windows-lab/README.md). Do not elevate the runner to bypass a failed check.

## Verification status

Tests used a temporary shortcut, fixed synthetic Windows events, local Windows signaling and a test executable. A complete two-account session with live Explorer audit prompts, actual Start menu activation and live service deployment still requires a disposable VM. See [the validation matrix](testing.md).
