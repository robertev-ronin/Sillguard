# How Sillguard uses Windows

Sillguard maps an application to Windows identities and prepares the settings Windows checks. The desktop tools install no custom driver, file interceptor, packet engine or background service.

![Windows controls and approval](diagrams/windows.svg)

## Identity survives an update

A policy describes a suite. Its desktop role has a stable AppContainer profile name derived from the suite and component IDs. Windows derives the package security identifier, or SID, from that name. All desktop entry points in the role share it. Services use `NT SERVICE\<service name>`.

For a managed start, the CLI resolves the path against policy roots with a directory separator boundary. A registered service path cannot be started as a desktop entry. The CLI checks the final path of the open executable and rejects reparse points and multiply linked entry files. It leaves installed code where it is.

![Replacement, descendant context and ordinary starts](diagrams/identity.svg)

Windows checks ordinary user access together with [package and capability access](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer). Sillguard uses [CreateRestrictedToken](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken) to remove privileges and make Administrators deny-only. Windows creates a suspended process with the package identity, no inherited handles, a reduced environment and a [job assigned at creation](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute).

Before resume the CLI checks the package SID, AppContainer membership, elevation, administrator role, integrity level, privileges and capabilities. The desktop build requests no network capabilities. WindowsLab requests network capabilities only for a desktop role with network rules after checking the recorded filters.

With `inherit`, ordinary child creation stays in the job. Sillguard waits for the process tree or its deadline. With `deny`, Windows receives a child creation restriction and a one-process job limit. Closing the job kills remaining job members. A process started independently by a task, privileged helper or service is a different case. General broker authorization remains outside this tool.

## Folder access and ordinary starts

The controller records each directory's original discretionary access control list (DACL), protection flag and volume/file identifier. It grants rights to the role SID and asks Windows to [propagate inheritable entries](https://learn.microsoft.com/en-us/windows/win32/secauthz/automatic-propagation-of-inheritable-aces). Existing grants, protected child ACLs, moved files and explicit entries can affect access. A verified parent DACL cannot prove the result on every object.

An optional `denyExecuteFor` list requests files-only inherited denial of FILE_EXECUTE for named account SIDs. This can also affect DLL loading. It cannot assign another identity. Denying the only launch account prevents it from using both original and managed shortcuts. The [launch listener](launches.md) can receive a per-entry signal as a separately authorized account. A Windows Explorer denial can offer a new managed start if the right failure audit is available. Other activations remain separate. Check the actual NTFS permissions of replacement files.

![Windows configuration and recovery](diagrams/recovery.svg)

A machine-wide writer lock prevents concurrent policy changes. A per-policy lock coordinates changes with managed launches. A durable journal precedes Windows changes. The controller checks each DACL against the expected state before and after changes. Windows APIs for files, service settings and network policy do not share one transaction. The journal supports compensating changes across those layers. The Windows filtering step itself uses one WFP transaction.

## Service and network configuration

The separate [WindowsLab project](../windows-lab/README.md) configures stopped, demand-start, own-process services using LocalService or a corresponding virtual account. It requests a [restricted service SID](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info) and only the [change-notify privilege](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_required_privileges_infow). It leaves binary path and startup mode untouched. An explicit service `runAs` requests a [Windows-managed logon](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-changeserviceconfigw) without handling credentials. The original account is recorded for restoration. A service SID alone cannot guarantee read isolation. Check effective access under the actual token after restart and reboot.

```mermaid
flowchart LR
  D[Desktop token] --> P[Package SID match]
  S[Service token] --> U[Service SID access check]
  P --> W[Windows Filtering Platform]
  U --> W
  W --> C[IPv4 and IPv6 connect]
  W --> A[IPv4 and IPv6 receive or accept]
  C --> O[Remote IP, protocol and remote port]
  A --> I[Remote IP, protocol and local port]
  O --> R{Exact permission in this sublayer?}
  I --> R
  R -->|Yes| Y[Permit subject to Windows arbitration]
  R -->|No| N[Block in this sublayer]
```

Desktop ALE conditions use the package SID. Service conditions use a security descriptor for the service SID at ALE_USER_ID. The four baseline blocks and higher-weight exceptions match an individual identity. WindowsLab records random sublayer and filter keys and verifies their conditions. Other [filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration) and AppContainer network isolation still apply. A matching permit cannot guarantee connectivity.

IP rules cannot authenticate a particular HTTPS host. DNS, proxies, BITS, task scheduling and third-party brokers require separate control. WFP sees the networking process. It cannot infer who originally requested the work.

## Code map

| Responsibility | Source |
| --- | --- |
| Discovery and TCP evidence | [Discovery](../src/Discovery.cs) |
| Validation, matching and decisions | [Policy](../src/Policy.cs) and [Paths](../src/Paths.cs) |
| Approval, DACL changes and recovery | [Store](../src/Store.cs) and [Permissions](../src/Permissions.cs) |
| Shortcut routing and guarded starts | [LinkRoute](../src/LinkRoute.cs), [DesktopLaunch](../src/DesktopLaunch.cs) and [ExplorerFailures](../src/ExplorerFailures.cs) |
| Windows process creation and job lifetime | [Isolation](../src/Isolation.cs) |
| ALE plan and aborted preflight | [WFP](../src/Wfp.cs) |
| Service and filter deployment | [Services](../windows-lab/Services.cs) and [Filters](../windows-lab/Filters.cs) |
| Windows event evidence | [WindowsEvents](../src/WindowsEvents.cs) |
