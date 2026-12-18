<p align="center"><img src="docs/mark.png" width="84" alt="Sillguard shield"></p>
<h1 align="center">Sillguard</h1>
<p align="center"><b>Windows application hardening tools</b> &nbsp; · &nbsp; Private preview 0.2 &nbsp; · &nbsp; Windows x64</p>

Give an installed application a stable Windows identity, group its executables and services, and specify the folders and network peers each role needs. Sillguard configures Windows. Windows checks access.

**An update does not require approval of a new executable.** A replacement at the registered path gets the same AppContainer identity on its next managed start. An ordinary child inherits the parent's context even when it runs from a different directory. The installer, editor, updater and helper can all be untrusted.

![Discovery, review and Windows controls](docs/diagrams/windows.svg)

## What works today

| Operation | Available behavior |
| --- | --- |
| Discover | Scan processes, service hosts and TCP peers. Group EXEs and services under a chosen installation folder. |
| Review | Edit folders, known entry points, service roles and communication rules in Studio. Review Windows failures and learned requests. |
| Apply | Add Windows access control entries to selected existing directories. Record original permissions and check the result. |
| Start | Launch an installed EXE at its original location under a restricted token and AppContainer. Create new Windows shortcuts for known entry points. |
| Update | Replace an executable without changing the role. Resolve new entry points by directory. Choose inherited children or block them. |
| Recover | Roll back to an older policy, disable the active policy, or recover an interrupted operation. |
| Services and networking | The separate **WindowsLab** build configures restricted service SIDs, required privileges and persistent Windows Filtering Platform filters. Live deployment is unverified. |

**Important boundary.** A directory identifies which role Sillguard should use. Windows does not automatically assign that role to every Explorer double-click. Use a managed shortcut or the CLI. An optional Windows execute denial can block specified accounts, including when those same accounts try the managed shortcut. There is no transparent rerouting of arbitrary starts. The preview is intended for controlled testing.

## Try the editor safely

Download the [private Windows x64 preview](https://github.com/robertev-ronin/Sillguard/releases/tag/v0.2.0). Verify the matching SHA-256 file and extract the entire archive. The builds are unsigned.

1. Open **Start Demo.cmd** from the desktop tools package as a standard user. Atlas Desktop, AtlasIndexer and AtlasUpdater are fictional examples. Demo mode does not register live scan, enrollment, event log or learning routes.
2. In **Permissions**, choose **Edit scope**. The desktop role has three known EXEs in one directory. The two services have separate roles. Add a folder rule to the desktop role and inspect the other roles.
3. Open **Windows blocks** to inspect a synthetic failure. Review a suggested endpoint, then check **Review plan**. A recorded denial never becomes a grant without a decision.
4. **Save draft** exports JSON. Ctrl+C in the console stops the local server.

![Studio with one application, its components and folder rules](docs/screens/permissions.png)

## An image editor and its updater

Imagine three desktop EXEs under one application folder and a Windows service that installs updates. The desktop programs need access to a selected projects folder. Only the service needs to contact an update endpoint. Register those as two roles within one policy. A newly downloaded helper launched by the editor stays in the desktop role. Starting the same file through a privileged broker would be a different security decision.

![Desktop replacement and descendant behavior](docs/diagrams/identity.svg)

A compromised updater with write access can replace code. Its replacement still receives the desktop role on the next managed start. Keep grants narrow, including what any service can do on behalf of a client. Network rules in this preview specify static IP addresses, protocols and ports. An IP address alone cannot identify an HTTPS host on shared infrastructure.

## Read the Windows evidence

![Service, network and file denials with resource and attribution details](docs/screens/blocks.png)

Read-only event reports distinguish registered image paths from other files under a known directory. Audit coverage depends on Windows settings. The tool does not enable logging or change machine audit policy.

## Guides

- [Operator guide](docs/operator.md) walks through discovery, the Note test application, real folder changes and rollback.
- [Policy reference](docs/policy.md) describes [schema 2](schema/policy.v2.json) and how directories, service names and executable paths resolve.
- [Windows controls](docs/architecture.md) explains process creation, ACLs, service settings and filter selection.
- [Monitoring](docs/monitoring.md) explains Windows event IDs, learning and missing evidence.
- [WindowsLab validation](https://github.com/robertev-ronin/Sillguard/blob/v0.2.0/windows-lab/README.md) covers the optional service and network experiment.
- [Test matrix and packaging](docs/testing.md) distinguishes measured behavior from outstanding tests.
- [Security guidance](SECURITY.md) covers assumptions, sensitive artifacts and recovery.

<details><summary>More screenshots</summary>

![Fictional inventory](docs/screens/inventory.png)

![Folder and executable association editor](docs/screens/scope.png)

![Review observed requests in the dark theme](docs/screens/learning.png)

![Review configuration before approving](docs/screens/review.png)

<img src="docs/screens/mobile.png" width="320" alt="Narrow browser view">
</details>

## Build

Use the .NET 10 SDK on Windows x64. The native fixtures require Visual Studio C++ x64 tools and Windows SDK libraries.

```powershell
git clone https://github.com/robertev-ronin/Sillguard.git
Set-Location Sillguard
.\scripts\verify.ps1
.\src\bin\Release\net10.0-windows\win-x64\sillguard.exe studio --demo --open
```

The repository and preview are private. No redistribution license has been selected.
