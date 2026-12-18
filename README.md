<p align="center"><img src="docs/mark.png" width="88" alt="Sillguard shield"></p>
<h1 align="center">Sillguard</h1>
<p align="center">A Windows policy editor, dependency scanner and AppContainer lab</p>
<p align="center"><b>Private preview 0.1</b> &nbsp; · &nbsp; Windows x64 &nbsp; · &nbsp; .NET 10</p>

Sillguard keeps an application, its services and their communication rules in one versioned policy. Each component has its own executable pin and grants. Scan a machine, gather evidence, review each request, then decide which rules belong in the next revision.

**Use the launcher only with test programs.** This preview can isolate a standalone offline executable that uses a limited set of staged files. Service rules, network exceptions and general IPC rules are available for review and simulation. Sillguard refuses to launch a policy that depends on those controls.

![Atlas Desktop with per-component rules in Policy Studio](docs/screens/permissions.png)

## Try it without scanning your computer

1. Download the [private Windows x64 preview](https://github.com/robertev-alchemy/Sillguard/releases/tag/v0.1.0). Verify the ZIP against the accompanying SHA-256 file and extract it to a trusted folder. The unsigned preview includes the runtime.
2. Run **Start Demo.cmd** as a standard user. The editor opens on a random loopback port with a fictional Atlas Desktop policy and two services. Demo mode omits the scan, enrollment and live learning routes.
3. Open **Learning** and review the suggested TCP endpoint. Change the address, add the rule to the draft, then compare the policy decisions. Switch between Atlas Desktop and AtlasUpdater to see how grants stay separate.
4. Choose **Review plan** to see which controls are missing. **Save draft** downloads JSON. Close the console with Ctrl+C to end the session.

The demo has fictional hashes and revision 3 so you can explore a policy already under review. Start a new policy at revision 1 for a real test fixture.

## Choose a tool

| Goal | Tool | What changes |
| --- | --- | --- |
| Find processes, service hosts and established TCP peers | `scan` or Studio → Inventory | Read-only snapshot |
| Pin an EXE and associate services | `new`, `service` or Studio → Select and Attach | Audit draft |
| Collect dependencies | `learn` for TCP or `import` for Process Monitor CSV | Evidence only |
| Review requests and exceptions | `explain` or Studio → Learning | Only explicitly accepted rules enter a draft |
| Edit component rules, modes and revisions | Studio → Permissions | In-memory draft until exported |
| Review support and fingerprint | `plan`, `wfp-plan`, `wfp-check` | Filter preflight always aborts |
| Approve or recover a revision | `apply`, `show`, `history`, `rollback` | Administrator-controlled, append-only history through the CLI |
| Start an isolated test executable | `run` | New AppContainer process and private staging folder |

## Build from source

Install the .NET 10 SDK on Windows x64. The core tools use C# with Windows API interop. The browser editor uses local HTML, CSS and JavaScript. The two test programs are small native C executables.

```powershell
git clone https://github.com/robertev-alchemy/Sillguard.git
Set-Location Sillguard
.\scripts\verify.ps1
.\src\bin\Release\net10.0-windows\win-x64\sillguard.exe studio --demo --open
```

For the native fixtures, install Visual Studio C++ x64 build tools and Windows SDK libraries. Follow the [lab guide](docs/testing.md) for the control experiment, prerequisites and results.

## Learning stays separate from approval

![Review synthetic file, network, IPC and process requests in the dark theme](docs/screens/learning.png)

A connection can be coincidental. A compromised application can generate plausible traffic. Every learned request is evidence for a human decision. An allowed result in the simulator means an exact, unexpired rule matched. Windows enforcement has a separate support check.

## Documentation

- [Operator guide](docs/operator.md) covers the commands, examples and recovery.
- [Policy reference](docs/policy.md) describes the versioned [JSON Schema](schema/policy.v1.json), identity, communication rules and expiration.
- [Architecture and boundaries](docs/architecture.md) maps each layer to Windows APIs and the unimplemented work.
- [Testing and packaging](docs/testing.md) includes controls, test results and the VM backlog.
- [Security guidance](SECURITY.md) describes trust assumptions and private reporting.

<details><summary>More screenshots</summary>

![Read-only synthetic process inventory](docs/screens/inventory.png)

![Plan review with unsupported controls and approval digest](docs/screens/review.png)

<img src="docs/screens/mobile.png" width="320" alt="Responsive editor at a narrow browser width">
</details>

The repository and preview are private. No redistribution license has been selected.
