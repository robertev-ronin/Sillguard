# Design and boundaries

Sillguard assumes a desktop application might be compromised. The first usable boundary is a deliberately small Windows launch profile. A broader policy language lets an operator describe an application's real dependencies without implying those controls exist on the host.

```mermaid
flowchart LR
  A[Inventory and traces] --> B[Review evidence]
  B --> C[One policy per suite]
  C --> D[Validate and plan]
  D --> E[Administrator approval]
  E --> F[(Revision store)]
  F --> G{Supported enforce policy?}
  G -->|yes| H[Verify and stage EXE]
  H --> I[Check suspended token and job]
  I --> J[Run fixture]
  G -->|no| K[Refuse launch]
  D --> L[WFP preflight and abort]
```

## Control plane

[Discovery](../src/Discovery.cs) joins a WMI service snapshot to process IDs and [Windows TCP owner tables](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable). A bounded learning session holds a query and synchronize handle to the chosen process and stops on exit. A TCP table row has no reliable initiating direction. More than one service in a host prevents attribution, as does a shared-host service configuration.

[Studio](../src/Studio.cs) serves static local assets from Kestrel. It checks the Host header, any browser Origin and an unpredictable session header for API requests. The opening URL places the token in a fragment. The browser removes the fragment and keeps the session value in tab storage. API access uses same-origin POSTs. Demo mode avoids registering the live routes. Users may edit unsupported permissions for analysis. No API route can apply a policy or start a managed process.

[Policy](../src/Policy.cs) strictly reads JSON, computes a content fingerprint and separates rule decisions from launcher support. [Store](../src/Store.cs) writes to `%ProgramFiles%\Sillguard Policies\<id>`. SYSTEM and Administrators can write. Local Users can read. A per-ID file lock serializes updates, followed by a new file, a durable flush and a same-directory rename. The highest contiguous revision is current. Each record contains the policy, digest, UTC timestamp and approver SID. This protects against accidental damage and routine non-admin modification. Keep independent backups against administrative deletion and filesystem failure.

## Launch sequence

1. Load the latest policy, validate its stored digest and require an enforce plan without blockers. Reject missing or changed binaries. Reject links along the inspected image path.
2. Create or derive the [AppContainer profile](https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-createappcontainerprofile). Its name uses the first 128 bits of SHA-256 over `application-id/component-id`, prefixed with `Sillguard.`.
3. Make a private, random staging directory under the current user's local application data. Copy the verified image as `app.exe`. Recheck the copy and retain a read lock. Grant the package read and execute access to that copy. Grant narrowly scoped write access to explicit workspace outputs. Leave source, user and system ACLs alone.
4. Create a [restricted version of the caller token](https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-createrestrictedtoken), with the Administrators group set to deny-only. Supply an empty capability list, a child creation restriction and a one-process kill-on-close job through [Windows creation attributes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute). Inherit no handles. Create suspended.
5. Before resume, verify AppContainer membership, package SID, zero capabilities, no elevation, no enabled administrative role, low or untrusted integrity and no unexpected token privileges. Only change-notify privilege is tolerated. A failed check closes the job. A timeout closes the job as well. There is no fallback to ordinary execution.

See [Isolation.cs](../src/Isolation.cs) and [Native.cs](../src/Native.cs). Interop layouts target Windows x64. [AppContainer isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation) provides a Windows boundary with package-level storage and platform defaults. It cannot express a complete arbitrary file or IPC allowlist. No ordinary user's filesystem ACLs are rewritten. Existing system grants still matter. Staging path checks assume a trusted controller and cannot defeat active same-user path replacement races.

## Communication and services

[Wfp.cs](../src/Wfp.cs) produces a package-scoped plan. Every component gets four block baselines for IPv4 and IPv6 connect and receive/accept. Exact allows use higher weights in the same sublayer. The peer address is remote in both directions. The port is remote on connect and local on accept. Rule inputs omit DNS and generic proxy semantics.

`wfp-check` accepts one app and at most 128 filters. It opens a dynamic Windows Filtering Platform session, stages a unique sublayer and filters inside a transaction, then [aborts](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmtransactionabort0) and closes the session. There is no commit entry point. The result checks Windows API acceptance only. It cannot prove live identity mapping, [arbitration with other filters](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration), restart behavior or actual packet flow. The launcher requests no network capabilities and rejects every positive network rule. No direct network exception is currently enabled.

A service component is a distinct review subject. Windows sees the process making a delegated request. A service SID alone cannot attribute that action to a desktop caller. TestRelay is an ordinary disposable server process with a local pipe and TCP listener. Its negative test covers whether a client can open the pipe. It offers no privileged operations. It is never installed as a Windows service. The design still needs authenticated caller context, operation-specific authorization, impersonation where appropriate and explicit control over indirect paths such as BITS and task scheduling.

## Required before wider use

- Move beyond launch-only protection with application control for ordinary entry points, scripts, interpreters, installers and updates.
- Validate service-specific SIDs, minimum service accounts, separate hosting and restart recovery. Never assume a shared host is isolated.
- Validate a persistent network backend on dedicated VMs, including filter precedence, identity mapping, IPv4/IPv6, loopback, DNS, proxy paths, stale connections and recovery from service interruption. Establish multiple positive and negative flow controls before enabling network capabilities.
- Add independently reviewed brokers for selected user data and privileged operations. Avoid generic privileged file and HTTP relays.
- Establish independently protected audit collection, recovery drills and signed releases. A high-value encrypted vault is a separate project with its own key custody and recovery requirements.
