# Application policy schema 2

A role describes which installed entry points belong to an application and what their Windows identity may access. An updated executable uses the existing role at its next managed start. Policies contain no executable version, publisher, signature requirement or binary checksum.

Use [the schema](../schema/policy.v2.json) with an editor. Sillguard adds semantic and operating-system checks. See [the fictional Atlas policy](../src/wwwroot/demo/policy.json) and [the WindowsLab example](../windows-lab/sample.json).

## Example with three desktop programs and a service

```json
{
  "schema": 2,
  "id": "editor",
  "name": "Example Editor",
  "revision": 1,
  "mode": "audit",
  "components": [
    {
      "id": "main",
      "kind": "app",
      "image": "C:\\Apps\\Editor\\Editor.exe",
      "roots": ["C:\\Apps\\Editor"],
      "executables": ["C:\\Apps\\Editor\\Render.exe", "C:\\Apps\\Editor\\Export.exe"],
      "children": "inherit",
      "privileges": [],
      "rules": [
        {"kind":"folder","access":"read","target":"C:\\Users\\Demo\\Documents\\Artwork"},
        {"kind":"folder","access":"write","target":"C:\\Users\\Demo\\Documents\\Artwork"}
      ]
    },
    {
      "id": "updates",
      "kind": "service",
      "serviceName": "EditorUpdates",
      "image": "C:\\Apps\\Editor\\Updates.exe",
      "roots": ["C:\\Apps\\Editor"],
      "executables": [],
      "children": "inherit",
      "privileges": [],
      "rules": [
        {"kind":"folder","access":"write","target":"C:\\Apps\\Editor"},
        {"kind":"network","access":"outbound","target":"192.0.2.20","protocol":"tcp","port":443}
      ]
    }
  ]
}
```

This audit draft uses a documentation-only IP address. The updater has an independent service identity. Sharing the installation directory does not confer the service's network permissions on the desktop programs.

## Identity and scope

| Field | Meaning |
| --- | --- |
| `schema` | Integer 2 identifies the policy format |
| `id` | Stable suite ID. Start with a lowercase letter and use up to 48 lowercase letters, digits or hyphens. |
| `name` | Display name of up to 100 characters |
| `revision` | Consecutive policy revision starting at 1 |
| `mode` | `audit`, `enforce` or `disabled`. Use the disable command to prepare removal. |
| `components` | One desktop role and up to 63 service roles |
| `launchRunnerSid` | Optional dedicated standard account SID for [guarded starts](launches.md). It requires at least one other SID in `denyExecuteFor`. |
| `denyExecuteFor` | Optional list of up to 32 explicit local or domain account SIDs. Review [direct-start limitations](architecture.md) first. |

Each component has an `id`, `kind`, primary `image`, 1–32 install `roots`, up to 256 additional `executables`, `children`, `privileges` and `rules`. Use the actual Windows service name for `serviceName`. Extra privilege requests are review-only.

Only service components may specify `runAs`. Omit it to use the original account. `localService` selects `NT AUTHORITY\LocalService` and `virtualAccount` selects `NT SERVICE\<service name>`. Virtual accounts [can use computer credentials on a network](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts). Review this separately from outbound IP rules. The WindowsLab tool accepts no passwords or arbitrary logon names.

An exact registered image takes precedence. Roles may share an identical directory. A new executable under that shared root resolves to the desktop role if present. An ambiguous service-only match is refused. A registered service path cannot start through the desktop command. A managed child does not acquire the updater's permissions by choosing its filename. It may run from a writable location outside the roots when Windows grants execution. A separate `run` command requires a registered root.

Each root grants read and execute to its role. Use absolute paths on local fixed NTFS volumes. Keep grant directories identical or disjoint, with at most 256 distinct directories in one deployment. Windows, controller, store and broad special folders are excluded. Reparse points and overlap between active policies are refused.

## Grants

| Kind | Access | Behavior |
| --- | --- | --- |
| `folder` | `read` | Directory and inheriting contents |
| `folder` | `write` | Write and create, including permission to delete children. Use narrowly scoped directories. |
| `folder` | `execute` | Read and execute. Grant alongside write only when the role needs to create runnable helpers. |
| `network` | `outbound` or `inbound` | Canonical IPv4 or IPv6 peer, lowercase `tcp` or `udp` and port 1–65535. WindowsLab only. |
| `file` | `read`, `write` or `execute` | Exact path for review |
| `registry` | `read` or `write` | Exact hive and key or value for review |
| `process` | `start` | Exact path for review. Actual child creation uses `children`. |
| `ipc` | `pipe`, `com`, `rpc` or `broker` | Exact interface name or operation for review |

For outbound traffic the port is the remote destination. For inbound traffic it is the local listener. An optional `expiresUtc` is an ISO 8601 timestamp. Timed grants expire in simulation and block active application because live revocation is unavailable.

`explain` groups positive observation counts by component and rule. It checks explicit permissions and directory coverage for observed file access. The result does not calculate all inherited Windows grants, implicit system access or every ACL right. Inspect [actual Windows failures](monitoring.md) separately.

## Approvals and migration

`plan` computes a SHA-256 digest of the normalized policy JSON for approval. Array order matters. The digest protects the reviewed instructions. It does not measure an EXE.

Older policies have a different scope. The v2 store is separate. Start a new draft with `discover`, check its grouping and replace old staged-output references with actual data folders. Prior records remain available to the previous tool.
