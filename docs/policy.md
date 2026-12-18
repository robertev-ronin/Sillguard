# Application policy v1

A policy belongs to one application suite. It has one main executable and zero or more separately named services. A service receives only the rules on its own component. A helper is a separate subject, even when its binary lives beside the main application.

The [schema](../schema/policy.v1.json) supports editor validation. The CLI adds Windows path, resource, ID uniqueness, protocol, duplicate-key, duplicate-grant and enforcement checks. Unknown properties are errors. Use the [complete audit example](../src/wwwroot/demo/policy.json) and [evidence array](../src/wwwroot/demo/observations.json) or the corresponding files under `wwwroot/demo` in a release.

## Top-level fields

| Field | Meaning |
| --- | --- |
| `schema` | Integer 1 |
| `id` | Stable application ID. Start with a lowercase letter, then use lowercase letters, digits or hyphens. Maximum 48 characters. Avoid Windows device names. |
| `name` | Display name, up to 100 characters |
| `revision` | Positive integer. The store starts at 1 and accepts the next consecutive revision. |
| `mode` | `audit` for evaluation and recording, `enforce` for the supported launcher profile |
| `components` | 1–64 components, one of kind `app` |

## Component identity

Each component has a unique `id`, a `kind` of `app` or `service`, an absolute local EXE `image`, a 64-hex-digit `sha256`, and a descriptive `version`. A service needs its exact, unique SCM `serviceName`. The launcher rechecks the hash. Version is informational. Publisher trust and Authenticode checks remain separate administrator responsibilities.

The pair of application and component IDs determines a stable AppContainer profile name. Changing a display label preserves identity. Renaming an ID creates a new identity. Do not reuse a retired ID for unrelated software. Service profile names describe proposed identities only. They do not establish a live SCM-to-package mapping.

`children` can model `deny` or `inherit`. The launcher accepts only `deny`. The `privileges` array contains Windows privilege names such as `SeBackupPrivilege` for review. The supported launcher profile requires an empty list.

## Resource rules

Every element of `rules` has `kind`, `access` and `target`. Targets are exact strings. The simulator performs case-sensitive equality, with no directory expansion, wildcard matching, alias resolution or implicit service inheritance. Match the observed spelling. Rule order has no effect. A component may contain at most 1,024 distinct rules.

| Kind | Access | Exact target | Launcher treatment |
| --- | --- | --- | --- |
| file | read, write, execute | Absolute local path or supported staged output | Only read of the pinned image and write to a precreated workspace output |
| registry | read, write | Key or value path beginning with HKCU, HKLM, HKCR, HKU or HKCC | Audit |
| process | start | Absolute local image path | Audit |
| network | inbound, outbound | Canonical IPv4 or IPv6 peer with lowercase `protocol` tcp or udp and `port` 1–65535 | Audit and WFP preflight |
| ipc | pipe, rpc, com, broker | Pipe name, specific interface or operation name | Audit |

On outbound rules, port means remote destination. On inbound rules, port means local listener. A shared IP address cannot authenticate a particular HTTPS hostname. Wildcards, hostnames, scoped IPv6 and unspecified addresses are rejected. No rule silently grants DNS.

`work:note.txt` means the individual file `note.txt` in the new run directory. The stem starts with a lowercase letter and contains at most 32 lowercase letters, digits, underscores or hyphens. Only `.txt` is accepted. The launcher creates it before launch, grants write data, append, attribute read and synchronization, and sets its mandatory label to low. No directory write, delete, write-back or access to a similarly named user file is granted.

An optional `expiresUtc` records an instant. Supply an ISO 8601 UTC timestamp with a trailing Z. The simulator denies at and after that instant. Every time-limited rule blocks enforce mode because this version cannot revoke a live grant.

```json
{
  "kind": "network",
  "access": "outbound",
  "target": "192.0.2.20",
  "protocol": "tcp",
  "port": 443,
  "expiresUtc": "2030-01-02T12:00:00Z"
}
```

## Evidence and decisions

```json
[
  {
    "component": "main",
    "rule": { "kind": "ipc", "access": "pipe", "target": "Atlas.Indexer" },
    "source": "procmon-csv",
    "count": 6
  }
]
```

Observations cannot specify expiry. Counts must be positive. Repeated observations group by component and rule. `explain` reports the total, rule, component, allow or deny decision and matching reason. Sources are untrusted provenance labels. The evaluator checks explicit requests only. It cannot predict every Windows default, inherited ACL or indirect delegation. The executable and its minimum bootstrap access are implicit launcher requirements.

## Approval fingerprint

`plan` hashes UTF-8 bytes of the CLI's normalized, indented policy serialization. Field order and whitespace in an input file are normalized. Array order affects the digest. A raw file checksum can differ. `apply` recomputes the digest, requires an exact uppercase match, checks supported mode, verifies the EXE for enforce revisions and refuses stale revision numbers. Store metadata records the approval time and administrator SID separately from the reviewed content.
