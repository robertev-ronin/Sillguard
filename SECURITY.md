# Security guidance

Sillguard is an unsigned private preview. Use test executables and synthetic data on a recoverable Windows installation. Keep production services, credentials and valuable data outside the test.

## Who controls access

Windows evaluates tokens, security descriptors, job restrictions and network filters. Sillguard prepares their configuration. A policy, a successful plan and a Windows denial are different evidence. Check actual behavior with both positive and negative tests.

- **Entry points.** Only a managed desktop start requests the configured AppContainer. Shortcut changes require explicit approval for each existing link. File associations, scheduled tasks, COM activation and installers stay separate. Directory membership does not force all starts through Sillguard. An optional inherited execute denial can also block the same account's managed start. Review explicit permissions and inheritance exceptions separately.
- **Launch account.** Use a dedicated non-admin account with no unrelated access. A listed desktop user may request any registered desktop entry for that policy. The receiver accepts only session-local Windows signals. A failure event can suggest a confirmed start and never supplies arguments. Security log access is sensitive. If a runner should not read that log, leave Explorer prompts off. Test the separate account and effective denials in an isolated environment.
- **Updates and children.** Treat every file under an executable root as untrusted, including DLLs and future replacements. An ordinary child inherits its parent's context. Work delegated to an external broker or launched with another token can have different rights. A write plus execute grant lets the application run downloaded code. Keep that combination away from trusted applications, administrators and automatic startup locations.
- **Folder grants.** Windows can already grant access through other identities, package groups, explicit permissions and system facilities. Existing handles can stay open. Check actual file access and inheritance below each root. Write includes deleting child entries. Avoid broad grants and writable parent paths.
- **Services.** A restricted service SID is distinct from an AppContainer. Restricting service writes does not by itself confine reads to a list of folders. Service accounts and other members of their tokens still matter. Shared service hosts are ineligible.
- **Network.** The desktop tools never commit WFP filters. The separate WindowsLab program can make persistent changes to Windows services and WFP. Test it only in a disposable VM. Allowed IPs can serve multiple sites. No DNS, hostname, certificate or application protocol check is performed. Other Windows policy can still deny a connection.
- **Reversal.** Disable or rollback changes configuration. Data, files already changed, running processes, per-user profiles, shortcuts and revision history may remain. Preserve backups. Stop affected test workloads and inspect recorded state before attempting recovery.

## Protect the controller

Use a trusted, administrator-controlled installation for the CLI and deployment configuration. Keep it separate from application directories. Trust Windows, local administrators and the account reviewing changes. A reviewed policy digest protects against approving different JSON. It cannot authenticate the operator or tool.

Keep Studio unelevated. The private loopback link grants access to that editor session. Keep it out of transcripts and screenshots. Close the session when finished. A browser extension or another process acting as the same user can compromise the session.

The machine revision store is readable by local users. Never embed credentials, private keys or file contents. Inventory, Windows events, imported traces and network reports can expose private paths and destinations. Keep them local and remove identifiers before sharing. A recorded denial is a reason to investigate. Never automatically grant its request.

## Report a problem privately

Contact the repository owner through a private channel. Include the Sillguard build, Windows build, synthetic reproducer and expected and observed behavior. Omit live inventory, tokens, user identifiers, dumps and production paths. If restoration fails, preserve the journal and consult the [recovery procedure](https://github.com/robertev-ronin/Sillguard/blob/v0.3.0/docs/operator.md#recovery).
