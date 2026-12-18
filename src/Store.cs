using System.Security.AccessControl;
using System.Security.Principal;


namespace Sillguard;

public record Revision(DateTimeOffset AppliedUtc, string ApprovedBySid, string Digest, Policy Policy, WindowsState State);
public sealed class Store
{
    public static string MachineRoot => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Sillguard Policies v2");
    readonly string root;
    public Store() : this(MachineRoot) { }
    internal Store(string root) { this.root = root; }

    static void SecureDirectory(string path, bool create = true)
    {
        var dir = new DirectoryInfo(path);
        var security = new DirectorySecurity();
        security.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)");
        if (!dir.Exists && create) { dir.Create(security); dir.Refresh(); }
        if (dir.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException("Linked policy directory.");
        var actual = dir.GetAccessControl();
        // Compare rights after Windows has expanded generic read/execute to file rights.
        var trusted = new[] { "S-1-5-18", "S-1-5-32-544" };
        if (!actual.AreAccessRulesProtected || actual.GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>().Any(a => !trusted.Contains(a.IdentityReference.Value)
            && a.AccessControlType == AccessControlType.Allow && (a.FileSystemRights &
            ~(FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize)) != 0))
            throw new InvalidDataException("Unsafe policy directory permissions.");
    }

    string DirectoryFor(string id)
    {
        Compiler.CheckId(id);
        var folder = Path.Combine(root, id);
        foreach (var d in new[] { root, folder })
            if (Directory.Exists(d)) SecureDirectory(d, false);
        return folder;
    }

    public int Head(string id)
    {
        var d = DirectoryFor(id);
        if (!Directory.Exists(d)) return 0;
        var revisions = Directory.GetFiles(d, "*.json").Select(x => int.Parse(Path.GetFileNameWithoutExtension(x))).Order().ToArray();
        if (!revisions.SequenceEqual(Enumerable.Range(1, revisions.Length)))
            throw new InvalidDataException("Non-contiguous policy history. Inspect the store.");
        return revisions.Length;
    }

    public Policy Load(string id, int? revision = null) => Inspect(id, revision).Policy;

    public Revision Inspect(string id, int? revision = null)
    {
        int rev = revision ?? Head(id);
        if (rev < 1) throw new InvalidDataException($"No revision for {id}.");
        var path = Path.Combine(DirectoryFor(id), $"{rev:D8}.json");
        using var reader = new StreamReader(Discovery.OpenLocal(path));
        var record = Codec.Read<Revision>(reader.ReadToEnd());
        var p = record.Policy;
        Compiler.Validate(p);
        if (record.Digest != Codec.Digest(p)) throw new InvalidDataException("Stored policy digest mismatch.");
        if (p.Id != id || p.Revision != rev) throw new InvalidDataException("Policy identity or revision does not match.");
        return record;
    }

    public Policy Rollback(string id, int revision)
    {
        var prior = Load(id, revision);
        var head = Load(id);
        if (prior.Mode != "enforce" && head.Mode == "enforce") return Disable(id);
        return prior with { Revision = checked(head.Revision + 1) };
    }

    static readonly WindowsState Empty = new([], null, null);

    public Policy Disable(string id)
    {
        var current = Load(id);
        if (current.Mode != "enforce") throw new InvalidOperationException("This revision has no active Windows grants.");
        return current with { Mode = "disabled", Revision = checked(current.Revision + 1) };
    }
    static void Admin()
    {
        using var actor = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(actor).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Machine changes require administrator access.");
    }
    static void Save<T>(string path, T value)
    {
        string tmp = path + "." + Guid.NewGuid() + ".tmp";
        try
        {
            using (var output = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(System.Text.Encoding.UTF8.GetBytes(Codec.Print(value)));
                output.Flush(true);
            }
            File.Move(tmp, path);
        }
        finally { File.Delete(tmp); }
    }
    static void RequireAdapter(WindowsState state, IWindowsAdapter? adapter)
    {
        if (state.Adapter != null && state.Adapter != adapter?.Name)
            throw new InvalidOperationException($"Use {state.Adapter} to manage this deployment.");
    }
    static FileStream Lock(string folder, bool read = false) => new(Path.Combine(folder, "store.lock"),
        read ? FileMode.Open : FileMode.OpenOrCreate, read ? FileAccess.Read : FileAccess.ReadWrite, read ? FileShare.Read : FileShare.None);

    public Plan Apply(Policy p, string approved, IWindowsAdapter? adapter = null)
    {
        var plan = Compiler.Compile(p, adapter != null);
        if (!plan.CanApply) throw new InvalidDataException(string.Join(Environment.NewLine, plan.Blockers));
        if (approved != plan.Digest) throw new InvalidDataException("Review plan and pass the policy digest via --approve.");
        Admin();
        SecureDirectory(root);
        using var writer = Lock(root);
        string folder = DirectoryFor(p.Id);
        SecureDirectory(folder);
        using var gate = Lock(folder);
        string journal = Path.Combine(folder, "pending.txn");
        if (File.Exists(journal)) throw new InvalidOperationException("Recover the interrupted operation first.");
        int head = Head(p.Id);
        if (head + 1 != p.Revision) throw new InvalidDataException($"Expected revision {head + 1}.");
        var prior = head > 0 ? Inspect(p.Id, head) : null;
        var old = prior?.Policy.Mode == "enforce" ? prior.Policy : null;
        var next = p.Mode == "enforce" ? p : null;
        var before = prior?.State ?? Empty;
        RequireAdapter(before, adapter);
        if (p.Mode == "disabled" && (old == null || Codec.Digest(old with { Revision = p.Revision, Mode = "disabled" }) != plan.Digest))
            throw new InvalidOperationException("Use disable ID to prepare removal from the current active revision.");
        if (old != null && p.Mode == "audit") throw new InvalidOperationException("Disable the active policy explicitly before switching to audit.");
        if (next != null)
        {
            foreach (var d in Directory.EnumerateDirectories(root))
            {
                var id = Path.GetFileName(d);
                if (id == p.Id) continue;
                if (File.Exists(Path.Combine(d, "pending.txn"))) throw new InvalidOperationException($"Recover {id} first.");
                if (Head(id) == 0) continue;
                var active = Inspect(id);
                if (active.Policy.Mode != "enforce") continue;
                foreach (var c in p.Components)
                {
                    if (c.ServiceName != null && active.Policy.Components.Any(x => string.Equals(x.ServiceName, c.ServiceName, StringComparison.OrdinalIgnoreCase)))
                        throw new InvalidDataException("Service belongs to another policy.");
                    if (c.Roots.Concat(c.Rules.Where(r => r.Kind == "folder").Select(r => r.Target)).Any(path => active.State.Folders.Any(f => Paths.Overlap(f.Path, path))))
                        throw new InvalidDataException($"Folder belongs to {id}.");
                }
            }
        }
        var folders = Permissions.Plan(next, before.Folders, root);
        var settings = old != null || next != null ? adapter?.Prepare(old, before.Settings, next) : null;
        var after = new WindowsState(folders, settings == null ? null : adapter!.Name, settings);
        Save(journal, new Pending(p, p.Revision, before, after));
        try
        {
            if (settings != null) adapter!.Change(old, next, settings, false);
            Permissions.Transition(before.Folders, folders);
            if (next != null) Permissions.VerifyEntryPoints(next);
            if (next != null && settings != null) adapter!.Verify(next, settings);
            using var actor = WindowsIdentity.GetCurrent();
            var revision = new Revision(DateTimeOffset.UtcNow, actor.User!.Value, plan.Digest, p, next != null ? after : Empty);
            Save(Path.Combine(folder, $"{p.Revision:D8}.json"), revision);
        }
        catch (Exception failure)
        {
            try { Undo(old, next, before, after, adapter); File.Delete(journal); }
            catch (Exception recovery) { throw new InvalidOperationException($"Apply failed ({failure.Message}). Recovery pending ({recovery.Message})."); }
            throw;
        }
        File.Delete(journal);
        return plan;
    }

    static void Undo(Policy? old, Policy? next, WindowsState before, WindowsState after, IWindowsAdapter? adapter)
    {
        RequireAdapter(after, adapter);
        Permissions.Transition(after.Folders, before.Folders);
        if (after.Settings != null) adapter!.Change(old, next, after.Settings, true);
    }
    public void Recover(string id, IWindowsAdapter? adapter = null)
    {
        Admin();
        using var writer = Lock(root);
        string folder = DirectoryFor(id);
        using var gate = Lock(folder);
        string path = Path.Combine(folder, "pending.txn");
        if (!File.Exists(path)) throw new InvalidOperationException("No interrupted operation.");
        var txn = Codec.Read<Pending>(File.ReadAllText(path));
        int current = Head(id);
        if (current == txn.Revision - 1)
        {
            Policy? previous = current == 0 ? null : Load(id, current);
            Undo(previous?.Mode == "enforce" ? previous : null, txn.Requested.Mode == "enforce" ? txn.Requested : null, txn.Before, txn.After, adapter);
        }
        else if (current == txn.Revision)
        {
            var record = Inspect(id);
            if (record.Digest != Codec.Digest(txn.Requested)) throw new InvalidDataException("Unexpected recovery content.");
            RequireAdapter(txn.After, adapter);
            Permissions.Verify(record.State.Folders);
            Permissions.VerifyEntryPoints(record.Policy);
            if (record.Policy.Mode == "enforce" && record.State.Settings != null)
                adapter!.Verify(record.Policy, record.State.Settings);
        }
        else throw new InvalidDataException("Inconsistent recovery journal.");
        File.Delete(path);
    }
    Revision Checked(string id, IWindowsAdapter? adapter)
    {
        if (File.Exists(Path.Combine(DirectoryFor(id), "pending.txn"))) throw new InvalidOperationException("Recovery pending.");
        var rev = Inspect(id);
        RequireAdapter(rev.State, adapter);
        Permissions.Verify(rev.State.Folders);
        Permissions.VerifyEntryPoints(rev.Policy);
        if (rev.Policy.Mode == "enforce" && rev.State.Settings != null) adapter!.Verify(rev.Policy, rev.State.Settings);
        return rev;
    }
    internal T WithActive<T>(string id, IWindowsAdapter? adapter, Func<Revision, T> work)
    {
        using var gate = Lock(DirectoryFor(id), true);
        var rev = Checked(id, adapter);
        if (rev.Policy.Mode != "enforce") throw new InvalidOperationException("Desktop routing requires an active policy.");
        return work(rev);
    }

    public object Status(string id, IWindowsAdapter? adapter = null)
    {
        using var gate = Lock(DirectoryFor(id), true);
        var rev = Checked(id, adapter);
        return new
        {
            id,
            rev.Policy.Mode,
            rev.Policy.Revision,
            rev.State.Adapter,
            rev.Policy.LaunchRunnerSid,
            rev.Policy.DenyExecuteFor,
            directories = rev.State.Folders.Select(x => x.Path),
            identities = rev.Policy.Mode == "enforce" ? rev.Policy.Components.Select(c => new { c.Id, sid = Paths.Sid(rev.Policy, c) }) : null
        };
    }
    public RunResult Run(string id, int seconds, string? image = null, IWindowsAdapter? adapter = null)
    {
        using var gate = Lock(DirectoryFor(id), true);
        var rev = Checked(id, adapter);
        return Isolation.Launch(rev.Policy, seconds, null, image, adapter != null);
    }
}
