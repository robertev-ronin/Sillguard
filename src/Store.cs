using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;

namespace Sillguard;

public record Revision(DateTimeOffset AppliedUtc, string ApprovedBySid, string Digest, Policy Policy);
public sealed class Store
{
    public static string MachineRoot => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Sillguard Policies");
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
        if (record.Digest != Codec.Digest(p)) throw new InvalidDataException("Stored policy fingerprint mismatch.");
        if (p.Id != id || p.Revision != rev) throw new InvalidDataException("Policy identity or revision does not match.");
        return record;
    }

    public Policy Rollback(string id, int revision) => Load(id, revision) with { Revision = checked(Head(id) + 1) };

    public static FileStream VerifiedImage(Component c)
    {
        var stream = Discovery.OpenLocal(c.Image);
        try
        {
            if (!Convert.ToHexString(SHA256.HashData(stream)).Equals(c.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Executable changed. Review and pin the new hash.");
            stream.Position = 0;
            return stream;
        }
        catch { stream.Dispose(); throw; }
    }

    public Plan Apply(Policy p, string approved)
    {
        var plan = Compiler.Compile(p);
        if (!plan.CanApply) throw new InvalidDataException(string.Join(Environment.NewLine, plan.Blockers));
        if (approved != plan.Digest) throw new InvalidDataException("Review plan and pass its exact digest via --approve.");
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
            throw new UnauthorizedAccessException("Applying machine policy requires an administrator.");
        if (p.Mode == "enforce") { using var image = VerifiedImage(p.Components.Single()); }
        SecureDirectory(root);
        var dir = DirectoryFor(p.Id);
        SecureDirectory(dir);
        using var gate = new FileStream(Path.Combine(dir, "store.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        int current = Head(p.Id);
        if (current > 0) Load(p.Id, current);
        if (current + 1 != p.Revision) throw new InvalidDataException($"Expected revision {current + 1}.");
        string tmp = Path.Combine(dir, Guid.NewGuid() + ".tmp");
        try
        {
            using (var output = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                using var user = WindowsIdentity.GetCurrent();
                var record = new Revision(DateTimeOffset.UtcNow, user.User!.Value, plan.Digest, p);
                output.Write(System.Text.Encoding.UTF8.GetBytes(Codec.Print(record)));
                output.Flush(true);
            }
            File.Move(tmp, Path.Combine(dir, $"{p.Revision:D8}.json"));
        }
        finally { File.Delete(tmp); }
        return plan;
    }
}
