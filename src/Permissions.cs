using System.ComponentModel;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Sillguard;

public record FolderChange(string Path, string ObjectId, string Original, string Applied);
public record WindowsState(FolderChange[] Folders, string? Adapter = null, string? Settings = null);
internal record Pending(Policy Requested, int Revision, WindowsState Before, WindowsState After);

// WindowsLab owns persistent service and filtering changes. Studio cannot inject a provider.
public interface IWindowsAdapter
{
    string Name { get; }
    string Prepare(Policy? previous, string? settings, Policy? next);
    void Change(Policy? previous, Policy? next, string settings, bool reverse);
    void Verify(Policy policy, string settings);
}

internal static class Permissions
{
    static readonly StringComparer PathsEqual = StringComparer.OrdinalIgnoreCase;

    public static FolderChange[] Plan(Policy? next, FolderChange[] active, string store)
    {
        var changes = new List<FolderChange>();
        var grants = new Dictionary<string, Dictionary<string, FileSystemRights>>(PathsEqual);
        if (next != null) foreach (var c in next.Components)
        {
            string sid = Paths.Sid(next, c);
            void Grant(string path, FileSystemRights access)
            {
                Paths.CheckFolder(path, store);
                if (!grants.TryGetValue(path, out var rights)) grants.Add(path, rights = new());
                rights[sid] = rights.GetValueOrDefault(sid) | access | FileSystemRights.Synchronize;
            }
            foreach (var root in c.Roots) Grant(root, FileSystemRights.ReadAndExecute);
            using (Paths.Open(c.Image, false)) { }
            foreach (var file in c.Executables.Where(File.Exists)) using (Paths.Open(file, false)) { }
            foreach (var r in c.Rules.Where(r => r.Kind == "folder"))
                Grant(r.Target, r.Access switch
                {
                    "read" => FileSystemRights.Read,
                    "write" => FileSystemRights.Write | FileSystemRights.DeleteSubdirectoriesAndFiles,
                    "execute" => FileSystemRights.ReadAndExecute,
                    _ => throw new InvalidDataException("Invalid folder permission.")
                });
        }
        var paths = grants.Keys.Concat(active.Select(a => a.Path)).Distinct(PathsEqual).Order(PathsEqual).ToArray();
        foreach (var path in paths)
        {
            if (paths.Any(p => Paths.Below(path, p))) throw new InvalidDataException("Avoid nested grant roots. Combine access on one folder or select disjoint folders.");
            using var handle = Paths.Open(path, true, true);
            var actual = Read(handle);
            var id = Paths.FileId(handle);
            var old = active.SingleOrDefault(x => PathsEqual.Equals(x.Path, path));
            if (old != null && (old.ObjectId != id || old.Applied != actual))
                throw new InvalidDataException($"Folder or ACL changed outside Sillguard. Inspect {path} before proceeding.");
            var original = old?.Original ?? actual;
            if (!grants.TryGetValue(path, out var map)) continue;
            var acl = new DirectorySecurity();
            acl.SetSecurityDescriptorBinaryForm(Convert.FromBase64String(original), AccessControlSections.Access);
            if (!acl.AreAccessRulesCanonical) throw new InvalidDataException("Noncanonical DACL.");
            if (next?.DenyExecuteFor != null && next.Components.Any(c => c.Roots.Contains(path, PathsEqual)
                || c.Rules.Any(r => r.Kind == "folder" && r.Access == "execute" && PathsEqual.Equals(r.Target, path))))
            {
                foreach (string blocked in next.DenyExecuteFor)
                    acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(blocked), FileSystemRights.ExecuteFile,
                        InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Deny));
            }
            foreach (var (sid, rights) in map)
            {
                var identity = new SecurityIdentifier(sid);
                if (acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                    .Any(a => a.IdentityReference.Equals(identity)))
                    throw new InvalidDataException("This identity already has access outside this policy.");
                acl.AddAccessRule(new FileSystemAccessRule(identity, rights,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            }
            changes.Add(new(path, id, original, Encode(acl)));
        }
        return changes.ToArray();
    }

    // A parent entry alone is insufficient when an installer uses a protected
    // DACL, an explicit allow or a moved file. Check the current objects too.
    public static void VerifyEntryPoints(Policy p)
    {
        if (p.Mode != "enforce" || p.DenyExecuteFor is not { Length: > 0 } blocked) return;
        foreach (var image in DesktopLaunch.Entries(p))
        {
            using var handle = Paths.Open(image, false);
            var descriptor = new RawSecurityDescriptor(Convert.FromBase64String(Read(handle)), 0);
            var pending = blocked.ToHashSet(StringComparer.Ordinal);
            foreach (GenericAce entry in descriptor.DiscretionaryAcl!)
            {
                if (entry.AceFlags.HasFlag(AceFlags.InheritOnly)) continue;
                if (entry is not CommonAce ace || ace.IsCallback) break;
                if ((ace.AccessMask & (0x20 | 0x10000000 | 0x20000000)) == 0) continue;
                if (ace.AceQualifier == AceQualifier.AccessDenied) pending.Remove(ace.SecurityIdentifier.Value);
                else if (ace.AceQualifier == AceQualifier.AccessAllowed) break;
                if (pending.Count == 0) break;
            }
            if (pending.Count != 0) throw new InvalidDataException($"Direct execution denial is missing or preceded by an allowance on {image}. Review inheritance before proceeding.");
        }
    }

    public static void Verify(FolderChange[] folders)
    {
        foreach (var f in folders)
        {
            using var h = Paths.Open(f.Path, true);
            if (Paths.FileId(h) != f.ObjectId || Read(h) != f.Applied) throw new InvalidDataException($"Folder identity or ACL drift at {f.Path}.");
        }
    }

    public static void Transition(FolderChange[] before, FolderChange[] after)
    {
        foreach (var path in before.Concat(after).Select(f => f.Path).Distinct(PathsEqual))
        {
            var old = before.SingleOrDefault(a => PathsEqual.Equals(a.Path, path));
            var next = after.SingleOrDefault(a => PathsEqual.Equals(a.Path, path));
            using var handle = Paths.Open(path, true, true);
            if (Paths.FileId(handle) != (old ?? next!).ObjectId) throw new InvalidDataException($"Directory replaced at {path}.");
            string actual = Read(handle), desired = next?.Applied ?? old!.Original;
            if (actual == desired) continue;
            if (actual != (old?.Applied ?? next!.Original)) throw new InvalidDataException($"ACL drift at {path}. Restore manually before recovery.");
            var descriptor = new RawSecurityDescriptor(Convert.FromBase64String(desired), 0);
            var dacl = descriptor.DiscretionaryAcl ?? throw new InvalidDataException("Null DACL.");
            var bytes = new byte[dacl.BinaryLength];
            dacl.GetBinaryForm(bytes, 0);
            uint error = SetSecurityInfo(handle, 1, 4, 0, 0, bytes, 0);
            if (error != 0) throw new Win32Exception((int)error);
            if (Read(handle) != desired) throw new InvalidDataException($"ACL verification failed for {path}.");
        }
    }

    static string Encode(DirectorySecurity acl)
    {
        var raw = new RawSecurityDescriptor(acl.GetSecurityDescriptorBinaryForm(), 0);
        return Encode(raw);
    }
    static string Encode(RawSecurityDescriptor raw)
    {
        if (raw.DiscretionaryAcl == null) throw new InvalidDataException("Refuse null DACL.");
        var snapshot = new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent |
            (raw.ControlFlags & ControlFlags.DiscretionaryAclProtected), null, null, null, raw.DiscretionaryAcl);
        var bytes = new byte[snapshot.BinaryLength];
        snapshot.GetBinaryForm(bytes, 0);
        return Convert.ToBase64String(bytes);
    }
    static string Read(SafeFileHandle h)
    {
        uint error = GetSecurityInfo(h, 1, 4, 0, 0, 0, 0, out var sd);
        if (error != 0) throw new Win32Exception((int)error);
        try
        {
            var data = new byte[GetSecurityDescriptorLength(sd)];
            Marshal.Copy(sd, data, 0, data.Length);
            return Encode(new RawSecurityDescriptor(data, 0));
        }
        finally { Native.LocalFree(sd); }
    }
    [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(nint sd);
    [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(SafeFileHandle h, int type, uint info, nint owner, nint group, nint dacl, nint sacl, out nint descriptor);
    [DllImport("advapi32.dll")] static extern uint SetSecurityInfo(SafeFileHandle h, int type, uint info, nint owner, nint group, byte[] dacl, nint sacl);
}
