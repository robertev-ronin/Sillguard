using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Sillguard;

public static class Paths
{
    public static bool Below(string path, string root) => path.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase);
    public static bool Overlap(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase) || Below(a, b) || Below(b, a);

    public static bool Nested(IEnumerable<string> source)
    {
        var paths = source.ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var path in paths)
            for (var parent = Path.GetDirectoryName(path); parent != null; parent = Path.GetDirectoryName(parent))
                if (paths.Contains(parent)) return true;
        return false;
    }

    public static Component? Match(Policy p, string image)
    {
        if (!Compiler.LocalPath(image) || !image.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return null;
        var hits = p.Components.Where(c => c.Roots.Any(r => Below(image, r))).ToArray();
        var registered = hits.Where(c => c.Executables.Prepend(c.Image).Contains(image, StringComparer.OrdinalIgnoreCase)).ToArray();
        if (registered.Length > 0) return registered.Length == 1 ? registered[0] : null;
        if (hits.Length == 1) return hits[0];
        return hits.SingleOrDefault(c => c.Kind == "app");
    }

    public static string Sid(Policy p, Component c)
    {
        if (c.Kind == "service")
            return ((SecurityIdentifier)new NTAccount("NT SERVICE", c.ServiceName!).Translate(typeof(SecurityIdentifier))).Value;
        Marshal.ThrowExceptionForHR(Native.DeriveAppContainerSidFromAppContainerName(Compiler.Profile(p, c), out var sid));
        try { return new SecurityIdentifier(sid).Value; } finally { Native.FreeSid(sid); }
    }

    public static void CheckFolder(string path, string store)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!Compiler.LocalPath(path) || new DriveInfo(path[..3]).DriveFormat != "NTFS" ||
            new DriveInfo(path[..3]).DriveType != DriveType.Fixed ||
            Overlap(windows, path) || Overlap(path, store) || Overlap(path, AppContext.BaseDirectory.TrimEnd('\\')))
            throw new InvalidDataException("Choose a dedicated local NTFS folder outside Windows, Sillguard and policy storage.");
        foreach (var special in new[]{Environment.SpecialFolder.ProgramFiles,Environment.SpecialFolder.ProgramFilesX86,
                Environment.SpecialFolder.UserProfile,Environment.SpecialFolder.CommonApplicationData,Environment.SpecialFolder.MyDocuments,
                Environment.SpecialFolder.LocalApplicationData,Environment.SpecialFolder.ApplicationData,Environment.SpecialFolder.DesktopDirectory})
        {
            string folder = Environment.GetFolderPath(special);
            if (folder.Length > 0 && (folder.Equals(path, StringComparison.OrdinalIgnoreCase) || Below(folder, path)))
                throw new InvalidDataException("Select a specific subfolder, never a shared parent directory.");
        }
    }

    public static SafeFileHandle Open(string path, bool directory, bool edit = false)
    {
        if (!Compiler.LocalPath(path) || new DriveInfo(path[..3]).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Expected a local fixed path.");
        string current = path[..3];
        foreach (var part in path[3..].Split('\\'))
        {
            current = Path.Combine(current, part);
            if (File.GetAttributes(current).HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException("Reparse points cannot be enrolled.");
        }
        var handle = CreateFileW(path, edit ? 0x60080u : 0x20080u, directory ? 3u : 1u, 0, 3, 0x02200000, 0);
        if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not lock the selected resource.");
        try
        {
            var final = new StringBuilder(32768);
            uint size = GetFinalPathNameByHandleW(handle, final, 32768, 0);
            var info = Info(handle);
            if (size == 0 || size >= 32768 || !final.ToString().Equals(@"\\?\" + path, StringComparison.OrdinalIgnoreCase)
                || info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.Attributes.HasFlag(FileAttributes.Directory) != directory
                || (!directory && info.Links != 1))
                throw new InvalidDataException("Noncanonical path, link or unexpected resource type.");
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }

    public static string FileId(SafeFileHandle handle)
    {
        var info = Info(handle);
        return $"{info.Volume:X8}-{info.High:X8}{info.Low:X8}";
    }

    [StructLayout(LayoutKind.Explicit, Size = 52)]
    struct FileInfoNative
    {
        [FieldOffset(0)] public FileAttributes Attributes;
        [FieldOffset(28)] public uint Volume;
        [FieldOffset(40)] public uint Links;
        [FieldOffset(44)] public uint High;
        [FieldOffset(48)] public uint Low;
    }
    static FileInfoNative Info(SafeFileHandle handle)
    {
        if (!GetFileInformationByHandle(handle, out var info)) throw new Win32Exception(Marshal.GetLastWin32Error());
        return info;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, nint security, uint disposition, uint flags, nint template);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder path, uint size, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInfoNative info);
}
