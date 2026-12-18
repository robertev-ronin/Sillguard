using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;

namespace Sillguard;

internal record LinkPlan(string Policy, int Revision, string Shortcut, string Image, string Controller,
    string Arguments, string OriginalHash, string Digest);

internal static class LinkRoute
{
    const string Suffix = ".sillguard-backup";
    sealed record Receipt(string Shortcut, string Before, string After, byte[] Bytes);
    static string Hash(byte[] data) => Convert.ToHexString(SHA256.HashData(data));

    static string CheckPath(string path, string[]? testFolders)
    {
        string link = Path.GetFullPath(path);
        var common = new[] { Environment.SpecialFolder.CommonPrograms, Environment.SpecialFolder.CommonDesktopDirectory }
            .Select(f => Environment.GetFolderPath(f)).Where(f => f.Length > 0).ToArray();
        var roots = testFolders ?? common.Concat(new[]{Environment.GetFolderPath(Environment.SpecialFolder.Programs),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)}).Where(f => f.Length > 0).ToArray();
        if (!link.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) || !roots.Any(f => Paths.Below(link, f)) ||
            !Compiler.LocalPath(link) || Paths.Overlap(Environment.GetFolderPath(Environment.SpecialFolder.Windows), link))
            throw new InvalidDataException("Select an existing local desktop or Start menu program shortcut.");
        if (testFolders == null)
        {
            bool shared = common.Any(f => Paths.Below(link, f));
            using var identity = WindowsIdentity.GetCurrent();
            if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) != shared)
                throw new InvalidOperationException("Use a standard shell for personal links and an administrator shell for common links.");
        }
        return link;
    }

    static byte[] Read(string file, int max = 1024 * 1024)
    {
        using var handle = Paths.Open(file, false);
        using var stream = Discovery.OpenLocal(file);
        if (stream.Length > max) throw new InvalidDataException("Oversized shortcut or backup.");
        var bytes = new byte[stream.Length];
        stream.ReadExactly(bytes);
        return bytes;
    }

    static void WriteNew(string path, byte[] bytes)
    {
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        stream.Write(bytes);
        stream.Flush(true);
    }

    static void WithLink(string file, Action<dynamic> use)
    {
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true)!)!;
        try
        {
            dynamic link = shell.CreateShortcut(file);
            try { use(link); } finally { Marshal.FinalReleaseComObject(link); }
        }
        finally { Marshal.FinalReleaseComObject(shell); }
    }

    internal static LinkPlan Plan(Revision r, string path, string cli, string prefix, string[]? testFolders = null)
    {
        var link = CheckPath(path, testFolders);
        if (r.Policy.Mode != "enforce" || !cli.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(cli).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Use the installed controller and an active policy.");
        using var locked = Paths.Open(link, false);
        using var tool = Paths.Open(cli, false);
        var raw = Read(link);
        // IShellLink header. Exclude arguments, MSI advertised shortcuts, run-as, expandable targets and shell links.
        if (raw.Length < 76 || BitConverter.ToUInt32(raw) != 76 ||
            new Guid(raw.AsSpan(4, 16)) != new Guid("00021401-0000-0000-C000-000000000046"))
            throw new InvalidDataException("Invalid Windows shortcut.");
        uint flags = BitConverter.ToUInt32(raw, 20);
        if ((flags & 2) == 0 || (flags & 0x00003A20) != 0)
            throw new InvalidDataException("Only simple local program shortcuts without arguments or elevation are supported.");
        string image = "";
        WithLink(link, item =>
        {
            image = item.TargetPath;
            string working = item.WorkingDirectory;
            if (!string.IsNullOrEmpty(item.Arguments) || !Compiler.LocalPath(image) ||
                (!string.IsNullOrEmpty(working) && !working.TrimEnd('\\').Equals(Path.GetDirectoryName(image), StringComparison.OrdinalIgnoreCase)) ||
                !string.IsNullOrEmpty(item.Hotkey))
                throw new InvalidDataException("Cannot preserve this link's arguments, hotkey or custom working directory.");
        });
        _ = DesktopLaunch.Index(r.Policy, image);
        using var target = Paths.Open(image, false);
        if (r.Policy.Components.SelectMany(c => c.Roots.Concat(c.Rules.Where(x => x.Kind == "folder").Select(x => x.Target)))
            .Any(f => Paths.Overlap(f, link) || Paths.Overlap(f, cli)))
            throw new InvalidDataException("Keep the controller and shortcut outside enrolled folders.");
        string arguments = $"{prefix}open {r.Policy.Id} \"{image}\"";
        if (arguments.Length > 950) throw new InvalidDataException("Shortcut command would be too long.");
        var plan = new LinkPlan(r.Policy.Id, r.Policy.Revision, link, image, cli, arguments, Hash(raw), "");
        return plan with { Digest = Codec.Hash(r.Digest + Codec.Print(plan)) };
    }

    internal static LinkPlan Apply(Revision r, string path, string cli, string prefix, string digest, string[]? testFolders = null)
    {
        var link = CheckPath(path, testFolders);
        var parent = Path.GetDirectoryName(link)!;
        using var folder = Paths.Open(parent, true);
        var plan = Plan(r, link, cli, prefix, testFolders);
        if (plan.Digest != digest) throw new InvalidDataException("Review the current link-plan and its digest.");
        string backup = link + Suffix;
        if (File.Exists(backup)) throw new InvalidOperationException("Restore the existing link backup first.");
        string temp = Path.Combine(parent, "Sillguard-" + Guid.NewGuid().ToString("N") + ".lnk");
        try
        {
            WithLink(temp, item =>
            {
                item.TargetPath = cli;
                item.Arguments = plan.Arguments;
                item.WorkingDirectory = Path.GetDirectoryName(cli);
                item.IconLocation = plan.Image + ",0";
                item.Description = "Sillguard managed start · " + plan.Policy;
                item.WindowStyle = 7;
                item.Save();
            });
            WithLink(temp, item =>
            {
                if (!string.Equals((string)item.TargetPath, cli, StringComparison.OrdinalIgnoreCase) ||
                    (string)item.Arguments != plan.Arguments) throw new InvalidDataException("Shortcut verification failed.");
            });
            byte[] original = Read(link);
            if (Hash(original) != plan.OriginalHash) throw new IOException("Shortcut changed during review.");
            var receipt = new Receipt(link, plan.OriginalHash, Hash(Read(temp)), original);
            WriteNew(backup, System.Text.Encoding.UTF8.GetBytes(Codec.Print(receipt)));
            if (Hash(Read(link)) != receipt.Before) throw new IOException("Shortcut changed before replacement.");
            File.Replace(temp, link, null);
            if (Hash(Read(link)) != receipt.After) throw new IOException("Shortcut changed. Keep the backup.");
            return plan;
        }
        finally { File.Delete(temp); }
    }

    internal static object Restore(string path, string[]? testFolders = null)
    {
        var link = CheckPath(path, testFolders);
        var parent = Path.GetDirectoryName(link)!;
        using var folder = Paths.Open(parent, true);
        string backup = link + Suffix;
        var receipt = Codec.Read<Receipt>(System.Text.Encoding.UTF8.GetString(Read(backup, 2 * 1024 * 1024)));
        if (!receipt.Shortcut.Equals(link, StringComparison.OrdinalIgnoreCase) || receipt.Before != Hash(receipt.Bytes))
            throw new InvalidDataException("Shortcut backup mismatch.");
        string current = Hash(Read(link));
        if (current != receipt.Before)
        {
            if (current != receipt.After) throw new InvalidDataException("The shortcut was edited externally. Original backup retained.");
            string temp = Path.Combine(parent, "Sillguard-" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                WriteNew(temp, receipt.Bytes);
                if (Hash(Read(link)) != receipt.After) throw new IOException("Shortcut changed during restoration.");
                File.Replace(temp, link, null);
            }
            finally { File.Delete(temp); }
        }
        if (Hash(Read(link)) != receipt.Before) throw new IOException("Restore verification failed.");
        File.Delete(backup);
        return new { shortcut = link, restored = true };
    }
}
