using System.Runtime.InteropServices;

namespace Sillguard;

internal static class Shortcuts
{
    // This creates new shortcuts only. Never rewrite a vendor's Start menu or file associations.
    internal static string[] Create(Store store, string id, string destination, string cli, string prefix = "", IWindowsAdapter? adapter = null)
    {
        _ = store.Status(id, adapter);
        var p = store.Load(id);
        if (p.Mode != "enforce") throw new InvalidOperationException("Apply a supported policy first.");
        if (!cli.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || Path.GetFileName(cli).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Run the installed executable to create shortcuts.");
        var folder = Path.GetFullPath(destination);
        if (!Compiler.LocalPath(folder) || Directory.Exists(folder) || File.Exists(folder))
            throw new InvalidDataException("Choose a new local folder for the managed shortcuts.");
        if (p.Components.SelectMany(c => c.Roots.Concat(c.Rules.Where(r => r.Kind == "folder").Select(r => r.Target))).Any(r => Paths.Overlap(r, folder)))
            throw new InvalidOperationException("Keep shortcuts outside managed folders.");
        using var parent = Paths.Open(Path.GetDirectoryName(folder)!, true);
        var app = p.Components.Single(c => c.Kind == "app");
        var shellType = Type.GetTypeFromProgID("WScript.Shell", true)!;
        dynamic shell = Activator.CreateInstance(shellType)!;
        List<string> saved = [];
        try
        {
            Directory.CreateDirectory(folder);
            using var directory = Paths.Open(folder, true);
            foreach (var file in app.Executables.Prepend(app.Image))
            {
                var name = $"{saved.Count + 1:D2} - {Path.GetFileNameWithoutExtension(file)} (Sillguard).lnk";
                var target = Path.Combine(folder, name);
                if (File.Exists(target)) throw new IOException("Shortcut already exists.");
                dynamic shortcut = shell.CreateShortcut(target);
                try
                {
                    shortcut.TargetPath = cli;
                    shortcut.Arguments = $"{prefix}run {p.Id} 86400 \"{file}\"";
                    shortcut.WorkingDirectory = Path.GetDirectoryName(cli)!;
                    shortcut.Description = "Start in the Windows AppContainer for " + id;
                    shortcut.WindowStyle = 7;
                    shortcut.Save();
                    if (!File.Exists(target)) throw new IOException("Windows did not save the shortcut.");
                    saved.Add(target);
                }
                finally { Marshal.FinalReleaseComObject(shortcut); }
            }
        }
        finally { Marshal.FinalReleaseComObject(shell); }
        return saved.ToArray();
    }
}
