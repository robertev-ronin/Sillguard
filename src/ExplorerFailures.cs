using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Xml.Linq;

namespace Sillguard;

// The Windows access check must already have failed. An audit is only a reason
// to ask the user. An access attempt is not proof that they meant to launch.
internal sealed class ExplorerFailures : IDisposable
{
    const string Provider = "Microsoft-Windows-Security-Auditing";
    readonly EventLogWatcher watcher;
    readonly DateTimeOffset started = DateTimeOffset.UtcNow;
    long lastRecord;
    long nextPrompt;
    int prompting;
    volatile bool stopped;

    [DllImport("user32.dll")] static extern nint GetShellWindow();
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(nint window, out uint process);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int MessageBoxW(nint parent, string text, string caption, uint flags);
    internal static string Shell => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");

    internal static (int Index, long Record)? Match(Policy p, string xml, uint shellPid, DateTimeOffset start, DateTimeOffset now)
    {
        if (shellPid == 0 || p.Mode != "enforce" || p.LaunchRunnerSid == null) return null;
        var root = XElement.Parse(xml);
        var ns = root.Name.Namespace;
        var system = root.Element(ns + "System");
        if (system == null || (string?)system.Element(ns + "Provider")?.Attribute("Name") != Provider ||
            (string?)system.Element(ns + "EventID") != "4656") return null;
        static ulong Number(string? value)
        {
            if (string.IsNullOrEmpty(value)) return 0;
            bool hex = value.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
            return ulong.TryParse(hex ? value[2..] : value, hex ? NumberStyles.HexNumber : NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 0;
        }
        var record = (long)Number(system.Element(ns + "EventRecordID")?.Value);
        if (record < 1 || (Number(system.Element(ns + "Keywords")?.Value) & 0x0010000000000000UL) == 0 ||
            !DateTimeOffset.TryParse((string?)system.Element(ns + "TimeCreated")?.Attribute("SystemTime"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time) ||
            time < start || time > now || now - time > TimeSpan.FromSeconds(10)) return null;
        var fields = root.Element(ns + "EventData")?.Elements(ns + "Data").ToDictionary(x => (string?)x.Attribute("Name") ?? "", x => x.Value);
        string Field(string key) => fields?.GetValueOrDefault(key) ?? "";
        if (Field("ObjectType") != "File" || (Number(Field("AccessMask")) & 0x20) == 0 ||
            Number(Field("ProcessId")) != shellPid || p.DenyExecuteFor?.Contains(Field("SubjectUserSid")) != true ||
            !WindowsEvents.DrivePath(Field("ProcessName")).Equals(Shell, StringComparison.OrdinalIgnoreCase)) return null;
        var image = WindowsEvents.DrivePath(Field("ObjectName"));
        if (!Compiler.LocalPath(image) || DesktopLaunch.Protected(image)) return null;
        int index = Array.FindIndex(DesktopLaunch.Entries(p), s => s.Equals(image, StringComparison.OrdinalIgnoreCase));
        if (index < 0 || Paths.Match(p, image)?.Kind != "app") return null;
        return (index, record);
    }

    internal ExplorerFailures(Policy p, Action<int> request, ManualResetEventSlim stop)
    {
        var query = new EventLogQuery("Security", PathType.LogName,
            $"*[System[Provider[@Name='{Provider}'] and EventID=4656 and band(Keywords,4503599627370496)]]");
        watcher = new EventLogWatcher(query, null, false);
        watcher.EventRecordWritten += (_, eventArgs) =>
        {
            using var evt = eventArgs.EventRecord;
            if (stopped) return;
            if (eventArgs.EventException != null || evt == null)
            {
                Console.Error.WriteLine("The Security log subscription ended. Check existing Windows audit permissions.");
                stop.Set();
                return;
            }
            try
            {
                GetWindowThreadProcessId(GetShellWindow(), out uint pid);
                var found = Match(p, evt.ToXml(), pid, started, DateTimeOffset.UtcNow);
                if (found == null || found.Value.Record <= Interlocked.Read(ref lastRecord)) return;
                Interlocked.Exchange(ref lastRecord, found.Value.Record);
                if (Environment.TickCount64 < Interlocked.Read(ref nextPrompt) || Interlocked.Exchange(ref prompting, 1) != 0) return;
                var index = found.Value.Index;
                string image = DesktopLaunch.Entries(p)[index];
                _ = Task.Run(() =>
                {
                    try
                    {
                        var deadline = Environment.TickCount64 + 30000;
                        var text = $"Windows denied Explorer execute access to the following enrolled program.\n\n{image}\n\nStart a separate instance under the restricted Sillguard identity? No arguments or document will be passed.";
                        // Yes / No, question icon, No by default, foreground.
                        if (!stopped && MessageBoxW(0, text, "Sillguard · Confirm managed start", 0x10124) == 6 &&
                            !stopped && Environment.TickCount64 <= deadline) request(index);
                    }
                    finally { Interlocked.Exchange(ref nextPrompt, Environment.TickCount64 + 3000); Interlocked.Exchange(ref prompting, 0); }
                });
            }
            catch (Exception error) when (error is ArgumentException or System.Xml.XmlException or EventLogException or IOException)
            { Console.Error.WriteLine("Could not validate a Windows access event."); }
        };
        try { watcher.Enabled = true; } catch { watcher.Dispose(); throw; }
    }

    public void Dispose() { stopped = true; watcher.Dispose(); }
}
