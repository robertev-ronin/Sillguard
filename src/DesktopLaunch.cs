using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Sillguard;

// One local auto-reset event per reviewed image. Callers can only signal an intent.
// No incoming executable, argument, command line, handle or environment crosses accounts.
internal sealed class LaunchSignal : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    struct Attributes { public int Length; public nint Descriptor; public int Inherit; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern SafeWaitHandle CreateEventW(ref Attributes security, bool manual, bool initial, string name);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern SafeWaitHandle OpenEventW(uint access, bool inherit, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetEvent(SafeWaitHandle signal);

    readonly EventWaitHandle wait;
    readonly RegisteredWaitHandle subscription;
    internal static string Name(string digest, int index) => $@"Local\Sillguard.Launch.{digest}.{index}";
    internal static void Send(string name)
    {
        using var handle = OpenEventW(2, false, name);
        if (handle.IsInvalid || !SetEvent(handle))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "No accessible runner for this policy revision in this session. The application was not started.");
    }

    internal unsafe LaunchSignal(string name, string owner, string[] callers, Action action)
    {
        var descriptor = new RawSecurityDescriptor("D:P(A;;GA;;;" + owner + ")" +
            string.Concat(callers.Select(s => $"(A;;0x2;;;{s})")));
        byte[] bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        fixed (byte* buffer = bytes)
        {
            var attr = new Attributes { Length = sizeof(Attributes), Descriptor = (nint)buffer };
            var handle = CreateEventW(ref attr, false, false, name);
            int code = Marshal.GetLastWin32Error();
            if (handle.IsInvalid || code == 183)
            {
                handle.Dispose();
                throw new Win32Exception(code, "A runner endpoint is unavailable or already exists.");
            }
            wait = new EventWaitHandle(false, EventResetMode.AutoReset) { SafeWaitHandle = handle };
        }
        subscription = ThreadPool.RegisterWaitForSingleObject(wait, (_, _) => action(), null, Timeout.Infinite, false);
    }

    public void Dispose()
    {
        subscription.Unregister(null);
        wait.Dispose();
    }
}

internal static class DesktopLaunch
{
    internal static string[] Entries(Policy p)
    {
        var app = p.Components.Single(c => c.Kind == "app");
        return app.Executables.Prepend(app.Image).ToArray();
    }

    internal static int Index(Policy p, string image)
    {
        var index = Array.FindIndex(Entries(p), s => s.Equals(image, StringComparison.OrdinalIgnoreCase));
        if (index < 0 || Paths.Match(p, image)?.Kind != "app" || Protected(image))
            throw new InvalidDataException("Select an explicitly registered, non-system desktop EXE.");
        return index;
    }

    internal static bool Protected(string image)
    {
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (Paths.Overlap(win, image) || Paths.Overlap(AppContext.BaseDirectory.TrimEnd('\\'), image)) return true;
        foreach (var parent in new[]{Environment.SpecialFolder.ProgramFiles,Environment.SpecialFolder.ProgramFilesX86,
            Environment.SpecialFolder.CommonApplicationData,Environment.SpecialFolder.LocalApplicationData})
        {
            var path = Environment.GetFolderPath(parent);
            if (path.Length == 0) continue;
            foreach (var child in new[] { "WindowsApps", "Microsoft", "Microsoft Office", "Microsoft Visual Studio", "Windows Defender", "Windows NT" })
                if (Paths.Overlap(Path.Combine(path, child), image)) return true;
        }
        return false;
    }

    internal static void CheckRunner(Policy p, WindowsIdentity identity)
    {
        if (p.LaunchRunnerSid == null || p.LaunchRunnerSid != identity.User?.Value ||
            identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
            identity.Groups?.Any(s => s.Value == "S-1-5-32-544") == true || !Environment.UserInteractive)
            throw new UnauthorizedAccessException("Run this command in the interactive session as the separate standard account named in launchRunnerSid.");
    }

    internal static object Open(Store store, string id, string image, IWindowsAdapter? adapter)
    {
        return store.WithActive<object>(id, adapter, rev =>
        {
            var p = rev.Policy;
            int index = Index(p, image);
            using var actor = WindowsIdentity.GetCurrent();
            if (p.LaunchRunnerSid != null && actor.User?.Value != p.LaunchRunnerSid)
            {
                if (p.DenyExecuteFor?.Contains(actor.User!.Value) != true)
                    throw new UnauthorizedAccessException("The current account cannot request a launch.");
                LaunchSignal.Send(LaunchSignal.Name(rev.Digest, index));
                return new { id, image, p.Revision, requested = true };
            }
            return Isolation.Launch(p, 86400, null, image, adapter != null);
        });
    }

    internal static void Listen(Store store, string id, bool explorer, IWindowsAdapter? adapter)
    {
        using var account = WindowsIdentity.GetCurrent();
        var initial = store.WithActive(id, adapter, r => r);
        var p = initial.Policy;
        CheckRunner(p, account);
        var images = Entries(p);
        using var stop = new ManualResetEventSlim();
        var signals = new List<LaunchSignal>();
        var active = new int[images.Length];
        var slots = new SemaphoreSlim(8);
        bool accepting = false;
        void Request(int index)
        {
            if (!Volatile.Read(ref accepting) || Interlocked.Exchange(ref active[index], 1) != 0) return;
            if (!slots.Wait(0)) { Interlocked.Exchange(ref active[index], 0); return; }
            _ = Task.Run(() =>
            {
                try
                {
                    if (!Volatile.Read(ref accepting)) return;
                    var result = store.WithActive(id, adapter, r =>
                    {
                        if (r.Digest != initial.Digest) throw new InvalidOperationException("Policy changed. Restart the listener.");
                        return Isolation.Launch(r.Policy, 86400, null, images[index], adapter != null);
                    });
                    Console.Error.WriteLine($"Managed application exited with code {result.ExitCode}.");
                }
                catch (Exception error) { Console.Error.WriteLine(error.Message); }
                finally { slots.Release(); Interlocked.Exchange(ref active[index], 0); }
            });
        }
        void Cancel(object? sender, ConsoleCancelEventArgs e) { e.Cancel = true; stop.Set(); }
        Console.CancelKeyPress += Cancel;
        try
        {
            for (int i = 0; i < images.Length; i++)
            {
                var n = Index(p, images[i]);
                signals.Add(new LaunchSignal(LaunchSignal.Name(initial.Digest, n), p.LaunchRunnerSid!, p.DenyExecuteFor!, () => Request(n)));
            }
            using var audit = explorer ? new ExplorerFailures(p, Request, stop) : null;
            Volatile.Write(ref accepting, true);
            Console.Error.WriteLine($"Ready for {images.Length} desktop entries in revision {p.Revision}. Explorer audit prompts {(explorer ? "on" : "off")}. Ctrl+C stops the listener and its jobs.");
            while (!stop.Wait(2000))
                if (store.Load(id).Revision != p.Revision) throw new InvalidOperationException("Policy changed. Restart the listener for the new revision.");
        }
        finally
        {
            Volatile.Write(ref accepting, false);
            Console.CancelKeyPress -= Cancel;
            foreach (var signal in signals) signal.Dispose();
        }
    }

    internal static bool Command(string[] args, Store store, IWindowsAdapter? adapter, string prefix)
    {
        void Print(object value) => Console.WriteLine(Codec.Print(value));
        switch (args)
        {
            case ["open", var id, var image]:
                var result = Open(store, id, image, adapter);
                Print(result);
                if (result is RunResult { ExitCode: not 0 }) throw new InvalidOperationException("Application returned an error.");
                break;
            case ["listen", var id]: Listen(store, id, false, adapter); break;
            case ["listen", var id, "--explorer"]: Listen(store, id, true, adapter); break;
            case ["link-plan", var id, var link]:
                Print(store.WithActive(id, adapter, r => LinkRoute.Plan(r, link, Environment.ProcessPath!, prefix)));
                break;
            case ["link-apply", var id, var link, "--approve", var digest]:
                Print(store.WithActive(id, adapter, r => LinkRoute.Apply(r, link, Environment.ProcessPath!, prefix, digest)));
                break;
            case ["link-restore", var link]: Print(LinkRoute.Restore(link)); break;
            default: return false;
        }
        return true;
    }
}
