using System.Diagnostics;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;
using System.ComponentModel;
using Microsoft.VisualBasic.FileIO;

namespace Sillguard;

public record ServiceInfo(string Name, string DisplayName, string State, string Account, int Pid, bool Shared, string? Image = null);
public record Endpoint(int Pid, string Address, int Port);
public record ProcessInfo(int Pid, string Name, string? Image, ServiceInfo[] Services, Endpoint[] Peers);
public record Inventory(DateTimeOffset AtUtc, ProcessInfo[] Processes, ServiceInfo[] Stopped, string[] Warnings);

public static class Discovery
{
    public static Inventory Scan()
    {
        List<string> warnings = [];
        List<ServiceInfo> services = [];
        List<Endpoint> peers = [];
        try
        {
            using var query = new ManagementObjectSearcher("SELECT Name,DisplayName,State,StartName,ProcessId,ServiceType,PathName FROM Win32_Service");
            using var rows = query.Get();
            foreach (ManagementObject row in rows)
                using (row)
                    services.Add(new($"{row["Name"]}", $"{row["DisplayName"]}", $"{row["State"]}", $"{row["StartName"]}",
                        Convert.ToInt32(row["ProcessId"]), $"{row["ServiceType"]}".Contains("Share", StringComparison.OrdinalIgnoreCase), ServiceImage(row["PathName"] as string)));
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or COMException)
        {
            warnings.Add("Service inventory unavailable. " + ex.Message);
        }
        foreach (bool ipv6 in new[] { false, true })
            try { peers.AddRange(Tcp.Read(ipv6)); }
            catch (Win32Exception ex) { warnings.Add($"TCP IPv{(ipv6 ? 6 : 4)} unavailable. {ex.Message}"); }
        List<ProcessInfo> processes = [];
        foreach (var p in Process.GetProcesses())
            using (p)
            {
                string? image = null;
                try
                {
                    var name = p.ProcessName;
                    try { image = p.MainModule?.FileName; } catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException) { }
                    var svc = services.Where(s => s.Pid == p.Id && s.Pid != 0).ToArray();
                    if (svc.Length > 1) svc = svc.Select(s => s with { Shared = true }).ToArray();
                    processes.Add(new(p.Id, name, image, svc, peers.Where(x => x.Pid == p.Id).Distinct().ToArray()));
                }
                catch (InvalidOperationException) { /* Process exited during snapshot. */ }
            }
        return new(DateTimeOffset.UtcNow, processes.OrderBy(p => p.Name).ThenBy(p => p.Pid).ToArray(),
            services.Where(s => s.Pid == 0).ToArray(), warnings.ToArray());
    }

    // Do not expose service arguments. An ambiguous unquoted path is never guessed.
    internal static string? ServiceImage(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var text = Environment.ExpandEnvironmentVariables(command.Trim());
        if (text.StartsWith('"'))
        {
            int end = text.IndexOf('"', 1);
            if (end < 2) return null;
            text = text[1..end];
        }
        else text = text.Split([' ', '\t'], 2)[0];
        return Compiler.LocalPath(text) && text.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? text : null;
    }

    public static Policy Discover(string id, string image, Inventory? inventory = null)
    {
        var draft = Enroll(id, image);
        var main = draft.Components.Single();
        string root = main.Roots.Single();
        Paths.CheckFolder(root, Store.MachineRoot);
        using var guard = Paths.Open(root, true);
        var scan = inventory ?? Scan();
        if (scan.Warnings.Any(w => w.StartsWith("Service inventory"))) throw new InvalidOperationException("Service inventory unavailable. Use new and associate components explicitly.");
        var candidates = scan.Processes.SelectMany(x => x.Services).Concat(scan.Stopped)
            .Where(s => s.Image != null && Paths.Below(s.Image, root)).ToArray();
        List<string> related = [];
        List<Component> services = [];
        var options = new System.IO.EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = false,
            MaxRecursionDepth = 16
        };
        foreach (var file in Directory.EnumerateFiles(root, "*.exe", options).Order(StringComparer.OrdinalIgnoreCase))
        {
            if (!file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
            var svc = candidates.Where(s => file.Equals(s.Image, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (svc.Length > 1 || svc.Any(s => s.Shared)) throw new InvalidDataException("A shared service image needs manual review.");
            if (file.Equals(main.Image, StringComparison.OrdinalIgnoreCase))
            {
                if (svc.Length != 0) throw new InvalidDataException("Select the desktop application as the primary executable.");
                continue;
            }
            if (svc.Length == 0) related.Add(file);
            else
            {
                string componentId = "svc-" + Codec.Hash(svc[0].Name.ToUpperInvariant())[..12].ToLowerInvariant();
                services.Add(new(componentId, "service", file, [root], [], "inherit", [], [], svc[0].Name));
            }
            if (related.Count > 256 || services.Count > 63) throw new InvalidDataException("Too many entries. Select a narrower folder.");
        }
        var result = draft with { Components = [main with { Executables = related.ToArray() }, .. services] };
        Compiler.Validate(result);
        return result;
    }

    public static Policy Enroll(string id, string image)
    {
        Compiler.CheckId(id);
        image = Path.GetFullPath(image);
        using var stream = Paths.Open(image, false);
        var c = new Component("main", "app", image, [Path.GetDirectoryName(image)!], [], "inherit", [], []);
        var p = new Policy(2, id, Path.GetFileNameWithoutExtension(image), 1, "audit", [c]);
        Compiler.Validate(p);
        return p;
    }

    public static FileStream OpenLocal(string path)
    {
        if (!Compiler.LocalPath(path) || new DriveInfo(path[..3]).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Use a local fixed drive.");
        FileSystemInfo? f = new FileInfo(path);
        while (f != null)
        {
            if (f.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new InvalidDataException("Missing file or reparse point in the path.");
            f = f is FileInfo file ? file.Directory : ((DirectoryInfo)f).Parent;
        }
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    // Never follow a recycled PID. Peers are candidates only. The TCP table does not give direction.
    public static Observation[] Learn(Policy p, string component, int pid, int seconds, CancellationToken cancellation = default)
    {
        if (seconds is < 1 or > 300) throw new InvalidDataException("Use 1–300 seconds.");
        var c = p.Components.Single(x => x.Id == component);
        using var process = OpenProcess(0x101000, false, pid); // SYNCHRONIZE | QUERY_LIMITED_INFORMATION
        if (process.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        int length = 32768;
        var path = new System.Text.StringBuilder(length);
        if (!QueryFullProcessImageNameW(process, 0, path, ref length)) throw new Win32Exception(Marshal.GetLastWin32Error());
        bool Exited() => WaitForSingleObject(process, 0) != 258;
        if (Paths.Match(p, path.ToString())?.Id != c.Id)
            throw new InvalidOperationException("The process is outside the selected component's directories.");
        var svcs = Scan().Processes.Single(x => x.Pid == pid).Services;
        if (svcs.Any(s => s.Shared) || (c.Kind == "service" ? svcs.Length != 1 || svcs[0].Name != c.ServiceName : svcs.Length != 0))
            throw new InvalidOperationException("Cannot attribute a shared or mismatched service PID.");
        var seen = new Dictionary<Rule, int>();
        var clock = Stopwatch.StartNew();
        while (clock.Elapsed.TotalSeconds < seconds && !Exited())
        {
            cancellation.ThrowIfCancellationRequested();
            var snapshot = Tcp.Read(false).Concat(Tcp.Read(true)).Where(x => x.Pid == pid).ToArray();
            if (Exited()) break;
            foreach (var x in snapshot.Distinct())
            {
                var r = new Rule("network", "outbound", x.Address, "tcp", x.Port);
                seen[r] = seen.GetValueOrDefault(r) + 1;
            }
            Thread.Sleep(250);
        }
        return seen.Select(k => new Observation(component, k.Key, "tcp-peer-direction-unverified", k.Value)).ToArray();
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern Microsoft.Win32.SafeHandles.SafeProcessHandle OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern bool QueryFullProcessImageNameW(Microsoft.Win32.SafeHandles.SafeProcessHandle proc, int flags, System.Text.StringBuilder path, ref int size);
    [DllImport("kernel32.dll")]
    static extern uint WaitForSingleObject(Microsoft.Win32.SafeHandles.SafeProcessHandle proc, uint timeout);

    public static Observation[] ImportCsv(TextReader input, Component component, int pid)
    {
        using var csv = new TextFieldParser(input);
        csv.SetDelimiters(",");
        var header = csv.ReadFields() ?? throw new InvalidDataException("Missing CSV header.");
        int Index(string key) => Array.IndexOf(header, key) is int i && i >= 0 ? i : throw new InvalidDataException($"Missing column {key}.");
        int proc = Index("Process Name"), number = Index("PID"), op = Index("Operation"), path = Index("Path"), result = Index("Result");
        var rules = new Dictionary<Rule, int>();
        while (!csv.EndOfData)
        {
            var cols = csv.ReadFields();
            if (cols == null || cols.Length != header.Length || cols[number] != pid.ToString()
                || !string.Equals(cols[proc], Path.GetFileName(component.Image), StringComparison.OrdinalIgnoreCase)
                || cols[result] != "SUCCESS") continue;
            string target = cols[path];
            Rule? r = cols[op] switch
            {
                "ReadFile" or "WriteFile" or "CreateFile" when target.StartsWith(@"\Device\NamedPipe\", StringComparison.OrdinalIgnoreCase)
                    => new("ipc", "pipe", target[18..]),
                "ReadFile" => new("file", "read", target),
                "WriteFile" => new("file", "write", target),
                "Load Image" => new("file", "execute", target),
                "RegQueryValue" or "RegOpenKey" => new("registry", "read", target),
                "RegSetValue" or "RegCreateKey" => new("registry", "write", target),
                "Process Create" => new("process", "start", target),
                _ => null
            };
            if (r == null) continue;
            try { Compiler.ValidateRule(r); } catch (InvalidDataException) { continue; }
            rules[r] = rules.GetValueOrDefault(r) + 1;
        }
        return rules.Select(k => new Observation(component.Id, k.Key, "procmon-csv", k.Value)).ToArray();
    }
}

internal static class Tcp
{
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int family, int tableClass, int reserved);

    // MIB_TCP{6}ROW_OWNER_PID for TCP_TABLE_OWNER_PID_ALL. Copy only established peers.
    public static List<Endpoint> Read(bool v6)
    {
        int size = 0, family = v6 ? 23 : 2;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            var mem = size == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(size);
            try
            {
                uint error = GetExtendedTcpTable(mem, ref size, false, family, 5, 0);
                if (error == 122) continue;
                if (error != 0) throw new Win32Exception((int)error);
                var items = new List<Endpoint>();
                int count = Marshal.ReadInt32(mem), stride = v6 ? 56 : 24;
                if (count < 0 || count > (size - 4) / stride) throw new Win32Exception(13);
                for (int i = 0; i < count; i++)
                {
                    var row = mem + 4 + i * stride;
                    if (Marshal.ReadInt32(row, v6 ? 48 : 0) != 5) continue;
                    byte[] address = new byte[v6 ? 16 : 4];
                    Marshal.Copy(row + (v6 ? 24 : 12), address, 0, address.Length);
                    var ip = new IPAddress(address);
                    if (ip.IsIPv6LinkLocal) continue;
                    int offset = v6 ? 44 : 16;
                    int port = Marshal.ReadByte(row, offset) * 256 + Marshal.ReadByte(row, offset + 1);
                    if (port > 0) items.Add(new(Marshal.ReadInt32(row, v6 ? 52 : 20),
                        (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString(), port));
                }
                return items;
            }
            finally { Marshal.FreeHGlobal(mem); }
        }
        throw new Win32Exception(122);
    }
}
