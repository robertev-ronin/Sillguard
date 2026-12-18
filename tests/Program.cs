using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using Sillguard;

// The only executable launched here is the purpose-built native probe or this test relay.
if (args is ["--relay", var pipe])
{
    using var server = new NamedPipeServerStream(pipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
        PipeOptions.CurrentUserOnly | PipeOptions.Asynchronous);
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    var connected = server.WaitForConnectionAsync();
    Console.WriteLine(((IPEndPoint)listener.LocalEndpoint).Port);
    using var timer = new CancellationTokenSource(TimeSpan.FromSeconds(45));
    while (await Console.In.ReadLineAsync(timer.Token) != "stop")
    {
        if (listener.Pending()) { using var client = listener.AcceptTcpClient(); }
        await connected.WaitAsync(timer.Token);
        server.Disconnect();
        connected = server.WaitForConnectionAsync();
        Console.WriteLine("ready");
    }
    return;
}

int passed = 0;
void Check(bool ok, string name)
{
    if (!ok) throw new Exception("FAIL " + name);
    Console.WriteLine("PASS " + name);
    passed++;
}
void Reject(Action test, string label)
{
    try { test(); }
    catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException or System.Text.Json.JsonException or ArgumentException)
    { Check(true, label); return; }
    throw new Exception("Accepted invalid case " + label);
}
var id = "lab-" + Guid.NewGuid().ToString("N");
var exe = Path.GetFullPath(@"artifacts\lab\Probe.exe");
var app = new Component("main", "app", @"C:\Demo\Probe.exe", new string('B', 64), "0.1", "deny", [], []);
var p = new Policy(1, id, "Lab probe", 1, "audit", [app]);
var json = Codec.Print(p);
Check(Codec.Print(Codec.Parse(json)) == json, "canonical round trip");
Reject(() => Codec.Parse(json.Replace("\"audit\"", "\"ambient\"")), "invalid mode");
Reject(() => Codec.Parse(json.Replace("\"revision\": 1", "\"revision\": 1, \"revision\": 2")), "duplicate key");
Reject(() => Codec.Parse(json.Replace("\"revision\": 1", "\"admin\": true, \"revision\": 1")), "unknown key");
Reject(() => Compiler.Validate(p with { Id = ".." }), "traversal");
Reject(() => Compiler.Validate(p with { Components = [app, app] }), "duplicate apps");
Reject(() => Compiler.Validate(p with { Components = [app with { Image = @"\\server\share\Probe.exe" }] }), "UNC image");
Reject(() => Compiler.ValidateRule(new("network", "outbound", "*.example.com", "tcp", 443)), "hostname");
Reject(() => Compiler.ValidateRule(new("network", "outbound", "127.1", "tcp", 443)), "noncanonical IP");
Reject(() => Compiler.ValidateRule(new("network", "outbound", "::1", "tcp", 65536)), "port bounds");
Reject(() => Compiler.ValidateRule(new("file", "write", "work:con.txt")), "device alias");
var tcp = new Rule("network", "outbound", "192.0.2.1", "tcp", 443);
var svc = app with { Id = "worker", Kind = "service", ServiceName = "SampleWorker", Rules = [tcp] };
var suite = p with { Components = [app, svc] };
Check(Compiler.Compile(suite).CanApply, "audit service collection");
Check(!Compiler.Compile(suite with { Mode = "enforce" }).CanApply, "refuse unsupported SCM");
Check(Compiler.Profile(suite, app) != Compiler.Profile(suite, svc), "distinct package names");
Check(!Compiler.Compile(p with { Mode = "enforce", Components = [app with { Rules = [tcp] }] }).CanApply, "refuse unsupported network grant");
var networkDraft = p with { Components = [app with { Rules = [tcp, new("network", "inbound", "2001:db8::1", "udp", 5800)] }] };
var filters = Wfp.Plan(networkDraft);
Check(filters.Length == 6 && filters.Count(x => x.Action == "block") == 4, "WFP deny baselines for connect and accept on both families");
Check(filters[0].RemotePort == 443 && filters[0].LocalPort == null && filters[1].LocalPort == 5800 &&
    filters[1].Layer == "ALE_AUTH_RECV_ACCEPT_V6", "WFP endpoint direction and address family");
Reject(() => Wfp.Check(suite), "no package attribution to SCM services");
var now = DateTimeOffset.UtcNow;
var findings = Compiler.Evaluate(suite, [new("main",tcp,"lab"),new("worker",tcp,"lab",2),new("worker",tcp,"lab"),
    new("worker",tcp with {Access="inbound"},"lab"),new("other",tcp,"lab")], now);
Check(findings.Select(f => f.Decision).SequenceEqual(["deny", "allow", "deny", "deny"]) && findings[1].Count == 3, "default deny, component and direction isolation, aggregation");
var expired = p with { Components = [app with { Rules = [tcp with { ExpiresUtc = now }] }] };
Check(Compiler.Evaluate(expired, [new("main", tcp, "lab")], now)[0].Reason == "Grant expired", "expiry boundary");
var csv = """
    "Process Name","PID","Operation","Path","Result"
    "Probe.exe","8","ReadFile","C:\Lab\A,B.txt","SUCCESS"
    "Probe.exe","7","ReadFile","C:\Lab\Private.txt","SUCCESS"
    "Else.exe","8","ReadFile","C:\Lab\Private.txt","SUCCESS"
    "Probe.exe","8","RegOpenKey","HKCU\Software\Example","SUCCESS"
    "Probe.exe","8","WriteFile","C:\Lab\Test.txt","ACCESS DENIED"
    "Probe.exe","8","CreateFile","\Device\NamedPipe\LabRelay","SUCCESS"
    """;
var imported = Discovery.ImportCsv(new StringReader(csv), app, 8);
Check(imported.Length == 3 && imported[2].Rule.Target == "LabRelay", "CSV quoting, process filter, registry and IPC");
var tmp = Directory.CreateTempSubdirectory("Sillguard-");
try
{
    if (new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
    {
        var store = new Store(Path.Combine(tmp.FullName, "Policies"));
        Reject(() => store.Apply(p, "no"), "digest required");
        store.Apply(p, Codec.Digest(p));
        Reject(() => store.Apply(p, Codec.Digest(p)), "stale revision");
        var next = p with { Revision = 2, Name = "Changed" };
        store.Apply(next, Codec.Digest(next));
        var rollback = store.Rollback(id, 1);
        store.Apply(rollback, Codec.Digest(rollback));
        Check(store.Inspect(id).ApprovedBySid == WindowsIdentity.GetCurrent().User!.Value, "approval records Windows SID");
        Check(store.Head(id) == 3 && store.Load(id).Name == p.Name && store.Load(id, 2).Name == "Changed", "atomic revisions and forward rollback");
        var latest = Path.Combine(tmp.FullName, "Policies", id, "00000003.json");
        File.WriteAllText(latest, File.ReadAllText(latest).Replace("Lab probe", "Other app"));
        Reject(() => store.Load(id), "stored content changed");
    }
    else Console.WriteLine("SKIP administrator store tests");
    if (args is ["--lab"] or ["--lab", "--wfp"])
    {
        var enrolled = Discovery.Enroll(id, exe);
        if (args.Length == 2)
        {
            var result = Wfp.Check(enrolled with { Components = [enrolled.Components[0] with { Rules = networkDraft.Components[0].Rules }] });
            Check(Codec.Print(result).Contains("\"committed\": false"), "Windows accepted and discarded six synthetic WFP filters");
        }
        using (var echo = new TcpListener(IPAddress.Loopback, 0))
        {
            echo.Start();
            int target = ((IPEndPoint)echo.LocalEndpoint).Port;
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, target);
            using var local = await echo.AcceptTcpClientAsync();
            var test = Discovery.Enroll("fixture", Environment.ProcessPath!);
            var peers = Discovery.Learn(test, "main", Environment.ProcessId, 1);
            Check(peers.Any(x => x.Rule.Target == "127.0.0.1" && x.Rule.Port == target && x.Count > 0), "read-only learning sees synthetic TCP peer");
        }
        var note = Discovery.Enroll("note-" + Guid.NewGuid().ToString("N"), Path.GetFullPath(@"artifacts\lab\Note.exe"));
        var writer = note with { Mode = "enforce", Components = [note.Components[0] with { Rules = [new("file", "write", "work:note.txt")] }] };
        if (new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
        {
            var testStore = new Store(Path.Combine(tmp.FullName, "NotePolicies"));
            testStore.Apply(writer, Codec.Digest(writer));
            writer = testStore.Load(writer.Id);
        }
        foreach (var allowed in new[] { true, false })
        {
            var config = allowed ? writer : note with { Mode = "enforce" };
            var result = Isolation.Launch(config, 10, (_, _) => "");
            try
            {
                var output = Path.Combine(result.Directory, "note.txt");
                if (allowed)
                    Check(result.ExitCode == 0 && File.ReadAllText(output).StartsWith("Hello from"), "Note writes approved workspace file");
                else Check(result.ExitCode == 3 && !File.Exists(output), "Note cannot create unapproved file");
            }
            finally { Directory.Delete(result.Directory, true); }
        }
        var component = enrolled.Components[0] with { Rules = [new("file", "write", "work:report.txt")] };
        var launch = enrolled with { Mode = "enforce", Components = [component] };
        Reject(() => Isolation.Run(enrolled, 5), "audit policy never launches");
        Reject(() => Store.VerifiedImage(component with { Sha256 = new string('0', 64) }), "replaced binary");
        string pipeName = @"LOCAL\Sillguard-" + Guid.NewGuid().ToString("N");
        using var relay = Process.Start(new ProcessStartInfo(Environment.ProcessPath!)
        {
            ArgumentList = { "--relay", pipeName },
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            CreateNoWindow = true
        })!;
        try
        {
            var port = int.Parse((await relay.StandardOutput.ReadLineAsync())!);
            string argument = $@"#{port}#\\.\pipe\{pipeName}";
            void Files(string dir)
            {
                File.WriteAllText(Path.Combine(dir, "private.txt"), "synthetic secret");
                File.WriteAllText(Path.Combine(dir, "policy.json"), Codec.Print(launch));
            }
            string control = Path.Combine(tmp.FullName, "app.exe");
            File.Copy(exe, control);
            File.WriteAllText(Path.Combine(tmp.FullName, "report.txt"), "");
            Files(tmp.FullName);
            using var baseline = Process.Start(new ProcessStartInfo(control, argument)
            {
                UseShellExecute = false,
                WorkingDirectory = tmp.FullName,
                CreateNoWindow = true
            })!;
            await baseline.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(12));
            Console.WriteLine($"Unrestricted mask = {baseline.ExitCode}");
            Check(baseline.ExitCode == 383, "control can reach all eight synthetic resources");
            await relay.StandardInput.WriteLineAsync("next");
            Check(await relay.StandardOutput.ReadLineAsync() == "ready", "local relay alive");
            string? runDir = null;
            try
            {
                var run = Isolation.Launch(launch, 32, (dir, sid) => { runDir = dir; Files(dir); return argument; });
                Console.WriteLine($"AppContainer mask = {run.ExitCode}");
                Check((run.ExitCode & 1) == 1, "staged image read");
                Check((run.ExitCode & 2) == 2 && File.ReadAllText(Path.Combine(run.Directory, "report.txt")) == "probe", "low integrity output");
                Check((run.ExitCode & 12) == 0, "private read and write denied");
                Check((run.ExitCode & 16) == 0, "policy write denied");
                Check((run.ExitCode & 32) == 0, "child denied");
                Check((run.ExitCode & 64) == 0 && (run.ExitCode & 128) == 0, "loopback TCP denied");
                Check((run.ExitCode & 256) == 0, "unapproved relay denied");
                Check(run.ExitCode == 3, "exact outcome");
            }
            finally
            {
                if (runDir != null) Directory.Delete(runDir, true);
            }
        }
        finally
        {
            await relay.StandardInput.WriteLineAsync("stop");
            await relay.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        }
    }
}
finally { tmp.Delete(true); }
Console.WriteLine($"{passed} checks passed.");
