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
var app = new Component("main", "app", @"C:\Demo\Probe.exe", [@"C:\Demo"], [], "deny", [], []);
var p = new Policy(2, id, "Lab probe", 1, "audit", [app]);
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
Reject(() => Compiler.ValidateRule(new("file", "write", @"C:\Lab\con.txt")), "device alias");
var tcp = new Rule("network", "outbound", "192.0.2.1", "tcp", 443);
var svc = app with { Image = @"C:\Worker\server.exe", Roots = [@"C:\Worker"], Id = "worker", Kind = "service", ServiceName = "SampleWorker", Rules = [tcp] };
var suite = p with { Components = [app, svc] };
Reject(() => Compiler.Validate(p with { Components = [app with { RunAs = "virtualAccount" }] }), "desktop refuses service logon accounts");
Reject(() => Compiler.Validate(suite with { Components = [app, svc with { RunAs = "LocalSystem" }] }), "service refuses LocalSystem and arbitrary logons");
Check(Compiler.ServiceAccount(svc with { RunAs = "virtualAccount" }) == @"NT SERVICE\SampleWorker" &&
    Compiler.ServiceAccount(svc with { RunAs = "localService" }) == @"NT AUTHORITY\LocalService" &&
    Compiler.ServiceAccount(svc) == null, "service logon options are passwordless and explicit");
Check(Compiler.Compile(suite).CanApply, "audit service collection");
Check(!Compiler.Compile(suite with { Mode = "enforce" }).CanApply, "refuse unsupported SCM");
Check(Compiler.Profile(suite, app) != Compiler.Profile(suite, svc), "distinct package names");
Check(!Compiler.Compile(p with { Mode = "enforce", Components = [app with { Rules = [tcp] }] }).CanApply, "refuse unsupported network grant");
var networkDraft = p with { Components = [app with { Rules = [tcp, new("network", "inbound", "2001:db8::1", "udp", 5800)] }] };
var filters = Wfp.Plan(networkDraft);
Check(filters.Length == 6 && filters.Count(x => x.Action == "block") == 4, "WFP deny baselines for connect and accept on both families");
Check(filters[0].RemotePort == 443 && filters[0].LocalPort == null && filters[1].LocalPort == 5800 &&
    filters[1].Layer == "ALE_AUTH_RECV_ACCEPT_V6", "WFP endpoint direction and address family");
Check(Wfp.Plan(suite).Any(x => x.Identity == @"NT SERVICE\SampleWorker"), "use the SCM identity for service plans");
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
Check(Paths.Match(p, @"C:\DEMO\sub\new.EXE")?.Id == "main" && Paths.Match(p, @"C:\Demo2\new.exe") == null, "directory boundary and case");
Reject(() => Compiler.Validate(p with { DenyExecuteFor = ["S-1-1-0"] }), "deny list rejects Everyone");
Reject(() => Compiler.Validate(p with { Components = [app with { Executables = [@"C:\Other\Tool.exe"] }] }), "unrelated helper path");
var aclPolicy = p with { Components = [app with { Rules = [new("folder", "read", @"C:\Demo\Data")] }] };
Check(Compiler.Evaluate(aclPolicy, [new("main", new("file", "read", @"C:\Demo\Data\child.txt"), "test")], now)[0].Decision == "allow", "directory grant evaluation");
string Event(int number, string fields, string keyword = "0x8010000000000000") => $"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>
<Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>{number}</EventID><EventRecordID>777</EventRecordID>
<TimeCreated SystemTime="2026-12-18T13:07:11Z"/><Keywords>{keyword}</Keywords></System>
<EventData>{fields}</EventData></Event>
""";
const string callerSid = "S-1-5-21-1-2-3-1010", runnerSid = "S-1-5-21-1-2-3-1011";
var routed = p with { Mode = "enforce", DenyExecuteFor = [callerSid], LaunchRunnerSid = runnerSid };
Check(Compiler.Compile(routed).LaunchRunnerSid == runnerSid, "guarded plan identifies its standard launch account");
Reject(() => Compiler.Validate(routed with { LaunchRunnerSid = callerSid }), "runner must differ from blocked user");
Reject(() => Compiler.Validate(routed with { DenyExecuteFor = [] }), "runner requires a direct-start restriction");
Reject(() => DesktopLaunch.Index(routed, @"C:\Demo\extra.exe"), "unnamed directory member cannot signal the runner");
Reject(() => DesktopLaunch.Index(suite, svc.Image), "service cannot be requested as a desktop application");
Check(DesktopLaunch.Protected(ExplorerFailures.Shell), "Windows shell excluded from enrollment");
var observed = DateTimeOffset.Parse("2026-12-18T13:07:11Z");
var access = $"<Data Name='ProcessName'>{ExplorerFailures.Shell}</Data><Data Name='ObjectType'>File</Data><Data Name='ObjectName'>{app.Image}</Data><Data Name='AccessMask'>0x100020</Data><Data Name='ProcessId'>0x1092</Data><Data Name='SubjectUserSid'>{callerSid}</Data>";
bool Prompt(string xml, uint shell = 4242, int delay = 1) => ExplorerFailures.Match(routed, xml, shell, observed.AddSeconds(-1), observed.AddSeconds(delay)) is (0, 777);
Check(Prompt(Event(4656, access)), "failed Explorer execute for enrolled image offers a prompt");
Check(!Prompt(Event(4656, access, "0x8020000000000000")) && !Prompt(Event(4656, access.Replace("0x100020", "0x1"))), "read-only and success audits cannot prompt");
Check(!Prompt(Event(4656, access), 42) && !Prompt(Event(4656, access.Replace(callerSid, runnerSid))), "foreign shell or account cannot prompt");
Check(!Prompt(Event(4656, access.Replace(app.Image, @"C:\Demo\unknown.exe"))) && !Prompt(Event(4656, access), 4242, 12), "unknown EXE and stale event cannot prompt");
Check(LaunchSignal.Name(Codec.Digest(p), 0) != LaunchSignal.Name(Codec.Digest(routed), 0), "policy revision and content bind request endpoint");
var networkFields = @"<Data Name='Application'>C:\Demo\new.exe</Data><Data Name='Direction'>%%14593</Data><Data Name='Protocol'>6</Data><Data Name='DestPort'>443</Data><Data Name='DestAddress'>192.0.2.1</Data>";
var eventRow = WindowsEvents.Parse(p, Event(5157, networkFields));
Check(eventRow?.Candidate == tcp && eventRow.Attribution == "Directory match", "Windows outbound block evidence");
var inbound = WindowsEvents.Parse(p, Event(5152, networkFields.Replace("14593", "14592") + "<Data Name='SourceAddress'>192.0.2.2</Data>"));
Check(inbound?.Candidate == (tcp with { Access = "inbound", Target = "192.0.2.2" }), "inbound uses peer IP and local port");
var fields = @"<Data Name='ProcessName'>C:\Demo\Probe.exe</Data><Data Name='ObjectType'>File</Data><Data Name='ObjectName'>C:\Private\a.txt</Data><Data Name='AccessMask'>0x2</Data>";
Check(WindowsEvents.Parse(p, Event(4656, fields))?.Target == @"C:\Private\a.txt" && WindowsEvents.Parse(p, Event(4656, fields, "0x8020000000000000")) == null, "only failure audits count");
Check(WindowsEvents.Parse(p, Event(5157, networkFields.Replace("Demo", "Demo2"))) == null, "unrelated event excluded");
Check(Compiler.Compile(Codec.Parse(File.ReadAllText(@"samples\note.json"))).CanApply, "sample desktop policy");
var example = Codec.Parse(File.ReadAllText(@"windows-lab\sample.json"));
Check(!Compiler.Compile(example).CanApply && Compiler.Compile(example, true).CanApply, "separate service configuration plan");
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
            var preflight = Wfp.Check(enrolled with { Components = [enrolled.Components[0] with { Rules = networkDraft.Components[0].Rules }] });
            Wfp.Preflight(Wfp.Plan(networkDraft).Select(r => r with { Identity = "S-1-5-80-10000001-10000002-10000003-10000004-10000005" }).ToArray());
            Check(true, "Windows accepted then discarded six synthetic service SID filters");
            Check(Codec.Print(preflight).Contains("\"committed\": false"), "Windows accepted and discarded six synthetic WFP filters");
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
        string bin = Directory.CreateDirectory(Path.Combine(tmp.FullName, "Bin")).FullName;
        string data = Directory.CreateDirectory(Path.Combine(tmp.FullName, "Data")).FullName;
        string secret = Directory.CreateDirectory(Path.Combine(tmp.FullName, "Private")).FullName;
        var installed = Path.Combine(bin, "app.exe");
        File.Copy(Path.GetFullPath(@"artifacts\lab\Note.exe"), installed);
        File.WriteAllText(Path.Combine(secret, "private.txt"), "synthetic secret");
        File.WriteAllText(Path.Combine(secret, "policy.json"), "synthetic policy");
        string Descriptor(string folder) => new DirectoryInfo(folder).GetAccessControl().GetSecurityDescriptorSddlForm(System.Security.AccessControl.AccessControlSections.Access);
        var originalData = Descriptor(data);
        var originalBin = Descriptor(bin);
        var installedPolicy = Discovery.Enroll("test-" + Guid.NewGuid().ToString("N"), installed);
        var testStore = new Store(Path.Combine(tmp.FullName, "InPlace"));
        var role = installedPolicy.Components.Single() with { Rules = [new("folder", "write", data), new("folder", "execute", data)] };
        var writer = installedPolicy with { Mode = "enforce", Components = [role] };
        Reject(() => Isolation.Launch(installedPolicy, 4, null), "audit policy never launches");
        testStore.Apply(writer, Codec.Digest(writer));
        Check(Descriptor(data) != originalData && Descriptor(bin) != originalBin, "apply writes Windows folder ACLs");
        var links = Shortcuts.Create(testStore, writer.Id, Path.Combine(tmp.FullName, "Entries"), Environment.ProcessPath!);
        Check(links.Length == 1 && File.Exists(links[0]), "Windows created a new managed shortcut without modifying existing shortcuts");
        var menu = Directory.CreateDirectory(Path.Combine(tmp.FullName, "Fixture Programs")).FullName;
        string[] menuRoots = [menu];
        string originalLink = Path.Combine(menu, "Original.lnk");
        void MakeLink(string args)
        {
            dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true)!)!;
            try
            {
                dynamic link = shell.CreateShortcut(originalLink);
                try
                {
                    link.TargetPath = installed;
                    link.WorkingDirectory = bin;
                    if (args.Length > 0) link.Arguments = args;
                    link.Save();
                }
                finally { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(link); }
            }
            finally { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shell); }
        }
        var active = testStore.Inspect(writer.Id);
        string controller = Environment.ProcessPath!;
        MakeLink("/unsupported");
        Reject(() => LinkRoute.Plan(active, originalLink, controller, "", menuRoots), "shortcut with arguments left untouched");
        File.Delete(originalLink);
        MakeLink("");
        byte[] originalBytes = File.ReadAllBytes(originalLink);
        var linkPlan = LinkRoute.Plan(active, originalLink, controller, "", menuRoots);
        Reject(() => LinkRoute.Apply(active, originalLink, controller, "", "wrong", menuRoots), "shortcut requires reviewed plan");
        LinkRoute.Apply(active, originalLink, controller, "", linkPlan.Digest, menuRoots);
        byte[] routedBytes = File.ReadAllBytes(originalLink);
        Check(!routedBytes.SequenceEqual(originalBytes) && linkPlan.Arguments == $"open {writer.Id} \"{installed}\"", "existing shortcut routed to the registered image");
        File.WriteAllBytes(originalLink, [1, 2, 3]);
        Reject(() => LinkRoute.Restore(originalLink, menuRoots), "shortcut edited by a vendor is preserved");
        File.WriteAllBytes(originalLink, routedBytes);
        LinkRoute.Restore(originalLink, menuRoots);
        Check(File.ReadAllBytes(originalLink).SequenceEqual(originalBytes), "restore returns byte-identical original shortcut");
        using (var account = WindowsIdentity.GetCurrent())
        using (var received = new ManualResetEventSlim())
        {
            string endpoint = LaunchSignal.Name(active.Digest, 0);
            using (var signal = new LaunchSignal(endpoint, account.User!.Value, [callerSid], received.Set))
            {
                LaunchSignal.Send(endpoint);
                Check(received.Wait(3000), "session-scoped Windows event delivers the enrolled request");
                bool refused = false;
                try { using var second = new LaunchSignal(endpoint, account.User.Value, [callerSid], received.Set); }
                catch (System.ComponentModel.Win32Exception) { refused = true; }
                Check(refused, "a second agent cannot take an existing endpoint");
            }
            bool missing = false;
            try { LaunchSignal.Send(LaunchSignal.Name(active.Digest, 1)); }
            catch (System.ComponentModel.Win32Exception) { missing = true; }
            Check(missing, "missing request endpoint fails without an ordinary start");
        }
        var report = Path.Combine(data, "note.txt");
        var result = Isolation.Launch(writer, 10, (_, _) => "");
        Check(result.Directory == bin && result.ExitCode == 0 && File.ReadAllText(report).StartsWith("Hello from"), "Note runs from its existing path and writes an approved file. Exit " + result.ExitCode);
        try
        {
            var start = (RunResult)DesktopLaunch.Open(testStore, writer.Id, installed, null);
            Check(start.PackageSid == result.PackageSid && start.ExitCode == 0, "shortcut open command runs Note with the expected AppContainer SID");
        }
        finally { System.Runtime.InteropServices.Marshal.ThrowExceptionForHR(Native.DeleteAppContainerProfile(Compiler.Profile(writer, role))); }
        var extra = Path.Combine(bin, "new-helper.exe");
        File.Copy(installed, extra);
        var detected = Discovery.Discover("fixture", installed, new Inventory(now, [], [new("FixtureWorker", "Worker", "Stopped", "LocalService", 0, false, extra)], []));
        Check(detected.Components.Length == 2 && Paths.Match(detected, extra)?.ServiceName == "FixtureWorker" &&
            Paths.Match(detected, Path.Combine(bin, "unlisted.exe"))?.Id == "main", "same-directory desktop and service roles");
        Check(Discovery.ServiceImage("\"" + extra + "\" --argument") == extra && Discovery.ServiceImage(@"C:\Program Files\App.exe --argument") == null, "omit SCM arguments and ambiguous paths");
        var helper = Isolation.Launch(writer, 10, (_, _) => "", extra);
        Check(helper.ExitCode == 0 && helper.PackageSid == result.PackageSid, "new executable discovered by directory shares package SID");
        Reject(() => Isolation.Launch(writer, 5, (_, _) => "", Path.Combine(secret, "unrelated.exe")), "outside root refused");
        var noWrite = writer with { Revision = 2, Components = [role with { Rules = [] }] };
        testStore.Apply(noWrite, Codec.Digest(noWrite));
        Check(Descriptor(data) == originalData && Isolation.Launch(noWrite, 5, (_, _) => "").ExitCode == 3, "revision revokes write");
        var restored = testStore.Rollback(writer.Id, 1);
        testStore.Apply(restored, Codec.Digest(restored));
        Check(Isolation.Launch(restored, 5, (_, _) => "").ExitCode == 0, "rollback restores actual file access");
        File.Delete(installed);
        File.Copy(Path.GetFullPath(@"artifacts\lab\Tree.exe"), installed);
        var tree = Isolation.Launch(restored, 20, (_, _) => "");
        Check(tree.PackageSid == result.PackageSid && tree.ExitCode == 0 && File.Exists(Path.Combine(data, "child.exe")),
            "replaced EXE, new helper and grandchild under same SID with private read denied. Exit " + tree.ExitCode);
        var deny = restored with { Revision = 4, Components = [role with { Children = "deny" }] };
        testStore.Apply(deny, Codec.Digest(deny));
        File.Delete(installed);
        File.Copy(exe, installed);
        var launch = deny;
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
            using var baseline = Process.Start(new ProcessStartInfo(installed, argument)
            {
                UseShellExecute = false,
                WorkingDirectory = bin,
                CreateNoWindow = true
            })!;
            await baseline.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(12));
            Console.WriteLine($"Unrestricted mask = {baseline.ExitCode}");
            Check(baseline.ExitCode == 383, "control can reach all eight synthetic resources");
            await relay.StandardInput.WriteLineAsync("next");
            Check(await relay.StandardOutput.ReadLineAsync() == "ready", "local relay alive");
            var run = Isolation.Launch(launch, 32, (_, _) => argument);
            Console.WriteLine($"AppContainer mask = {run.ExitCode}");
            Check((run.ExitCode & 1) == 1, "original image read");
            Check((run.ExitCode & 2) == 2 && File.ReadAllText(Path.Combine(data, "report.txt")) == "probe", "low integrity output");
            Check((run.ExitCode & 12) == 0, "private read and write denied");
            Check((run.ExitCode & 16) == 0, "policy write denied");
            Check((run.ExitCode & 32) == 0, "child denied");
            Check((run.ExitCode & 64) == 0 && (run.ExitCode & 128) == 0, "loopback TCP denied");
            Check((run.ExitCode & 256) == 0, "unapproved relay denied");
            Check(run.ExitCode == 3, "exact outcome");
            var off = testStore.Disable(writer.Id);
            testStore.Apply(off, Codec.Digest(off));
            Check(Descriptor(bin) == originalBin && Descriptor(data) == originalData, "disable restores original DACLs");
            Reject(() => testStore.Run(writer.Id, 5), "disabled policy cannot start a managed process");
            Reject(() => DesktopLaunch.Open(testStore, writer.Id, installed, null), "disabled revision refuses shortcut open");
            var guarded = writer with { Revision = 6, LaunchRunnerSid = runnerSid, DenyExecuteFor = [WindowsIdentity.GetCurrent().User!.Value] };
            testStore.Apply(guarded, Codec.Digest(guarded));
            Permissions.VerifyEntryPoints(guarded);
            bool noRunner = false;
            try { DesktopLaunch.Open(testStore, writer.Id, installed, null); }
            catch (System.ComponentModel.Win32Exception) { noRunner = true; }
            Check(noRunner, "guarded shortcut cannot start locally if the separate account is absent");
            using (var forwarded = new ManualResetEventSlim())
            using (var signal = new LaunchSignal(LaunchSignal.Name(Codec.Digest(guarded), 0), guarded.DenyExecuteFor![0], [runnerSid], forwarded.Set))
            {
                DesktopLaunch.Open(testStore, writer.Id, installed, null);
                Check(forwarded.Wait(3000), "guarded shortcut only signals the current approved image");
            }
            bool blocked = false;
            try { using var direct = Process.Start(new ProcessStartInfo(installed) { UseShellExecute = false, CreateNoWindow = true }); direct!.WaitForExit(); }
            catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 5) { blocked = true; }
            Check(blocked, "Windows refuses direct execution for the specified account");
            // Simulate an installer moving an executable with a protected DACL into the folder.
            var moved = Path.Combine(tmp.FullName, "replacement.exe");
            File.Copy(exe, moved);
            var replacementFile = new FileInfo(moved);
            var outside = replacementFile.GetAccessControl();
            outside.SetAccessRuleProtection(true, true);
            replacementFile.SetAccessControl(outside);
            File.Move(moved, installed, true);
            Reject(() => testStore.Status(writer.Id), "replacement without inherited execute denial is detected");
            Reject(() => DesktopLaunch.Open(testStore, writer.Id, installed, null), "entry point with changed permissions cannot signal a runner");
            File.Delete(installed);
            File.Copy(exe, installed);
            testStore.Status(writer.Id);
            Check(true, "fresh replacement inheriting the directory restriction passes verification");
            var unguarded = testStore.Disable(writer.Id);
            testStore.Apply(unguarded, Codec.Digest(unguarded));
            using var allowed = Process.Start(new ProcessStartInfo(installed) { UseShellExecute = false, CreateNoWindow = true });
            allowed!.WaitForExit();
            Check(allowed.ExitCode == 0 && Descriptor(bin) == originalBin, "disable restores direct execution");
            var interrupted = writer with { Revision = 8 };
            Reject(() => testStore.Apply(interrupted, Codec.Digest(interrupted), new TestFailure()), "adapter verification failure");
            Check(testStore.Head(writer.Id) == 7 && Descriptor(bin) == originalBin && Descriptor(data) == originalData, "failed change restores Windows ACLs without a new revision");
            Reject(() => testStore.Apply(interrupted, Codec.Digest(interrupted), new TestFailure(true)), "failed reversal leaves a recovery journal");
            Reject(() => testStore.Status(writer.Id), "pending journal blocks ordinary status");
            Reject(() => testStore.Recover(writer.Id), "recovery needs the original configuration tool");
            var retry = new TestFailure();
            testStore.Recover(writer.Id, retry);
            testStore.Status(writer.Id);
            Check(retry.Reversed && testStore.Head(writer.Id) == 7 && Descriptor(bin) == originalBin &&
                Descriptor(data) == originalData, "recovery retries reversal and preserves the last approved revision");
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

sealed class TestFailure(bool failReversal = false) : IWindowsAdapter
{
    public string Name => "failure-fixture";
    public string Prepare(Policy? previous, string? settings, Policy? next) => "fixture";
    public bool Reversed { get; private set; }
    public void Change(Policy? previous, Policy? next, string settings, bool reverse)
    {
        if (reverse && failReversal) throw new InvalidOperationException("Synthetic rollback failure");
        Reversed = reverse;
    }
    public void Verify(Policy policy, string settings) => throw new InvalidOperationException("Synthetic verification failure");
}
