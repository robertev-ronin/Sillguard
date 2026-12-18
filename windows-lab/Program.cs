using Sillguard;

try
{
    if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess) throw new PlatformNotSupportedException("Windows x64 required.");
    if (args is ["preflight-fixture"])
    {
        Filters.TestReadback();
        Console.WriteLine("PASS synthetic Windows filter readback. Eight filters staged and discarded.");
        return 0;
    }
    if (args is not ["--disposable-vm", .. var command]) throw new InvalidOperationException("Use --disposable-vm followed by plan, apply, status, run, disable, rollback or recover. See windows-lab/README.md.");
    var store = new Store();
    var adapter = new WindowsLab();
    Policy Read(string path) => Codec.Parse(File.ReadAllText(path));
    void Print(object value) => Console.WriteLine(Codec.Print(value));
    if (DesktopLaunch.Command(command, store, adapter, "--disposable-vm ")) return 0;
    switch (command)
    {
        case ["plan", var file]:
            var p = Read(file);
            var plan = Compiler.Compile(p, true);
            bool configuring = p.Mode == "enforce" && plan.CanApply;
            string operation = p.Mode switch
            {
                "audit" => "Record only",
                "disabled" => "Restore recorded folder and service settings and remove policy filters",
                _ when !plan.CanApply => "Unsupported configuration",
                _ => "Configure Windows"
            };
            Print(new { plan, operation, filters = configuring ? Wfp.Plan(p) : [], services = p.Components.Where(c => configuring && c.Kind == "service").Select(c => new { c.ServiceName, c.Image, runAs = Compiler.ServiceAccount(c) ?? "original account", restart = "Apply while stopped. Reboot for SID changes before starting the service.", sidType = "restricted", privileges = new[] { "SeChangeNotifyPrivilege" } }) });
            return plan.CanApply ? 0 : 2;
        case ["apply", var path, "--approve", var digest]: Print(store.Apply(Read(path), digest, adapter)); break;
        case ["shortcuts", var id, var folder]: Print(Shortcuts.Create(store, id, folder, Environment.ProcessPath!, "--disposable-vm ", adapter)); break;
        case ["status", var id]: Print(store.Status(id, adapter)); break;
        case ["disable", var id]: Print(store.Disable(id)); break;
        case ["disable", var id, "--approve", var digest]: Print(store.Apply(store.Disable(id), digest, adapter)); break;
        case ["rollback", var id, var revision]: Print(store.Rollback(id, int.Parse(revision))); break;
        case ["rollback", var id, var revision, "--approve", var digest]: Print(store.Apply(store.Rollback(id, int.Parse(revision)), digest, adapter)); break;
        case ["recover", var id]: store.Recover(id, adapter); Print(new { id, recovered = true }); break;
        case ["run", var id, var seconds, .. var image] when image.Length <= 1:
            var run = store.Run(id, int.Parse(seconds), image.FirstOrDefault(), adapter);
            Print(run);
            return run.ExitCode == 0 ? 0 : 3;
        default: throw new ArgumentException("Unexpected command. See windows-lab/README.md.");
    }
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}

internal record Deployment(ServiceChange[] Services, Bank? Previous = null, Bank? Active = null);

internal sealed class WindowsLab : IWindowsAdapter
{
    public string Name => "Sillguard.WindowsLab";
    public string Prepare(Policy? previous, string? settings, Policy? next)
    {
        if (previous != null && settings == null) throw new InvalidOperationException("Disable local mode before switching deployment tools.");
        var before = settings == null ? new Deployment([]) : Codec.Read<Deployment>(settings);
        if (before.Active != null) Filters.Verify(before.Active);
        var previousNames = previous?.Components.Where(x => x.Kind == "service").Select(x => x.ServiceName!).ToArray() ?? [];
        var wanted = next?.Components.Where(x => x.Kind == "service").ToArray() ?? [];
        var edits = new List<ServiceChange>();
        foreach (var name in previousNames.Union(wanted.Select(c => c.ServiceName!), StringComparer.OrdinalIgnoreCase))
        {
            var c = wanted.SingleOrDefault(x => string.Equals(x.ServiceName, name, StringComparison.OrdinalIgnoreCase));
            var existing = previousNames.Contains(name, StringComparer.OrdinalIgnoreCase)
                ? before.Services.Single(e => e.After.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) : null;
            var actual = Services.Inspect(name, c?.Image ?? existing!.After.Image);
            if (existing != null && !Services.Same(actual, existing.After)) throw new InvalidDataException("Service drift. Restore recorded configuration before proceeding.");
            var baseline = existing?.Baseline ?? actual;
            var desired = c == null ? baseline : actual with { Account = Compiler.ServiceAccount(c) ?? baseline.Account, SidType = 3, Privileges = ["SeChangeNotifyPrivilege"] };
            edits.Add(new(baseline, actual, desired));
        }
        Bank? bank = next == null ? null : Bank.Create(next);
        if (bank != null) Wfp.Preflight(bank.Rules);
        return Codec.Print(new Deployment(edits.ToArray(), before.Active, bank));
    }
    public void Change(Policy? previous, Policy? next, string settings, bool reverse)
    {
        var d = Codec.Read<Deployment>(settings);
        var old = reverse ? d.Active : d.Previous;
        var target = reverse ? d.Previous : d.Active;
        // Services must be stopped on both sides. Preserve filtering until services are restored.
        if (target != null) Filters.Swap(old, target, reverse);
        foreach (var edit in d.Services) Services.Set(edit, reverse);
        if (target == null) Filters.Swap(old, target, reverse);
    }
    public void Verify(Policy policy, string settings)
    {
        var state = Codec.Read<Deployment>(settings);
        var bank = state.Active ?? throw new InvalidDataException("Missing filter manifest.");
        if (!Bank.Create(policy).Rules.SequenceEqual(bank.Rules)) throw new InvalidDataException("Filter manifest differs from policy.");
        Filters.Verify(bank);
        foreach (var c in policy.Components.Where(c => c.Kind == "service"))
        {
            var expected = state.Services.Single(x => x.After.Name.Equals(c.ServiceName, StringComparison.OrdinalIgnoreCase)).After;
            if (!Services.Same(Services.Inspect(c.ServiceName!, c.Image, false), expected)) throw new InvalidDataException("Service settings changed.");
        }
    }
}
