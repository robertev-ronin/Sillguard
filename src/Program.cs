using Sillguard;
using System.Runtime.CompilerServices;
using System.Text;
[assembly: InternalsVisibleTo("Sillguard.WindowsLab")]
[assembly: InternalsVisibleTo("Sillguard.Tests")]

Console.OutputEncoding = Encoding.UTF8;
try
{
    if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
        throw new PlatformNotSupportedException("Use Windows x64.");
    var store = new Store();
    Policy FilePolicy(string path) => Codec.Parse(File.ReadAllText(path));
    static void Print<T>(T obj) => Console.WriteLine(Codec.Print(obj));
    if (DesktopLaunch.Command(args, store, null, "")) return 0;
    switch (args)
    {
        case ["scan"]: Print(Discovery.Scan()); break;
        case ["discover", var id, var image]: Print(Discovery.Discover(id, image)); break;
        case ["new", var id, var image]: Print(Discovery.Enroll(id, image)); break;
        case ["associate", var path, var image]:
            {
                var p = FilePolicy(path);
                var c = Paths.Match(p, Path.GetFullPath(image)) ?? throw new InvalidDataException("Choose an image under a registered root.");
                using var file = Paths.Open(Path.GetFullPath(image), false);
                var edited = p with { Components = p.Components.Select(i => i != c ? i : c with { Executables = [.. c.Executables, Path.GetFullPath(image)] }).ToArray() };
                Compiler.Validate(edited); Print(edited); break;
            }
        case ["resolve", var path, var image]:
            {
                var p = FilePolicy(path);
                var c = Paths.Match(p, Path.GetFullPath(image)) ?? throw new InvalidDataException("Unassigned or ambiguous image path.");
                Print(new { c.Id, c.Kind, c.Roots, c.Children, identity = c.Kind == "app" ? Compiler.Profile(p, c) : c.ServiceName });
                break;
            }
        case ["service", var path, var id, var name, var image]:
            {
                var p = FilePolicy(path);
                var c = Discovery.Enroll(id, image).Components.Single() with { Id = id, Kind = "service", ServiceName = name };
                var edited = p with { Components = [.. p.Components, c] };
                Compiler.Validate(edited);
                Print(edited);
                break;
            }
        case ["learn", var path, var id, var pid, var duration]:
            Print(Discovery.Learn(FilePolicy(path), id, int.Parse(pid), int.Parse(duration))); break;
        case ["import", var path, var id, var pid, var csv]:
            using (var input = File.OpenText(csv))
                Print(Discovery.ImportCsv(input, FilePolicy(path).Components.Single(x => x.Id == id), int.Parse(pid)));
            break;
        case ["explain", var path, var evidence]:
            Print(Compiler.Evaluate(FilePolicy(path), Codec.Read<Observation[]>(File.ReadAllText(evidence)), DateTimeOffset.UtcNow)); break;
        case ["events", var path, var minutes]: Print(WindowsEvents.Read(FilePolicy(path), int.Parse(minutes))); break;
        case ["watch", var path, var seconds]: WindowsEvents.Watch(FilePolicy(path), int.Parse(seconds)); break;
        case ["wfp-plan", var path]: Print(Wfp.Plan(FilePolicy(path))); break;
        case ["wfp-check", var path]: Print(Wfp.Check(FilePolicy(path))); break;
        case ["plan", var path]:
            {
                var plan = Compiler.Compile(FilePolicy(path));
                Print(plan);
                if (!plan.CanApply) return 2;
                break;
            }
        case ["apply", var path, "--approve", var digest]:
            Print(store.Apply(FilePolicy(path), digest)); break;
        case ["show", var id]: Print(store.Load(id)); break;
        case ["history", var id]:
            Print(Enumerable.Range(1, store.Head(id)).Select(n =>
            {
                var entry = store.Inspect(id, n);
                return new { entry.AppliedUtc, entry.ApprovedBySid, entry.Digest, entry.Policy.Revision, entry.Policy.Mode };
            })); break;
        case ["rollback", var id, var revision]: Print(store.Rollback(id, int.Parse(revision))); break;
        case ["shortcuts", var id, var folder]: Print(Shortcuts.Create(store, id, folder, Environment.ProcessPath!)); break;
        case ["status", var id]: Print(store.Status(id)); break;
        case ["recover", var id]: store.Recover(id); Print(new { id, recovered = true }); break;
        case ["disable", var id]: Print(store.Disable(id)); break;
        case ["disable", var id, "--approve", var digest]: Print(store.Apply(store.Disable(id), digest)); break;
        case ["rollback", var id, var revision, "--approve", var digest]:
            Print(store.Apply(store.Rollback(id, int.Parse(revision)), digest)); break;
        case ["run", var id, var timeout, .. var rest] when rest.Length <= 1:
            {
                var run = store.Run(id, int.Parse(timeout), rest.FirstOrDefault());
                Print(run);
                return run.ExitCode == 0 ? 0 : 3;
            }
        case ["studio"]: await Studio.Serve(false); break;
        case ["studio", "--open"]: await Studio.Serve(false, true); break;
        case ["studio", "--demo", "--open"]: await Studio.Serve(true, true); break;
        case ["studio", "--demo"]: await Studio.Serve(true); break;
        default:
            Console.Error.WriteLine("""
                Sillguard 0.3   /   Windows x64
                studio [--demo] [--open]              Start the local editor, optionally open the browser
                scan                                  Inventory processes, services and TCP peers
                discover ID IMAGE                     Draft an application with sibling EXEs and services
                new ID IMAGE                          Register the image and its install folder
                service POLICY ID NAME IMAGE          Add a service to a draft
                learn POLICY COMPONENT PID SECONDS    Sample TCP peers for a single matching process
                import POLICY COMPONENT PID CSV       Read a Process Monitor CSV
                explain POLICY OBSERVATIONS           Compare evidence with exact rules
                events POLICY MINUTES                 Read matching Windows Security failures
                watch POLICY SECONDS                  Stream new Windows blocks as JSON lines
                wfp-plan POLICY                       Preview IPv4 and IPv6 ALE filters
                wfp-check POLICY                      Stage then abort a Windows filtering transaction
                plan POLICY                           Review identities, rules and policy digest
                apply POLICY --approve DIGEST         Commit reviewed revision as administrator
                history ID | show ID                  Inspect applied revisions or current JSON
                rollback ID REVISION                  Prepare a new revision from history
                run ID SECONDS [EXE]                  Start a matching image in place under its identity
                associate POLICY EXE                  List another known image in a managed directory
                resolve POLICY EXE                    Find its component without running it
                shortcuts ID NEW_FOLDER               Create managed Windows shortcuts
                link-plan ID SHORTCUT                 Inspect an existing desktop or Start menu link
                link-apply ID LINK --approve DIGEST  Route the reviewed shortcut through Sillguard
                link-restore LINK                    Restore the original shortcut and verify it
                open ID IMAGE                        Open a registered app locally or request a guarded start
                listen ID [--explorer]               Accept guarded requests as the dedicated standard account
                status ID | recover ID                Verify current grants or recover a pending change
                disable ID [--approve DIGEST]         Prepare or apply removal of managed grants
                rollback ID REV --approve DIGEST      Apply the reviewed rollback directly

                Commands write JSON to stdout. Save drafts in a new file. Apply never starts an app.
                """);
            return args is [] or ["help"] or ["--help"] ? 0 : 1;
    }
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine("Sillguard refused the operation. " + ex.Message);
    return 1;
}
