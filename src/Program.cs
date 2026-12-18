using Sillguard;
using System.Runtime.CompilerServices;
using System.Text;
[assembly: InternalsVisibleTo("Sillguard.Tests")]

Console.OutputEncoding = Encoding.UTF8;
try
{
    if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
        throw new PlatformNotSupportedException("Use Windows x64.");
    var store = new Store();
    Policy FilePolicy(string path) => Codec.Parse(File.ReadAllText(path));
    static void Print<T>(T obj) => Console.WriteLine(Codec.Print(obj));
    switch (args)
    {
        case ["scan"]: Print(Discovery.Scan()); break;
        case ["new", var id, var image]: Print(Discovery.Enroll(id, image)); break;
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
        case ["run", var id, var timeout]:
            {
                var run = Isolation.Run(store.Load(id), int.Parse(timeout));
                Print(run);
                return run.ExitCode == 0 ? 0 : 3;
            }
        case ["studio"]: await Studio.Serve(false); break;
        case ["studio", "--open"]: await Studio.Serve(false, true); break;
        case ["studio", "--demo", "--open"]: await Studio.Serve(true, true); break;
        case ["studio", "--demo"]: await Studio.Serve(true); break;
        default:
            Console.Error.WriteLine("""
                Sillguard 0.1   /   Windows x64
                studio [--demo] [--open]              Start the local editor, optionally open the browser
                scan                                  Inventory processes, services and TCP peers
                new ID IMAGE                          Pin a local EXE in an audit draft
                service POLICY ID NAME IMAGE          Add a service to a draft
                learn POLICY COMPONENT PID SECONDS    Sample TCP peers for a single matching process
                import POLICY COMPONENT PID CSV       Read a Process Monitor CSV
                explain POLICY OBSERVATIONS           Compare evidence with exact rules
                wfp-plan POLICY                       Preview IPv4 and IPv6 ALE filters
                wfp-check POLICY                      Stage then abort a Windows filtering transaction
                plan POLICY                           Review fingerprint and enforcement gaps
                apply POLICY --approve DIGEST         Commit reviewed revision as administrator
                history ID | show ID                  Inspect applied revisions or current JSON
                rollback ID REVISION                  Prepare a new revision from history
                run ID SECONDS                        Start current enforce revision in AppContainer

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
