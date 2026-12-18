using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Sillguard;

public record Policy(int Schema, string Id, string Name, int Revision, string Mode, Component[] Components, string[]? DenyExecuteFor = null, string? LaunchRunnerSid = null);
public record Component(string Id, string Kind, string Image, string[] Roots, string[] Executables,
    string Children, string[] Privileges, Rule[] Rules, string? ServiceName = null, string? RunAs = null);
public record Rule(string Kind, string Access, string Target, string? Protocol = null,
    int? Port = null, DateTimeOffset? ExpiresUtc = null);
public record Observation(string Component, Rule Rule, string Source, int Count = 1);
public record Finding(string Component, Rule Rule, int Count, string Decision, string Reason);
public record Plan(string Id, int Revision, string Mode, string Digest, string[] Blockers, string[] DenyExecuteFor,
    object[] Identities, int Rules, string? LaunchRunnerSid)
{
    public bool CanApply => Mode != "enforce" || Blockers.Length == 0;
}

public static class Codec
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.General)
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        AllowDuplicateProperties = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };
    public static string Print<T>(T value) => JsonSerializer.Serialize(value, Json);
    public static T Read<T>(string s) => JsonSerializer.Deserialize<T>(s, Json)
        ?? throw new InvalidDataException("Empty JSON value.");
    public static Policy Parse(string text)
    {
        if (text.Length > 2_000_000) throw new InvalidDataException("Policy exceeds 2 MB.");
        var p = Read<Policy>(text);
        Compiler.Validate(p);
        return p;
    }
    public static string Hash(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    public static string Digest(Policy p) => Hash(Print(p));
}

public static class Compiler
{
    static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidDataException(message);
    }
    public static void CheckId(string id) => Require(Regex.IsMatch(id, @"\A[a-z][a-z0-9-]{0,47}\z")
        && !Regex.IsMatch(id, @"^(con|prn|aux|nul|com[0-9]|lpt[0-9])$"), "Use a lowercase ID of 1–48 letters, digits or hyphens starting with a letter.");
    static bool Safe(string s) => !string.IsNullOrWhiteSpace(s) && s.Length <= 1024 && !s.Any(char.IsControl) && s == s.Trim();
    public static bool LocalPath(string s) => Safe(s) && Regex.IsMatch(s, @"\A[A-Za-z]:\\[^:*?""<>|/]+\z")
        && Path.GetFullPath(s) == s && s.Split('\\').Skip(1).All(x => x.Length > 0 && !x.EndsWith('.') && !x.EndsWith(' ') && !Regex.IsMatch(x, @"(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)"));
    public static void Validate(Policy p)
    {
        CheckId(p.Id);
        Require(p.Schema == 2 && p.Revision > 0 && Safe(p.Name) && p.Name.Length <= 100, "Expected schema 2, positive revision and a display name.");
        Require(p.Mode is "audit" or "enforce" or "disabled", "Mode must be audit, enforce or disabled.");
        Require(p.Components.Length is > 0 and <= 64 && p.Components.All(c => c != null), "Provide 1–64 components.");
        Require(p.Components.Count(c => c.Kind == "app") == 1, "A policy needs exactly one app.");
        if (p.DenyExecuteFor is { } deny)
        {
            Require(deny.Length <= 32 && deny.All(x => x != null && Regex.IsMatch(x, @"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z") &&
                new System.Security.Principal.SecurityIdentifier(x).Value == x) && deny.Distinct().Count() == deny.Length,
                "Provide unique account SIDs for the optional execution restriction.");
        }
        if (p.LaunchRunnerSid is { } runner)
        {
            Require(p.DenyExecuteFor is { Length: > 0 } && !p.DenyExecuteFor.Contains(runner) &&
                Regex.IsMatch(runner, @"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z") &&
                new System.Security.Principal.SecurityIdentifier(runner).Value == runner,
                "Use a separate standard launch account SID and at least one account denied direct execution.");
        }
        var ids = new HashSet<string>();
        var services = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in p.Components)
        {
            CheckId(c.Id);
            Require(ids.Add(c.Id), "Duplicate component ID.");
            Require(c.Kind == "app" ? c.ServiceName == null : c.Kind == "service" && c.ServiceName != null &&
                Safe(c.ServiceName) && Regex.IsMatch(c.ServiceName, @"\A[^\\/]{1,256}\z") && services.Add(c.ServiceName), "Use app or service with a unique serviceName.");
            Require(c.RunAs == null || c.Kind == "service" && c.RunAs is "localService" or "virtualAccount",
                "Only a service may request localService or virtualAccount.");
            Require(LocalPath(c.Image) && c.Image.EndsWith(".exe", StringComparison.OrdinalIgnoreCase), $"{c.Id} needs an absolute local EXE path.");
            Require(c.Roots.Length is > 0 and <= 32 && c.Roots.All(x => x != null && LocalPath(x)), "Use 1-32 absolute local install directories.");
            Require(c.Executables.Length <= 256 && c.Executables.All(x => x != null && LocalPath(x) && x.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)), "Invalid associated executable.");
            Require(c.Executables.Prepend(c.Image).All(x => c.Roots.Any(root => Paths.Below(x, root))), "Each executable must be under its component's directories.");
            Require(c.Executables.Prepend(c.Image).Distinct(StringComparer.OrdinalIgnoreCase).Count() == c.Executables.Length + 1, "Duplicate executable.");
            Require(c.Roots.Distinct(StringComparer.OrdinalIgnoreCase).Count() == c.Roots.Length, "Duplicate directory.");
            Require(c.Children is "deny" or "inherit", "Children must be deny or inherit.");
            Require(c.Privileges.Length <= 64 && c.Privileges.All(v => v != null && Regex.IsMatch(v, @"\ASe[A-Za-z]+Privilege\z")), "Invalid privilege.");
            Require(c.Rules.Length <= 1024 && c.Rules.All(r => r != null), "Too many or null rules.");
            var distinct = new HashSet<Rule>();
            foreach (var r in c.Rules)
            {
                ValidateRule(r);
                Require(distinct.Add(r with { ExpiresUtc = null }), $"Duplicate rule for {r.Target}.");
            }
        }
    }
    public static void ValidateRule(Rule r)
    {
        Require(Safe(r.Target) && r.Target.IndexOfAny(['*', '?']) < 0, "An exact target is required.");
        if (r.Kind != "network") Require(r.Port == null && r.Protocol == null, "Only network rules take a port or protocol.");
        Require(r.Kind switch
        {
            "network" => r.Access is "outbound" or "inbound" && r.Protocol is "tcp" or "udp"
                && r.Port is >= 1 and <= 65535 && IPAddress.TryParse(r.Target, out var ip)
                && ip.ToString() == r.Target && !r.Target.Contains('%') && !ip.IsIPv4MappedToIPv6
                && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any),
            "file" => r.Access is "read" or "write" or "execute" && LocalPath(r.Target),
            "folder" => r.Access is "read" or "write" or "execute" && LocalPath(r.Target),
            "registry" => r.Access is "read" or "write" && Regex.IsMatch(r.Target, @"\A(HKCU|HKLM|HKCR|HKU|HKCC)\\.+"),
            "ipc" => r.Access is "pipe" or "rpc" or "com" or "broker",
            "process" => r.Access == "start" && LocalPath(r.Target),
            _ => false
        }, $"Invalid {r.Kind} / {r.Access} rule for {r.Target}. Use exact resources and canonical IP addresses.");
    }

    public static string? ServiceAccount(Component c) => c.RunAs switch
    {
        null => null,
        "localService" => @"NT AUTHORITY\LocalService",
        "virtualAccount" => @"NT SERVICE\" + c.ServiceName,
        _ => throw new InvalidDataException("Unsupported service account.")
    };

    public static string Profile(Policy p, Component c) => "Sillguard." + Codec.Hash($"{p.Id}/{c.Id}")[..32];
    public static Plan Compile(Policy p, bool windowsDeployment = false)
    {
        Validate(p);
        List<string> blockers = [];
        foreach (var c in p.Components)
        {
            void Block(string message) => blockers.Add($"{c.Id} · {message}");
            if (c.Roots.Any(DesktopLaunch.Protected) || c.Rules.Any(r => r.Kind == "folder" && DesktopLaunch.Protected(r.Target)))
                Block("Use dedicated application directories outside Windows, Microsoft and controller folders.");
            if (c.Kind == "service" && !windowsDeployment) Block("Service configuration requires the separate WindowsLab build.");
            if (c.Kind == "service" && c.Children != "inherit") Block("SCM child restrictions require a separate Windows control.");
            if (c.Privileges.Length > 0) Block("Extra privileges are unsupported.");
            foreach (var r in c.Rules)
            {
                if (r.ExpiresUtc != null) Block("Timed grants are audit-only.");
                if (r.Kind == "folder") continue;
                if (r.Kind == "network" && windowsDeployment) continue;
                Block($"{r.Kind} {r.Access} for {r.Target} is review-only here.");
            }
        }
        var roots = p.Components.SelectMany(c => c.Roots).ToArray();
        var images = p.Components.SelectMany(c => c.Executables.Prepend(c.Image)).ToArray();
        if (images.Distinct(StringComparer.OrdinalIgnoreCase).Count() != images.Length) blockers.Add("Each registered executable must have one role.");
        var all = roots.Concat(p.Components.SelectMany(c => c.Rules.Where(r => r.Kind == "folder").Select(r => r.Target))).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (all.Length > 256) blockers.Add("Limit one deployment to 256 directories.");
        if (Paths.Nested(all)) blockers.Add("Use shared or disjoint folders instead of nested grant roots.");
        return new(p.Id, p.Revision, p.Mode, Codec.Digest(p), blockers.Distinct().ToArray(), p.DenyExecuteFor ?? [],
            p.Components.Select(c => (object)new
            {
                c.Id,
                c.Kind,
                c.Image,
                c.Roots,
                c.Executables,
                c.Children,
                c.Rules,
                c.Privileges,
                sid = c.Kind == "app" ? Paths.Sid(p, c) : null,
                runAs = ServiceAccount(c),
                identity = c.Kind == "service" ? @"NT SERVICE\" + c.ServiceName : Profile(p, c)
            }).ToArray(),
            p.Components.Sum(c => c.Rules.Length), p.LaunchRunnerSid);
    }

    public static Finding[] Evaluate(Policy p, IEnumerable<Observation> input, DateTimeOffset now)
    {
        Validate(p);
        return input.GroupBy(x => (x.Component, x.Rule)).Select(g =>
        {
            var (id, r) = g.Key;
            ValidateRule(r);
            Require(r.ExpiresUtc == null && g.All(x => x.Count > 0), "Invalid observation.");
            var c = p.Components.SingleOrDefault(c => c.Id == id);
            var match = c?.Rules.SingleOrDefault(x => (x with { ExpiresUtc = null }) == r);
            if (c != null && match == null && r.Kind == "file")
                match = c.Rules.FirstOrDefault(x => x.Kind == "folder" && x.Access == r.Access && Paths.Below(r.Target, x.Target) && !(x.ExpiresUtc <= now));
            var reason = c == null ? "Unknown component" : match == null ? "No matching rule"
                : match.ExpiresUtc <= now ? "Grant expired" : match.Kind == "folder" && r.Kind == "file" ? "Directory grant" : "Exact rule";
            return new Finding(id, r, g.Sum(x => x.Count), reason is "Exact rule" or "Directory grant" ? "allow" : "deny", reason);
        }).ToArray();
    }
}
