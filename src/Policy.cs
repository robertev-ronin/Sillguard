using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Sillguard;

public record Policy(int Schema, string Id, string Name, int Revision, string Mode, Component[] Components);
public record Component(string Id, string Kind, string Image, string Sha256,
    string Version, string Children, string[] Privileges, Rule[] Rules, string? ServiceName = null);
public record Rule(string Kind, string Access, string Target, string? Protocol = null,
    int? Port = null, DateTimeOffset? ExpiresUtc = null);
public record Observation(string Component, Rule Rule, string Source, int Count = 1);
public record Finding(string Component, Rule Rule, int Count, string Decision, string Reason);
public record Plan(string Id, int Revision, string Mode, string Digest, string[] Blockers,
    object[] Identities, int Rules)
{
    public bool CanApply => Mode == "audit" || Blockers.Length == 0;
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
        && Path.GetFullPath(s) == s && s.Split('\\').Skip(1).All(x => x.Length > 0 && !x.EndsWith('.') && !x.EndsWith(' '));
    public static void Validate(Policy p)
    {
        CheckId(p.Id);
        Require(p.Schema == 1 && p.Revision > 0 && Safe(p.Name) && p.Name.Length <= 100, "Expected schema 1, positive revision and a display name.");
        Require(p.Mode is "audit" or "enforce", "Mode must be audit or enforce.");
        Require(p.Components.Length is > 0 and <= 64 && p.Components.All(c => c != null), "Provide 1–64 components.");
        Require(p.Components.Count(c => c.Kind == "app") == 1, "A policy needs exactly one app.");
        var ids = new HashSet<string>();
        var services = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in p.Components)
        {
            CheckId(c.Id);
            Require(ids.Add(c.Id), "Duplicate component ID.");
            Require(c.Kind == "app" ? c.ServiceName == null : c.Kind == "service" && c.ServiceName != null &&
                Safe(c.ServiceName) && services.Add(c.ServiceName), "Use app or service with a unique serviceName.");
            Require(LocalPath(c.Image) && c.Image.EndsWith(".exe", StringComparison.OrdinalIgnoreCase), $"{c.Id} needs an absolute local EXE path.");
            Require(Regex.IsMatch(c.Sha256, @"\A[A-Fa-f0-9]{64}\z") && Safe(c.Version), $"{c.Id} needs SHA-256 and version.");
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
    public static bool Workspace(string s) => Regex.IsMatch(s, @"\Awork:[a-z][a-z0-9_-]{0,31}\.txt\z") && !Regex.IsMatch(s, @"^work:(con|prn|aux|nul|com[0-9]|lpt[0-9])\.");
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
            "file" => r.Access is "read" or "write" or "execute" && (LocalPath(r.Target) || Workspace(r.Target)),
            "registry" => r.Access is "read" or "write" && Regex.IsMatch(r.Target, @"\A(HKCU|HKLM|HKCR|HKU|HKCC)\\.+"),
            "ipc" => r.Access is "pipe" or "rpc" or "com" or "broker",
            "process" => r.Access == "start" && LocalPath(r.Target),
            _ => false
        }, $"Invalid {r.Kind} / {r.Access} rule for {r.Target}. Use exact resources and canonical IP addresses.");
    }

    public static string Profile(Policy p, Component c) => "Sillguard." + Codec.Hash($"{p.Id}/{c.Id}")[..32];
    public static Plan Compile(Policy p)
    {
        Validate(p);
        List<string> blockers = [];
        foreach (var c in p.Components)
        {
            void Block(string message) => blockers.Add($"{c.Id} · {message}");
            if (c.Kind == "service") Block("SCM enrollment requires a service adapter.");
            if (c.Children != "deny") Block("Only child denial is supported.");
            if (c.Privileges.Length > 0) Block("Extra privileges are unsupported.");
            foreach (var r in c.Rules)
            {
                if (r.ExpiresUtc != null) Block("Timed grants are audit-only.");
                if (!(r.Kind == "file" && (r.Access == "read" && r.Target == c.Image || r.Access == "write" && Workspace(r.Target))))
                    Block($"{r.Kind} {r.Access} for {r.Target} requires an additional enforcement adapter.");
            }
        }
        return new(p.Id, p.Revision, p.Mode, Codec.Digest(p), blockers.Distinct().ToArray(),
            p.Components.Select(c => (object)new { c.Id, c.Kind, profile = Profile(p, c), c.Sha256 }).ToArray(),
            p.Components.Sum(c => c.Rules.Length));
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
            var reason = c == null ? "Unknown component" : match == null ? "No matching rule"
                : match.ExpiresUtc <= now ? "Grant expired" : "Exact rule";
            return new Finding(id, r, g.Sum(x => x.Count), reason == "Exact rule" ? "allow" : "deny", reason);
        }).ToArray();
    }
}
