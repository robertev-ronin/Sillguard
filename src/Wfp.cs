using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Security.AccessControl;

namespace Sillguard;

public record AleFilter(string Component, string Identity, string Layer, string Action,
    string? Peer = null, string? Protocol = null, int? RemotePort = null, int? LocalPort = null);

// Validation uses an uncommitted transaction. This assembly deliberately has no commit import.
public static unsafe class Wfp
{
    const string Connect4 = "ALE_AUTH_CONNECT_V4", Connect6 = "ALE_AUTH_CONNECT_V6",
        Accept4 = "ALE_AUTH_RECV_ACCEPT_V4", Accept6 = "ALE_AUTH_RECV_ACCEPT_V6";
    internal static readonly Dictionary<string, Guid> Layers = new()
    {
        [Connect4] = new("c38d57d1-05a7-4c33-904f-7fbceee60e82"),
        [Connect6] = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"),
        [Accept4] = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650"),
        [Accept6] = new("a3b42c97-9f04-4672-b87e-cee9c483257f")
    };
    public static AleFilter[] Plan(Policy policy)
    {
        Compiler.Validate(policy);
        List<AleFilter> filters = [];
        foreach (var component in policy.Components)
        {
            string package = component.Kind == "service" ? @"NT SERVICE\" + component.ServiceName : Paths.Sid(policy, component);
            foreach (var r in component.Rules.Where(x => x.Kind == "network"))
            {
                if (r.ExpiresUtc != null) throw new InvalidDataException("Timed network grants need a revocation mechanism.");
                bool outbound = r.Access == "outbound", ip6 = r.Target.Contains(':');
                string layer = outbound ? ip6 ? Connect6 : Connect4 : ip6 ? Accept6 : Accept4;
                filters.Add(new(component.Id, package, layer, "permit", r.Target, r.Protocol,
                    outbound ? r.Port : null, outbound ? null : r.Port));
            }
            foreach (var layer in Layers.Keys)
                filters.Add(new(component.Id, package, layer, "block"));
        }
        return filters.ToArray();
    }

    public static object Check(Policy policy)
    {
        var rows = Plan(policy);
        Preflight(rows);
        return new { validated = rows.Length, committed = false, policy = policy.Id, revision = policy.Revision };
    }
    internal static void Preflight(AleFilter[] rows, Action<nint, Guid, Guid[]>? inspect = null)
    {
        if (rows.Length > 128) throw new InvalidDataException("Check at most 128 filters per transaction.");
        var session = new Session { Flags = 1, Timeout = 1500 }; // Dynamic
        fixed (char* name = "Sillguard preflight")
        {
            session.Name = name;
            Verify(FwpmEngineOpen0(null, 10, 0, &session, out var engine), "Open filtering engine");
            try
            {
                Verify(FwpmTransactionBegin0(engine, 0), "Begin transaction");
                try
                {
                    var sub = new Sublayer { Key = Guid.NewGuid(), Name = name, Weight = 0x4000 };
                    Verify(FwpmSubLayerAdd0(engine, &sub, 0), "Stage sublayer");
                    var keys = rows.Select(_ => Guid.NewGuid()).ToArray();
                    for (int i = 0; i < rows.Length; i++) Stage(engine, sub.Key, rows[i], name, keys[i], false);
                    inspect?.Invoke(engine, sub.Key, keys);
                }
                finally { Verify(FwpmTransactionAbort0(engine), "Abort transaction"); }
            }
            finally { Verify(FwpmEngineClose0(engine), "Close filtering engine"); }
        }
    }
    [StructLayout(LayoutKind.Sequential)]
    internal struct Blob { public uint Length; public byte* Data; }

    internal static void Stage(nint engine, Guid sub, AleFilter row, char* name, Guid key, bool persistent)
    {
        var service = row.Identity.StartsWith(@"NT SERVICE\", StringComparison.OrdinalIgnoreCase) || row.Identity.StartsWith("S-1-5-80-", StringComparison.Ordinal);
        var sid = row.Identity.StartsWith("S-") ? new SecurityIdentifier(row.Identity) :
            (SecurityIdentifier)new NTAccount(row.Identity).Translate(typeof(SecurityIdentifier));
        if (!sid.Value.StartsWith(service ? "S-1-5-80-" : "S-1-15-2-", StringComparison.Ordinal) || (service && sid.Value.Split('-').Length != 9)) throw new InvalidDataException("Unscoped identity.");
        byte[] bytes;
        if (service)
        {
            // ALE_USER_ID takes a self-relative SD with FWP_ACTRL_MATCH_FILTER, never a package condition.
            var sd = new RawSecurityDescriptor($"O:SYG:SYD:(A;;0x1;;;{sid.Value})");
            bytes = new byte[sd.BinaryLength];
            sd.GetBinaryForm(bytes, 0);
        }
        else
        {
            bytes = new byte[sid.BinaryLength];
            sid.GetBinaryForm(bytes, 0);
        }
        byte[] ip = row.Peer == null ? [] : IPAddress.Parse(row.Peer).GetAddressBytes();
        fixed (byte* identity = bytes, address = ip)
        {
            Condition* conditions = stackalloc Condition[4];
            var descriptor = new Blob { Length = (uint)bytes.Length, Data = identity };
            conditions[0] = service
                ? new Condition { Key = new("af043a0a-b34d-4f86-979c-c90371af6e66"), Type = 14, Value = (nuint)(&descriptor) }
                : new Condition { Key = new("71bc78fa-f17c-4997-a602-6abb261f351c"), Type = 13, Value = (nuint)identity };
            bool permit = row.Action == "permit";
            if (permit)
            {
                bool v4 = ip.Length == 4;
                conditions[1] = new()
                {
                    Key = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045"),
                    Type = v4 ? 3 : 11,
                    Value = v4 ? BinaryPrimitives.ReadUInt32BigEndian(ip) : (nuint)address
                };
                conditions[2] = new() { Key = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"), Type = 1, Value = row.Protocol == "tcp" ? 6u : 17u };
                conditions[3] = new()
                {
                    Key = row.LocalPort.HasValue ? new("0c1ba1af-5765-453f-af22-a8f791ac775b") : new("c35a604d-d22b-4e1a-91b4-68f674ee674b"),
                    Type = 2,
                    Value = (nuint)(row.LocalPort ?? row.RemotePort!.Value)
                };
            }
            var filter = new Filter
            {
                Key = key,
                Flags = persistent ? 1u : 0u,
                Name = name,
                Layer = Layers[row.Layer],
                Sublayer = sub,
                WeightType = 1,
                Weight = permit ? (byte)15 : (byte)0,
                Count = permit ? 4u : 1u,
                Conditions = conditions,
                Action = permit ? 0x1002u : 0x1001u
            };
            Verify(FwpmFilterAdd0(engine, &filter, 0, 0), $"Stage {row.Layer} {row.Action}");
        }
    }
    static void Verify(uint status, string operation)
    {
        if (status != 0) throw new InvalidOperationException($"{operation} failed with Windows status 0x{status:X8}.");
    }

    // Windows SDK fwpmtypes.h x64. All fields omitted from these projections are zero initialized.
    [StructLayout(LayoutKind.Explicit, Size = 72)]
    struct Session
    {
        [FieldOffset(16)] public char* Name;
        [FieldOffset(32)] public uint Flags;
        [FieldOffset(36)] public uint Timeout;
    }
    [StructLayout(LayoutKind.Explicit, Size = 72)]
    struct Sublayer
    {
        [FieldOffset(0)] public Guid Key;
        [FieldOffset(16)] public char* Name;
        [FieldOffset(64)] public ushort Weight;
    }
    [StructLayout(LayoutKind.Explicit, Size = 40)]
    internal struct Condition
    {
        [FieldOffset(0)] public Guid Key;
        [FieldOffset(16)] public int Match;
        [FieldOffset(24)] public int Type;
        [FieldOffset(32)] public nuint Value;
    }
    [StructLayout(LayoutKind.Explicit, Size = 200)]
    internal struct Filter
    {
        [FieldOffset(32)] public uint Flags;
        [FieldOffset(0)] public Guid Key;
        [FieldOffset(16)] public char* Name;
        [FieldOffset(64)] public Guid Layer;
        [FieldOffset(80)] public Guid Sublayer;
        [FieldOffset(96)] public int WeightType;
        [FieldOffset(104)] public byte Weight;
        [FieldOffset(112)] public uint Count;
        [FieldOffset(120)] public Condition* Conditions;
        [FieldOffset(128)] public uint Action;
    }
    const string Lib = "fwpuclnt.dll";
    [DllImport(Lib)] static extern uint FwpmEngineOpen0(char* server, int service, nint auth, Session* session, out nint engine);
    [DllImport(Lib)] static extern uint FwpmTransactionBegin0(nint engine, uint flags);
    [DllImport(Lib)] static extern uint FwpmSubLayerAdd0(nint engine, Sublayer* sub, nint descriptor);
    [DllImport(Lib)] static extern uint FwpmFilterAdd0(nint engine, Filter* filter, nint descriptor, nint id);
    [DllImport(Lib)] static extern uint FwpmTransactionAbort0(nint engine);
    [DllImport(Lib)] static extern uint FwpmEngineClose0(nint engine);
}
