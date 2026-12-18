using System.Runtime.InteropServices;
using Sillguard;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Net;
using System.Buffers.Binary;

internal record Bank(Guid Layer, Guid[] Keys, AleFilter[] Rules)
{
    public static Bank Create(Policy p)
    {
        var rules = Wfp.Plan(p).Select(r => r with { Identity = Paths.Sid(p, p.Components.Single(c => c.Id == r.Component)) }).ToArray();
        if (rules.Length > 128) throw new InvalidDataException("Limit WindowsLab to 128 filters per policy.");
        return new(Guid.NewGuid(), rules.Select(_ => Guid.NewGuid()).ToArray(), rules);
    }
}

// WindowsLab uses an independent persistent sublayer per active revision.
// Every removal uses the keys recorded by the original installation.
internal static unsafe class Filters
{
    const string Dll = "fwpuclnt.dll";
    [StructLayout(LayoutKind.Explicit, Size = 72)]
    struct Sub
    {
        [FieldOffset(0)] public Guid Key;
        [FieldOffset(16)] public char* Name;
        [FieldOffset(32)] public uint Flags;
        [FieldOffset(64)] public ushort Weight;
    }
    [DllImport(Dll)] static extern uint FwpmEngineOpen0(nint server, int auth, nint identity, nint session, out nint handle);
    [DllImport(Dll)] static extern uint FwpmEngineClose0(nint handle);
    [DllImport(Dll)] static extern uint FwpmTransactionBegin0(nint handle, uint flags);
    [DllImport(Dll)] static extern uint FwpmTransactionAbort0(nint handle);
    [DllImport(Dll)] static extern uint FwpmTransactionCommit0(nint handle);
    [DllImport(Dll)] static extern uint FwpmSubLayerAdd0(nint handle, Sub* sub, nint sd);
    [DllImport(Dll)] static extern uint FwpmSubLayerDeleteByKey0(nint handle, in Guid key);
    [DllImport(Dll)] static extern uint FwpmFilterGetByKey0(nint handle, in Guid key, out nint filter);
    [DllImport(Dll)] static extern uint FwpmFilterDeleteByKey0(nint handle, in Guid key);
    [DllImport(Dll)] static extern void FwpmFreeMemory0(ref nint ptr);

    static void Check(uint rc)
    {
        if (rc != 0) throw new InvalidOperationException($"Windows Filtering Platform error 0x{rc:X8}.");
    }
    static void Transaction(bool readOnly, Action<nint> body)
    {
        Check(FwpmEngineOpen0(0, 10, 0, 0, out var engine));
        try
        {
            Check(FwpmTransactionBegin0(engine, readOnly ? 1u : 0u));
            bool open = true;
            try
            {
                body(engine);
                Check(readOnly ? FwpmTransactionAbort0(engine) : FwpmTransactionCommit0(engine));
                open = false;
            }
            finally { if (open) FwpmTransactionAbort0(engine); }
        }
        finally { FwpmEngineClose0(engine); }
    }
    static bool Matches(Wfp.Filter* filter, AleFilter row)
    {
        // Windows can reorder equalities. Check the typed values by field key.
        var seen = new HashSet<Guid>();
        for (int i = 0; i < filter->Count; i++)
        {
            var c = filter->Conditions[i];
            if (c.Match != 0 || !seen.Add(c.Key)) return false;
            if (c.Key == new Guid("71bc78fa-f17c-4997-a602-6abb261f351c"))
            {
                if (c.Type != 13 || new SecurityIdentifier((nint)c.Value).Value != row.Identity) return false;
            }
            else if (c.Key == new Guid("af043a0a-b34d-4f86-979c-c90371af6e66"))
            {
                if (c.Type != 14) return false;
                var blob = (Wfp.Blob*)c.Value;
                if (blob->Length > 65536) return false;
                var raw = new ReadOnlySpan<byte>(blob->Data, (int)blob->Length).ToArray();
                var acl = new RawSecurityDescriptor(raw, 0).DiscretionaryAcl;
                if (acl?.Count != 1 || acl[0] is not CommonAce ace || ace.AceType != AceType.AccessAllowed ||
                    ace.AccessMask != 1 || ace.SecurityIdentifier.Value != row.Identity) return false;
            }
            else if (row.Action != "permit") return false;
            else if (c.Key == new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045"))
            {
                var ip = IPAddress.Parse(row.Peer!).GetAddressBytes();
                if (ip.Length == 4 ? c.Type != 3 || (uint)c.Value != BinaryPrimitives.ReadUInt32BigEndian(ip)
                    : c.Type != 11 || !new ReadOnlySpan<byte>((void*)c.Value, 16).SequenceEqual(ip)) return false;
            }
            else if (c.Key == new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"))
            {
                if (c.Type != 1 || (byte)c.Value != (row.Protocol == "tcp" ? 6 : 17)) return false;
            }
            else if (c.Key == (row.LocalPort.HasValue ? new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b") : new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b")))
            {
                if (c.Type != 2 || (ushort)c.Value != (row.RemotePort ?? row.LocalPort)) return false;
            }
            else return false;
        }
        return seen.Contains(row.Identity.StartsWith("S-1-5-80-", StringComparison.Ordinal)
            ? new Guid("af043a0a-b34d-4f86-979c-c90371af6e66") : new Guid("71bc78fa-f17c-4997-a602-6abb261f351c"));
    }
    public static void TestReadback()
    {
        string[] identities = ["S-1-15-2-19283746-29283746-39283746-49283746-59283746-69283746-79283746",
            "S-1-5-80-10000001-10000002-10000003-10000004-10000005"];
        var rows = identities.SelectMany(id => new AleFilter[]{
            new("fixture",id,"ALE_AUTH_CONNECT_V4","permit","192.0.2.20","tcp",42100),
            new("fixture",id,"ALE_AUTH_RECV_ACCEPT_V6","permit","2001:db8::8","udp",null,5421),
            new("fixture",id,"ALE_AUTH_CONNECT_V6","block"),
            new("fixture",id,"ALE_AUTH_RECV_ACCEPT_V4","block")
        }).ToArray();
        Wfp.Preflight(rows, (engine, layer, keys) =>
        {
            if (!Present(engine, new Bank(layer, keys, rows), false)) throw new InvalidDataException("Preflight objects missing.");
        });
    }
    static bool Present(nint engine, Bank bank, bool persistent = true)
    {
        int found = 0;
        for (int i = 0; i < bank.Keys.Length; i++)
        {
            uint status = FwpmFilterGetByKey0(engine, bank.Keys[i], out var ptr);
            if (status == 0x80320003) continue;
            Check(status);
            try
            {
                var f = (Wfp.Filter*)ptr;
                var row = bank.Rules[i];
                bool permit = row.Action == "permit";
                if (f->Key != bank.Keys[i] || f->Sublayer != bank.Layer || f->Layer != Wfp.Layers[row.Layer] ||
                    (f->Flags & 0x21) != (persistent ? 1 : 0) || f->Action != (permit ? 0x1002 : 0x1001) || f->Count != (permit ? 4 : 1) || f->WeightType != 1 || f->Weight != (permit ? 15 : 0) || !Matches(f, row))
                    throw new InvalidDataException("Unexpected WFP filter or disabled object.");
                found++;
            }
            finally { FwpmFreeMemory0(ref ptr); }
        }
        if (found != 0 && found != bank.Keys.Length) throw new InvalidDataException("Partial WFP configuration. Inspect before recovery.");
        return found > 0;
    }
    public static void Verify(Bank bank) => Transaction(true, engine =>
    {
        if (!Present(engine, bank)) throw new InvalidDataException("Expected persistent Windows filters are missing.");
    });
    public static void Swap(Bank? old, Bank? next, bool recovering) => Transaction(false, engine =>
    {
        bool hasOld = old != null && Present(engine, old);
        bool hasNext = next != null && Present(engine, next);
        if (recovering && !hasOld && (next == null || hasNext)) return;
        if ((old != null && !hasOld) || hasNext) throw new InvalidDataException("Unexpected Windows filter state.");
        if (old != null)
        {
            foreach (var key in old.Keys) Check(FwpmFilterDeleteByKey0(engine, key));
            Check(FwpmSubLayerDeleteByKey0(engine, old.Layer));
        }
        if (next != null) fixed (char* label = "Sillguard WindowsLab")
        {
            var sub = new Sub { Key = next.Layer, Name = label, Weight = 0x4000, Flags = 1 };
            Check(FwpmSubLayerAdd0(engine, &sub, 0));
            for (int i = 0; i < next.Keys.Length; i++)
                Wfp.Stage(engine, sub.Key, next.Rules[i], label, next.Keys[i], true);
            if (!Present(engine, next)) throw new InvalidDataException("New Windows filters failed verification.");
        }
    });
}
