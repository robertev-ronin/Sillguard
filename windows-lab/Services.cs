using System.ComponentModel;
using System.Runtime.InteropServices;
using Sillguard;

internal record ServiceState(string Name, string Image, string Account, uint SidType, string[] Privileges);
internal record ServiceChange(ServiceState Baseline, ServiceState Before, ServiceState After);

// Only SCM-managed passwordless identities are eligible. ImagePath, start mode and the binary stay intact.
internal static unsafe class Services
{
    const string Adv = "advapi32.dll";
    [DllImport(Adv, SetLastError = true)] static extern nint OpenSCManagerW(nint machine, nint database, uint access);
    [DllImport(Adv, SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)] static extern nint OpenServiceW(nint scm, string name, uint access);
    [DllImport(Adv, SetLastError = true)] static extern bool CloseServiceHandle(nint h);
    [DllImport(Adv, SetLastError = true)] static extern bool QueryServiceStatus(nint h, byte* info);
    [DllImport(Adv, SetLastError = true)] static extern bool QueryServiceConfigW(nint h, byte* data, int length, out int used);
    [DllImport(Adv, SetLastError = true)] static extern bool QueryServiceConfig2W(nint h, int level, byte* data, int length, out int used);
    [DllImport(Adv, SetLastError = true)] static extern bool ChangeServiceConfig2W(nint h, int level, void* data);
    [DllImport(Adv, SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
    static extern bool ChangeServiceConfigW(nint h, uint type, uint start, uint error, nint path, nint group, nint tag,
        nint dependencies, string account, nint password, nint display);
    static bool Account(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);
    static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }

    static T With<T>(string name, bool edit, Func<nint, T> action)
    {
        nint scm = OpenSCManagerW(0, 0, 1);
        Check(scm != 0);
        try
        {
            var h = OpenServiceW(scm, name, edit ? 7u : 5u);
            Check(h != 0);
            try { return action(h); } finally { CloseServiceHandle(h); }
        }
        finally { CloseServiceHandle(scm); }
    }
    static void Stopped(nint h)
    {
        byte* status = stackalloc byte[28];
        Check(QueryServiceStatus(h, status));
        if (*(uint*)(status + 4) != 1) throw new InvalidOperationException("Stop the lab service before changing or reverting it.");
    }
    public static ServiceState Inspect(string service, string expected, bool stopped = true) =>
        With(service, false, h => Read(h, service, expected, stopped));

    static ServiceState Read(nint h, string service, string expected, bool stopped)
    {
        if (stopped) Stopped(h);
        byte* info = stackalloc byte[8192];
        Check(QueryServiceConfigW(h, info, 8192, out _));
        // QUERY_SERVICE_CONFIGW x64. Require an own-process, demand-start service.
        if (*(uint*)info != 0x10 || *(uint*)(info + 4) != 3) throw new InvalidDataException("Only demand-start, own-process services are eligible.");
        string command = new string(*(char**)(info + 16));
        string account = new string(*(char**)(info + 48));
        if (!account.Equals(@"NT AUTHORITY\LocalService", StringComparison.OrdinalIgnoreCase) &&
            !account.Equals(@"NT SERVICE\" + service, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Use an existing LocalService or per-service virtual account in the lab.");
        if (!command.Equals("\"" + expected + "\"", StringComparison.OrdinalIgnoreCase)
            && !(command.Equals(expected, StringComparison.OrdinalIgnoreCase) && !expected.Contains(' ')))
            throw new InvalidDataException("SCM executable mismatch, arguments or ambiguous quoting.");
        Check(QueryServiceConfig2W(h, 5, info, 8192, out _));
        uint sid = *(uint*)info;
        Check(QueryServiceConfig2W(h, 6, info, 8192, out _));
        char* list = *(char**)info;
        List<string> names = [];
        while (list != null && *list != 0)
        {
            var name = new string(list);
            names.Add(name);
            list += name.Length + 1;
        }
        return new(service, expected, account, sid, names.ToArray());
    }

    public static void Set(ServiceChange edit, bool reverse)
    {
        var from = reverse ? edit.After : edit.Before;
        var target = reverse ? edit.Before : edit.After;
        With(target.Name, true, h =>
        {
            var actual = Read(h, target.Name, target.Image, true);
            if ((!Account(actual.Account, target.Account) && !Account(actual.Account, from.Account)) || (actual.SidType != target.SidType && actual.SidType != from.SidType)
                || (!actual.Privileges.SequenceEqual(from.Privileges) && !actual.Privileges.SequenceEqual(target.Privileges)))
                throw new InvalidOperationException("SCM settings changed externally.");
            if (actual.SidType != target.SidType)
            {
                uint type = target.SidType;
                Stopped(h);
                Check(ChangeServiceConfig2W(h, 5, &type));
            }
            if (!actual.Privileges.SequenceEqual(target.Privileges))
            {
                string privileges = string.Join('\0', target.Privileges) + "\0\0";
                fixed (char* names = privileges)
                {
                    char* pointer = names;
                    Stopped(h);
                    Check(ChangeServiceConfig2W(h, 6, &pointer));
                }
            }
            if (!Account(actual.Account, target.Account))
            {
                if (!Account(target.Account, @"NT AUTHORITY\LocalService") && !Account(target.Account, @"NT SERVICE\" + target.Name))
                    throw new InvalidOperationException("Refusing a custom service account.");
                Stopped(h);
                Check(ChangeServiceConfigW(h, uint.MaxValue, uint.MaxValue, uint.MaxValue, 0, 0, 0, 0, target.Account, 0, 0));
            }
            if (!Same(Read(h, target.Name, target.Image, true), target)) throw new InvalidDataException("SCM verification failed.");
            return 0;
        });
    }
    public static bool Same(ServiceState a, ServiceState b) => a.Name == b.Name && Account(a.Account, b.Account) && a.Image == b.Image &&
        a.SidType == b.SidType && a.Privileges.SequenceEqual(b.Privileges);
}
