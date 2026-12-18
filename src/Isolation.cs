using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using static Sillguard.Native;

namespace Sillguard;

public record RunResult(string Id, int Revision, string PackageSid, string Directory, uint ExitCode);
public static class Isolation
{
    internal static unsafe RunResult Launch(Policy p, int seconds, Func<string, SecurityIdentifier, string>? fixture, string? target = null, bool windowsDeployment = false)
    {
        if (!Compiler.Compile(p, windowsDeployment).CanApply || p.Mode != "enforce") throw new InvalidOperationException("A supported active policy is required.");
        if (seconds is < 1 or > 86400) throw new InvalidDataException("Choose 1-86400 seconds.");
        string image = target == null ? p.Components.Single(c => c.Kind == "app").Image : Path.GetFullPath(target);
        var c = Paths.Match(p, image) ?? throw new InvalidDataException("No unique directory binding for this image.");
        if (c.Kind != "app") throw new InvalidDataException("Only SCM may start a registered service.");
        using var locked = Paths.Open(image, false);
        string dir = Path.GetDirectoryName(image)!;
        using var caller = WindowsIdentity.GetCurrent();
        if (p.LaunchRunnerSid != null) DesktopLaunch.CheckRunner(p, caller);
        if (p.DenyExecuteFor?.Contains(caller.User!.Value) == true)
            throw new InvalidOperationException("This Windows account is denied execution. Use a separate authorized launch account.");
        var profile = Compiler.Profile(p, c);
        int hr = CreateAppContainerProfile(profile, profile, "Sillguard managed application", 0, 0, out var sid);
        bool created = hr == 0;
        if ((uint)hr == 0x800700B7) hr = DeriveAppContainerSidFromAppContainerName(profile, out sid);
        Marshal.ThrowExceptionForHR(hr);
        try
        {
            var identity = new SecurityIdentifier(sid);
            if (identity.Value != Paths.Sid(p, c)) throw new InvalidOperationException("Profile identity mismatch.");
            string args = fixture?.Invoke(dir, identity) ?? "";
            uint code = Start(image, dir, args, sid, seconds, c.Children == "inherit", windowsDeployment && c.Rules.Any(r => r.Kind == "network"), c.Rules.Any(r => r.Kind == "network" && r.Access == "inbound"));
            return new(p.Id, p.Revision, identity.Value, dir, code);
        }
        finally
        {
            FreeSid(sid);
            if (created && fixture != null) Marshal.ThrowExceptionForHR(DeleteAppContainerProfile(profile));
        }
    }

    static void Check(bool ok, string step)
    {
        if (!ok)
        {
            var error = new Win32Exception(Marshal.GetLastWin32Error());
            throw new Win32Exception(error.NativeErrorCode, $"{step} failed. {error.Message}");
        }
    }

    static unsafe uint Start(string image, string dir, string args, nint sid, int seconds, bool inherit, bool network, bool inbound)
    {
        var job = CreateJobObjectW(0, null);
        Check(job != 0, "Create job");
        try
        {
            // JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            var limits = new Limits { Flags = inherit ? 0x2000u : 0x2008u, Active = inherit ? 0u : 1u };
            Check(SetInformationJobObject(job, 9, &limits, (uint)sizeof(Limits)), "Limit job");
            nuint size = 0;
            InitializeProcThreadAttributeList(0, inherit ? 2 : 3, 0, ref size);
            var list = Marshal.AllocHGlobal(checked((int)size));
            bool initialized = false;
            try
            {
                Check(InitializeProcThreadAttributeList(list, inherit ? 2 : 3, 0, ref size), "Initialize process attributes");
                initialized = true;
                var caps = new Capabilities { Sid = sid };
                // Internet client or client/server, plus private networks. WindowsLab verifies filters first.
                byte* capabilityBytes = stackalloc byte[64];
                nint* groups = stackalloc nint[4];
                if (network)
                {
                    string[] ids = [inbound ? "S-1-15-3-2" : "S-1-15-3-1", "S-1-15-3-3"];
                    for (int i = 0; i < 2; i++)
                    {
                        var cap = new SecurityIdentifier(ids[i]);
                        var binary = new byte[cap.BinaryLength];
                        cap.GetBinaryForm(binary, 0);
                        groups[i * 2] = (nint)(capabilityBytes + i * 32);
                        groups[i * 2 + 1] = 4;
                        Marshal.Copy(binary, 0, groups[i * 2], binary.Length);
                    }
                    caps.Count = 2;
                    caps.Groups = (nint)groups;
                }
                Check(UpdateProcThreadAttribute(list, 0, 0x20009, &caps, (nuint)sizeof(Capabilities), 0, 0), "Set AppContainer");
                uint denyChild = 1;
                if (!inherit) Check(UpdateProcThreadAttribute(list, 0, 0x2000E, &denyChild, sizeof(uint), 0, 0), "Deny children");
                Check(UpdateProcThreadAttribute(list, 0, 0x2000D, &job, (nuint)sizeof(nint), 0, 0), "Bind job");
                var si = new Startup { Size = (uint)sizeof(Startup), Attributes = list };
                var cmd = new StringBuilder($"\"{image}\" {args}");
                var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                var environment = $"APPDATA={roaming}\0LOCALAPPDATA={local}\0SystemRoot={windows}\0TEMP={dir}\0TMP={dir}\0USERPROFILE={home}\0WINDIR={windows}\0\0";
                fixed (char* env = environment)
                {
                    // EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED | CREATE_NO_WINDOW
                    using var current = WindowsIdentity.GetCurrent();
                    nint standard = 0;
                    var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                    var bytes = new byte[admins.BinaryLength];
                    admins.GetBinaryForm(bytes, 0);
                    fixed (byte* ptr = bytes)
                    {
                        nint* deny = stackalloc nint[2] { (nint)ptr, 0 };
                        // DISABLE_MAX_PRIVILEGE | LUA_TOKEN with Administrators marked deny-only.
                        Check(CreateRestrictedToken(current.Token, 5, 1, deny, 0, 0, 0, 0, out standard), "Restrict the launcher token");
                    }
                    Native.ProcessInfo pi;
                    try
                    {
                        Check(CreateProcessAsUserW(standard, image, cmd, 0, 0, false, 0x08080404, env, dir, ref si, out pi), "Create suspended AppContainer");
                    }
                    finally { if (standard != 0) CloseHandle(standard); }
                    try
                    {
                        VerifyToken(pi.Process, sid, caps);
                        var deadline = Environment.TickCount64 + seconds * 1000;
                        Check(ResumeThread(pi.Thread) != uint.MaxValue, "Resume process");
                        uint status = WaitForSingleObject(pi.Process, checked((uint)seconds * 1000));
                        if (status == 258) throw new TimeoutException("Run exceeded its deadline. Closing the job.");
                        Check(status == 0, "Wait for process");
                        Check(GetExitCodeProcess(pi.Process, out uint code), "Read exit status");
                        if (inherit) WaitForTree(job, deadline);
                        return code;
                    }
                    finally { CloseHandle(pi.Thread); CloseHandle(pi.Process); }
                }
            }
            finally
            {
                if (initialized) DeleteProcThreadAttributeList(list);
                Marshal.FreeHGlobal(list);
            }
        }
        finally { CloseHandle(job); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern unsafe bool QueryInformationJobObject(nint job, int type, void* data, uint size, nint used);

    static unsafe void WaitForTree(nint job, long deadline)
    {
        byte* data = stackalloc byte[48];
        while (true)
        {
            Check(QueryInformationJobObject(job, 1, data, 48, 0), "Inspect descendants");
            if (*(uint*)(data + 40) == 0) return;
            if (Environment.TickCount64 > deadline) throw new TimeoutException("Descendant deadline exceeded. Closing the job.");
            Thread.Sleep(50);
        }
    }
    static unsafe void VerifyToken(nint process, nint expected, Capabilities caps)
    {
        Check(OpenProcessToken(process, 10, out var token), "Open child token");
        try
        {
            byte* data = stackalloc byte[4096];
            Check(GetTokenInformation(token, 29, data, 4096, out _) && *(uint*)data == 1, "Verify AppContainer");
            Check(GetTokenInformation(token, 31, data, 4096, out _) && *(nint*)data != 0 && EqualSid(*(nint*)data, expected), "Verify package SID");
            Check(GetTokenInformation(token, 30, data, 4096, out _) && *(uint*)data == caps.Count, "Verify capability count");
            for (int i = 0; i < caps.Count; i++)
            {
                var found = *(nint*)(data + 8 + 16 * i);
                if (!EqualSid(found, ((nint*)caps.Groups)[0]) && !EqualSid(found, ((nint*)caps.Groups)[2])) throw new InvalidOperationException("Unexpected capability.");
            }
            Check(GetTokenInformation(token, 20, data, 4, out _), "Read elevation");
            var elevation = *(uint*)data;
            Check(GetTokenInformation(token, 3, data, 4096, out _), "Read privileges");
            int count = *(int*)data;
            // SeChangeNotifyPrivilege is the only retained privilege permitted.
            for (int i = 0; i < count; i++)
                if (*(uint*)(data + 4 + i * 12) != 23 || *(uint*)(data + 8 + i * 12) != 0)
                    throw new InvalidOperationException("Unexpected token privilege.");
            using var child = new WindowsIdentity(token);
            var isAdmin = new WindowsPrincipal(child).IsInRole(WindowsBuiltInRole.Administrator);
            Check(GetTokenInformation(token, 25, data, 4096, out _), "Read integrity");
            var level = new SecurityIdentifier(*(nint*)data).Value;
            if (elevation != 0 || isAdmin) throw new InvalidOperationException("Refusing an elevated child.");
            if (level != "S-1-16-4096" && level != "S-1-16-0") throw new InvalidOperationException("Expected low integrity.");
        }
        finally { CloseHandle(token); }
    }
}
