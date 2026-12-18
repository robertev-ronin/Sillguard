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
    public static RunResult Run(Policy p, int seconds) => Launch(p, seconds, null);

    // A test may provision synthetic resources before the restricted token exists.
    internal static unsafe RunResult Launch(Policy p, int seconds, Func<string, SecurityIdentifier, string>? fixture)
    {
        var plan = Compiler.Compile(p);
        if (!plan.CanApply || p.Mode != "enforce") throw new InvalidOperationException("A supported enforce policy is required.");
        if (seconds is < 1 or > 3600) throw new InvalidDataException("Choose 1–3600 seconds.");
        var c = p.Components.Single();
        using var source = Store.VerifiedImage(c);
        string profile = Compiler.Profile(p, c);
        int hr = CreateAppContainerProfile(profile, profile, "Sillguard offline application", 0, 0, out var sid);
        bool created = hr == 0;
        if ((uint)hr == 0x800700B7) hr = DeriveAppContainerSidFromAppContainerName(profile, out sid);
        Marshal.ThrowExceptionForHR(hr);
        try
        {
            var identity = new SecurityIdentifier(sid);
            string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Sillguard", "Runs");
            Directory.CreateDirectory(root);
            for (DirectoryInfo? parent = new(root); parent != null; parent = parent.Parent)
                if (parent.Attributes.HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException("Reparse point in staging root.");
            string dir = Path.Combine(root, Guid.NewGuid().ToString("N"));
            string user = WindowsIdentity.GetCurrent().User!.Value;
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm($"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{user})(A;;GRGX;;;{identity.Value})");
            new DirectoryInfo(dir).Create(security);
            string image = Path.Combine(dir, "app.exe");
            using (var file = new FileStream(image, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                source.CopyTo(file);
            Grant(image, identity, FileSystemRights.ReadAndExecute);
            using var locked = Store.VerifiedImage(c with { Image = image });
            foreach (var r in c.Rules.Where(r => r.Access == "write"))
            {
                string target = Path.Combine(dir, r.Target[5..]);
                using (new FileStream(target, FileMode.CreateNew, FileAccess.Write)) { }
                Grant(target, identity, FileSystemRights.WriteData | FileSystemRights.AppendData |
                    FileSystemRights.ReadAttributes | FileSystemRights.Synchronize);
                LowLabel(target);
            }
            string args = fixture?.Invoke(dir, identity) ?? "";
            uint code = Start(image, dir, args, sid, seconds);
            return new(p.Id, p.Revision, identity.Value, dir, code);
        }
        finally
        {
            FreeSid(sid);
            if (created && fixture != null) Marshal.ThrowExceptionForHR(DeleteAppContainerProfile(profile));
        }
    }

    static void Grant(string path, SecurityIdentifier sid, FileSystemRights rights)
    {
        var file = new FileInfo(path);
        var acl = file.GetAccessControl();
        acl.AddAccessRule(new FileSystemAccessRule(sid, rights, AccessControlType.Allow));
        file.SetAccessControl(acl);
    }

    static void Check(bool ok, string step)
    {
        if (!ok)
        {
            var error = new Win32Exception(Marshal.GetLastWin32Error());
            throw new Win32Exception(error.NativeErrorCode, $"{step} failed. {error.Message}");
        }
    }

    static void LowLabel(string file)
    {
        Check(ConvertStringSecurityDescriptorToSecurityDescriptorW("S:(ML;;NW;;;LW)", 1, out var descriptor, 0), "Low label");
        try
        {
            Check(GetSecurityDescriptorSacl(descriptor, out bool present, out var sacl, out _) && present, "Read label");
            var error = SetNamedSecurityInfoW(file, 1, 0x10, 0, 0, 0, sacl);
            if (error != 0) throw new Win32Exception((int)error);
        }
        finally { LocalFree(descriptor); }
    }

    static unsafe uint Start(string image, string dir, string args, nint sid, int seconds)
    {
        var job = CreateJobObjectW(0, null);
        Check(job != 0, "Create job");
        try
        {
            // JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            var limits = new Limits { Flags = 0x2008, Active = 1 };
            Check(SetInformationJobObject(job, 9, &limits, (uint)sizeof(Limits)), "Limit job");
            nuint size = 0;
            InitializeProcThreadAttributeList(0, 3, 0, ref size);
            var list = Marshal.AllocHGlobal(checked((int)size));
            bool initialized = false;
            try
            {
                Check(InitializeProcThreadAttributeList(list, 3, 0, ref size), "Initialize process attributes");
                initialized = true;
                var caps = new Capabilities { Sid = sid };
                Check(UpdateProcThreadAttribute(list, 0, 0x20009, &caps, (nuint)sizeof(Capabilities), 0, 0), "Set AppContainer");
                uint denyChild = 1;
                Check(UpdateProcThreadAttribute(list, 0, 0x2000E, &denyChild, sizeof(uint), 0, 0), "Deny children");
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
                        VerifyToken(pi.Process, sid);
                        Check(ResumeThread(pi.Thread) != uint.MaxValue, "Resume process");
                        uint status = WaitForSingleObject(pi.Process, checked((uint)seconds * 1000));
                        if (status == 258) throw new TimeoutException("Run exceeded its deadline. Closing the job.");
                        Check(status == 0, "Wait for process");
                        Check(GetExitCodeProcess(pi.Process, out uint code), "Read exit status");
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

    static unsafe void VerifyToken(nint process, nint expected)
    {
        Check(OpenProcessToken(process, 10, out var token), "Open child token");
        try
        {
            byte* data = stackalloc byte[4096];
            Check(GetTokenInformation(token, 29, data, 4096, out _) && *(uint*)data == 1, "Verify AppContainer");
            Check(GetTokenInformation(token, 31, data, 4096, out _) && *(nint*)data != 0 && EqualSid(*(nint*)data, expected), "Verify package SID");
            Check(GetTokenInformation(token, 30, data, 4096, out _) && *(uint*)data == 0, "Verify empty capabilities");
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
