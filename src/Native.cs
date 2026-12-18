using System.Runtime.InteropServices;
using System.Text;
namespace Sillguard;

internal static unsafe class Native
{
    // Native x64 layouts. Do not use these definitions for a 32-bit launcher.
    [StructLayout(LayoutKind.Explicit, Size = 144)]
    internal struct Limits
    {
        [FieldOffset(16)] public uint Flags;
        [FieldOffset(40)] public uint Active;
    }
    [StructLayout(LayoutKind.Explicit, Size = 112)]
    internal struct Startup
    {
        [FieldOffset(0)] public uint Size;
        [FieldOffset(104)] public nint Attributes;
    }
    [StructLayout(LayoutKind.Sequential)]
    internal struct Capabilities { public nint Sid, Groups; public uint Count, Reserved; }
    [StructLayout(LayoutKind.Sequential)]
    internal struct ProcessInfo { public nint Process, Thread; public uint Pid, Tid; }

    const string K = "kernel32.dll", A = "advapi32.dll", U = "userenv.dll";
    [DllImport(U, CharSet = CharSet.Unicode, ExactSpelling = true)] internal static extern int CreateAppContainerProfile(string name, string display, string description, nint caps, uint count, out nint sid);
    [DllImport(U, CharSet = CharSet.Unicode, ExactSpelling = true)] internal static extern int DeriveAppContainerSidFromAppContainerName(string name, out nint sid);
    [DllImport(U, CharSet = CharSet.Unicode, ExactSpelling = true)] internal static extern int DeleteAppContainerProfile(string name);
    [DllImport(A, SetLastError = true)] internal static extern bool CreateRestrictedToken(nint token, uint flags, uint count, void* sids, uint privilegeCount, nint privileges, uint restrictedCount, nint restricted, out nint output);
    [DllImport(A)] internal static extern nint FreeSid(nint sid);
    [DllImport(A)] internal static extern bool EqualSid(nint a, nint b);
    [DllImport(A, SetLastError = true)] internal static extern bool OpenProcessToken(nint process, uint access, out nint token);
    [DllImport(A, SetLastError = true)] internal static extern bool GetTokenInformation(nint token, int type, void* data, uint size, out uint used);
    [DllImport(A, SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)] internal static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text, uint revision, out nint descriptor, nint size);
    [DllImport(A, SetLastError = true)] internal static extern bool GetSecurityDescriptorSacl(nint descriptor, out bool present, out nint sacl, out bool defaulted);
    [DllImport(A, CharSet = CharSet.Unicode, ExactSpelling = true)] internal static extern uint SetNamedSecurityInfoW(string path, int type, uint info, nint owner, nint group, nint dacl, nint sacl);
    [DllImport(K)] internal static extern nint LocalFree(nint p);
    [DllImport(K, SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)] internal static extern nint CreateJobObjectW(nint attr, string? name);
    [DllImport(K, SetLastError = true)] internal static extern bool SetInformationJobObject(nint job, int kind, void* info, uint length);
    [DllImport(K, SetLastError = true)] internal static extern bool InitializeProcThreadAttributeList(nint list, int count, uint flags, ref nuint size);
    [DllImport(K, SetLastError = true)] internal static extern bool UpdateProcThreadAttribute(nint list, uint flags, nuint key, void* value, nuint size, nint prev, nint length);
    [DllImport(K)] internal static extern void DeleteProcThreadAttributeList(nint list);
    [DllImport(A, SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)] internal static extern bool CreateProcessAsUserW(nint token, string image, StringBuilder cmd, nint processSecurity, nint threadSecurity, bool inherit, uint flags, char* environment, string dir, ref Startup startup, out ProcessInfo process);
    [DllImport(K, SetLastError = true)] internal static extern uint ResumeThread(nint thread);
    [DllImport(K, SetLastError = true)] internal static extern uint WaitForSingleObject(nint obj, uint ms);
    [DllImport(K, SetLastError = true)] internal static extern bool GetExitCodeProcess(nint process, out uint code);
    [DllImport(K)] internal static extern bool CloseHandle(nint obj);
}
