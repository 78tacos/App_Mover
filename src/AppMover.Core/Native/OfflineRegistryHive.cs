using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace AppMover.Core.Native;

/// <summary>
/// Temporarily mounts an offline Windows Registry hive file (e.g., E:\Windows\System32\config\SOFTWARE
/// or E:\Users\Name\NTUSER.DAT) under HKLM using Win32 RegLoadKeyW / RegUnloadKeyW.
/// Requires Administrator privileges (SeRestorePrivilege + SeBackupPrivilege).
/// </summary>
public sealed class OfflineRegistryHive : IDisposable
{
    private static readonly IntPtr HKEY_LOCAL_MACHINE = new(unchecked((int)0x80000002));
    private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const uint TOKEN_QUERY = 0x0008;
    private const uint SE_PRIVILEGE_ENABLED = 0x00000002;

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID Luid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValueW(string? lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr tokenHandle,
        bool disableAllPrivileges,
        ref TOKEN_PRIVILEGES newState,
        int bufferLength,
        IntPtr previousState,
        IntPtr returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegLoadKeyW(IntPtr hKey, string lpSubKey, string lpFile);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int RegUnloadKeyW(IntPtr hKey, string lpSubKey);

    public string MountSubKeyName { get; }
    public bool IsLoaded { get; private set; }

    private OfflineRegistryHive(string subKeyName)
    {
        MountSubKeyName = subKeyName;
        IsLoaded = true;
    }

    public static OfflineRegistryHive? TryMount(string hiveFilePath)
    {
        if (!PrivilegeHelper.IsAdministrator() || !File.Exists(hiveFilePath))
            return null;

        if (!EnablePrivilege("SeRestorePrivilege") || !EnablePrivilege("SeBackupPrivilege"))
            return null;

        string mountName = $"AppMoverOffline_{Guid.NewGuid():N}";
        int res = RegLoadKeyW(HKEY_LOCAL_MACHINE, mountName, hiveFilePath);
        if (res != 0)
            return null;

        return new OfflineRegistryHive(mountName);
    }

    public RegistryKey? OpenMountedRoot()
    {
        if (!IsLoaded)
            return null;
        return RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
            .OpenSubKey(MountSubKeyName, writable: false);
    }

    public void Dispose()
    {
        if (!IsLoaded)
            return;

        IsLoaded = false;
        // Ensure finalizers close any lingering RegistryKey handles before unloading
        GC.Collect();
        GC.WaitForPendingFinalizers();
        RegUnloadKeyW(HKEY_LOCAL_MACHINE, MountSubKeyName);
    }

    private static bool EnablePrivilege(string privilegeName)
    {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out IntPtr token))
            return false;

        try
        {
            if (!LookupPrivilegeValueW(null, privilegeName, out LUID luid))
                return false;

            var tp = new TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = SE_PRIVILEGE_ENABLED
            };

            return AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        }
        finally
        {
            CloseHandle(token);
        }
    }
}
