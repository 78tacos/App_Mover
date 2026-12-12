using System.ComponentModel;
using System.Runtime.InteropServices;

namespace AppMover.Core.Native;

/// <summary>
/// Native Windows Shell Known Folder API (SHGetKnownFolderPath / SHSetKnownFolderPath)
/// for properly relocating standard Windows user folders (Downloads, Documents, Videos, etc.).
/// </summary>
public static class KnownFolderNative
{
    public static readonly (string Id, string DisplayName, Guid FolderGuid)[] MovableUserFolders =
    [
        ("Downloads", "Downloads", new Guid("374DE290-123F-4565-9164-39C4925E467B")),
        ("Documents", "Documents", new Guid("FDD39AD0-238F-46AF-ADB4-6C85480369C7")),
        ("Pictures", "Pictures", new Guid("33E28130-4E1E-4676-835A-98395C3BC3BB")),
        ("Videos", "Videos", new Guid("18989B1D-99B5-455B-841C-AB7C74E4DDFC")),
        ("Music", "Music", new Guid("4BD8D571-6D19-48D3-BE97-422220080E43")),
        ("Desktop", "Desktop", new Guid("B4BFCC3A-DB2C-424C-B029-7FE99A87C641"))
    ];

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHGetKnownFolderPath(
        [MarshalAs(UnmanagedType.LPStruct)] Guid rfid,
        uint dwFlags,
        IntPtr hToken,
        out IntPtr ppszPath);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern int SHSetKnownFolderPath(
        [MarshalAs(UnmanagedType.LPStruct)] Guid rfid,
        uint dwFlags,
        IntPtr hToken,
        string pszPath);

    public static string? GetPath(Guid folderGuid)
    {
        int hr = SHGetKnownFolderPath(folderGuid, 0, IntPtr.Zero, out IntPtr ptr);
        if (hr != 0 || ptr == IntPtr.Zero)
            return null;

        try
        {
            return Marshal.PtrToStringUni(ptr);
        }
        finally
        {
            Marshal.FreeCoTaskMem(ptr);
        }
    }

    public static void SetPath(Guid folderGuid, string newPath)
    {
        string full = Path.GetFullPath(newPath);
        Directory.CreateDirectory(full);

        int hr = SHSetKnownFolderPath(folderGuid, 0, IntPtr.Zero, full);
        if (hr != 0)
            throw new IOException($"SHSetKnownFolderPath failed for '{full}' (HRESULT 0x{hr:X8}).", new Win32Exception(hr));
    }
}
