using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace AppMover.Core.Native;

/// <summary>
/// Pure Win32 NTFS Directory Junction (Mount Point) manager using DeviceIoControl.
/// Works without Administrator privileges on folders the user owns/writes to.
/// </summary>
public static class JunctionPoint
{
    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint FILE_SHARE_DELETE = 0x00000004;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;

    private const uint FSCTL_SET_REPARSE_POINT = 0x000900A4;
    private const uint FSCTL_GET_REPARSE_POINT = 0x000900A8;
    private const uint FSCTL_DELETE_REPARSE_POINT = 0x000900AC;

    private const uint IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003;
    private const uint IO_REPARSE_TAG_SYMLINK = 0xA000000C;

    private const string NonInterpretedPathPrefix = @"\??\";

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        SafeFileHandle hDevice,
        uint dwIoControlCode,
        byte[]? lpInBuffer,
        int nInBufferSize,
        byte[]? lpOutBuffer,
        int nOutBufferSize,
        out int lpBytesReturned,
        IntPtr lpOverlapped);

    /// <summary>
    /// Creates an NTFS directory junction at <paramref name="junctionPath"/> pointing to <paramref name="targetDir"/>.
    /// </summary>
    public static void Create(string junctionPath, string targetDir, bool overwriteEmptyDir = false)
    {
        if (string.IsNullOrWhiteSpace(junctionPath))
            throw new ArgumentException("Junction path cannot be empty.", nameof(junctionPath));
        if (string.IsNullOrWhiteSpace(targetDir))
            throw new ArgumentException("Target directory cannot be empty.", nameof(targetDir));

        string fullJunction = Path.GetFullPath(junctionPath);
        string fullTarget = StripExtendedPrefix(Path.GetFullPath(targetDir));

        // Trim trailing backslash unless it's a root like "D:\"
        string? targetRoot = Path.GetPathRoot(fullTarget);
        if (!string.Equals(fullTarget, targetRoot, StringComparison.OrdinalIgnoreCase))
            fullTarget = fullTarget.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        if (Directory.Exists(fullJunction))
        {
            if (!overwriteEmptyDir)
                throw new IOException($"Directory already exists at junction path: {fullJunction}");

            if (Directory.EnumerateFileSystemEntries(fullJunction).Any())
                throw new IOException($"Cannot create junction over non-empty directory: {fullJunction}");
        }
        else
        {
            Directory.CreateDirectory(fullJunction);
        }

        try
        {
            using SafeFileHandle handle = OpenReparsePoint(fullJunction, GENERIC_WRITE);

            string substituteName = NonInterpretedPathPrefix + fullTarget;
            string printName = fullTarget;

            byte[] subBytes = Encoding.Unicode.GetBytes(substituteName);
            byte[] printBytes = Encoding.Unicode.GetBytes(printName);

            int pathBufferLength = subBytes.Length + 2 + printBytes.Length + 2;
            int reparseDataLength = 8 + pathBufferLength;
            byte[] buffer = new byte[8 + reparseDataLength];

            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(0, 4), IO_REPARSE_TAG_MOUNT_POINT);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(4, 2), (ushort)reparseDataLength);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(6, 2), 0); // Reserved
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(8, 2), 0); // SubstituteNameOffset
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(10, 2), (ushort)subBytes.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(12, 2), (ushort)(subBytes.Length + 2)); // PrintNameOffset
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(14, 2), (ushort)printBytes.Length);

            Buffer.BlockCopy(subBytes, 0, buffer, 16, subBytes.Length);
            // 2 zero bytes for UTF-16 NUL already zero-initialized
            Buffer.BlockCopy(printBytes, 0, buffer, 16 + subBytes.Length + 2, printBytes.Length);

            if (!DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, buffer, buffer.Length, null, 0, out _, IntPtr.Zero))
            {
                int error = Marshal.GetLastWin32Error();
                var win32 = new Win32Exception(error);
                throw new IOException($"Failed to create NTFS junction at '{fullJunction}' -> '{fullTarget}': {win32.Message} (Win32 error {error}).", win32);
            }
        }
        catch
        {
            // Clean up empty directory if we failed to apply the reparse point
            try
            {
                if (Directory.Exists(fullJunction) && !IsJunction(fullJunction) && !Directory.EnumerateFileSystemEntries(fullJunction).Any())
                    Directory.Delete(fullJunction, recursive: false);
            }
            catch
            {
                // Best effort cleanup
            }
            throw;
        }
    }

    /// <summary>
    /// Returns true if the specified path exists and is an NTFS directory junction (mount point).
    /// </summary>
    public static bool IsJunction(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
            return false;

        try
        {
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) == 0)
                return false;

            return TryGetReparseInfo(path, out uint tag, out _) && tag == IO_REPARSE_TAG_MOUNT_POINT;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Returns true if the path is any directory reparse point (junction or symlink).
    /// </summary>
    public static bool IsReparsePoint(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;

        try
        {
            var attrs = File.GetAttributes(path);
            return (attrs & FileAttributes.ReparsePoint) != 0;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Returns the resolved target path of a junction or directory symlink, or null if not a junction/symlink.
    /// </summary>
    public static string? GetTarget(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
            return null;

        try
        {
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) == 0)
                return null;

            return TryGetReparseInfo(path, out _, out string? target) ? target : null;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Safely deletes an NTFS junction without touching any files inside the target directory.
    /// Throws if the path is not a junction.
    /// </summary>
    public static void Delete(string junctionPath)
    {
        if (string.IsNullOrWhiteSpace(junctionPath))
            throw new ArgumentException("Junction path cannot be empty.", nameof(junctionPath));

        string fullJunction = Path.GetFullPath(junctionPath);
        if (!Directory.Exists(fullJunction))
            return;

        if (!IsJunction(fullJunction))
            throw new IOException($"Refusing to delete '{fullJunction}' as a junction because it is not an NTFS junction.");

        using (SafeFileHandle handle = OpenReparsePoint(fullJunction, GENERIC_WRITE))
        {
            byte[] buffer = new byte[8];
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(0, 4), IO_REPARSE_TAG_MOUNT_POINT);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(4, 2), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(6, 2), 0);

            if (!DeviceIoControl(handle, FSCTL_DELETE_REPARSE_POINT, buffer, buffer.Length, null, 0, out _, IntPtr.Zero))
            {
                int error = Marshal.GetLastWin32Error();
                var win32 = new Win32Exception(error);
                throw new IOException($"Failed to remove reparse point from '{fullJunction}': {win32.Message} (Win32 error {error}).", win32);
            }
        }

        // Now it is just an empty regular directory stub; remove it non-recursively.
        Directory.Delete(fullJunction, recursive: false);
    }

    private static bool TryGetReparseInfo(string path, out uint tag, out string? target)
    {
        tag = 0;
        target = null;

        using SafeFileHandle handle = OpenReparsePoint(path, GENERIC_READ);
        byte[] outBuffer = new byte[16 * 1024];

        if (!DeviceIoControl(handle, FSCTL_GET_REPARSE_POINT, null, 0, outBuffer, outBuffer.Length, out int bytesReturned, IntPtr.Zero))
            return false;

        if (bytesReturned < 16)
            return false;

        tag = BinaryPrimitives.ReadUInt32LittleEndian(outBuffer.AsSpan(0, 4));
        if (tag == IO_REPARSE_TAG_MOUNT_POINT)
        {
            ushort subOffset = BinaryPrimitives.ReadUInt16LittleEndian(outBuffer.AsSpan(8, 2));
            ushort subLength = BinaryPrimitives.ReadUInt16LittleEndian(outBuffer.AsSpan(10, 2));
            if (16 + subOffset + subLength <= bytesReturned)
            {
                string raw = Encoding.Unicode.GetString(outBuffer, 16 + subOffset, subLength);
                target = StripNonInterpretedPrefix(raw);
                return true;
            }
        }
        else if (tag == IO_REPARSE_TAG_SYMLINK)
        {
            ushort subOffset = BinaryPrimitives.ReadUInt16LittleEndian(outBuffer.AsSpan(8, 2));
            ushort subLength = BinaryPrimitives.ReadUInt16LittleEndian(outBuffer.AsSpan(10, 2));
            if (20 + subOffset + subLength <= bytesReturned)
            {
                string raw = Encoding.Unicode.GetString(outBuffer, 20 + subOffset, subLength);
                target = StripNonInterpretedPrefix(raw);
                return true;
            }
        }

        return false;
    }

    private static SafeFileHandle OpenReparsePoint(string path, uint desiredAccess)
    {
        SafeFileHandle handle = CreateFileW(
            path,
            desiredAccess,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            IntPtr.Zero);

        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            var win32 = new Win32Exception(error);
            throw new IOException($"Unable to open directory handle for '{path}': {win32.Message} (Win32 error {error}).", win32);
        }

        return handle;
    }

    private static string StripNonInterpretedPrefix(string raw)
    {
        if (raw.StartsWith(NonInterpretedPathPrefix, StringComparison.Ordinal))
            return raw[NonInterpretedPathPrefix.Length..];
        return raw;
    }

    private static string StripExtendedPrefix(string path)
    {
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
            return path[4..];
        return path;
    }
}
