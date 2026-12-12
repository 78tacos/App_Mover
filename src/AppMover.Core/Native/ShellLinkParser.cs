using System.Buffers.Binary;
using System.Text;

namespace AppMover.Core.Native;

/// <summary>
/// Pure C# binary parser for Windows Shell Link (.lnk) files (MS-SHLLINK format)
/// with zero COM dependencies. Extracts the local target executable path.
/// </summary>
public static class ShellLinkParser
{
    private const uint ShellLinkHeaderSize = 0x0000004C;
    private const uint HasLinkTargetIDList = 0x00000001;
    private const uint HasLinkInfo = 0x00000002;
    private const uint HasName = 0x00000004;
    private const uint HasRelativePath = 0x00000008;
    private const uint IsUnicode = 0x00000080;
    private const uint VolumeIDAndLocalBasePath = 0x00000001;

    public static string? TryResolveTargetPath(string lnkFilePath)
    {
        if (string.IsNullOrWhiteSpace(lnkFilePath) || !File.Exists(lnkFilePath))
            return null;

        try
        {
            byte[] data = File.ReadAllBytes(lnkFilePath);
            if (data.Length < ShellLinkHeaderSize)
                return null;

            uint headerSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(0, 4));
            if (headerSize != ShellLinkHeaderSize)
                return null;

            uint linkFlags = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(20, 4));
            int offset = (int)ShellLinkHeaderSize;

            // Skip LinkTargetIDList if present
            if ((linkFlags & HasLinkTargetIDList) != 0)
            {
                if (offset + 2 > data.Length)
                    return null;
                ushort idListSize = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(offset, 2));
                offset += 2 + idListSize;
            }

            // Read LinkInfo structure if present
            string? resolved = null;
            if ((linkFlags & HasLinkInfo) != 0 && offset + 28 <= data.Length)
            {
                int linkInfoStart = offset;
                uint linkInfoSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(linkInfoStart, 4));
                uint linkInfoHeaderSize = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(linkInfoStart + 4, 4));
                uint linkInfoFlags = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(linkInfoStart + 8, 4));

                if ((linkInfoFlags & VolumeIDAndLocalBasePath) != 0 && linkInfoStart + linkInfoSize <= data.Length)
                {
                    // Prefer Unicode offsets if header >= 0x24
                    if (linkInfoHeaderSize >= 0x24 && linkInfoStart + 36 <= data.Length)
                    {
                        uint localBaseUnicodeOffset = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(linkInfoStart + 28, 4));
                        uint commonSuffixUnicodeOffset = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(linkInfoStart + 32, 4));

                        string basePath = localBaseUnicodeOffset > 0
                            ? ReadNullTerminatedUnicode(data, linkInfoStart + (int)localBaseUnicodeOffset)
                            : string.Empty;
                        string suffix = commonSuffixUnicodeOffset > 0
                            ? ReadNullTerminatedUnicode(data, linkInfoStart + (int)commonSuffixUnicodeOffset)
                            : string.Empty;

                        if (!string.IsNullOrWhiteSpace(basePath))
                            resolved = CombineLinkPath(basePath, suffix);
                    }

                    if (string.IsNullOrWhiteSpace(resolved))
                    {
                        uint localBaseOffset = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(linkInfoStart + 16, 4));
                        uint commonSuffixOffset = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(linkInfoStart + 24, 4));

                        string basePath = localBaseOffset > 0
                            ? ReadNullTerminatedAnsi(data, linkInfoStart + (int)localBaseOffset)
                            : string.Empty;
                        string suffix = commonSuffixOffset > 0
                            ? ReadNullTerminatedAnsi(data, linkInfoStart + (int)commonSuffixOffset)
                            : string.Empty;

                        if (!string.IsNullOrWhiteSpace(basePath))
                            resolved = CombineLinkPath(basePath, suffix);
                    }
                }

                offset = linkInfoStart + (int)linkInfoSize;
            }

            if (!string.IsNullOrWhiteSpace(resolved))
                return Environment.ExpandEnvironmentVariables(resolved);

            // Fallback: StringData RelativePath
            bool isUnicode = (linkFlags & IsUnicode) != 0;
            if ((linkFlags & HasName) != 0)
                offset = SkipStringData(data, offset, isUnicode);

            if ((linkFlags & HasRelativePath) != 0 && offset > 0 && offset + 2 <= data.Length)
            {
                string? relPath = ReadStringData(data, offset, isUnicode, out _);
                if (!string.IsNullOrWhiteSpace(relPath))
                {
                    string? lnkDir = Path.GetDirectoryName(lnkFilePath);
                    if (!string.IsNullOrWhiteSpace(lnkDir))
                    {
                        string candidate = Path.GetFullPath(Path.Combine(lnkDir, relPath));
                        if (File.Exists(candidate))
                            return candidate;
                    }
                }
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    private static string CombineLinkPath(string basePath, string suffix)
    {
        if (string.IsNullOrEmpty(suffix))
            return basePath;
        return basePath.EndsWith('\\') || suffix.StartsWith('\\')
            ? basePath + suffix
            : basePath + "\\" + suffix;
    }

    private static string ReadNullTerminatedAnsi(byte[] data, int start)
    {
        if (start < 0 || start >= data.Length)
            return string.Empty;
        int end = start;
        while (end < data.Length && data[end] != 0)
            end++;
        return Encoding.Default.GetString(data, start, end - start);
    }

    private static string ReadNullTerminatedUnicode(byte[] data, int start)
    {
        if (start < 0 || start + 1 >= data.Length)
            return string.Empty;
        int end = start;
        while (end + 1 < data.Length && !(data[end] == 0 && data[end + 1] == 0))
            end += 2;
        return Encoding.Unicode.GetString(data, start, end - start);
    }

    private static int SkipStringData(byte[] data, int offset, bool isUnicode)
    {
        ReadStringData(data, offset, isUnicode, out int next);
        return next;
    }

    private static string? ReadStringData(byte[] data, int offset, bool isUnicode, out int nextOffset)
    {
        nextOffset = -1;
        if (offset < 0 || offset + 2 > data.Length)
            return null;

        ushort charCount = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(offset, 2));
        int byteLen = isUnicode ? charCount * 2 : charCount;
        int strStart = offset + 2;
        if (strStart + byteLen > data.Length)
            return null;

        nextOffset = strStart + byteLen;
        return isUnicode
            ? Encoding.Unicode.GetString(data, strStart, byteLen)
            : Encoding.Default.GetString(data, strStart, byteLen);
    }
}
