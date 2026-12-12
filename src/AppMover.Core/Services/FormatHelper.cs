namespace AppMover.Core.Services;

public static class FormatHelper
{
    private static readonly string[] SizeSuffixes = ["B", "KB", "MB", "GB", "TB", "PB"];

    public static string FormatBytes(long bytes)
    {
        if (bytes < 0) return "-" + FormatBytes(-bytes);
        if (bytes == 0) return "0 B";

        double value = bytes;
        int suffixIndex = 0;
        while (value >= 1024 && suffixIndex < SizeSuffixes.Length - 1)
        {
            value /= 1024;
            suffixIndex++;
        }

        return suffixIndex == 0
            ? $"{value:0} {SizeSuffixes[suffixIndex]}"
            : $"{value:0.##} {SizeSuffixes[suffixIndex]}";
    }

    public static string NormalizePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return string.Empty;

        string full = Path.GetFullPath(path.Trim().Trim('"'));
        string? root = Path.GetPathRoot(full);
        if (!string.IsNullOrEmpty(root) && string.Equals(full, root, StringComparison.OrdinalIgnoreCase))
            return root;

        return full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    public static bool PathsEqual(string? pathA, string? pathB)
    {
        if (string.IsNullOrWhiteSpace(pathA) || string.IsNullOrWhiteSpace(pathB))
            return false;

        try
        {
            return string.Equals(NormalizePath(pathA), NormalizePath(pathB), StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return string.Equals(pathA.Trim(), pathB.Trim(), StringComparison.OrdinalIgnoreCase);
        }
    }

    public static bool IsSubPathOf(string candidateChild, string parentPath)
    {
        string child = NormalizePath(candidateChild);
        string parent = NormalizePath(parentPath);

        if (string.Equals(child, parent, StringComparison.OrdinalIgnoreCase))
            return false;

        string prefix = parent.EndsWith(Path.DirectorySeparatorChar)
            ? parent
            : parent + Path.DirectorySeparatorChar;

        return child.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }
}
