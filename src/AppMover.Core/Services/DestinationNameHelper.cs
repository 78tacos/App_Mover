namespace AppMover.Core.Services;

/// <summary>
/// Builds clean, collision-free destination paths for moved apps & folders.
/// Avoids generic leaf folder names like "Live", "bin", "Application", or "current".
/// </summary>
public static class DestinationNameHelper
{
    private static readonly HashSet<string> GenericLeafNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "live",
        "bin",
        "bin64",
        "app",
        "application",
        "current",
        "client",
        "game",
        "release",
        "retail",
        "win64",
        "win32",
        "x64",
        "x86",
        "data",
        "files",
        "content",
        "program",
        "programs",
        "launcher",
        "icons"
    };

    public static string BuildUniqueDestinationPath(
        string destinationRoot,
        string sourcePath,
        string? displayName = null,
        IEnumerable<string>? reservedDestinations = null)
    {
        string normRoot = FormatHelper.NormalizePath(destinationRoot);
        string normSrc = FormatHelper.NormalizePath(sourcePath);

        string baseFolderName = ChooseSmartFolderName(normSrc, displayName);
        var reserved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (reservedDestinations != null)
        {
            foreach (string p in reservedDestinations)
            {
                if (!string.IsNullOrWhiteSpace(p))
                {
                    try { reserved.Add(FormatHelper.NormalizePath(p)); } catch { }
                }
            }
        }

        string candidate = Path.Combine(normRoot, baseFolderName);
        if (!IsOccupied(candidate, reserved))
            return candidate;

        for (int suffix = 2; suffix < 1000; suffix++)
        {
            string next = Path.Combine(normRoot, $"{baseFolderName}_{suffix}");
            if (!IsOccupied(next, reserved))
                return next;
        }

        return Path.Combine(normRoot, $"{baseFolderName}_{Guid.NewGuid().ToString("N")[..6]}");
    }

    public static string ChooseSmartFolderName(string normalizedSourcePath, string? displayName)
    {
        string leaf = Path.GetFileName(normalizedSourcePath);
        string? parent = Path.GetDirectoryName(normalizedSourcePath);
        string parentName = !string.IsNullOrWhiteSpace(parent) ? Path.GetFileName(parent) : string.Empty;

        string preferred;
        if (!string.IsNullOrWhiteSpace(displayName) &&
            (GenericLeafNames.Contains(leaf) || leaf.StartsWith("app-", StringComparison.OrdinalIgnoreCase) || leaf.Length <= 2))
        {
            preferred = displayName;
        }
        else if (GenericLeafNames.Contains(leaf) && !string.IsNullOrWhiteSpace(parentName))
        {
            preferred = $"{parentName}_{leaf}";
        }
        else if (!string.IsNullOrWhiteSpace(displayName) && leaf.StartsWith("_crx_", StringComparison.OrdinalIgnoreCase))
        {
            preferred = displayName;
        }
        else
        {
            preferred = !string.IsNullOrWhiteSpace(leaf) ? leaf : (displayName ?? "MovedApp");
        }

        return SanitizeFolderName(preferred);
    }

    public static string SanitizeFolderName(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return "MovedApp";

        char[] invalid = Path.GetInvalidFileNameChars();
        var chars = raw.Trim().Select(c => invalid.Contains(c) ? '_' : c).ToArray();
        string cleaned = new string(chars).Trim(' ', '.', '_');

        while (cleaned.Contains("  ", StringComparison.Ordinal))
            cleaned = cleaned.Replace("  ", " ", StringComparison.Ordinal);

        if (cleaned.Length > 80)
            cleaned = cleaned[..80].Trim(' ', '.', '_');

        return string.IsNullOrWhiteSpace(cleaned) ? "MovedApp" : cleaned;
    }

    private static bool IsOccupied(string candidatePath, HashSet<string> reserved)
    {
        string norm = FormatHelper.NormalizePath(candidatePath);
        if (reserved.Contains(norm))
            return true;
        if (File.Exists(norm))
            return true;
        if (Directory.Exists(norm))
        {
            try
            {
                return Directory.EnumerateFileSystemEntries(norm).Any();
            }
            catch
            {
                return true;
            }
        }
        return false;
    }
}
