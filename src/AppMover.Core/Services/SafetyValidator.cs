using AppMover.Core.Models;
using AppMover.Core.Native;

namespace AppMover.Core.Services;

public sealed class SafetyValidator
{
    private readonly FileSystemScanner _scanner;

    public SafetyValidator(FileSystemScanner? scanner = null)
    {
        _scanner = scanner ?? new FileSystemScanner();
    }

    /// <summary>
    /// Paths that cannot themselves be moved (though child app folders inside Program Files can be moved).
    /// </summary>
    private static HashSet<string> GetExactProtectedPaths()
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void Add(string? p)
        {
            if (!string.IsNullOrWhiteSpace(p))
            {
                try { paths.Add(FormatHelper.NormalizePath(p)); } catch { }
            }
        }

        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        Add(localAppData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            Add(Path.Combine(localAppData, "Programs"));
            Add(Path.Combine(localAppData, "Temp"));
        }
        Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.System));

        string? userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(userProfile))
            Add(Path.GetDirectoryName(userProfile)); // C:\Users

        return paths;
    }

    /// <summary>
    /// Paths where neither the path itself nor ANY subdirectory inside it may be moved.
    /// </summary>
    private static List<string> GetSubtreeProtectedPaths()
    {
        var paths = new List<string>();

        void Add(string? p)
        {
            if (!string.IsNullOrWhiteSpace(p))
            {
                try { paths.Add(FormatHelper.NormalizePath(p)); } catch { }
            }
        }

        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Add(winDir);

        string sysDrive = Path.GetPathRoot(winDir) ?? @"C:\";
        Add(Path.Combine(sysDrive, "Recovery"));
        Add(Path.Combine(sysDrive, "$Recycle.Bin"));
        Add(Path.Combine(sysDrive, "System Volume Information"));
        Add(Path.Combine(sysDrive, "PerfLogs"));

        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (!string.IsNullOrWhiteSpace(programData))
        {
            Add(Path.Combine(programData, "Microsoft"));
            Add(Path.Combine(programData, "Package Cache"));
        }

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            Add(Path.Combine(localAppData, "Microsoft"));
            Add(Path.Combine(localAppData, "Packages"));
            Add(Path.Combine(localAppData, "Package Cache"));
        }

        string roamingAppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (!string.IsNullOrWhiteSpace(roamingAppData))
        {
            Add(Path.Combine(roamingAppData, "Microsoft"));
        }

        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(pf))
        {
            Add(Path.Combine(pf, "WindowsApps"));
            Add(Path.Combine(pf, "Common Files"));
            Add(Path.Combine(pf, "Windows Defender"));
            Add(Path.Combine(pf, "Windows NT"));
            Add(Path.Combine(pf, "WindowsPowerShell"));
            Add(Path.Combine(pf, "ModifiableWindowsApps"));
        }

        string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrWhiteSpace(pf86))
        {
            Add(Path.Combine(pf86, "Common Files"));
            Add(Path.Combine(pf86, "Windows Defender"));
            Add(Path.Combine(pf86, "Windows NT"));
        }

        // Never allow moving AppMover's own directory
        Add(AppContext.BaseDirectory);

        return paths;
    }

    public static bool IsProtectedSystemPath(string path, out string reason)
    {
        reason = string.Empty;
        if (string.IsNullOrWhiteSpace(path))
        {
            reason = "Path is empty.";
            return true;
        }

        string normalized;
        try
        {
            normalized = FormatHelper.NormalizePath(path);
        }
        catch
        {
            reason = "Path is not a valid filesystem path.";
            return true;
        }

        string? root = Path.GetPathRoot(normalized);
        if (!string.IsNullOrEmpty(root) && string.Equals(normalized, root, StringComparison.OrdinalIgnoreCase))
        {
            reason = $"Cannot move an entire drive root ({root}).";
            return true;
        }

        if (GetExactProtectedPaths().Contains(normalized))
        {
            reason = $"'{normalized}' is a protected Windows root folder. Move a specific app or subfolder inside it instead.";
            return true;
        }

        foreach (string protectedRoot in GetSubtreeProtectedPaths())
        {
            if (FormatHelper.PathsEqual(normalized, protectedRoot) || FormatHelper.IsSubPathOf(normalized, protectedRoot))
            {
                reason = $"'{normalized}' is inside a protected Windows/system location ({protectedRoot}).";
                return true;
            }
        }

        return false;
    }

    public async Task<SafetyCheckResult> ValidateMoveAsync(
        string sourcePath,
        string destinationPath,
        CancellationToken cancellationToken = default)
    {
        string normSrc = string.IsNullOrWhiteSpace(sourcePath) ? string.Empty : SafeNormalize(sourcePath);
        string normDst = string.IsNullOrWhiteSpace(destinationPath) ? string.Empty : SafeNormalize(destinationPath);

        long estimatedBytes = 0;
        long estimatedFiles = 0;
        long destFreeBytes = 0;
        bool requiresElevation = false;

        var errors = new List<string>();
        var warnings = new List<string>();
        var lockingProcesses = new List<LockedProcessInfo>();

        // 1. Basic path checks
        if (string.IsNullOrWhiteSpace(normSrc))
            errors.Add("Source path is required.");
        if (string.IsNullOrWhiteSpace(normDst))
            errors.Add("Destination path is required.");

        if (errors.Count == 0)
        {
            if (!Directory.Exists(normSrc))
            {
                errors.Add($"Source folder does not exist: {normSrc}");
            }
            else
            {
                // 2. Protected system path guard
                if (IsProtectedSystemPath(normSrc, out string protectedReason))
                    errors.Add(protectedReason);

                // 3. Existing junction / reparse point check
                if (JunctionPoint.IsJunction(normSrc))
                {
                    string? currentTarget = JunctionPoint.GetTarget(normSrc);
                    errors.Add($"Source is already an NTFS junction pointing to '{currentTarget ?? "unknown"}'. Restore it first before moving again.");
                }
                else if (JunctionPoint.IsReparsePoint(normSrc))
                {
                    errors.Add($"Source '{normSrc}' is already a symbolic link or reparse point.");
                }

                // 4. Overlap / nesting checks
                if (FormatHelper.PathsEqual(normSrc, normDst))
                    errors.Add("Source and destination paths cannot be the same.");
                else if (FormatHelper.IsSubPathOf(normDst, normSrc))
                    errors.Add("Destination cannot be inside the source folder.");
                else if (FormatHelper.IsSubPathOf(normSrc, normDst))
                    errors.Add("Source cannot be inside the destination folder.");

                // 5. Destination existence check
                if (File.Exists(normDst))
                {
                    errors.Add($"A file already exists at the destination path: {normDst}");
                }
                else if (Directory.Exists(normDst))
                {
                    try
                    {
                        if (Directory.EnumerateFileSystemEntries(normDst).Any())
                            errors.Add($"Destination folder already exists and is not empty: {normDst}");
                    }
                    catch
                    {
                        errors.Add($"Cannot inspect existing destination folder: {normDst}");
                    }
                }

                // 6. Drive / filesystem checks
                string? srcRoot = Path.GetPathRoot(normSrc);
                string? dstRoot = Path.GetPathRoot(normDst);

                if (string.IsNullOrWhiteSpace(srcRoot) || !Directory.Exists(srcRoot))
                {
                    errors.Add($"Source drive is not accessible: {srcRoot}");
                }
                else
                {
                    var srcDrive = new DriveInfo(srcRoot);
                    if (!string.Equals(srcDrive.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
                        errors.Add($"Source drive ({srcDrive.Name}) is formatted as {srcDrive.DriveFormat}. NTFS is required to create a directory junction at the original location.");
                }

                if (string.IsNullOrWhiteSpace(dstRoot) || !Directory.Exists(dstRoot))
                {
                    errors.Add($"Destination drive does not exist or is not ready: {dstRoot}");
                }
                else
                {
                    var dstDrive = new DriveInfo(dstRoot);
                    if (!dstDrive.IsReady)
                    {
                        errors.Add($"Destination drive ({dstDrive.Name}) is not ready.");
                    }
                    else
                    {
                        destFreeBytes = dstDrive.AvailableFreeSpace;
                        if (!string.Equals(dstDrive.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
                        {
                            warnings.Add($"Destination drive ({dstDrive.Name}) is {dstDrive.DriveFormat} rather than NTFS. Some apps may require NTFS permissions or files larger than 4 GB.");
                        }
                    }
                }

                // 7. Write permission / UAC elevation check
                string? srcParent = Path.GetDirectoryName(normSrc);
                bool canWriteSourceParent = !string.IsNullOrEmpty(srcParent) && PrivilegeHelper.CanWriteToDirectory(srcParent);
                requiresElevation = PrivilegeHelper.PathLikelyRequiresElevation(normSrc) || !canWriteSourceParent;

                if (!canWriteSourceParent)
                {
                    if (!PrivilegeHelper.IsAdministrator())
                        errors.Add($"Administrator privileges are required to modify '{srcParent}'. Restart App Mover as Administrator.");
                    else
                        errors.Add($"Write access denied to source parent directory '{srcParent}'.");
                }

                string? dstCheckDir = FindNearestExistingDirectory(normDst);
                if (!string.IsNullOrEmpty(dstCheckDir) && !PrivilegeHelper.CanWriteToDirectory(dstCheckDir))
                {
                    if (!PrivilegeHelper.IsAdministrator())
                        errors.Add($"Administrator privileges are required to write to '{dstCheckDir}'.");
                    else
                        errors.Add($"Write access denied to destination directory '{dstCheckDir}'.");
                }

                // 8. Size & free disk space check
                if (errors.Count == 0 || destFreeBytes > 0)
                {
                    var (bytes, files, accessDenied) = await _scanner.CalculateDirectorySizeAsync(normSrc, cancellationToken);
                    estimatedBytes = bytes;
                    estimatedFiles = files;

                    if (accessDenied)
                        warnings.Add("Some subfolders could not be read during size calculation; Administrator privileges may be needed for a complete move.");

                    long safetyMargin = CalculateSafetyMargin(estimatedBytes);
                    long required = estimatedBytes + safetyMargin;

                    if (destFreeBytes > 0 && destFreeBytes < required)
                    {
                        errors.Add(
                            $"Insufficient free space on destination drive. Need {FormatHelper.FormatBytes(estimatedBytes)} (+ {FormatHelper.FormatBytes(safetyMargin)} buffer), but only {FormatHelper.FormatBytes(destFreeBytes)} is available.");
                    }
                }

                // 9. Running process / locked file check
                cancellationToken.ThrowIfCancellationRequested();
                var locked = await Task.Run(() => RestartManager.FindLockingProcesses(normSrc), cancellationToken);
                lockingProcesses.AddRange(locked);
            }
        }

        var result = new SafetyCheckResult
        {
            SourcePath = normSrc,
            DestinationPath = normDst,
            EstimatedBytes = estimatedBytes,
            EstimatedFileCount = estimatedFiles,
            DestinationFreeBytes = destFreeBytes,
            RequiresElevation = requiresElevation
        };
        result.Errors.AddRange(errors);
        result.Warnings.AddRange(warnings);
        result.LockingProcesses.AddRange(lockingProcesses);
        return result;
    }

    public async Task<SafetyCheckResult> ValidateRestoreAsync(
        MoveRecord record,
        CancellationToken cancellationToken = default)
    {
        string orig = SafeNormalize(record.OriginalPath);
        string dest = SafeNormalize(record.DestinationPath);

        long estimatedBytes = 0;
        long estimatedFiles = 0;
        long origFreeBytes = 0;
        bool requiresElevation = PrivilegeHelper.PathLikelyRequiresElevation(orig);

        var errors = new List<string>();
        var warnings = new List<string>();
        var lockingProcesses = new List<LockedProcessInfo>();

        if (record.Status == MoveRecordStatus.Restored)
            errors.Add("This move record has already been restored.");

        if (!Directory.Exists(dest))
            errors.Add($"Moved data folder no longer exists at destination: {dest}");

        if (!Directory.Exists(orig))
        {
            errors.Add($"Original junction is missing at: {orig}");
        }
        else if (!JunctionPoint.IsJunction(orig))
        {
            errors.Add($"Original path '{orig}' is not an NTFS junction. Refusing to overwrite a real folder.");
        }
        else
        {
            string? currentTarget = JunctionPoint.GetTarget(orig);
            if (!FormatHelper.PathsEqual(currentTarget, dest))
                errors.Add($"Junction at '{orig}' points to '{currentTarget ?? "unknown"}' instead of expected '{dest}'.");
        }

        string? origRoot = Path.GetPathRoot(orig);
        if (!string.IsNullOrWhiteSpace(origRoot) && Directory.Exists(origRoot))
        {
            var origDrive = new DriveInfo(origRoot);
            if (origDrive.IsReady)
                origFreeBytes = origDrive.AvailableFreeSpace;
            else
                errors.Add($"Original drive ({origDrive.Name}) is not ready.");
        }
        else
        {
            errors.Add($"Original drive is not accessible: {origRoot}");
        }

        string? origParent = Path.GetDirectoryName(orig);
        if (!string.IsNullOrEmpty(origParent) && !PrivilegeHelper.CanWriteToDirectory(origParent))
        {
            requiresElevation = true;
            errors.Add(PrivilegeHelper.IsAdministrator()
                ? $"Write access denied to original parent folder '{origParent}'."
                : $"Administrator privileges are required to restore to '{origParent}'. Restart App Mover as Administrator.");
        }

        if (Directory.Exists(dest))
        {
            var (bytes, files, accessDenied) = await _scanner.CalculateDirectorySizeAsync(dest, cancellationToken);
            estimatedBytes = bytes;
            estimatedFiles = files;

            if (accessDenied)
                warnings.Add("Some subfolders in the moved destination could not be read.");

            long margin = CalculateSafetyMargin(estimatedBytes);
            if (origFreeBytes > 0 && origFreeBytes < estimatedBytes + margin)
            {
                errors.Add(
                    $"Insufficient free space on original drive to restore. Need {FormatHelper.FormatBytes(estimatedBytes)} (+ {FormatHelper.FormatBytes(margin)} buffer), available: {FormatHelper.FormatBytes(origFreeBytes)}.");
            }

            var lockedDest = await Task.Run(() => RestartManager.FindLockingProcesses(dest), cancellationToken);
            var lockedOrig = Directory.Exists(orig)
                ? await Task.Run(() => RestartManager.FindLockingProcesses(orig), cancellationToken)
                : new List<LockedProcessInfo>();

            var merged = new Dictionary<int, LockedProcessInfo>();
            foreach (var p in lockedDest.Concat(lockedOrig))
                merged[p.ProcessId] = p;
            lockingProcesses.AddRange(merged.Values);
        }

        var result = new SafetyCheckResult
        {
            SourcePath = dest,
            DestinationPath = orig,
            EstimatedBytes = estimatedBytes,
            EstimatedFileCount = estimatedFiles,
            DestinationFreeBytes = origFreeBytes,
            RequiresElevation = requiresElevation
        };
        result.Errors.AddRange(errors);
        result.Warnings.AddRange(warnings);
        result.LockingProcesses.AddRange(lockingProcesses);
        return result;
    }

    private static long CalculateSafetyMargin(long payloadBytes)
    {
        // Minimum 1 MB, up to 100 MB (5% of payload)
        return Math.Clamp(payloadBytes / 20, 1L * 1024 * 1024, 100L * 1024 * 1024);
    }

    private static string SafeNormalize(string path)
    {
        try { return FormatHelper.NormalizePath(path); }
        catch { return path.Trim(); }
    }

    private static string? FindNearestExistingDirectory(string path)
    {
        string? current = path;
        while (!string.IsNullOrEmpty(current))
        {
            if (Directory.Exists(current))
                return current;
            current = Path.GetDirectoryName(current);
        }
        return null;
    }
}
