using System.Diagnostics;
using Microsoft.Win32;
using AppMover.Core.Models;
using AppMover.Core.Native;

namespace AppMover.Core.Services;

/// <summary>
/// Discovers offline Windows installations on secondary drives/partitions (dual-boot or backup OS disks),
/// scans their installed apps (via filesystem + optional offline Registry hives when elevated),
/// and transfers apps cleanly TO and FROM offline Windows installations.
/// </summary>
public sealed class OfflineWindowsService
{
    private readonly AppMoveEngine _engine;
    private readonly FileSystemScanner _scanner;

    private static readonly HashSet<string> ExcludedUserFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Public", "Default", "Default User", "All Users", "defaultuser0", "WDAGUtilityAccount"
    };

    public OfflineWindowsService(AppMoveEngine? engine = null, FileSystemScanner? scanner = null)
    {
        _engine = engine ?? new AppMoveEngine();
        _scanner = scanner ?? new FileSystemScanner();
    }

    /// <summary>
    /// Auto-detects offline Windows installations on all non-system fixed drives.
    /// </summary>
    public List<OfflineWindowsInstall> DetectOfflineInstalls()
    {
        var results = new List<OfflineWindowsInstall>();
        string liveSystemRoot = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? @"C:\";

        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (!drive.IsReady || drive.DriveType != DriveType.Fixed)
                    continue;

                if (FormatHelper.PathsEqual(drive.Name, liveSystemRoot))
                    continue;

                var install = InspectOfflineRoot(drive.Name);
                if (install != null)
                    results.Add(install);
            }
            catch { }
        }

        return results;
    }

    /// <summary>
    /// Inspects any drive root or directory (e.g., E:\ or a mounted VHDX) as an offline Windows installation.
    /// </summary>
    public OfflineWindowsInstall? InspectOfflineRoot(string rootPath)
    {
        if (string.IsNullOrWhiteSpace(rootPath) || !Directory.Exists(rootPath))
            return null;

        string normRoot = FormatHelper.NormalizePath(rootPath);
        string winDir = Path.Combine(normRoot, "Windows");
        string softwareHive = Path.Combine(winDir, "System32", "config", "SOFTWARE");
        bool hasWindows = Directory.Exists(winDir) &&
                          (File.Exists(softwareHive) || File.Exists(Path.Combine(winDir, "explorer.exe")));

        if (!hasWindows)
            return null;

        string osName = "Offline Windows";
        string osVersion = string.Empty;

        // Read exact OS product name & version if running elevated and hive is readable
        if (File.Exists(softwareHive) && PrivilegeHelper.IsAdministrator())
        {
            using var hive = OfflineRegistryHive.TryMount(softwareHive);
            if (hive != null)
            {
                try
                {
                    using var rootKey = hive.OpenMountedRoot();
                    using var cv = rootKey?.OpenSubKey(@"Microsoft\Windows NT\CurrentVersion");
                    if (cv != null)
                    {
                        osName = cv.GetValue("ProductName")?.ToString() ?? osName;
                        string dispVer = cv.GetValue("DisplayVersion")?.ToString() ?? string.Empty;
                        string build = cv.GetValue("CurrentBuild")?.ToString() ?? string.Empty;
                        osVersion = string.IsNullOrWhiteSpace(dispVer) ? build : $"{dispVer} (Build {build})";
                    }
                }
                catch { }
            }
        }

        var users = new List<string>();
        string usersDir = Path.Combine(normRoot, "Users");
        if (Directory.Exists(usersDir))
        {
            try
            {
                foreach (string uDir in Directory.EnumerateDirectories(usersDir))
                {
                    string name = Path.GetFileName(uDir);
                    if (!string.IsNullOrWhiteSpace(name) && !ExcludedUserFolders.Contains(name))
                        users.Add(name);
                }
            }
            catch { }
        }

        return new OfflineWindowsInstall
        {
            RootPath = normRoot,
            WindowsPath = winDir,
            OsName = osName,
            OsVersion = osVersion,
            UserProfiles = users,
            RegistryHiveExists = File.Exists(softwareHive)
        };
    }

    public Task<List<OfflineAppInfo>> ScanOfflineAppsAsync(
        OfflineWindowsInstall install,
        bool calculateExactSizes = false,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            var found = new Dictionary<string, InstalledAppInfo>(StringComparer.OrdinalIgnoreCase);
            string offlineRoot = install.RootPath;

            // 1. Optional offline SOFTWARE registry hive scan (when elevated)
            string softwareHive = Path.Combine(install.WindowsPath, "System32", "config", "SOFTWARE");
            if (File.Exists(softwareHive) && PrivilegeHelper.IsAdministrator())
            {
                progress?.Report("Reading offline SOFTWARE registry hive...");
                ScanOfflineRegistryHive(softwareHive, offlineRoot, @"Microsoft\Windows\CurrentVersion\Uninstall", "Offline Registry (64-bit)", found, cancellationToken);
                ScanOfflineRegistryHive(softwareHive, offlineRoot, @"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "Offline Registry (32-bit)", found, cancellationToken);
            }

            // 2. Offline Program Files & Program Files (x86) & Games
            string pf = Path.Combine(offlineRoot, "Program Files");
            if (Directory.Exists(pf))
            {
                progress?.Report("Scanning offline Program Files...");
                InstalledAppScanner.ScanProgramsContainer(pf, "Offline Program Files", found, cancellationToken, skipProgramFilesSystemFolders: true);
            }

            string pf86 = Path.Combine(offlineRoot, "Program Files (x86)");
            if (Directory.Exists(pf86))
            {
                progress?.Report("Scanning offline Program Files (x86)...");
                InstalledAppScanner.ScanProgramsContainer(pf86, "Offline Program Files (x86)", found, cancellationToken, skipProgramFilesSystemFolders: true);
            }

            string games = Path.Combine(offlineRoot, "Games");
            if (Directory.Exists(games))
            {
                InstalledAppScanner.ScanProgramsContainer(games, "Offline Games", found, cancellationToken, allowDepth2Subdirs: true);
            }

            // 3. Offline Users\*\AppData
            foreach (string user in install.UserProfiles)
            {
                cancellationToken.ThrowIfCancellationRequested();
                progress?.Report($"Scanning offline user profile '{user}'...");

                string userRoot = Path.Combine(offlineRoot, "Users", user);
                string localAppData = Path.Combine(userRoot, "AppData", "Local");
                string roamingAppData = Path.Combine(userRoot, "AppData", "Roaming");
                InstalledAppScanner.ScanAppDataLocations(localAppData, roamingAppData, found, cancellationToken);
            }

            var offlineApps = found.Values.Select(a =>
            {
                string rel = Path.GetRelativePath(offlineRoot, a.InstallLocation);
                string userName = ExtractOfflineUserName(rel);
                return new OfflineAppInfo
                {
                    Name = a.Name,
                    Publisher = a.Publisher,
                    Version = a.Version,
                    FullPath = a.InstallLocation,
                    RelativeOsPath = rel,
                    Source = a.Source,
                    UserProfileName = userName,
                    SizeBytes = a.SizeBytes,
                    IsJunction = a.IsAlreadyMoved,
                    JunctionTarget = a.JunctionTarget
                };
            }).ToList();

            if (calculateExactSizes)
            {
                int i = 0;
                foreach (var app in offlineApps)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    i++;
                    progress?.Report($"Sizing {i}/{offlineApps.Count}: {app.Name}");
                    if (!app.IsJunction)
                    {
                        var (bytes, _, _) = _scanner.CalculateDirectorySize(app.FullPath, cancellationToken);
                        app.SizeBytes = bytes;
                    }
                }
            }

            return offlineApps
                .OrderByDescending(a => a.SizeBytes ?? 0)
                .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }, cancellationToken);
    }

    /// <summary>
    /// Transfers an app FROM an offline Windows installation TO the live Windows system (or another drive).
    /// Supports:
    /// - Copy / Import mode (leaves offline OS untouched)
    /// - Move mode (removes offline original after verification)
    /// - Move + Offline Junction mode (leaves an NTFS junction on the offline OS pointing to
    ///   <paramref name="offlineBootTargetPath"/>, letting you account for differing boot-time drive letters!).
    /// </summary>
    public async Task<MoveOperationResult> TransferFromOfflineAsync(
        string offlineSourcePath,
        string liveDestinationPath,
        bool moveInsteadOfCopy = false,
        bool createJunctionOnOfflineOs = false,
        string? offlineBootTargetPath = null,
        string? displayName = null,
        IProgress<MoveProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        string normSrc = FormatHelper.NormalizePath(offlineSourcePath);
        string normDst = FormatHelper.NormalizePath(liveDestinationPath);

        if (!Directory.Exists(normSrc))
            return new MoveOperationResult { Success = false, Message = $"Offline app folder does not exist: {normSrc}" };

        if (JunctionPoint.IsJunction(normSrc))
            return new MoveOperationResult { Success = false, Message = $"Offline path is already a junction pointing to '{JunctionPoint.GetTarget(normSrc)}'." };

        if (FormatHelper.PathsEqual(normSrc, normDst) || FormatHelper.IsSubPathOf(normDst, normSrc))
            return new MoveOperationResult { Success = false, Message = "Destination cannot be the same as or inside the offline source folder." };

        if (Directory.Exists(normDst) && Directory.EnumerateFileSystemEntries(normDst).Any())
            return new MoveOperationResult { Success = false, Message = $"Destination folder already exists and is not empty: {normDst}" };

        string label = string.IsNullOrWhiteSpace(displayName) ? Path.GetFileName(normSrc) : displayName.Trim();
        string? dstRoot = Path.GetPathRoot(normDst);
        if (string.IsNullOrWhiteSpace(dstRoot) || !Directory.Exists(dstRoot))
            return new MoveOperationResult { Success = false, Message = $"Destination drive is not ready: {dstRoot}" };

        var (totalBytes, totalFiles, _) = await _scanner.CalculateDirectorySizeAsync(normSrc, cancellationToken);
        var dstDrive = new DriveInfo(dstRoot);
        if (dstDrive.AvailableFreeSpace < totalBytes + (10L * 1024 * 1024))
        {
            return new MoveOperationResult
            {
                Success = false,
                Message = $"Insufficient free space on {dstDrive.Name}. Need {FormatHelper.FormatBytes(totalBytes)}, available {FormatHelper.FormatBytes(dstDrive.AvailableFreeSpace)}."
            };
        }

        string backupPath = $"{normSrc}.__appmover_offline_bak_{Guid.NewGuid():N}"[..Math.Min(normSrc.Length + 34, 240)];
        bool copied = false;
        bool renamedBackup = false;
        bool junctionCreated = false;

        try
        {
            copied = true;
            await CopyTreeWithProgressAsync(normSrc, normDst, totalBytes, totalFiles, progress, cancellationToken);

            // Verify copied count & size
            progress?.Report(new MoveProgress { Phase = MovePhase.Verifying, Message = "Verifying transferred files..." });
            var (dstBytes, dstFiles, _) = await _scanner.CalculateDirectorySizeAsync(normDst, cancellationToken);
            if (dstFiles < totalFiles || dstBytes != totalBytes)
                throw new IOException($"Verification mismatch: expected {totalFiles} files ({totalBytes} B), found {dstFiles} files ({dstBytes} B).");

            if (moveInsteadOfCopy)
            {
                progress?.Report(new MoveProgress { Phase = MovePhase.Swapping, Message = "Finalizing move on offline Windows drive..." });
                Directory.Move(normSrc, backupPath);
                renamedBackup = true;

                if (createJunctionOnOfflineOs)
                {
                    string junctionTarget = string.IsNullOrWhiteSpace(offlineBootTargetPath)
                        ? normDst
                        : FormatHelper.NormalizePath(offlineBootTargetPath);

                    progress?.Report(new MoveProgress { Phase = MovePhase.Linking, Message = $"Creating offline junction -> '{junctionTarget}'..." });
                    JunctionPoint.Create(normSrc, junctionTarget);
                    junctionCreated = true;
                }

                progress?.Report(new MoveProgress { Phase = MovePhase.CleaningUp, Message = "Removing offline backup copy..." });
                await Task.Run(() => SafeDeleteDirectory(backupPath), CancellationToken.None);
            }

            string action = !moveInsteadOfCopy
                ? "Copied (imported)"
                : createJunctionOnOfflineOs
                    ? "Moved + linked"
                    : "Moved";
            string doneMsg = $"{action} offline app '{label}' ({FormatHelper.FormatBytes(totalBytes)}) to '{normDst}'.";
            progress?.Report(new MoveProgress
            {
                Phase = MovePhase.Completed,
                Message = doneMsg,
                FilesProcessed = totalFiles,
                TotalFiles = totalFiles,
                BytesProcessed = totalBytes,
                TotalBytes = totalBytes
            });

            return new MoveOperationResult { Success = true, Message = doneMsg };
        }
        catch (Exception ex)
        {
            // Full rollback
            try
            {
                if (junctionCreated && JunctionPoint.IsJunction(normSrc))
                    JunctionPoint.Delete(normSrc);
                if (renamedBackup && Directory.Exists(backupPath) && !Directory.Exists(normSrc))
                    Directory.Move(backupPath, normSrc);
                if (copied && Directory.Exists(normDst))
                    SafeDeleteDirectory(normDst);
            }
            catch { }

            return new MoveOperationResult
            {
                Success = false,
                Message = $"Offline transfer failed and rolled back cleanly: {ex.Message}",
                Exception = ex
            };
        }
    }

    /// <summary>
    /// Transfers an app FROM the live Windows installation TO an offline Windows drive/folder.
    /// If <paramref name="moveWithLiveJunction"/> is true, uses AppMoveEngine so live Windows keeps working via NTFS junction.
    /// If false, copies the app cleanly onto the offline Windows drive without modifying live Windows.
    /// </summary>
    public async Task<MoveOperationResult> TransferToOfflineAsync(
        string liveSourcePath,
        string offlineDestinationPath,
        bool moveWithLiveJunction = false,
        string? displayName = null,
        bool verifyHashes = false,
        IProgress<MoveProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (moveWithLiveJunction)
        {
            return await _engine.MoveAsync(
                liveSourcePath,
                offlineDestinationPath,
                displayName,
                dryRun: false,
                verifyHashes: verifyHashes,
                progress: progress,
                cancellationToken: cancellationToken);
        }

        // Pure copy/export into the offline OS drive
        return await TransferFromOfflineAsync(
            liveSourcePath,
            offlineDestinationPath,
            moveInsteadOfCopy: false,
            createJunctionOnOfflineOs: false,
            offlineBootTargetPath: null,
            displayName: displayName,
            progress: progress,
            cancellationToken: cancellationToken);
    }

    private static void ScanOfflineRegistryHive(
        string hiveFilePath,
        string offlineRoot,
        string uninstallSubKey,
        string sourceLabel,
        Dictionary<string, InstalledAppInfo> foundByPath,
        CancellationToken ct)
    {
        using var hive = OfflineRegistryHive.TryMount(hiveFilePath);
        if (hive == null)
            return;

        try
        {
            using var rootKey = hive.OpenMountedRoot();
            using var uninstallKey = rootKey?.OpenSubKey(uninstallSubKey);
            if (uninstallKey == null)
                return;

            foreach (string subName in uninstallKey.GetSubKeyNames())
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var appKey = uninstallKey.OpenSubKey(subName);
                    if (appKey == null)
                        continue;

                    if (Convert.ToInt32(appKey.GetValue("SystemComponent") ?? 0) == 1)
                        continue;
                    if (!string.IsNullOrWhiteSpace(appKey.GetValue("ParentKeyName")?.ToString()))
                        continue;

                    string? displayName = appKey.GetValue("DisplayName")?.ToString()?.Trim();
                    string? rawInstallLoc = appKey.GetValue("InstallLocation")?.ToString()?.Trim().Trim('"');
                    if (string.IsNullOrWhiteSpace(displayName) || string.IsNullOrWhiteSpace(rawInstallLoc))
                        continue;

                    string? remapped = RemapOfflineDrivePath(rawInstallLoc, offlineRoot);
                    if (string.IsNullOrWhiteSpace(remapped) || !Directory.Exists(remapped))
                        continue;

                    string normalized = FormatHelper.NormalizePath(remapped);
                    if (foundByPath.ContainsKey(normalized))
                        continue;

                    long? estBytes = null;
                    object? estObj = appKey.GetValue("EstimatedSize");
                    if (estObj != null && long.TryParse(estObj.ToString(), out long kb) && kb > 0)
                        estBytes = kb * 1024L;

                    bool isJunction = JunctionPoint.IsJunction(normalized);
                    foundByPath[normalized] = new InstalledAppInfo
                    {
                        Name = displayName,
                        Publisher = appKey.GetValue("Publisher")?.ToString()?.Trim() ?? string.Empty,
                        Version = appKey.GetValue("DisplayVersion")?.ToString()?.Trim() ?? string.Empty,
                        InstallLocation = normalized,
                        Source = sourceLabel,
                        SizeBytes = estBytes,
                        IsAlreadyMoved = isJunction,
                        JunctionTarget = isJunction ? JunctionPoint.GetTarget(normalized) : null
                    };
                }
                catch { }
            }
        }
        catch { }
    }

    internal static string? RemapOfflineDrivePath(string originalOsPath, string offlineRoot)
    {
        if (originalOsPath.Length < 3 || originalOsPath[1] != ':')
            return null;

        string rel = originalOsPath[2..].TrimStart('\\', '/');
        if (string.IsNullOrWhiteSpace(rel))
            return null;

        return Path.Combine(offlineRoot, rel);
    }

    private static string ExtractOfflineUserName(string relativePath)
    {
        string[] parts = relativePath.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2 && parts[0].Equals("Users", StringComparison.OrdinalIgnoreCase))
            return parts[1];
        return string.Empty;
    }

    private static async Task CopyTreeWithProgressAsync(
        string srcRoot,
        string dstRoot,
        long totalBytes,
        long totalFiles,
        IProgress<MoveProgress>? progress,
        CancellationToken ct)
    {
        Directory.CreateDirectory(dstRoot);
        long copiedBytes = 0;
        long copiedFiles = 0;
        byte[] buffer = new byte[81920];
        var sw = Stopwatch.StartNew();
        DateTime lastReport = DateTime.MinValue;

        var stack = new Stack<string>();
        stack.Push(srcRoot);

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            string current = stack.Pop();
            string rel = Path.GetRelativePath(srcRoot, current);
            string targetDir = rel == "." ? dstRoot : Path.Combine(dstRoot, rel);
            Directory.CreateDirectory(targetDir);

            foreach (string file in Directory.EnumerateFiles(current))
            {
                ct.ThrowIfCancellationRequested();
                string dstFile = Path.Combine(targetDir, Path.GetFileName(file));
                await using (var s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 81920, true))
                await using (var d = new FileStream(dstFile, FileMode.Create, FileAccess.Write, FileShare.None, 81920, true))
                {
                    int read;
                    while ((read = await s.ReadAsync(buffer, ct)) > 0)
                    {
                        await d.WriteAsync(buffer.AsMemory(0, read), ct);
                        copiedBytes += read;
                    }
                }

                try
                {
                    File.SetCreationTimeUtc(dstFile, File.GetCreationTimeUtc(file));
                    File.SetLastWriteTimeUtc(dstFile, File.GetLastWriteTimeUtc(file));
                }
                catch { }

                copiedFiles++;
                if ((DateTime.UtcNow - lastReport).TotalMilliseconds >= 120 || copiedFiles == totalFiles)
                {
                    lastReport = DateTime.UtcNow;
                    double bps = sw.Elapsed.TotalSeconds > 0.1 ? copiedBytes / sw.Elapsed.TotalSeconds : 0;
                    TimeSpan? eta = bps > 1 && totalBytes > copiedBytes
                        ? TimeSpan.FromSeconds((totalBytes - copiedBytes) / bps)
                        : null;
                    progress?.Report(new MoveProgress
                    {
                        Phase = MovePhase.Copying,
                        Message = $"Copied {copiedFiles:N0}/{totalFiles:N0} files",
                        FilesProcessed = copiedFiles,
                        TotalFiles = totalFiles,
                        BytesProcessed = copiedBytes,
                        TotalBytes = totalBytes,
                        BytesPerSecond = bps,
                        EstimatedRemaining = eta
                    });
                }
            }

            foreach (string subDir in Directory.EnumerateDirectories(current))
            {
                if (!JunctionPoint.IsReparsePoint(subDir))
                    stack.Push(subDir);
            }
        }
    }

    private static void SafeDeleteDirectory(string path)
    {
        if (!Directory.Exists(path))
            return;

        if (JunctionPoint.IsJunction(path))
        {
            JunctionPoint.Delete(path);
            return;
        }

        foreach (string sub in Directory.EnumerateDirectories(path))
        {
            if (JunctionPoint.IsJunction(sub))
                JunctionPoint.Delete(sub);
            else if (JunctionPoint.IsReparsePoint(sub))
                Directory.Delete(sub, false);
            else
                SafeDeleteDirectory(sub);
        }

        foreach (string file in Directory.EnumerateFiles(path))
        {
            try { File.SetAttributes(file, FileAttributes.Normal); } catch { }
            File.Delete(file);
        }

        Directory.Delete(path, false);
    }
}
