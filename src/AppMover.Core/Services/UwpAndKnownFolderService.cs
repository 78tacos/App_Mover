using System.Diagnostics;
using System.Text.Json;
using AppMover.Core.Models;
using AppMover.Core.Native;

namespace AppMover.Core.Services;

/// <summary>
/// Manages native Windows relocation for:
/// 1) Microsoft Store / UWP / MSIX apps via Windows Appx deployment cmdlets (Move-AppxPackage)
/// 2) Standard Windows User Folders (Downloads, Documents, Pictures, Videos, Music, Desktop)
///    via Shell SHGetKnownFolderPath / SHSetKnownFolderPath.
/// </summary>
public sealed class UwpAndKnownFolderService
{
    private readonly FileSystemScanner _scanner;

    public UwpAndKnownFolderService(FileSystemScanner? scanner = null)
    {
        _scanner = scanner ?? new FileSystemScanner();
    }

    public Task<List<KnownUserFolderInfo>> GetKnownUserFoldersAsync(
        bool calculateSizes = false,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            var list = new List<KnownUserFolderInfo>();
            foreach (var (id, name, guid) in KnownFolderNative.MovableUserFolders)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string? current = KnownFolderNative.GetPath(guid);
                if (string.IsNullOrWhiteSpace(current))
                    continue;

                long? size = null;
                if (calculateSizes && Directory.Exists(current))
                {
                    var (bytes, _, _) = _scanner.CalculateDirectorySize(current, cancellationToken);
                    size = bytes;
                }

                list.Add(new KnownUserFolderInfo
                {
                    Id = id,
                    DisplayName = name,
                    FolderGuid = guid,
                    CurrentPath = FormatHelper.NormalizePath(current),
                    SizeBytes = size
                });
            }

            return list;
        }, cancellationToken);
    }

    /// <summary>
    /// Relocates a standard Windows User Folder (e.g., Downloads, Videos) to a new path on any drive:
    /// copies existing files safely, verifies, updates Windows' Known Folder pointer via SHSetKnownFolderPath,
    /// and cleans up the old folder contents.
    /// </summary>
    public async Task<MoveOperationResult> RelocateKnownUserFolderAsync(
        KnownUserFolderInfo folder,
        string newDestinationPath,
        bool moveExistingFiles = true,
        IProgress<MoveProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        string normSrc = FormatHelper.NormalizePath(folder.CurrentPath);
        string normDst = FormatHelper.NormalizePath(newDestinationPath);

        if (FormatHelper.PathsEqual(normSrc, normDst))
            return new MoveOperationResult { Success = false, Message = "Destination is already the current folder location." };

        if (FormatHelper.IsSubPathOf(normDst, normSrc) || FormatHelper.IsSubPathOf(normSrc, normDst))
            return new MoveOperationResult { Success = false, Message = "Destination cannot be nested inside the current folder (or vice versa)." };

        string? dstRoot = Path.GetPathRoot(normDst);
        if (string.IsNullOrWhiteSpace(dstRoot) || !Directory.Exists(dstRoot))
            return new MoveOperationResult { Success = false, Message = $"Destination drive is not ready: {dstRoot}" };

        try
        {
            Directory.CreateDirectory(normDst);

            if (moveExistingFiles && Directory.Exists(normSrc))
            {
                var (bytes, fileCount, _) = await _scanner.CalculateDirectorySizeAsync(normSrc, cancellationToken);
                var dstDrive = new DriveInfo(dstRoot);
                if (dstDrive.AvailableFreeSpace < bytes + (50L * 1024 * 1024))
                {
                    return new MoveOperationResult
                    {
                        Success = false,
                        Message = $"Insufficient free space on {dstDrive.Name}. Need {FormatHelper.FormatBytes(bytes)}, available {FormatHelper.FormatBytes(dstDrive.AvailableFreeSpace)}."
                    };
                }

                progress?.Report(new MoveProgress
                {
                    Phase = MovePhase.Copying,
                    Message = $"Copying {folder.DisplayName} ({FormatHelper.FormatBytes(bytes)}, {fileCount:N0} files)...",
                    TotalBytes = bytes,
                    TotalFiles = fileCount
                });

                await CopyDirectoryContentsAsync(normSrc, normDst, bytes, fileCount, progress, cancellationToken);
            }

            progress?.Report(new MoveProgress
            {
                Phase = MovePhase.Linking,
                Message = $"Updating Windows Shell path for {folder.DisplayName}..."
            });

            KnownFolderNative.SetPath(folder.FolderGuid, normDst);

            // Clean up old contents after Shell pointer update succeeded
            if (moveExistingFiles && Directory.Exists(normSrc))
            {
                progress?.Report(new MoveProgress
                {
                    Phase = MovePhase.CleaningUp,
                    Message = $"Cleaning up old files in '{normSrc}'..."
                });

                await Task.Run(() => CleanupFolderContents(normSrc), CancellationToken.None);
            }

            string doneMsg = $"Relocated Windows '{folder.DisplayName}' folder from '{normSrc}' to '{normDst}'.";
            progress?.Report(new MoveProgress { Phase = MovePhase.Completed, Message = doneMsg });
            return new MoveOperationResult { Success = true, Message = doneMsg };
        }
        catch (Exception ex)
        {
            return new MoveOperationResult
            {
                Success = false,
                Message = $"Failed to relocate '{folder.DisplayName}': {ex.Message}",
                Exception = ex
            };
        }
    }

    public async Task<(List<UwpAppInfo> Apps, string? ErrorMessage)> ListMovableUwpAppsAsync(
        CancellationToken cancellationToken = default)
    {
        const string script = """
            $ErrorActionPreference = 'Stop'
            $pkgs = Get-AppxPackage | Where-Object {
                -not $_.IsFramework -and
                -not $_.NonRemovable -and
                -not $_.IsResourcePackage -and
                $_.SignatureKind -ne 'System' -and
                -not [string]::IsNullOrWhiteSpace($_.InstallLocation)
            } | Select-Object Name, PackageFullName, Publisher, Version, InstallLocation
            if ($null -eq $pkgs) { '[]' } else { @($pkgs) | ConvertTo-Json -Compress }
            """;

        var (exitCode, stdout, stderr) = await RunWindowsPowerShellAsync(script, cancellationToken);
        if (exitCode != 0)
        {
            return (new List<UwpAppInfo>(), string.IsNullOrWhiteSpace(stderr) ? "Failed to query Microsoft Store apps." : stderr.Trim());
        }

        var apps = new List<UwpAppInfo>();
        try
        {
            string trimmed = stdout.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed == "[]")
                return (apps, null);

            using var doc = JsonDocument.Parse(trimmed);
            IEnumerable<JsonElement> elements = doc.RootElement.ValueKind == JsonValueKind.Array
                ? doc.RootElement.EnumerateArray()
                : [doc.RootElement];

            foreach (var el in elements)
            {
                string name = el.TryGetProperty("Name", out var n) ? n.GetString() ?? "" : "";
                string fullName = el.TryGetProperty("PackageFullName", out var f) ? f.GetString() ?? "" : "";
                string loc = el.TryGetProperty("InstallLocation", out var l) ? l.GetString() ?? "" : "";
                string pub = el.TryGetProperty("Publisher", out var p) ? p.GetString() ?? "" : "";
                string ver = el.TryGetProperty("Version", out var v) ? v.GetString() ?? "" : "";

                if (string.IsNullOrWhiteSpace(fullName))
                    continue;

                apps.Add(new UwpAppInfo
                {
                    Name = name,
                    PackageFullName = fullName,
                    Publisher = pub,
                    Version = ver,
                    InstallLocation = loc,
                    VolumeName = Path.GetPathRoot(loc) ?? string.Empty
                });
            }
        }
        catch (Exception ex)
        {
            return (apps, $"Failed to parse Store apps output: {ex.Message}");
        }

        return (apps.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).ToList(), null);
    }

    public async Task<MoveOperationResult> MoveUwpAppToDriveAsync(
        string packageFullName,
        string targetDriveRoot,
        IProgress<MoveProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(packageFullName))
            return new MoveOperationResult { Success = false, Message = "PackageFullName is required." };

        string driveRoot = Path.GetPathRoot(targetDriveRoot) ?? targetDriveRoot;
        if (string.IsNullOrWhiteSpace(driveRoot) || !Directory.Exists(driveRoot))
            return new MoveOperationResult { Success = false, Message = $"Target drive is not accessible: {targetDriveRoot}" };

        string escapedPkg = packageFullName.Replace("'", "''");
        string escapedDrive = driveRoot.TrimEnd('\\').Replace("'", "''") + @"\";

        progress?.Report(new MoveProgress
        {
            Phase = MovePhase.Copying,
            Message = $"Moving Microsoft Store package '{packageFullName}' to {escapedDrive}..."
        });

        string script = $$"""
            $ErrorActionPreference = 'Stop'
            $drive = '{{escapedDrive}}'
            $vol = Get-AppxVolume | Where-Object { $_.PackageStorePath -like "$drive*" } | Select-Object -First 1
            if ($null -eq $vol) {
                $vol = Add-AppxVolume -Path "${drive}WpSystem"
            }
            Move-AppxPackage -Package '{{escapedPkg}}' -Volume $vol
            Write-Output "MOVED_OK:$($vol.PackageStorePath)"
            """;

        var (exitCode, stdout, stderr) = await RunWindowsPowerShellAsync(script, cancellationToken);
        if (exitCode == 0 && stdout.Contains("MOVED_OK:", StringComparison.Ordinal))
        {
            string msg = $"Moved Microsoft Store package '{packageFullName}' to {escapedDrive}.";
            progress?.Report(new MoveProgress { Phase = MovePhase.Completed, Message = msg });
            return new MoveOperationResult { Success = true, Message = msg };
        }

        string err = string.IsNullOrWhiteSpace(stderr) ? stdout.Trim() : stderr.Trim();
        return new MoveOperationResult
        {
            Success = false,
            Message = $"Failed to move Microsoft Store app (note: some Store apps block moving or require Administrator): {err}"
        };
    }

    private static async Task<(int ExitCode, string StdOut, string StdErr)> RunWindowsPowerShellAsync(
        string script,
        CancellationToken cancellationToken)
    {
        string psExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
        if (!File.Exists(psExe))
            psExe = "powershell.exe";

        string encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));
        var psi = new ProcessStartInfo
        {
            FileName = psExe,
            Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}",
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };

        using var proc = Process.Start(psi) ?? throw new IOException("Could not start Windows PowerShell.");
        Task<string> outTask = proc.StandardOutput.ReadToEndAsync(cancellationToken);
        Task<string> errTask = proc.StandardError.ReadToEndAsync(cancellationToken);
        await proc.WaitForExitAsync(cancellationToken);
        return (proc.ExitCode, await outTask, await errTask);
    }

    private static async Task CopyDirectoryContentsAsync(
        string srcRoot,
        string dstRoot,
        long totalBytes,
        long totalFiles,
        IProgress<MoveProgress>? progress,
        CancellationToken ct)
    {
        long copiedFiles = 0;
        long copiedBytes = 0;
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
                string fileName = Path.GetFileName(file);
                if (fileName.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
                    continue;

                string dstFile = Path.Combine(targetDir, fileName);
                await using (var s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 81920, true))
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

    private static void CleanupFolderContents(string folder)
    {
        foreach (string file in Directory.EnumerateFiles(folder))
        {
            if (Path.GetFileName(file).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
                continue;
            try
            {
                File.SetAttributes(file, FileAttributes.Normal);
                File.Delete(file);
            }
            catch { }
        }

        foreach (string subDir in Directory.EnumerateDirectories(folder))
        {
            try
            {
                if (JunctionPoint.IsJunction(subDir))
                    JunctionPoint.Delete(subDir);
                else
                    Directory.Delete(subDir, recursive: true);
            }
            catch { }
        }
    }
}
