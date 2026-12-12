using AppMover.Core.Models;
using AppMover.Core.Native;

namespace AppMover.Core.Services;

public sealed class FileSystemScanner
{
    public List<DriveInfoModel> GetDrives()
    {
        var drives = new List<DriveInfoModel>();
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (!drive.IsReady)
                    continue;
                if (drive.DriveType is not (DriveType.Fixed or DriveType.Removable))
                    continue;

                drives.Add(new DriveInfoModel
                {
                    Name = drive.Name,
                    VolumeLabel = drive.VolumeLabel,
                    DriveFormat = drive.DriveFormat,
                    DriveType = drive.DriveType.ToString(),
                    TotalBytes = drive.TotalSize,
                    FreeBytes = drive.AvailableFreeSpace
                });
            }
            catch
            {
                // Skip inaccessible or disconnecting drives
            }
        }

        return drives.OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public Task<(long Bytes, long FileCount, bool AccessDenied)> CalculateDirectorySizeAsync(
        string directoryPath,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() => CalculateDirectorySize(directoryPath, cancellationToken), cancellationToken);
    }

    public (long Bytes, long FileCount, bool AccessDenied) CalculateDirectorySize(
        string directoryPath,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
            return (0, 0, false);

        long totalBytes = 0;
        long fileCount = 0;
        bool accessDenied = false;

        var stack = new Stack<string>();
        stack.Push(directoryPath);

        while (stack.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string current = stack.Pop();

            try
            {
                var dirInfo = new DirectoryInfo(current);
                foreach (var file in dirInfo.EnumerateFiles())
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
                            continue;

                        totalBytes += file.Length;
                        fileCount++;
                    }
                    catch (UnauthorizedAccessException)
                    {
                        accessDenied = true;
                    }
                    catch (IOException)
                    {
                        // File disappeared or locked
                    }
                }

                foreach (var subDir in dirInfo.EnumerateDirectories())
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        // Never traverse into junctions or symlinks (prevents double-counting & cycles)
                        if ((subDir.Attributes & FileAttributes.ReparsePoint) != 0)
                            continue;

                        stack.Push(subDir.FullName);
                    }
                    catch (UnauthorizedAccessException)
                    {
                        accessDenied = true;
                    }
                }
            }
            catch (UnauthorizedAccessException)
            {
                accessDenied = true;
            }
            catch (DirectoryNotFoundException)
            {
                // Folder removed mid-scan
            }
            catch (IOException)
            {
                accessDenied = true;
            }
        }

        return (totalBytes, fileCount, accessDenied);
    }

    public async Task<List<SpaceScanEntry>> ScanSubfoldersAsync(
        string rootPath,
        int maxResults = 50,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        string normalized = FormatHelper.NormalizePath(rootPath);
        if (!Directory.Exists(normalized))
            return new List<SpaceScanEntry>();

        string[] subDirs;
        try
        {
            subDirs = Directory.GetDirectories(normalized);
        }
        catch
        {
            return new List<SpaceScanEntry>();
        }

        var entries = new System.Collections.Concurrent.ConcurrentBag<SpaceScanEntry>();
        int completed = 0;
        int total = subDirs.Length;

        var options = new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount, 2, 8),
            CancellationToken = cancellationToken
        };

        await Parallel.ForEachAsync(subDirs, options, (dir, ct) =>
        {
            string name = Path.GetFileName(dir);
            bool isJunction = JunctionPoint.IsJunction(dir);
            string? target = isJunction ? JunctionPoint.GetTarget(dir) : null;

            long bytes = 0;
            long files = 0;
            bool denied = false;

            if (!isJunction && !JunctionPoint.IsReparsePoint(dir))
            {
                (bytes, files, denied) = CalculateDirectorySize(dir, ct);
            }

            entries.Add(new SpaceScanEntry
            {
                FullPath = dir,
                Name = string.IsNullOrEmpty(name) ? dir : name,
                SizeBytes = bytes,
                FileCount = files,
                IsJunction = isJunction,
                JunctionTarget = target,
                AccessDenied = denied
            });

            int done = Interlocked.Increment(ref completed);
            progress?.Report($"Scanned {done}/{total}: {name}");
            return ValueTask.CompletedTask;
        });

        return entries
            .OrderByDescending(e => e.SizeBytes)
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .Take(Math.Max(1, maxResults))
            .ToList();
    }
}
