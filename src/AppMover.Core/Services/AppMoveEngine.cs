using System.Diagnostics;
using System.Security.Cryptography;
using AppMover.Core.Models;
using AppMover.Core.Native;

namespace AppMover.Core.Services;

public sealed class AppMoveEngine
{
    private readonly SafetyValidator _validator;
    private readonly MoveHistoryStore _history;

    /// <summary>
    /// Optional diagnostic hook invoked right after backup rename and before junction creation (used for rollback testing).
    /// </summary>
    internal Action? OnAfterBackupRenameHook { get; set; }

    public AppMoveEngine(MoveHistoryStore? history = null, SafetyValidator? validator = null)
    {
        _history = history ?? new MoveHistoryStore();
        _validator = validator ?? new SafetyValidator();
    }

    public async Task<MoveOperationResult> MoveAsync(
        string sourcePath,
        string destinationPath,
        string? displayName = null,
        bool dryRun = false,
        bool verifyHashes = false,
        IProgress<MoveProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        Report(progress, MovePhase.Validating, "Running pre-flight safety checks...");
        var check = await _validator.ValidateMoveAsync(sourcePath, destinationPath, cancellationToken);

        if (!check.IsSafe)
        {
            string errSummary = BuildSafetyErrorSummary(check);
            Report(progress, MovePhase.Failed, errSummary);
            return new MoveOperationResult
            {
                Success = false,
                DryRun = dryRun,
                Message = errSummary,
                SafetyCheck = check
            };
        }

        string normSrc = check.SourcePath;
        string normDst = check.DestinationPath;
        string itemLabel = string.IsNullOrWhiteSpace(displayName)
            ? Path.GetFileName(normSrc)
            : displayName.Trim();

        if (dryRun)
        {
            string msg = $"[Dry Run] Ready to move '{itemLabel}' ({FormatHelper.FormatBytes(check.EstimatedBytes)}, {check.EstimatedFileCount:N0} files) from '{normSrc}' to '{normDst}' and create NTFS junction.";
            Report(progress, MovePhase.Completed, msg, totalFiles: check.EstimatedFileCount, totalBytes: check.EstimatedBytes, filesProcessed: check.EstimatedFileCount, bytesProcessed: check.EstimatedBytes);
            return new MoveOperationResult
            {
                Success = true,
                DryRun = true,
                Message = msg,
                SafetyCheck = check
            };
        }

        string opId = Guid.NewGuid().ToString("N")[..10];
        string backupPath = $"{normSrc}.__appmover_backup_{opId}";

        bool copiedToDest = false;
        bool renamedToBackup = false;
        bool junctionCreated = false;

        try
        {
            // Phase 1: Scan directory tree
            Report(progress, MovePhase.Scanning, $"Scanning files in '{itemLabel}'...");
            var manifest = await Task.Run(() => BuildManifest(normSrc, cancellationToken), cancellationToken);

            // Phase 2: Copy files to destination
            copiedToDest = true;
            await CopyManifestAsync(manifest, normSrc, normDst, progress, cancellationToken);

            // Phase 3: Verify copy integrity
            Report(progress, MovePhase.Verifying, verifyHashes
                ? $"Verifying {manifest.Files.Count:N0} files (SHA-256)..."
                : $"Verifying {manifest.Files.Count:N0} files...",
                totalFiles: manifest.Files.Count,
                totalBytes: manifest.TotalBytes);

            await VerifyManifestAsync(manifest, normSrc, normDst, verifyHashes, progress, cancellationToken);

            // Phase 4: Atomic rename original -> backup (fails cleanly if any file handle is locked!)
            cancellationToken.ThrowIfCancellationRequested();
            Report(progress, MovePhase.Swapping, "Atomically staging original folder as backup...");
            Directory.Move(normSrc, backupPath);
            renamedToBackup = true;

            OnAfterBackupRenameHook?.Invoke();

            // Phase 5: Create NTFS junction at original location -> destination
            Report(progress, MovePhase.Linking, $"Creating NTFS junction at '{normSrc}'...");
            JunctionPoint.Create(normSrc, normDst);
            junctionCreated = true;

            // Verify junction points to destination
            string? resolved = JunctionPoint.GetTarget(normSrc);
            if (!FormatHelper.PathsEqual(resolved, normDst))
                throw new IOException($"Created junction target verification failed. Expected '{normDst}', got '{resolved ?? "null"}'.");

            // Phase 6: Persist history record before deleting backup
            var record = new MoveRecord
            {
                Id = Guid.NewGuid().ToString("N")[..12],
                DisplayName = itemLabel,
                OriginalPath = normSrc,
                DestinationPath = normDst,
                SizeBytes = manifest.TotalBytes,
                FileCount = manifest.Files.Count,
                MovedAtUtc = DateTime.UtcNow,
                Status = MoveRecordStatus.Active,
                LinkType = "NTFS Junction"
            };
            _history.AddOrUpdate(record);

            // Phase 7: Delete backup folder
            Report(progress, MovePhase.CleaningUp, "Removing original backup folder...");
            try
            {
                await Task.Run(() => ForceDeleteDirectory(backupPath), CancellationToken.None);
            }
            catch (Exception cleanupEx)
            {
                // Move itself succeeded and junction is active; warn about leftover backup folder
                string partialMsg = $"Moved '{itemLabel}' successfully, but could not delete temporary backup '{backupPath}': {cleanupEx.Message}";
                Report(progress, MovePhase.Completed, partialMsg, manifest.Files.Count, manifest.Files.Count, manifest.TotalBytes, manifest.TotalBytes);
                return new MoveOperationResult
                {
                    Success = true,
                    Message = partialMsg,
                    Record = record,
                    SafetyCheck = check
                };
            }

            string doneMsg = $"Successfully moved '{itemLabel}' ({FormatHelper.FormatBytes(manifest.TotalBytes)}) to '{normDst}'.";
            Report(progress, MovePhase.Completed, doneMsg, manifest.Files.Count, manifest.Files.Count, manifest.TotalBytes, manifest.TotalBytes);

            return new MoveOperationResult
            {
                Success = true,
                Message = doneMsg,
                Record = record,
                SafetyCheck = check
            };
        }
        catch (OperationCanceledException)
        {
            await RollbackMoveAsync(normSrc, normDst, backupPath, copiedToDest, renamedToBackup, junctionCreated, progress);
            Report(progress, MovePhase.Cancelled, "Move cancelled and rolled back cleanly.");
            return new MoveOperationResult
            {
                Success = false,
                Message = "Move was cancelled by user. Original folder was preserved untouched.",
                SafetyCheck = check
            };
        }
        catch (Exception ex)
        {
            await RollbackMoveAsync(normSrc, normDst, backupPath, copiedToDest, renamedToBackup, junctionCreated, progress);
            string failMsg = $"Move failed and rolled back cleanly: {ex.Message}";
            Report(progress, MovePhase.Failed, failMsg);
            return new MoveOperationResult
            {
                Success = false,
                Message = failMsg,
                SafetyCheck = check,
                Exception = ex
            };
        }
    }

    public async Task<MoveOperationResult> RestoreAsync(
        MoveRecord record,
        bool dryRun = false,
        bool verifyHashes = false,
        IProgress<MoveProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        Report(progress, MovePhase.Validating, "Validating restore pre-flight checks...");
        var check = await _validator.ValidateRestoreAsync(record, cancellationToken);

        if (!check.IsSafe)
        {
            string errSummary = BuildSafetyErrorSummary(check);
            Report(progress, MovePhase.Failed, errSummary);
            return new MoveOperationResult
            {
                Success = false,
                DryRun = dryRun,
                Message = errSummary,
                SafetyCheck = check
            };
        }

        string normOrig = FormatHelper.NormalizePath(record.OriginalPath);
        string normDest = FormatHelper.NormalizePath(record.DestinationPath);

        if (dryRun)
        {
            string msg = $"[Dry Run] Ready to restore '{record.DisplayName}' ({FormatHelper.FormatBytes(check.EstimatedBytes)}) from '{normDest}' back to '{normOrig}'.";
            Report(progress, MovePhase.Completed, msg);
            return new MoveOperationResult
            {
                Success = true,
                DryRun = true,
                Message = msg,
                Record = record,
                SafetyCheck = check
            };
        }

        string opId = Guid.NewGuid().ToString("N")[..10];
        string stagingPath = $"{normOrig}.__appmover_restore_{opId}";

        bool stagingCreated = false;
        bool junctionRemoved = false;
        bool restoredInPlace = false;

        try
        {
            Report(progress, MovePhase.Scanning, $"Scanning files in '{normDest}'...");
            var manifest = await Task.Run(() => BuildManifest(normDest, cancellationToken), cancellationToken);

            // Copy destination back to staging folder on original drive
            stagingCreated = true;
            await CopyManifestAsync(manifest, normDest, stagingPath, progress, cancellationToken);

            // Verify staging copy
            Report(progress, MovePhase.Verifying, "Verifying restored files...", totalFiles: manifest.Files.Count, totalBytes: manifest.TotalBytes);
            await VerifyManifestAsync(manifest, normDest, stagingPath, verifyHashes, progress, cancellationToken);

            cancellationToken.ThrowIfCancellationRequested();

            // Remove junction safely (never touches destination data)
            Report(progress, MovePhase.Swapping, "Removing NTFS junction and restoring original folder...");
            JunctionPoint.Delete(normOrig);
            junctionRemoved = true;

            // Atomic rename staging -> original path
            Directory.Move(stagingPath, normOrig);
            restoredInPlace = true;

            // Update history before deleting destination copy
            _history.MarkRestored(record.Id);
            record.Status = MoveRecordStatus.Restored;
            record.RestoredAtUtc = DateTime.UtcNow;

            // Clean up destination copy
            Report(progress, MovePhase.CleaningUp, "Removing old copy at destination...");
            try
            {
                await Task.Run(() => ForceDeleteDirectory(normDest), CancellationToken.None);
            }
            catch (Exception cleanupEx)
            {
                string warnMsg = $"Restored '{record.DisplayName}' to '{normOrig}', but could not delete '{normDest}': {cleanupEx.Message}";
                Report(progress, MovePhase.Completed, warnMsg, manifest.Files.Count, manifest.Files.Count, manifest.TotalBytes, manifest.TotalBytes);
                return new MoveOperationResult
                {
                    Success = true,
                    Message = warnMsg,
                    Record = record,
                    SafetyCheck = check
                };
            }

            string okMsg = $"Successfully restored '{record.DisplayName}' back to '{normOrig}'.";
            Report(progress, MovePhase.Completed, okMsg, manifest.Files.Count, manifest.Files.Count, manifest.TotalBytes, manifest.TotalBytes);
            return new MoveOperationResult
            {
                Success = true,
                Message = okMsg,
                Record = record,
                SafetyCheck = check
            };
        }
        catch (OperationCanceledException)
        {
            await RollbackRestoreAsync(normOrig, normDest, stagingPath, stagingCreated, junctionRemoved, restoredInPlace, progress);
            Report(progress, MovePhase.Cancelled, "Restore cancelled and rolled back cleanly.");
            return new MoveOperationResult
            {
                Success = false,
                Message = "Restore was cancelled. Junction and destination data remain intact.",
                SafetyCheck = check
            };
        }
        catch (Exception ex)
        {
            await RollbackRestoreAsync(normOrig, normDest, stagingPath, stagingCreated, junctionRemoved, restoredInPlace, progress);
            string failMsg = $"Restore failed and rolled back cleanly: {ex.Message}";
            Report(progress, MovePhase.Failed, failMsg);
            return new MoveOperationResult
            {
                Success = false,
                Message = failMsg,
                SafetyCheck = check,
                Exception = ex
            };
        }
    }

    private sealed class CopyManifest
    {
        public List<string> RelativeDirectories { get; } = new();
        public List<(string RelativePath, long Length)> Files { get; } = new();
        public List<(string RelativePath, string Target, bool IsJunction)> NestedLinks { get; } = new();
        public long TotalBytes { get; set; }
    }

    private static CopyManifest BuildManifest(string rootPath, CancellationToken ct)
    {
        var manifest = new CopyManifest();
        var stack = new Stack<string>();
        stack.Push(rootPath);

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            string dir = stack.Pop();
            string relDir = Path.GetRelativePath(rootPath, dir);
            if (relDir != ".")
                manifest.RelativeDirectories.Add(relDir);

            var dirInfo = new DirectoryInfo(dir);

            foreach (var file in dirInfo.EnumerateFiles())
            {
                ct.ThrowIfCancellationRequested();
                string relFile = Path.GetRelativePath(rootPath, file.FullName);
                if ((file.Attributes & FileAttributes.ReparsePoint) != 0 && file.LinkTarget != null)
                {
                    manifest.NestedLinks.Add((relFile, file.LinkTarget, false));
                    continue;
                }

                manifest.Files.Add((relFile, file.Length));
                manifest.TotalBytes += file.Length;
            }

            foreach (var subDir in dirInfo.EnumerateDirectories())
            {
                ct.ThrowIfCancellationRequested();
                string relSub = Path.GetRelativePath(rootPath, subDir.FullName);
                if ((subDir.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    bool isJunction = JunctionPoint.IsJunction(subDir.FullName);
                    string? target = JunctionPoint.GetTarget(subDir.FullName) ?? subDir.LinkTarget;
                    if (!string.IsNullOrWhiteSpace(target))
                        manifest.NestedLinks.Add((relSub, target, isJunction));
                    continue;
                }

                stack.Push(subDir.FullName);
            }
        }

        return manifest;
    }

    private static async Task CopyManifestAsync(
        CopyManifest manifest,
        string sourceRoot,
        string destRoot,
        IProgress<MoveProgress>? progress,
        CancellationToken ct)
    {
        Directory.CreateDirectory(destRoot);

        foreach (string relDir in manifest.RelativeDirectories)
        {
            ct.ThrowIfCancellationRequested();
            string srcDir = Path.Combine(sourceRoot, relDir);
            string dstDir = Path.Combine(destRoot, relDir);
            Directory.CreateDirectory(dstDir);
            TryCopyDirectoryMetadata(srcDir, dstDir);
        }

        long filesCopied = 0;
        long bytesCopied = 0;
        byte[] buffer = new byte[81920];
        var sw = Stopwatch.StartNew();
        DateTime lastReport = DateTime.MinValue;

        foreach (var (relFile, _) in manifest.Files)
        {
            ct.ThrowIfCancellationRequested();

            string srcFile = Path.Combine(sourceRoot, relFile);
            string dstFile = Path.Combine(destRoot, relFile);
            string? dstParent = Path.GetDirectoryName(dstFile);
            if (!string.IsNullOrEmpty(dstParent))
                Directory.CreateDirectory(dstParent);

            await using (var srcStream = new FileStream(srcFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 81920, useAsync: true))
            await using (var dstStream = new FileStream(dstFile, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true))
            {
                int read;
                while ((read = await srcStream.ReadAsync(buffer, ct)) > 0)
                {
                    await dstStream.WriteAsync(buffer.AsMemory(0, read), ct);
                    bytesCopied += read;

                    if ((DateTime.UtcNow - lastReport).TotalMilliseconds >= 120)
                    {
                        lastReport = DateTime.UtcNow;
                        double bps = sw.Elapsed.TotalSeconds > 0.1 ? bytesCopied / sw.Elapsed.TotalSeconds : 0;
                        TimeSpan? eta = bps > 1 && manifest.TotalBytes > bytesCopied
                            ? TimeSpan.FromSeconds((manifest.TotalBytes - bytesCopied) / bps)
                            : null;
                        Report(progress, MovePhase.Copying, $"Copying {relFile}", filesCopied, manifest.Files.Count, bytesCopied, manifest.TotalBytes, relFile, bps, eta);
                    }
                }
            }

            TryCopyFileMetadata(srcFile, dstFile);
            filesCopied++;

            if ((DateTime.UtcNow - lastReport).TotalMilliseconds >= 120 || filesCopied == manifest.Files.Count)
            {
                lastReport = DateTime.UtcNow;
                double bps = sw.Elapsed.TotalSeconds > 0.1 ? bytesCopied / sw.Elapsed.TotalSeconds : 0;
                TimeSpan? eta = bps > 1 && manifest.TotalBytes > bytesCopied
                    ? TimeSpan.FromSeconds((manifest.TotalBytes - bytesCopied) / bps)
                    : null;
                Report(progress, MovePhase.Copying, $"Copied {filesCopied:N0}/{manifest.Files.Count:N0} files", filesCopied, manifest.Files.Count, bytesCopied, manifest.TotalBytes, relFile, bps, eta);
            }
        }

        // Recreate nested junctions / symlinks
        foreach (var (relPath, target, isJunction) in manifest.NestedLinks)
        {
            ct.ThrowIfCancellationRequested();
            string dstLink = Path.Combine(destRoot, relPath);
            string? parent = Path.GetDirectoryName(dstLink);
            if (!string.IsNullOrEmpty(parent))
                Directory.CreateDirectory(parent);

            try
            {
                if (isJunction)
                {
                    JunctionPoint.Create(dstLink, target);
                }
                else if (Directory.Exists(Path.Combine(sourceRoot, relPath)))
                {
                    Directory.CreateSymbolicLink(dstLink, target);
                }
                else
                {
                    File.CreateSymbolicLink(dstLink, target);
                }
            }
            catch
            {
                // Symlink recreation without SeCreateSymbolicLinkPrivilege may fail on non-admin runs;
                // skip gracefully unless it's a junction
                if (isJunction)
                    throw;
            }
        }
    }

    private static async Task VerifyManifestAsync(
        CopyManifest manifest,
        string sourceRoot,
        string destRoot,
        bool verifyHashes,
        IProgress<MoveProgress>? progress,
        CancellationToken ct)
    {
        long verified = 0;
        long bytesVerified = 0;

        foreach (var (relFile, expectedLength) in manifest.Files)
        {
            ct.ThrowIfCancellationRequested();
            string srcFile = Path.Combine(sourceRoot, relFile);
            string dstFile = Path.Combine(destRoot, relFile);

            var dstInfo = new FileInfo(dstFile);
            if (!dstInfo.Exists)
                throw new IOException($"Verification failed: missing file '{relFile}' in destination.");

            if (dstInfo.Length != expectedLength)
                throw new IOException($"Verification failed: size mismatch for '{relFile}' (expected {expectedLength} bytes, got {dstInfo.Length} bytes).");

            if (verifyHashes)
            {
                byte[] srcHash = await ComputeSha256Async(srcFile, ct);
                byte[] dstHash = await ComputeSha256Async(dstFile, ct);
                if (!srcHash.SequenceEqual(dstHash))
                    throw new IOException($"Verification failed: SHA-256 hash mismatch for '{relFile}'.");
            }

            verified++;
            bytesVerified += expectedLength;

            if (verified % 100 == 0 || verified == manifest.Files.Count)
            {
                Report(progress, MovePhase.Verifying, $"Verified {verified:N0}/{manifest.Files.Count:N0} files", verified, manifest.Files.Count, bytesVerified, manifest.TotalBytes, relFile);
            }
        }
    }

    private static async Task<byte[]> ComputeSha256Async(string filePath, CancellationToken ct)
    {
        await using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 81920, useAsync: true);
        return await SHA256.HashDataAsync(stream, ct);
    }

    private static async Task RollbackMoveAsync(
        string normSrc,
        string normDst,
        string backupPath,
        bool copiedToDest,
        bool renamedToBackup,
        bool junctionCreated,
        IProgress<MoveProgress>? progress)
    {
        Report(progress, MovePhase.RollingBack, "Rolling back partial move...");
        await Task.Run(() =>
        {
            try
            {
                if (junctionCreated && JunctionPoint.IsJunction(normSrc))
                    JunctionPoint.Delete(normSrc);
            }
            catch { }

            try
            {
                if (renamedToBackup && Directory.Exists(backupPath) && !Directory.Exists(normSrc))
                    Directory.Move(backupPath, normSrc);
            }
            catch { }

            try
            {
                if (copiedToDest && Directory.Exists(normDst))
                    ForceDeleteDirectory(normDst);
            }
            catch { }
        });
    }

    private static async Task RollbackRestoreAsync(
        string normOrig,
        string normDest,
        string stagingPath,
        bool stagingCreated,
        bool junctionRemoved,
        bool restoredInPlace,
        IProgress<MoveProgress>? progress)
    {
        Report(progress, MovePhase.RollingBack, "Rolling back partial restore...");
        await Task.Run(() =>
        {
            try
            {
                if (restoredInPlace && Directory.Exists(normOrig) && !JunctionPoint.IsJunction(normOrig))
                    ForceDeleteDirectory(normOrig);
            }
            catch { }

            try
            {
                if (junctionRemoved && !Directory.Exists(normOrig) && Directory.Exists(normDest))
                    JunctionPoint.Create(normOrig, normDest);
            }
            catch { }

            try
            {
                if (stagingCreated && Directory.Exists(stagingPath))
                    ForceDeleteDirectory(stagingPath);
            }
            catch { }
        });
    }

    private static void ForceDeleteDirectory(string path)
    {
        if (!Directory.Exists(path))
            return;

        // If the directory itself is a junction, remove ONLY the junction
        if (JunctionPoint.IsJunction(path))
        {
            JunctionPoint.Delete(path);
            return;
        }

        // Walk safely without recursing into nested junctions
        foreach (string subDir in Directory.EnumerateDirectories(path))
        {
            if (JunctionPoint.IsJunction(subDir))
            {
                JunctionPoint.Delete(subDir);
            }
            else if (JunctionPoint.IsReparsePoint(subDir))
            {
                Directory.Delete(subDir, recursive: false);
            }
            else
            {
                ForceDeleteDirectory(subDir);
            }
        }

        foreach (string file in Directory.EnumerateFiles(path))
        {
            try
            {
                var attrs = File.GetAttributes(file);
                if ((attrs & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System)) != 0)
                    File.SetAttributes(file, FileAttributes.Normal);
            }
            catch { }
            File.Delete(file);
        }

        try
        {
            var dirAttrs = File.GetAttributes(path);
            if ((dirAttrs & (FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System)) != 0)
                File.SetAttributes(path, FileAttributes.Directory);
        }
        catch { }

        Directory.Delete(path, recursive: false);
    }

    private static void TryCopyFileMetadata(string srcFile, string dstFile)
    {
        try
        {
            File.SetCreationTimeUtc(dstFile, File.GetCreationTimeUtc(srcFile));
            File.SetLastWriteTimeUtc(dstFile, File.GetLastWriteTimeUtc(srcFile));
            var attrs = File.GetAttributes(srcFile) & ~(FileAttributes.Compressed | FileAttributes.Encrypted | FileAttributes.ReparsePoint);
            if (attrs != 0)
                File.SetAttributes(dstFile, attrs);
        }
        catch
        {
            // Non-fatal metadata preservation failure
        }
    }

    private static void TryCopyDirectoryMetadata(string srcDir, string dstDir)
    {
        try
        {
            Directory.SetCreationTimeUtc(dstDir, Directory.GetCreationTimeUtc(srcDir));
            Directory.SetLastWriteTimeUtc(dstDir, Directory.GetLastWriteTimeUtc(srcDir));
        }
        catch { }
    }

    private static string BuildSafetyErrorSummary(SafetyCheckResult check)
    {
        var parts = new List<string>(check.Errors);
        if (check.LockingProcesses.Count > 0)
        {
            string procs = string.Join(", ", check.LockingProcesses.Select(p => $"{p.ProcessName} (PID {p.ProcessId})"));
            parts.Add($"Files are currently in use by running process(es): {procs}. Close them and retry.");
        }
        return string.Join(" ", parts);
    }

    public static List<DriveSpaceProjection> CalculateSpaceProjections(
        IEnumerable<BatchMoveItem> queueItems,
        IEnumerable<DriveInfoModel> drives)
    {
        var deltas = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        foreach (var item in queueItems)
        {
            if (item.Status is BatchItemStatus.Completed or BatchItemStatus.Skipped)
                continue;

            long size = item.EstimatedBytes ?? 0;
            if (size <= 0)
                continue;

            string? srcRoot = Path.GetPathRoot(item.SourcePath);
            string? dstRoot = Path.GetPathRoot(item.DestinationPath);
            if (string.IsNullOrWhiteSpace(srcRoot) || string.IsNullOrWhiteSpace(dstRoot))
                continue;

            if (string.Equals(srcRoot, dstRoot, StringComparison.OrdinalIgnoreCase))
                continue;

            deltas[srcRoot] = deltas.GetValueOrDefault(srcRoot) + size;
            deltas[dstRoot] = deltas.GetValueOrDefault(dstRoot) - size;
        }

        var result = new List<DriveSpaceProjection>();
        foreach (var d in drives)
        {
            if (!deltas.TryGetValue(d.Name, out long delta) || delta == 0)
                continue;

            result.Add(new DriveSpaceProjection
            {
                DriveName = d.Name,
                TotalBytes = d.TotalBytes,
                CurrentFreeBytes = d.FreeBytes,
                DeltaBytes = delta
            });
        }

        return result;
    }

    private static void Report(
        IProgress<MoveProgress>? progress,
        MovePhase phase,
        string message,
        long filesProcessed = 0,
        long totalFiles = 0,
        long bytesProcessed = 0,
        long totalBytes = 0,
        string currentFile = "",
        double bytesPerSecond = 0,
        TimeSpan? estimatedRemaining = null)
    {
        progress?.Report(new MoveProgress
        {
            Phase = phase,
            Message = message,
            FilesProcessed = filesProcessed,
            TotalFiles = totalFiles,
            BytesProcessed = bytesProcessed,
            TotalBytes = totalBytes,
            CurrentFile = currentFile,
            BytesPerSecond = bytesPerSecond,
            EstimatedRemaining = estimatedRemaining
        });
    }
}
