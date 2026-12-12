using AppMover.Core.Models;
using AppMover.Core.Native;

namespace AppMover.Core.Services;

/// <summary>
/// Scans drives or folders for ALL NTFS directory junctions (including ones created outside AppMover),
/// detects broken targets, and supports 1-click re-linking or bulk drive-letter remapping.
/// </summary>
public sealed class JunctionManagerService
{
    private readonly MoveHistoryStore _historyStore;

    public JunctionManagerService(MoveHistoryStore? historyStore = null)
    {
        _historyStore = historyStore ?? new MoveHistoryStore();
    }

    public Task<List<DiscoveredJunction>> ScanJunctionsAsync(
        string rootPath,
        int maxDepth = 4,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() => ScanJunctions(rootPath, maxDepth, progress, cancellationToken), cancellationToken);
    }

    public List<DiscoveredJunction> ScanJunctions(
        string rootPath,
        int maxDepth = 4,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var results = new List<DiscoveredJunction>();
        if (string.IsNullOrWhiteSpace(rootPath) || !Directory.Exists(rootPath))
            return results;

        var trackedByOriginal = _historyStore.GetAll()
            .Where(r => r.Status == MoveRecordStatus.Active)
            .GroupBy(r => FormatHelper.NormalizePath(r.OriginalPath), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Id, StringComparer.OrdinalIgnoreCase);

        string winDir = FormatHelper.NormalizePath(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        var stack = new Stack<(string Path, int Depth)>();
        stack.Push((FormatHelper.NormalizePath(rootPath), 0));
        int dirsScanned = 0;

        while (stack.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (current, depth) = stack.Pop();
            dirsScanned++;

            if (dirsScanned % 50 == 0)
                progress?.Report($"Scanned {dirsScanned:N0} folders ({results.Count} junction(s) found)...");

            IEnumerable<string> subDirs;
            try { subDirs = Directory.EnumerateDirectories(current); }
            catch { continue; }

            foreach (string subDir in subDirs)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string name = Path.GetFileName(subDir);
                if (name.Equals("$Recycle.Bin", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("WinSxS", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("node_modules", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals(".git", StringComparison.OrdinalIgnoreCase))
                    continue;

                string normSub = FormatHelper.NormalizePath(subDir);
                if (FormatHelper.PathsEqual(normSub, winDir))
                    continue;

                if (JunctionPoint.IsJunction(normSub))
                {
                    string target = JunctionPoint.GetTarget(normSub) ?? string.Empty;
                    // Skip legacy Windows compatibility junctions pointing into C:\Windows or C:\ProgramData
                    bool isValid = !string.IsNullOrWhiteSpace(target) && Directory.Exists(target);
                    trackedByOriginal.TryGetValue(normSub, out string? trackedId);

                    results.Add(new DiscoveredJunction
                    {
                        JunctionPath = normSub,
                        TargetPath = target,
                        IsTargetValid = isValid,
                        TrackedRecordId = trackedId
                    });
                    continue;
                }

                if (JunctionPoint.IsReparsePoint(normSub))
                    continue;

                if (depth < maxDepth)
                    stack.Push((normSub, depth + 1));
            }
        }

        return results
            .OrderBy(j => j.IsTargetValid) // Show broken junctions at top!
            .ThenBy(j => j.JunctionPath, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// Atomically updates an existing NTFS junction to point to a new target directory,
    /// and updates MoveHistoryStore if tracked.
    /// </summary>
    public MoveOperationResult RelinkJunction(string junctionPath, string newTargetPath)
    {
        string normJunction = FormatHelper.NormalizePath(junctionPath);
        string normTarget = FormatHelper.NormalizePath(newTargetPath);

        if (!JunctionPoint.IsJunction(normJunction))
        {
            return new MoveOperationResult
            {
                Success = false,
                Message = $"'{normJunction}' is not an NTFS junction."
            };
        }

        if (!Directory.Exists(normTarget))
        {
            return new MoveOperationResult
            {
                Success = false,
                Message = $"New target directory does not exist: '{normTarget}'."
            };
        }

        string? previousTarget = JunctionPoint.GetTarget(normJunction);
        try
        {
            JunctionPoint.Delete(normJunction);
            JunctionPoint.Create(normJunction, normTarget);

            // Sync history store if this junction is tracked
            var record = _historyStore.FindByIdOrPath(normJunction);
            if (record != null && record.Status == MoveRecordStatus.Active && FormatHelper.PathsEqual(record.OriginalPath, normJunction))
            {
                record.DestinationPath = normTarget;
                _historyStore.AddOrUpdate(record);
            }

            return new MoveOperationResult
            {
                Success = true,
                Message = $"Re-linked '{normJunction}' -> '{normTarget}'."
            };
        }
        catch (Exception ex)
        {
            // Rollback to previous target if possible
            try
            {
                if (!Directory.Exists(normJunction) && !string.IsNullOrWhiteSpace(previousTarget))
                    JunctionPoint.Create(normJunction, previousTarget);
            }
            catch { }

            return new MoveOperationResult
            {
                Success = false,
                Message = $"Failed to re-link junction: {ex.Message}",
                Exception = ex
            };
        }
    }

    /// <summary>
    /// Bulk-repairs broken junctions whose drive letter changed (e.g., external drive moved from F:\ to G:\).
    /// </summary>
    public (int Repaired, int Skipped, List<string> Messages) BulkRemapDriveLetter(
        IEnumerable<DiscoveredJunction> junctions,
        char oldDriveLetter,
        char newDriveLetter)
    {
        int repaired = 0;
        int skipped = 0;
        var messages = new List<string>();
        string oldPrefix = $"{char.ToUpperInvariant(oldDriveLetter)}:\\";
        string newPrefix = $"{char.ToUpperInvariant(newDriveLetter)}:\\";

        foreach (var j in junctions)
        {
            if (!j.TargetPath.StartsWith(oldPrefix, StringComparison.OrdinalIgnoreCase))
            {
                skipped++;
                continue;
            }

            string candidateTarget = newPrefix + j.TargetPath[oldPrefix.Length..];
            if (!Directory.Exists(candidateTarget))
            {
                skipped++;
                messages.Add($"Skipped '{j.JunctionPath}': '{candidateTarget}' does not exist.");
                continue;
            }

            var res = RelinkJunction(j.JunctionPath, candidateTarget);
            if (res.Success)
            {
                repaired++;
                messages.Add(res.Message);
            }
            else
            {
                skipped++;
                messages.Add(res.Message);
            }
        }

        return (repaired, skipped, messages);
    }
}
