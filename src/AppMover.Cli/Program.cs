using System.IO.Compression;
using System.Text.Json;
using AppMover.Core.Models;
using AppMover.Core.Native;
using AppMover.Core.Services;

namespace AppMover.Cli;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || IsHelpFlag(args[0]))
        {
            PrintUsage();
            return 0;
        }

        string command = args[0].Trim().ToLowerInvariant();
        string[] rest = args.Skip(1).ToArray();

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
            WriteWarn("\nCancellation requested — rolling back safely...");
        };

        string? historyPath = GetOptionValue(rest, "--history");
        var settingsStore = new SettingsStore();
        var historyStore = new MoveHistoryStore(historyPath);
        var scanner = new FileSystemScanner();
        var validator = new SafetyValidator(scanner);
        var engine = new AppMoveEngine(historyStore, validator);

        try
        {
            return command switch
            {
                "drives" => RunDrives(scanner),
                "apps" => await RunAppsAsync(rest, settingsStore, cts.Token),
                "scan" => await RunScanAsync(rest, scanner, cts.Token),
                "companions" => await RunCompanionsAsync(rest, cts.Token),
                "check" => await RunCheckAsync(rest, validator, cts.Token),
                "close-locks" => await RunCloseLocksAsync(rest, cts.Token),
                "move" => await RunMoveAsync(rest, engine, cts.Token),
                "batch" => await RunBatchAsync(rest, engine, cts.Token),
                "history" => RunHistory(rest, historyStore),
                "restore" => await RunRestoreAsync(rest, historyStore, engine, cts.Token),
                "junctions" => await RunJunctionsAsync(rest, historyStore, cts.Token),
                "relink" => RunRelink(rest, historyStore),
                "remap-drive" => await RunRemapDriveAsync(rest, historyStore, cts.Token),
                "uwp-list" => await RunUwpListAsync(cts.Token),
                "uwp-move" => await RunUwpMoveAsync(rest, cts.Token),
                "user-folders" => await RunUserFoldersAsync(rest, cts.Token),
                "move-user-folder" => await RunMoveUserFolderAsync(rest, cts.Token),
                "offline-detect" => RunOfflineDetect(engine),
                "offline-scan" => await RunOfflineScanAsync(rest, engine, cts.Token),
                "offline-from" => await RunOfflineFromAsync(rest, engine, cts.Token),
                "offline-to" => await RunOfflineToAsync(rest, engine, cts.Token),
                "backup" => await RunBackupAsync(rest, cts.Token),
                "inspect-backup" => await RunInspectBackupAsync(rest, cts.Token),
                "unbackup" => await RunUnbackupAsync(rest, cts.Token),
                "help" => PrintUsageAndReturnZero(),
                _ => UnknownCommand(command)
            };
        }
        catch (OperationCanceledException)
        {
            WriteWarn("Operation cancelled.");
            return 1;
        }
        catch (Exception ex)
        {
            WriteError($"Unexpected error: {ex.Message}");
            return 1;
        }
    }

    private static int RunDrives(FileSystemScanner scanner)
    {
        var drives = scanner.GetDrives();
        WriteHeader($"Drives ({drives.Count})   [Elevated: {(PrivilegeHelper.IsAdministrator() ? "Yes (Admin)" : "No (Standard User)")}]");

        foreach (var d in drives)
        {
            string bar = RenderBar(d.UsedPercent, 22);
            string ntfsTag = d.IsNtfs ? "NTFS" : $"{d.DriveFormat} (non-NTFS)";
            Console.WriteLine($"  {d.Name,-4} {(string.IsNullOrWhiteSpace(d.VolumeLabel) ? "(Local Disk)" : d.VolumeLabel),-18} [{bar}] {d.UsedPercent,5:0.0}%  Free: {FormatHelper.FormatBytes(d.FreeBytes),10} / {FormatHelper.FormatBytes(d.TotalBytes),10}  [{ntfsTag}]");
        }

        return 0;
    }

    private static async Task<int> RunAppsAsync(string[] args, SettingsStore settingsStore, CancellationToken ct)
    {
        bool exactSizes = HasFlag(args, "--sizes");
        bool noStartMenu = HasFlag(args, "--no-start-menu");
        string? filter = GetOptionValue(args, "--filter");
        string? driveFilter = GetOptionValue(args, "--drive");
        string? minMbStr = GetOptionValue(args, "--min-mb");
        string? extraDir = GetOptionValue(args, "--custom-dir");

        var settings = settingsStore.Load();
        var customDirs = new List<string>(settings.CustomScanFolders);
        if (!string.IsNullOrWhiteSpace(extraDir))
            customDirs.Add(extraDir);

        var appScanner = new InstalledAppScanner();
        WriteHeader(exactSizes
            ? "Scanning installed apps & games (calculating exact folder sizes)..."
            : "Scanning installed apps & games...");

        IProgress<string>? progress = exactSizes && !Console.IsOutputRedirected
            ? new Progress<string>(msg => Console.Write($"\r{Truncate(msg, 78),-78}"))
            : null;

        var apps = await appScanner.ScanInstalledAppsAsync(
            exactSizes,
            progress,
            ct,
            customScanFolders: customDirs,
            scanStartMenuShortcuts: !noStartMenu && settings.ScanStartMenuShortcuts);

        if (exactSizes && !Console.IsOutputRedirected)
            Console.WriteLine();

        if (!string.IsNullOrWhiteSpace(filter))
        {
            apps = apps.Where(a =>
                a.Name.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                a.Publisher.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                a.Source.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                a.InstallLocation.Contains(filter, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        if (!string.IsNullOrWhiteSpace(driveFilter))
        {
            string prefix = driveFilter.TrimEnd('\\') + "\\";
            apps = apps.Where(a => a.InstallLocation.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)).ToList();
        }

        if (!string.IsNullOrWhiteSpace(minMbStr) && double.TryParse(minMbStr, out double minMb) && minMb > 0)
        {
            long minBytes = (long)(minMb * 1024 * 1024);
            apps = apps.Where(a => (a.SizeBytes ?? 0) >= minBytes).ToList();
        }

        Console.WriteLine($"Found {apps.Count} movable installed app(s):\n");
        Console.WriteLine($"  {"Name",-28} {"Source",-24} {"Size",10}  {"Status",-11}  Install Location");
        Console.WriteLine("  " + new string('-', 114));

        foreach (var app in apps)
        {
            string sizeStr = app.SizeBytes.HasValue ? FormatHelper.FormatBytes(app.SizeBytes.Value) : "—";
            string status = app.IsAlreadyMoved
                ? "Moved"
                : (app.RequiresElevation ? "Needs Admin" : "Ready");

            Console.WriteLine($"  {Truncate(app.Name, 28),-28} {Truncate(app.Source, 24),-24} {sizeStr,10}  {status,-11}  {app.InstallLocation}");
            if (app.IsAlreadyMoved && !string.IsNullOrWhiteSpace(app.JunctionTarget))
                WriteMuted($"      -> Junction target: {app.JunctionTarget}");
        }

        return 0;
    }

    private static async Task<int> RunCompanionsAsync(string[] args, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--history");
        if (positional.Count == 0)
        {
            WriteError("Usage: appmover companions <app-name-or-install-path>");
            return 1;
        }

        string query = positional[0];
        string appName = Directory.Exists(query) ? Path.GetFileName(query.TrimEnd('\\', '/')) : query;
        string installLoc = Directory.Exists(query) ? query : string.Empty;

        WriteHeader($"Searching for accompanying data/cache/model folders for '{appName}'...");
        var finder = new CompanionDataFinder();
        var items = await finder.FindCompanionsAsync(appName, null, installLoc, ct);

        if (items.Count == 0)
        {
            Console.WriteLine("No accompanying data folders found.");
            return 0;
        }

        Console.WriteLine($"Found {items.Count} companion folder(s):\n");
        foreach (var item in items)
        {
            string size = item.IsJunction ? $"[JUNCTION -> {item.JunctionTarget}]" : $"{FormatHelper.FormatBytes(item.SizeBytes)} ({item.FileCount:N0} files)";
            Console.WriteLine($"  {item.Name,-24} [{item.Category,-22}]  {size}");
            WriteMuted($"      {item.FullPath}");
        }

        return 0;
    }

    private static async Task<int> RunScanAsync(string[] args, FileSystemScanner scanner, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--top", "--history");
        if (positional.Count == 0)
        {
            WriteError("Usage: appmover scan <folder-path> [--top <count>]");
            return 1;
        }

        string target = positional[0];
        int top = 25;
        string? topStr = GetOptionValue(args, "--top");
        if (!string.IsNullOrWhiteSpace(topStr) && int.TryParse(topStr, out int parsed) && parsed > 0)
            top = parsed;

        if (!Directory.Exists(target))
        {
            WriteError($"Directory does not exist: {target}");
            return 1;
        }

        WriteHeader($"Scanning largest subfolders in '{FormatHelper.NormalizePath(target)}'...");
        IProgress<string>? progress = !Console.IsOutputRedirected
            ? new Progress<string>(msg => Console.Write($"\r{Truncate(msg, 78),-78}"))
            : null;

        var entries = await scanner.ScanSubfoldersAsync(target, top, progress, ct);
        if (!Console.IsOutputRedirected)
            Console.WriteLine();

        long totalBytes = entries.Sum(e => e.SizeBytes);
        Console.WriteLine($"Top {entries.Count} subfolder(s) ({FormatHelper.FormatBytes(totalBytes)} shown):\n");
        Console.WriteLine($"  {"Size",10}  {"Files",9}  {"Folder",-34}  Path / Link");
        Console.WriteLine("  " + new string('-', 96));

        foreach (var entry in entries)
        {
            string info = entry.IsJunction ? $"[JUNCTION -> {entry.JunctionTarget}]" : entry.FullPath;
            string deniedTag = entry.AccessDenied ? " (partial)" : string.Empty;
            Console.WriteLine($"  {FormatHelper.FormatBytes(entry.SizeBytes),10}  {entry.FileCount,9:N0}  {Truncate(entry.Name, 34),-34}  {info}{deniedTag}");
        }

        return 0;
    }

    private static async Task<int> RunCheckAsync(string[] args, SafetyValidator validator, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--history");
        if (positional.Count < 2)
        {
            WriteError("Usage: appmover check <source-folder> <destination-folder>");
            return 1;
        }

        WriteHeader("Running pre-flight safety checks...");
        var check = await validator.ValidateMoveAsync(positional[0], positional[1], ct);
        PrintSafetyCheck(check);
        return check.IsSafe ? 0 : 1;
    }

    private static async Task<int> RunCloseLocksAsync(string[] args, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--history");
        if (positional.Count == 0)
        {
            WriteError("Usage: appmover close-locks <folder-path> [--force]");
            return 1;
        }

        bool force = HasFlag(args, "--force");
        var locking = RestartManager.FindLockingProcesses(positional[0]);
        if (locking.Count == 0)
        {
            WriteSuccess("No locking processes detected in that folder.");
            return 0;
        }

        WriteHeader($"Closing {locking.Count} locking process(es)...");
        var (closed, failures) = await RestartManager.CloseProcessesAsync(locking.Select(p => p.ProcessId), force, ct);
        WriteSuccess($"Closed {closed} process(es).");
        foreach (string f in failures)
            WriteWarn($"  {f}");
        return failures.Count == 0 ? 0 : 1;
    }

    private static async Task<int> RunMoveAsync(string[] args, AppMoveEngine engine, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--name", "--history");
        if (positional.Count < 2)
        {
            WriteError("Usage: appmover move <source-folder> <destination-folder> [--name <label>] [--dry-run] [--verify-hash]");
            return 1;
        }

        string source = positional[0];
        string destination = positional[1];
        string? name = GetOptionValue(args, "--name");
        bool dryRun = HasFlag(args, "--dry-run");
        bool verifyHash = HasFlag(args, "--verify-hash");

        WriteHeader(dryRun ? $"Dry Run Move: '{source}' -> '{destination}'" : $"Moving '{source}' -> '{destination}'");
        var progress = CreateConsoleProgress();
        var result = await engine.MoveAsync(source, destination, name, dryRun, verifyHash, progress, ct);
        if (!Console.IsOutputRedirected)
            Console.WriteLine();

        if (result.SafetyCheck != null && (!result.Success || result.SafetyCheck.Warnings.Count > 0))
            PrintSafetyCheck(result.SafetyCheck);

        if (result.Success)
        {
            WriteSuccess(result.Message);
            if (result.Record != null)
                WriteMuted($"  Move ID: {result.Record.Id}  (Restore anytime with: appmover restore {result.Record.Id})");
            return 0;
        }

        WriteError(result.Message);
        return 1;
    }

    private static async Task<int> RunBatchAsync(string[] args, AppMoveEngine engine, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--history");
        if (positional.Count == 0)
        {
            WriteError("Usage: appmover batch <queue.json> [--dry-run] [--verify-hash] [--stop-on-error]");
            return 1;
        }

        string filePath = positional[0];
        if (!File.Exists(filePath))
        {
            WriteError($"Batch file not found: {filePath}");
            return 1;
        }

        bool dryRun = HasFlag(args, "--dry-run");
        bool verifyHash = HasFlag(args, "--verify-hash");
        bool continueOnError = !HasFlag(args, "--stop-on-error");

        List<BatchFileEntry>? entries = JsonSerializer.Deserialize<List<BatchFileEntry>>(
            await File.ReadAllTextAsync(filePath, ct),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

        if (entries == null || entries.Count == 0)
        {
            WriteWarn("Batch file contains no items.");
            return 0;
        }

        var items = entries.Select(e => new BatchMoveItem
        {
            SourcePath = e.Source,
            DestinationPath = e.Destination,
            DisplayName = string.IsNullOrWhiteSpace(e.Name) ? Path.GetFileName(e.Source.TrimEnd('\\', '/')) : e.Name
        }).ToList();

        WriteHeader(dryRun ? $"Batch Dry Run ({items.Count} item(s))" : $"Running Batch Move Queue ({items.Count} item(s))");
        var runner = new BatchQueueRunner(engine);
        var summary = await runner.RunAsync(
            items,
            dryRun: dryRun,
            verifyHashes: verifyHash,
            continueOnError: continueOnError,
            onItemStateChanged: item =>
            {
                string tag = item.Status.ToString().ToUpperInvariant();
                if (item.Status is BatchItemStatus.Completed or BatchItemStatus.DryRunPassed)
                    WriteSuccess($"  [{tag}] {item.DisplayName}: {item.StatusMessage}");
                else if (item.Status == BatchItemStatus.Failed)
                    WriteError($"  [{tag}] {item.DisplayName}: {item.StatusMessage}");
                else
                    Console.WriteLine($"  [{tag}] {item.DisplayName}: {item.SourcePath} -> {item.DestinationPath}");
            },
            cancellationToken: ct);

        Console.WriteLine($"\nBatch summary: {summary.Succeeded} succeeded, {summary.Failed} failed, {summary.Skipped} skipped (of {summary.Total}).");
        return summary.Failed == 0 && !summary.WasCancelled ? 0 : 1;
    }

    private static int RunHistory(string[] args, MoveHistoryStore historyStore)
    {
        bool activeOnly = HasFlag(args, "--active");
        var items = historyStore.GetAllWithHealth();
        if (activeOnly)
            items = items.Where(i => i.Record.Status == MoveRecordStatus.Active).ToList();

        WriteHeader($"Move History ({items.Count})");
        if (items.Count == 0)
        {
            Console.WriteLine("No moved items recorded yet.");
            return 0;
        }

        foreach (var entry in items)
        {
            var r = entry.Record;
            Console.WriteLine($"  ID: {r.Id}  |  {r.DisplayName}  ({FormatHelper.FormatBytes(r.SizeBytes)}, {r.FileCount:N0} files)  |  Health: {entry.Health}");
            WriteMuted($"      Original:    {r.OriginalPath}");
            WriteMuted($"      Destination: {r.DestinationPath}");
            WriteMuted($"      Moved At:    {r.MovedAtUtc.ToLocalTime():g}  |  {entry.HealthDetails}");
        }

        return 0;
    }

    private static async Task<int> RunRestoreAsync(string[] args, MoveHistoryStore historyStore, AppMoveEngine engine, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--history");
        if (positional.Count == 0)
        {
            WriteError("Usage: appmover restore <move-id-or-path> [--dry-run] [--verify-hash]");
            return 1;
        }

        string query = positional[0];
        bool dryRun = HasFlag(args, "--dry-run");
        bool verifyHash = HasFlag(args, "--verify-hash");

        var record = historyStore.FindByIdOrPath(query);
        if (record == null)
        {
            WriteError($"No move record found matching '{query}'.");
            return 1;
        }

        WriteHeader(dryRun ? $"Dry Run Restore: '{record.DisplayName}' ({record.Id})" : $"Restoring '{record.DisplayName}' ({record.Id})");
        var progress = CreateConsoleProgress();
        var result = await engine.RestoreAsync(record, dryRun, verifyHash, progress, ct);
        if (!Console.IsOutputRedirected)
            Console.WriteLine();

        if (result.Success) { WriteSuccess(result.Message); return 0; }
        WriteError(result.Message);
        return 1;
    }

    private static async Task<int> RunJunctionsAsync(string[] args, MoveHistoryStore historyStore, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--depth", "--history");
        string root = positional.Count > 0 ? positional[0] : @"C:\";
        int depth = 4;
        if (int.TryParse(GetOptionValue(args, "--depth"), out int d) && d >= 0)
            depth = d;

        WriteHeader($"Scanning NTFS junctions under '{root}' (max depth {depth})...");
        var svc = new JunctionManagerService(historyStore);
        var list = await svc.ScanJunctionsAsync(root, depth, null, ct);
        Console.WriteLine($"Found {list.Count} NTFS junction(s):\n");
        foreach (var j in list)
        {
            string tag = j.IsTargetValid ? "[OK]    " : "[BROKEN]";
            if (j.IsTargetValid) WriteSuccess($"  {tag} {j.JunctionPath}");
            else WriteError($"  {tag} {j.JunctionPath}");
            WriteMuted($"           -> {j.TargetPath}" + (j.TrackedRecordId != null ? $"  (Tracked ID: {j.TrackedRecordId})" : ""));
        }
        return 0;
    }

    private static int RunRelink(string[] args, MoveHistoryStore historyStore)
    {
        var positional = GetPositionalArgs(args, "--history");
        if (positional.Count < 2)
        {
            WriteError("Usage: appmover relink <junction-path> <new-target-path>");
            return 1;
        }

        var svc = new JunctionManagerService(historyStore);
        var res = svc.RelinkJunction(positional[0], positional[1]);
        if (res.Success) { WriteSuccess(res.Message); return 0; }
        WriteError(res.Message);
        return 1;
    }

    private static async Task<int> RunRemapDriveAsync(string[] args, MoveHistoryStore historyStore, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--depth", "--history");
        if (positional.Count < 3)
        {
            WriteError("Usage: appmover remap-drive <scan-root> <old-drive-letter> <new-drive-letter>");
            return 1;
        }

        var svc = new JunctionManagerService(historyStore);
        var junctions = await svc.ScanJunctionsAsync(positional[0], 4, null, ct);
        var (repaired, skipped, messages) = svc.BulkRemapDriveLetter(junctions, positional[1][0], positional[2][0]);
        foreach (string m in messages)
            Console.WriteLine("  " + m);
        WriteSuccess($"Drive remap complete: {repaired} repaired, {skipped} skipped.");
        return 0;
    }

    private static async Task<int> RunUwpListAsync(CancellationToken ct)
    {
        WriteHeader("Listing movable Microsoft Store / UWP apps...");
        var svc = new UwpAndKnownFolderService();
        var (apps, err) = await svc.ListMovableUwpAppsAsync(ct);
        if (!string.IsNullOrWhiteSpace(err))
        {
            WriteError(err);
            return 1;
        }

        Console.WriteLine($"Found {apps.Count} Microsoft Store app(s):\n");
        foreach (var a in apps)
        {
            Console.WriteLine($"  {Truncate(a.Name, 36),-36} [{a.VolumeName,-4}]  {a.PackageFullName}");
        }
        return 0;
    }

    private static async Task<int> RunUwpMoveAsync(string[] args, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--history");
        if (positional.Count < 2)
        {
            WriteError("Usage: appmover uwp-move <PackageFullName> <target-drive-e.g.-D:\\>");
            return 1;
        }

        var svc = new UwpAndKnownFolderService();
        var res = await svc.MoveUwpAppToDriveAsync(positional[0], positional[1], CreateConsoleProgress(), ct);
        if (res.Success) { WriteSuccess(res.Message); return 0; }
        WriteError(res.Message);
        return 1;
    }

    private static async Task<int> RunUserFoldersAsync(string[] args, CancellationToken ct)
    {
        bool sizes = HasFlag(args, "--sizes");
        var svc = new UwpAndKnownFolderService();
        var folders = await svc.GetKnownUserFoldersAsync(sizes, ct);
        WriteHeader("Windows Standard User Folders");
        foreach (var f in folders)
        {
            string sz = f.SizeBytes.HasValue ? FormatHelper.FormatBytes(f.SizeBytes.Value) : "—";
            Console.WriteLine($"  {f.DisplayName,-12} {sz,10}  {f.CurrentPath}");
        }
        return 0;
    }

    private static async Task<int> RunMoveUserFolderAsync(string[] args, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--history");
        if (positional.Count < 2)
        {
            WriteError("Usage: appmover move-user-folder <Downloads|Documents|Pictures|Videos|Music|Desktop> <new-destination>");
            return 1;
        }

        var svc = new UwpAndKnownFolderService();
        var folders = await svc.GetKnownUserFoldersAsync(false, ct);
        var match = folders.FirstOrDefault(f => f.Id.Equals(positional[0], StringComparison.OrdinalIgnoreCase));
        if (match == null)
        {
            WriteError($"Unknown user folder '{positional[0]}'. Choose: Downloads, Documents, Pictures, Videos, Music, Desktop.");
            return 1;
        }

        var res = await svc.RelocateKnownUserFolderAsync(match, positional[1], true, CreateConsoleProgress(), ct);
        if (!Console.IsOutputRedirected) Console.WriteLine();
        if (res.Success) { WriteSuccess(res.Message); return 0; }
        WriteError(res.Message);
        return 1;
    }

    private static int RunOfflineDetect(AppMoveEngine engine)
    {
        var svc = new OfflineWindowsService(engine);
        var installs = svc.DetectOfflineInstalls();
        WriteHeader($"Offline Windows Installations ({installs.Count})");
        if (installs.Count == 0)
        {
            Console.WriteLine("No offline Windows drives detected automatically. You can pass any root path to 'offline-scan <path>'.");
            return 0;
        }

        foreach (var inst in installs)
        {
            Console.WriteLine($"  {inst.DisplaySummary}");
            WriteMuted($"      Users: {(inst.UserProfiles.Count > 0 ? string.Join(", ", inst.UserProfiles) : "(none)")}  |  SOFTWARE Hive: {(inst.RegistryHiveExists ? "Found" : "Missing")}");
        }
        return 0;
    }

    private static async Task<int> RunOfflineScanAsync(string[] args, AppMoveEngine engine, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--history");
        if (positional.Count == 0)
        {
            WriteError("Usage: appmover offline-scan <offline-windows-root-e.g.-E:\\> [--sizes]");
            return 1;
        }

        bool sizes = HasFlag(args, "--sizes");
        var svc = new OfflineWindowsService(engine);
        var install = svc.InspectOfflineRoot(positional[0]);
        if (install == null)
        {
            WriteError($"No Windows installation found at '{positional[0]}'.");
            return 1;
        }

        WriteHeader($"Scanning offline Windows install: {install.DisplaySummary}...");
        var apps = await svc.ScanOfflineAppsAsync(install, sizes, null, ct);
        Console.WriteLine($"Found {apps.Count} offline app(s):\n");
        foreach (var a in apps)
        {
            string sz = a.SizeBytes.HasValue ? FormatHelper.FormatBytes(a.SizeBytes.Value) : "—";
            Console.WriteLine($"  {Truncate(a.Name, 28),-28} {Truncate(a.Source, 24),-24} {sz,10}  {a.FullPath}");
        }
        return 0;
    }

    private static async Task<int> RunOfflineFromAsync(string[] args, AppMoveEngine engine, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--link-target", "--name", "--history");
        if (positional.Count < 2)
        {
            WriteError("Usage: appmover offline-from <offline-app-path> <live-destination> [--move] [--link-target <boot-time-path>] [--name <label>]");
            return 1;
        }

        bool move = HasFlag(args, "--move");
        string? linkTarget = GetOptionValue(args, "--link-target");
        string? name = GetOptionValue(args, "--name");

        var svc = new OfflineWindowsService(engine);
        var res = await svc.TransferFromOfflineAsync(
            positional[0],
            positional[1],
            moveInsteadOfCopy: move,
            createJunctionOnOfflineOs: !string.IsNullOrWhiteSpace(linkTarget),
            offlineBootTargetPath: linkTarget,
            displayName: name,
            progress: CreateConsoleProgress(),
            cancellationToken: ct);
        if (!Console.IsOutputRedirected) Console.WriteLine();
        if (res.Success) { WriteSuccess(res.Message); return 0; }
        WriteError(res.Message);
        return 1;
    }

    private static async Task<int> RunOfflineToAsync(string[] args, AppMoveEngine engine, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--name", "--history");
        if (positional.Count < 2)
        {
            WriteError("Usage: appmover offline-to <live-app-path> <offline-destination> [--move-with-junction] [--verify-hash] [--name <label>]");
            return 1;
        }

        bool moveWithJunction = HasFlag(args, "--move-with-junction");
        bool verifyHash = HasFlag(args, "--verify-hash");
        string? name = GetOptionValue(args, "--name");

        var svc = new OfflineWindowsService(engine);
        var res = await svc.TransferToOfflineAsync(
            positional[0],
            positional[1],
            moveWithLiveJunction: moveWithJunction,
            displayName: name,
            verifyHashes: verifyHash,
            progress: CreateConsoleProgress(),
            cancellationToken: ct);
        if (!Console.IsOutputRedirected) Console.WriteLine();
        if (res.Success) { WriteSuccess(res.Message); return 0; }
        WriteError(res.Message);
        return 1;
    }

    private static async Task<int> RunBackupAsync(string[] args, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--password", "--level", "--name", "--history");
        if (positional.Count < 2)
        {
            WriteError("Usage: appmover backup <source-folder> <output.zip|.amenc> [--password <pw>] [--level fastest|optimal|smallest] [--name <label>]");
            return 1;
        }

        string? password = GetOptionValue(args, "--password");
        string? name = GetOptionValue(args, "--name");
        string? levelStr = GetOptionValue(args, "--level");
        var level = levelStr?.ToLowerInvariant() switch
        {
            "fastest" => CompressionLevel.Fastest,
            "smallest" => CompressionLevel.SmallestSize,
            "none" => CompressionLevel.NoCompression,
            _ => CompressionLevel.Optimal
        };

        var svc = new BackupArchiveService();
        WriteHeader(!string.IsNullOrEmpty(password)
            ? $"Backing up & encrypting (AES-256-GCM) '{positional[0]}' -> '{positional[1]}'"
            : $"Backing up (compressed ZIP) '{positional[0]}' -> '{positional[1]}'");

        var res = await svc.BackupFolderAsync(positional[0], positional[1], name, password, level, CreateConsoleProgress(), ct);
        if (!Console.IsOutputRedirected) Console.WriteLine();
        if (res.Success)
        {
            WriteSuccess(res.Message);
            WriteMuted($"  Space saved by compression: {res.CompressionSavingsPercent:0.0}%");
            return 0;
        }
        WriteError(res.Message);
        return 1;
    }

    private static async Task<int> RunInspectBackupAsync(string[] args, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--password", "--history");
        if (positional.Count == 0)
        {
            WriteError("Usage: appmover inspect-backup <archive-file> [--password <pw>]");
            return 1;
        }

        var svc = new BackupArchiveService();
        var res = await svc.InspectArchiveAsync(positional[0], GetOptionValue(args, "--password"), ct);
        if (res.Success && res.Manifest != null)
        {
            WriteSuccess(res.Message);
            Console.WriteLine($"  Original Path: {res.Manifest.OriginalPath}");
            Console.WriteLine($"  Created UTC:   {res.Manifest.CreatedAtUtc:u}");
            Console.WriteLine($"  Archive Size:  {FormatHelper.FormatBytes(res.ArchiveBytes)}");
            return 0;
        }
        WriteError(res.Message);
        return 1;
    }

    private static async Task<int> RunUnbackupAsync(string[] args, CancellationToken ct)
    {
        var positional = GetPositionalArgs(args, "--password", "--history");
        if (positional.Count == 0)
        {
            WriteError("Usage: appmover unbackup <archive-file> [destination-folder] [--password <pw>] [--overwrite]");
            return 1;
        }

        string archive = positional[0];
        string? dest = positional.Count >= 2 ? positional[1] : null;
        string? password = GetOptionValue(args, "--password");
        bool overwrite = HasFlag(args, "--overwrite");

        var svc = new BackupArchiveService();
        WriteHeader($"Restoring backup archive '{archive}'...");
        var res = await svc.RestoreFromArchiveAsync(archive, dest, password, overwrite, CreateConsoleProgress(), ct);
        if (!Console.IsOutputRedirected) Console.WriteLine();
        if (res.Success) { WriteSuccess(res.Message); return 0; }
        WriteError(res.Message);
        return 1;
    }

    private static void PrintSafetyCheck(SafetyCheckResult check)
    {
        Console.WriteLine($"  Source:        {check.SourcePath}");
        Console.WriteLine($"  Destination:   {check.DestinationPath}");
        Console.WriteLine($"  Size:          {FormatHelper.FormatBytes(check.EstimatedBytes)} ({check.EstimatedFileCount:N0} files)");
        Console.WriteLine($"  Dest Free:     {FormatHelper.FormatBytes(check.DestinationFreeBytes)}");
        Console.WriteLine($"  Needs Admin:   {(check.RequiresElevation ? "Yes" : "No")}");

        foreach (var w in check.Warnings) WriteWarn($"  [WARN]  {w}");
        foreach (var p in check.LockingProcesses) WriteError($"  [LOCK]  {p.ProcessName} (PID {p.ProcessId}) - {p.Reason}");
        foreach (var e in check.Errors) WriteError($"  [BLOCK] {e}");
        if (check.IsSafe) WriteSuccess("  [OK]    All safety checks passed.");
    }

    private static IProgress<MoveProgress> CreateConsoleProgress()
    {
        return new Progress<MoveProgress>(p =>
        {
            if (Console.IsOutputRedirected)
                return;

            string bar = RenderBar(p.PercentComplete, 18);
            string speed = string.IsNullOrEmpty(p.SpeedAndEtaSummary) ? "" : $" | {p.SpeedAndEtaSummary}";
            string line = $"\r[{bar}] {p.PercentComplete,5:0.0}% | {p.Phase,-11}{speed} | {Truncate(p.Message, 34),-34}";
            Console.Write(line);
        });
    }

    private static string RenderBar(double percent, int width)
    {
        int filled = (int)Math.Round(Math.Clamp(percent, 0, 100) / 100.0 * width);
        return new string('#', filled) + new string('-', Math.Max(0, width - filled));
    }

    private static string Truncate(string text, int maxLen)
    {
        if (string.IsNullOrEmpty(text) || text.Length <= maxLen) return text;
        return text[..(maxLen - 3)] + "...";
    }

    private static bool IsHelpFlag(string arg) => arg is "-h" or "--help" or "/?" or "help";
    private static bool HasFlag(string[] args, string flag) => args.Any(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));

    private static string? GetOptionValue(string[] args, string optionName)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (string.Equals(args[i], optionName, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        return null;
    }

    private static List<string> GetPositionalArgs(string[] args, params string[] optionsWithValues)
    {
        var result = new List<string>();
        var valueOpts = new HashSet<string>(optionsWithValues, StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < args.Length; i++)
        {
            if (valueOpts.Contains(args[i])) { i++; continue; }
            if (args[i].StartsWith("--", StringComparison.Ordinal)) continue;
            result.Add(args[i]);
        }
        return result;
    }

    private static int PrintUsageAndReturnZero() { PrintUsage(); return 0; }
    private static int UnknownCommand(string command) { WriteError($"Unknown command: '{command}'"); PrintUsage(); return 1; }

    private static void PrintUsage()
    {
        Console.WriteLine("""
            AppMover CLI — Safely relocate, backup/encrypt, repair, and migrate Windows apps & folders

            Usage:
              appmover <command> [options]

            Discovery & Relocation:
              drives                                        List drives, free space, and NTFS support
              apps [--sizes] [--filter <q>] [--drive <C:>] [--min-mb <n>] [--custom-dir <dir>]
                                                            Discover apps (Registry, AppData, Steam, Epic, Program Files, Games, Start Menu)
              companions <app-name-or-path>                 Find accompanying big data/cache/model/mod folders
              scan <folder> [--top <n>]                     Find largest subfolders inside a path
              check <source> <destination>                  Pre-flight safety checks (space, locks, system guard)
              close-locks <folder> [--force]                Close processes holding locks in a folder
              move <source> <dest> [--name <l>] [--dry-run] [--verify-hash]
              batch <queue.json> [--dry-run] [--verify-hash] [--stop-on-error]
              history [--active]                            Show move history & live junction health
              restore <id-or-path> [--dry-run] [--verify-hash]

            Junction Repair:
              junctions <root> [--depth <n>]                Scan all NTFS junctions & detect broken targets
              relink <junction-path> <new-target>           Re-link a junction to a new target path
              remap-drive <root> <old-letter> <new-letter>  Bulk-repair junctions after a drive letter change

            Microsoft Store & User Folders:
              uwp-list                                      List movable Microsoft Store / UWP packages
              uwp-move <PackageFullName> <drive-root>       Move a Store app via Windows native Appx API
              user-folders [--sizes]                        List Windows Known User Folders (Downloads, Videos, etc.)
              move-user-folder <FolderId> <new-dest>        Relocate a Windows User Folder natively

            Offline Windows Installs:
              offline-detect                                Detect offline Windows OS drives
              offline-scan <offline-root> [--sizes]         Scan installed apps on an offline Windows install
              offline-from <offline-app> <live-dest> [--move] [--link-target <boot-path>]
              offline-to <live-app> <offline-dest> [--move-with-junction]

            Compressed & Encrypted Backups:
              backup <source> <out.zip|.amenc> [--password <pw>] [--level fastest|optimal|smallest]
              inspect-backup <archive> [--password <pw>]    Verify & inspect archive manifest
              unbackup <archive> [dest] [--password <pw>] [--overwrite]
            """);
    }

    private static void WriteHeader(string text) => WriteColored(text, ConsoleColor.Cyan);
    private static void WriteSuccess(string text) => WriteColored(text, ConsoleColor.Green);
    private static void WriteWarn(string text) => WriteColored(text, ConsoleColor.Yellow);
    private static void WriteError(string text) => WriteColored(text, ConsoleColor.Red);
    private static void WriteMuted(string text) => WriteColored(text, ConsoleColor.DarkGray);

    private static void WriteColored(string text, ConsoleColor color)
    {
        if (Console.IsOutputRedirected) { Console.WriteLine(text); return; }
        var prev = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(text);
        Console.ForegroundColor = prev;
    }

    private sealed class BatchFileEntry
    {
        public string Source { get; set; } = string.Empty;
        public string Destination { get; set; } = string.Empty;
        public string? Name { get; set; }
    }
}
