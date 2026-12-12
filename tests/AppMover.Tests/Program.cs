using AppMover.Core.Models;
using AppMover.Core.Native;
using AppMover.Core.Services;

namespace AppMover.Tests;

internal static class Program
{
    private static int _passed;
    private static int _failed;

    private static async Task<int> Main()
    {
        string testRoot = Path.Combine(Path.GetTempPath(), $"AppMoverTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(testRoot);

        Console.WriteLine($"Running AppMover automated test suite in: {testRoot}\n");

        try
        {
            await RunTestAsync("JunctionPoint: Create, Read, Transparent Access, and Safe Delete", () => TestJunctionPointAsync(testRoot));
            await RunTestAsync("SafetyValidator: Blocks protected paths, nesting, non-empty dest, and junctions", () => TestSafetyValidatorAsync(testRoot));
            await RunTestAsync("AppMoveEngine: Dry run validates without mutating filesystem", () => TestDryRunAsync(testRoot));
            await RunTestAsync("AppMoveEngine: Full Move (SHA-256) + ReadOnly + Nested Junction + 1-Click Restore", () => TestFullMoveAndRestoreAsync(testRoot));
            await RunTestAsync("AppMoveEngine: Automatic Rollback on mid-swap failure", () => TestRollbackOnFailureAsync(testRoot));
            await RunTestAsync("FileSystemScanner: Reparse point cycle safety & subfolder ranking", () => TestScannerCycleSafetyAsync(testRoot));
            await RunTestAsync("BatchQueueRunner: Sequential batch with continue-on-error", () => TestBatchQueueAsync(testRoot));
            await RunTestAsync("MoveHistoryStore: Persistence and broken link health detection", () => TestHistoryHealthAsync(testRoot));
            await RunTestAsync("InstalledAppScanner: Discovers AppData (Local\\Programs, Local, Roaming) and skips caches", () => TestAppDataScannerAsync(testRoot));
            await RunTestAsync("InstalledAppScanner: Discovers Steam VDF/ACF, Epic manifests, and Games/Portable folders", () => TestMultiSourceScannerAsync(testRoot));
            await RunTestAsync("DestinationNameHelper: Smart naming & collision avoidance", () => TestDestinationNamingAsync(testRoot));
            await RunTestAsync("CompanionDataFinder: Discovers related AppData and dotfile data folders", () => TestCompanionDataFinderAsync(testRoot));
            await RunTestAsync("JunctionManagerService: Scan, broken detection, re-link, and bulk drive remap", () => TestJunctionManagerAsync(testRoot));
            await RunTestAsync("BackupArchiveService: Compressed ZIP + AES-256-GCM Encrypted backup, tamper check & restore", () => TestBackupArchiveAsync(testRoot));
            await RunTestAsync("OfflineWindowsService: Inspect offline OS, scan apps, and transfer FROM/TO offline OS", () => TestOfflineWindowsAsync(testRoot));
            await RunTestAsync("AppMoveEngine: Projected drive free-space calculation", () => TestSpaceProjectionsAsync());
        }
        finally
        {
            SafeCleanup(testRoot);
        }

        Console.WriteLine();
        Console.WriteLine($"Test Summary: {_passed} passed, {_failed} failed.");
        return _failed == 0 ? 0 : 1;
    }

    private static async Task RunTestAsync(string name, Func<Task> test)
    {
        try
        {
            await test();
            _passed++;
            Console.WriteLine($"  [PASS] {name}");
        }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine($"  [FAIL] {name}");
            Console.WriteLine($"         {ex.Message}");
        }
    }

    private static Task TestJunctionPointAsync(string root)
    {
        string dir = Path.Combine(root, "junction_test");
        string target = Path.Combine(dir, "target_data");
        string link = Path.Combine(dir, "link_point");
        Directory.CreateDirectory(target);
        File.WriteAllText(Path.Combine(target, "hello.txt"), "world-123");

        JunctionPoint.Create(link, target);

        Assert(JunctionPoint.IsJunction(link), "Expected link to be detected as NTFS junction.");
        Assert(!JunctionPoint.IsJunction(target), "Expected regular folder not to be detected as junction.");
        Assert(FormatHelper.PathsEqual(JunctionPoint.GetTarget(link), target), $"Unexpected target: {JunctionPoint.GetTarget(link)}");

        // Transparent read/write through junction
        string content = File.ReadAllText(Path.Combine(link, "hello.txt"));
        Assert(content == "world-123", "Reading through junction returned wrong content.");
        File.WriteAllText(Path.Combine(link, "via_link.txt"), "written-through-link");
        Assert(File.Exists(Path.Combine(target, "via_link.txt")), "Write through junction did not land in target.");

        // Safe delete must leave target completely untouched
        JunctionPoint.Delete(link);
        Assert(!Directory.Exists(link), "Junction should be removed after Delete.");
        Assert(Directory.Exists(target), "Target directory must still exist after deleting junction.");
        Assert(File.Exists(Path.Combine(target, "hello.txt")), "Target files must remain intact after deleting junction.");

        return Task.CompletedTask;
    }

    private static async Task TestSafetyValidatorAsync(string root)
    {
        var validator = new SafetyValidator();
        string dir = Path.Combine(root, "safety_test");
        string src = Path.Combine(dir, "MyApp");
        string nonEmptyDest = Path.Combine(dir, "ExistingDest");
        Directory.CreateDirectory(src);
        Directory.CreateDirectory(nonEmptyDest);
        File.WriteAllText(Path.Combine(src, "app.exe"), "binary");
        File.WriteAllText(Path.Combine(nonEmptyDest, "blocker.txt"), "occupied");

        // Protected paths
        Assert(SafetyValidator.IsProtectedSystemPath(@"C:\", out _), "Drive root must be protected.");
        Assert(SafetyValidator.IsProtectedSystemPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows), out _), "Windows dir must be protected.");
        Assert(SafetyValidator.IsProtectedSystemPath(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32"), out _), "System32 must be protected.");
        Assert(SafetyValidator.IsProtectedSystemPath(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), out _), "Program Files root itself must be protected.");

        // Nesting check
        var nestedCheck = await validator.ValidateMoveAsync(src, Path.Combine(src, "SubDest"));
        Assert(!nestedCheck.IsSafe && nestedCheck.Errors.Any(e => e.Contains("inside the source", StringComparison.OrdinalIgnoreCase)),
            "Moving into subdirectory of source must be blocked.");

        // Non-empty destination
        var nonEmptyCheck = await validator.ValidateMoveAsync(src, nonEmptyDest);
        Assert(!nonEmptyCheck.IsSafe && nonEmptyCheck.Errors.Any(e => e.Contains("not empty", StringComparison.OrdinalIgnoreCase)),
            "Non-empty destination must be blocked.");

        // Valid move
        string validDest = Path.Combine(dir, "MovedMyApp");
        var validCheck = await validator.ValidateMoveAsync(src, validDest);
        Assert(validCheck.IsSafe, $"Expected valid move to pass, got errors: {string.Join("; ", validCheck.Errors)}");
        Assert(validCheck.EstimatedFileCount == 1, $"Expected 1 file, got {validCheck.EstimatedFileCount}");

        // Already a junction
        string jLink = Path.Combine(dir, "AlreadyJunction");
        JunctionPoint.Create(jLink, src);
        var jCheck = await validator.ValidateMoveAsync(jLink, Path.Combine(dir, "SomewhereElse"));
        Assert(!jCheck.IsSafe && jCheck.Errors.Any(e => e.Contains("already an NTFS junction", StringComparison.OrdinalIgnoreCase)),
            "Moving an existing junction must be blocked.");
        JunctionPoint.Delete(jLink);
    }

    private static async Task TestDryRunAsync(string root)
    {
        string dir = Path.Combine(root, "dryrun_test");
        string src = Path.Combine(dir, "SampleApp");
        string dst = Path.Combine(dir, "SampleApp_Moved");
        string histPath = Path.Combine(dir, "history.json");

        Directory.CreateDirectory(src);
        File.WriteAllText(Path.Combine(src, "data.bin"), "payload");

        var history = new MoveHistoryStore(histPath);
        var engine = new AppMoveEngine(history);

        var res = await engine.MoveAsync(src, dst, "SampleApp", dryRun: true);
        Assert(res.Success && res.DryRun, $"Dry run should succeed: {res.Message}");
        Assert(!Directory.Exists(dst), "Dry run must not create destination directory.");
        Assert(!JunctionPoint.IsJunction(src), "Dry run must not alter source directory.");
        Assert(history.GetAll().Count == 0, "Dry run must not write history records.");
    }

    private static async Task TestFullMoveAndRestoreAsync(string root)
    {
        string dir = Path.Combine(root, "move_restore_test");
        string src = Path.Combine(dir, "SourceApp");
        string dst = Path.Combine(dir, "DestDrive", "SourceApp");
        string nestedTarget = Path.Combine(dir, "ExternalSharedAssets");
        string histPath = Path.Combine(dir, "history.json");

        Directory.CreateDirectory(Path.Combine(src, "bin", "plugins"));
        Directory.CreateDirectory(nestedTarget);
        File.WriteAllText(Path.Combine(nestedTarget, "shared.dat"), "shared-content");

        File.WriteAllText(Path.Combine(src, "app.config"), "setting=true");
        string readOnlyFile = Path.Combine(src, "bin", "readonly.dll");
        File.WriteAllText(readOnlyFile, new string('A', 4096));
        File.SetAttributes(readOnlyFile, FileAttributes.ReadOnly);
        File.WriteAllBytes(Path.Combine(src, "bin", "plugins", "plugin.bin"), [1, 2, 3, 4, 5, 6, 7, 8]);

        // Add a nested junction inside the app folder
        JunctionPoint.Create(Path.Combine(src, "assets_link"), nestedTarget);

        var history = new MoveHistoryStore(histPath);
        var engine = new AppMoveEngine(history);

        // 1. Move with SHA-256 verification
        var moveResult = await engine.MoveAsync(src, dst, "Test App", dryRun: false, verifyHashes: true);
        Assert(moveResult.Success, $"Move failed: {moveResult.Message}");
        Assert(moveResult.Record != null, "Move should return a history record.");
        Assert(JunctionPoint.IsJunction(src), "Original path must now be an NTFS junction.");
        Assert(FormatHelper.PathsEqual(JunctionPoint.GetTarget(src), dst), "Junction target mismatch.");

        // Check transparent file access through original path
        Assert(File.ReadAllText(Path.Combine(src, "app.config")) == "setting=true", "Config unreadable via junction.");
        Assert(File.ReadAllText(Path.Combine(src, "bin", "readonly.dll")).Length == 4096, "Read-only file mismatch.");
        Assert(JunctionPoint.IsJunction(Path.Combine(dst, "assets_link")), "Nested junction was not recreated at destination.");
        Assert(File.ReadAllText(Path.Combine(src, "assets_link", "shared.dat")) == "shared-content", "Nested junction target broken.");

        // Check no leftover backup folder
        Assert(!Directory.GetDirectories(dir, "*__appmover_backup_*").Any(), "Backup folder was not cleaned up.");

        // Check history health
        var healthList = history.GetAllWithHealth();
        Assert(healthList.Count == 1 && healthList[0].Health == LinkHealthStatus.Healthy, "History should report Healthy.");

        // 2. Restore 1-click back to original
        var restoreResult = await engine.RestoreAsync(moveResult.Record!, dryRun: false, verifyHashes: true);
        Assert(restoreResult.Success, $"Restore failed: {restoreResult.Message}");
        Assert(Directory.Exists(src) && !JunctionPoint.IsJunction(src), "Original path must be a real directory after restore.");
        Assert(!Directory.Exists(dst), "Destination folder should be deleted after restore.");
        Assert(File.ReadAllText(Path.Combine(src, "app.config")) == "setting=true", "Restored file content mismatch.");
        Assert(File.Exists(Path.Combine(src, "bin", "plugins", "plugin.bin")), "Restored nested file missing.");

        var afterRestore = history.GetAllWithHealth();
        Assert(afterRestore[0].Health == LinkHealthStatus.Restored && afterRestore[0].Record.Status == MoveRecordStatus.Restored,
            "History record should be marked Restored.");

        // Cleanup nested junction before SafeCleanup
        if (JunctionPoint.IsJunction(Path.Combine(src, "assets_link")))
            JunctionPoint.Delete(Path.Combine(src, "assets_link"));
    }

    private static async Task TestRollbackOnFailureAsync(string root)
    {
        string dir = Path.Combine(root, "rollback_test");
        string src = Path.Combine(dir, "CriticalApp");
        string dst = Path.Combine(dir, "DestCriticalApp");
        string histPath = Path.Combine(dir, "history.json");

        Directory.CreateDirectory(src);
        File.WriteAllText(Path.Combine(src, "important.txt"), "do-not-lose-me");

        var history = new MoveHistoryStore(histPath);
        var engine = new AppMoveEngine(history)
        {
            OnAfterBackupRenameHook = () => throw new IOException("Simulated crash right before junction creation!")
        };

        var result = await engine.MoveAsync(src, dst, "CriticalApp");
        Assert(!result.Success, "Move should fail when hook throws.");
        Assert(Directory.Exists(src) && !JunctionPoint.IsJunction(src), "Rollback must restore original folder in place.");
        Assert(File.ReadAllText(Path.Combine(src, "important.txt")) == "do-not-lose-me", "Original file must survive rollback intact.");
        Assert(!Directory.Exists(dst), "Rollback must remove partial destination copy.");
        Assert(!Directory.GetDirectories(dir, "*__appmover_backup_*").Any(), "Rollback must leave no backup directory behind.");
        Assert(history.GetAll().Count == 0, "Failed move must not record a history entry.");
    }

    private static async Task TestScannerCycleSafetyAsync(string root)
    {
        string dir = Path.Combine(root, "scanner_test");
        string big = Path.Combine(dir, "BigFolder");
        string small = Path.Combine(dir, "SmallFolder");
        Directory.CreateDirectory(big);
        Directory.CreateDirectory(small);

        File.WriteAllBytes(Path.Combine(big, "big.bin"), new byte[100_000]);
        File.WriteAllBytes(Path.Combine(small, "small.bin"), new byte[1_000]);

        // Create a cyclic junction inside BigFolder pointing back to dir!
        string cycleLink = Path.Combine(big, "LoopToParent");
        JunctionPoint.Create(cycleLink, dir);

        try
        {
            var scanner = new FileSystemScanner();
            var entries = await scanner.ScanSubfoldersAsync(dir, maxResults: 10);

            Assert(entries.Count == 2, $"Expected 2 top subfolders, got {entries.Count}");
            Assert(entries[0].Name == "BigFolder" && entries[0].SizeBytes == 100_000, $"BigFolder size mismatch: {entries[0].SizeBytes}");
            Assert(entries[1].Name == "SmallFolder" && entries[1].SizeBytes == 1_000, $"SmallFolder size mismatch: {entries[1].SizeBytes}");
        }
        finally
        {
            JunctionPoint.Delete(cycleLink);
        }
    }

    private static async Task TestBatchQueueAsync(string root)
    {
        string dir = Path.Combine(root, "batch_test");
        string appA = Path.Combine(dir, "AppA");
        string appB = Path.Combine(dir, "AppB");
        Directory.CreateDirectory(appA);
        Directory.CreateDirectory(appB);
        File.WriteAllText(Path.Combine(appA, "a.txt"), "AAA");
        File.WriteAllText(Path.Combine(appB, "b.txt"), "BBB");

        var history = new MoveHistoryStore(Path.Combine(dir, "history.json"));
        var engine = new AppMoveEngine(history);
        var runner = new BatchQueueRunner(engine);

        var items = new List<BatchMoveItem>
        {
            new() { DisplayName = "AppA", SourcePath = appA, DestinationPath = Path.Combine(dir, "Moved", "AppA") },
            new() { DisplayName = "MissingApp", SourcePath = Path.Combine(dir, "DoesNotExist"), DestinationPath = Path.Combine(dir, "Moved", "Missing") },
            new() { DisplayName = "AppB", SourcePath = appB, DestinationPath = Path.Combine(dir, "Moved", "AppB") }
        };

        var summary = await runner.RunAsync(items, dryRun: false, continueOnError: true);
        Assert(summary.Succeeded == 2 && summary.Failed == 1, $"Unexpected batch summary: {summary.Succeeded} ok, {summary.Failed} failed.");
        Assert(JunctionPoint.IsJunction(appA) && JunctionPoint.IsJunction(appB), "Both valid apps must be junctions.");
        Assert(history.GetAll().Count == 2, "History should contain 2 moved apps.");
    }

    private static Task TestHistoryHealthAsync(string root)
    {
        string dir = Path.Combine(root, "history_test");
        string orig = Path.Combine(dir, "Orig");
        string dest = Path.Combine(dir, "Dest");
        Directory.CreateDirectory(dest);
        JunctionPoint.Create(orig, dest);

        var store = new MoveHistoryStore(Path.Combine(dir, "history.json"));
        var rec = new MoveRecord
        {
            DisplayName = "HealthTest",
            OriginalPath = orig,
            DestinationPath = dest,
            SizeBytes = 1234,
            FileCount = 1
        };
        store.AddOrUpdate(rec);

        Assert(store.GetAllWithHealth()[0].Health == LinkHealthStatus.Healthy, "Expected Healthy.");

        // Remove destination to verify DestinationMissing detection
        Directory.Delete(dest);
        Assert(store.GetAllWithHealth()[0].Health == LinkHealthStatus.DestinationMissing, "Expected DestinationMissing.");

        JunctionPoint.Delete(orig);
        return Task.CompletedTask;
    }

    private static Task TestAppDataScannerAsync(string root)
    {
        string dir = Path.Combine(root, "appdata_scan_test");
        string fakeLocal = Path.Combine(dir, "Local");
        string fakeRoaming = Path.Combine(dir, "Roaming");

        // 1. Local\Programs\CoolEditor\CoolEditor.exe
        string progApp = Path.Combine(fakeLocal, "Programs", "CoolEditor");
        Directory.CreateDirectory(progApp);
        File.WriteAllBytes(Path.Combine(progApp, "CoolEditor.exe"), [0x4D, 0x5A, 0x90, 0x00]);

        // 2. Local\Programs\VendorSuite\SubTool\SubTool.exe (nested vendor folder)
        string nestedProgApp = Path.Combine(fakeLocal, "Programs", "VendorSuite", "SubTool");
        Directory.CreateDirectory(nestedProgApp);
        File.WriteAllBytes(Path.Combine(nestedProgApp, "SubTool.exe"), [0x4D, 0x5A, 0x90, 0x00]);

        // 3. Local\ChatClient\app-1.0\ChatClient.exe (direct LocalAppData install)
        string localDirectApp = Path.Combine(fakeLocal, "ChatClient");
        Directory.CreateDirectory(Path.Combine(localDirectApp, "app-1.0"));
        File.WriteAllBytes(Path.Combine(localDirectApp, "app-1.0", "ChatClient.exe"), [0x4D, 0x5A, 0x90, 0x00]);

        // 4. Local\PureConfigFolder (no exe — should NOT be detected)
        string configOnly = Path.Combine(fakeLocal, "PureConfigFolder");
        Directory.CreateDirectory(configOnly);
        File.WriteAllText(Path.Combine(configOnly, "settings.json"), "{}");

        // 5. Local\Temp\SomeTemp.exe (excluded system folder — should NOT be detected)
        string tempDir = Path.Combine(fakeLocal, "Temp");
        Directory.CreateDirectory(tempDir);
        File.WriteAllBytes(Path.Combine(tempDir, "SomeTemp.exe"), [0x4D, 0x5A, 0x90, 0x00]);

        // 6. Roaming\PortableTool\PortableTool.exe
        string roamingApp = Path.Combine(fakeRoaming, "PortableTool");
        Directory.CreateDirectory(roamingApp);
        File.WriteAllBytes(Path.Combine(roamingApp, "PortableTool.exe"), [0x4D, 0x5A, 0x90, 0x00]);

        // 7. Roaming\OnlyUninstaller\uninstall.exe (only an uninstaller — should NOT be detected)
        string uninstOnly = Path.Combine(fakeRoaming, "OnlyUninstaller");
        Directory.CreateDirectory(uninstOnly);
        File.WriteAllBytes(Path.Combine(uninstOnly, "uninstall.exe"), [0x4D, 0x5A, 0x90, 0x00]);

        var found = new Dictionary<string, InstalledAppInfo>(StringComparer.OrdinalIgnoreCase);
        InstalledAppScanner.ScanAppDataLocations(fakeLocal, fakeRoaming, found, CancellationToken.None);

        Assert(found.ContainsKey(FormatHelper.NormalizePath(progApp)), "Expected Local\\Programs\\CoolEditor to be found.");
        Assert(found.ContainsKey(FormatHelper.NormalizePath(nestedProgApp)), "Expected nested Local\\Programs\\VendorSuite\\SubTool to be found.");
        Assert(found.ContainsKey(FormatHelper.NormalizePath(localDirectApp)), "Expected direct Local\\ChatClient to be found.");
        Assert(found.ContainsKey(FormatHelper.NormalizePath(roamingApp)), "Expected Roaming\\PortableTool to be found.");
        Assert(!found.ContainsKey(FormatHelper.NormalizePath(configOnly)), "Config-only folder must not be classified as an app.");
        Assert(!found.ContainsKey(FormatHelper.NormalizePath(tempDir)), "Temp folder must be excluded.");
        Assert(!found.ContainsKey(FormatHelper.NormalizePath(uninstOnly)), "Uninstaller-only folder must not be classified as an app.");
        Assert(found.Count == 4, $"Expected exactly 4 AppData apps, found {found.Count}.");

        return Task.CompletedTask;
    }

    private static Task TestMultiSourceScannerAsync(string root)
    {
        string dir = Path.Combine(root, "multisource_scan_test");

        // 1. Fake Steam library with libraryfolders.vdf + appmanifest_12345.acf
        string steamLib = Path.Combine(dir, "SteamLib");
        string steamApps = Path.Combine(steamLib, "steamapps");
        string steamGame = Path.Combine(steamApps, "common", "SpaceQuest");
        Directory.CreateDirectory(steamGame);
        File.WriteAllBytes(Path.Combine(steamGame, "SpaceQuest.exe"), [0x4D, 0x5A, 0x90, 0x00]);
        string vdfPath = Path.Combine(steamApps, "libraryfolders.vdf");
        File.WriteAllText(vdfPath, $"\"libraryfolders\" {{ \"0\" {{ \"path\" \"{steamLib.Replace("\\", "\\\\")}\" }} }}");
        File.WriteAllText(Path.Combine(steamApps, "appmanifest_12345.acf"), """
            "AppState"
            {
                "appid" "12345"
                "name" "Space Quest Remastered"
                "installdir" "SpaceQuest"
                "SizeOnDisk" "9876543210"
            }
            """);

        // 2. Fake Epic Games manifest
        string epicManifests = Path.Combine(dir, "EpicManifests");
        string epicGame = Path.Combine(dir, "EpicGames", "CyberRunner");
        Directory.CreateDirectory(epicManifests);
        Directory.CreateDirectory(epicGame);
        File.WriteAllText(Path.Combine(epicManifests, "cyber.item"), $$"""
            {
                "DisplayName": "Cyber Runner",
                "InstallLocation": "{{epicGame.Replace("\\", "\\\\")}}",
                "InstallSize": 4567890123,
                "AppVersionString": "2.1.0"
            }
            """);

        // 3. Fake Portable & Games folder
        string gamesDir = Path.Combine(dir, "Games");
        string indieGame = Path.Combine(gamesDir, "HollowIndie", "bin", "x64");
        Directory.CreateDirectory(indieGame);
        File.WriteAllBytes(Path.Combine(indieGame, "HollowIndie.exe"), [0x4D, 0x5A, 0x90, 0x00]);

        var libs = InstalledAppScanner.ParseSteamLibraryFoldersVdf(vdfPath);
        Assert(libs.Count == 1 && FormatHelper.PathsEqual(libs[0], steamLib), "Failed to parse Steam libraryfolders.vdf.");

        var found = new Dictionary<string, InstalledAppInfo>(StringComparer.OrdinalIgnoreCase);
        InstalledAppScanner.ScanSteamLibraryPath(steamLib, found, CancellationToken.None);
        InstalledAppScanner.ScanEpicManifestsDir(epicManifests, found, CancellationToken.None);
        InstalledAppScanner.ScanProgramsContainer(gamesDir, "Games Folder", found, CancellationToken.None, allowDepth2Subdirs: true);

        string normSteam = FormatHelper.NormalizePath(steamGame);
        string normEpic = FormatHelper.NormalizePath(epicGame);
        string normIndie = FormatHelper.NormalizePath(Path.Combine(gamesDir, "HollowIndie"));

        Assert(found.TryGetValue(normSteam, out var steamApp) && steamApp.Name == "Space Quest Remastered" && steamApp.SizeBytes == 9876543210,
            "Steam game manifest was not parsed accurately.");
        Assert(found.TryGetValue(normEpic, out var epicApp) && epicApp.Name == "Cyber Runner" && epicApp.SizeBytes == 4567890123,
            "Epic game manifest was not parsed accurately.");
        Assert(found.TryGetValue(normIndie, out var indieApp) && indieApp.Source == "Games Folder",
            "Nested game in Games folder was not detected.");

        return Task.CompletedTask;
    }

    private static Task TestDestinationNamingAsync(string root)
    {
        string destRoot = Path.Combine(root, "naming_dest");
        Directory.CreateDirectory(Path.Combine(destRoot, "Teamfight Tactics"));
        File.WriteAllText(Path.Combine(destRoot, "Teamfight Tactics", "occupied.txt"), "x");

        // Generic leaf "Live" should use display name "Teamfight Tactics", then suffix _2 because folder exists!
        string p1 = DestinationNameHelper.BuildUniqueDestinationPath(
            destRoot,
            @"C:\Games\Riot Games\Teamfight Tactics\Live",
            "Teamfight Tactics");
        Assert(Path.GetFileName(p1) == "Teamfight Tactics_2", $"Expected collision-avoided name, got '{p1}'.");

        // Reserved queue path should increment to _3
        string p2 = DestinationNameHelper.BuildUniqueDestinationPath(
            destRoot,
            @"C:\Games\Riot Games\Teamfight Tactics\Live",
            "Teamfight Tactics",
            reservedDestinations: [p1]);
        Assert(Path.GetFileName(p2) == "Teamfight Tactics_3", $"Expected _3 when _2 reserved, got '{p2}'.");

        // Generic leaf without display name should combine Parent_Leaf
        string p3 = DestinationNameHelper.ChooseSmartFolderName(@"C:\Apps\MyTool\bin", null);
        Assert(p3 == "MyTool_bin", $"Expected MyTool_bin, got '{p3}'.");

        return Task.CompletedTask;
    }

    private static Task TestCompanionDataFinderAsync(string root)
    {
        string dir = Path.Combine(root, "companion_test");
        string fakeUser = Path.Combine(dir, "User");
        string fakeLocal = Path.Combine(fakeUser, "AppData", "Local");
        string fakeRoaming = Path.Combine(fakeUser, "AppData", "Roaming");
        string fakeProgData = Path.Combine(dir, "ProgramData");
        string ollamaInstall = Path.Combine(fakeLocal, "Programs", "Ollama");
        string ollamaModels = Path.Combine(fakeUser, ".ollama");
        string ollamaRoaming = Path.Combine(fakeRoaming, "Ollama");

        Directory.CreateDirectory(ollamaInstall);
        Directory.CreateDirectory(ollamaModels);
        Directory.CreateDirectory(ollamaRoaming);
        File.WriteAllBytes(Path.Combine(ollamaModels, "model.gguf"), new byte[8192]);
        File.WriteAllText(Path.Combine(ollamaRoaming, "config.json"), "{}");

        var finder = new CompanionDataFinder();
        var companions = finder.FindCompanions(
            "Ollama version 0.40",
            "Ollama",
            ollamaInstall,
            CancellationToken.None,
            overrideUserProfile: fakeUser,
            overrideLocalAppData: fakeLocal,
            overrideRoamingAppData: fakeRoaming,
            overrideProgramData: fakeProgData);

        Assert(companions.Any(c => FormatHelper.PathsEqual(c.FullPath, ollamaModels) && c.SizeBytes == 8192),
            "Expected .ollama companion folder to be discovered.");
        Assert(companions.Any(c => FormatHelper.PathsEqual(c.FullPath, ollamaRoaming)),
            "Expected Roaming\\Ollama companion folder to be discovered.");
        Assert(!companions.Any(c => FormatHelper.PathsEqual(c.FullPath, ollamaInstall)),
            "App's own install directory must not appear as companion.");

        return Task.CompletedTask;
    }

    private static async Task TestJunctionManagerAsync(string root)
    {
        string dir = Path.Combine(root, "jmanager_test");
        string targetA = Path.Combine(dir, "TargetA");
        string targetB = Path.Combine(dir, "TargetB");
        string link = Path.Combine(dir, "Links", "AppLink");
        Directory.CreateDirectory(targetA);
        Directory.CreateDirectory(targetB);
        Directory.CreateDirectory(Path.GetDirectoryName(link)!);
        File.WriteAllText(Path.Combine(targetB, "marker.txt"), "relinked-ok");

        JunctionPoint.Create(link, targetA);
        Directory.Delete(targetA); // Make junction broken!

        var svc = new JunctionManagerService(new MoveHistoryStore(Path.Combine(dir, "hist.json")));
        var scanned = await svc.ScanJunctionsAsync(dir, maxDepth: 3);
        Assert(scanned.Count == 1 && !scanned[0].IsTargetValid, "Expected 1 broken junction.");

        var relinkRes = svc.RelinkJunction(link, targetB);
        Assert(relinkRes.Success, $"Relink failed: {relinkRes.Message}");
        Assert(File.ReadAllText(Path.Combine(link, "marker.txt")) == "relinked-ok", "Relinked junction target mismatch.");

        var rescanned = await svc.ScanJunctionsAsync(dir, maxDepth: 3);
        Assert(rescanned.Count == 1 && rescanned[0].IsTargetValid, "Relinked junction should now report Healthy.");

        JunctionPoint.Delete(link);
    }

    private static async Task TestBackupArchiveAsync(string root)
    {
        string dir = Path.Combine(root, "backup_test");
        string src = Path.Combine(dir, "AppToBackup");
        Directory.CreateDirectory(Path.Combine(src, "sub"));
        File.WriteAllText(Path.Combine(src, "config.ini"), new string('Z', 16384));
        File.WriteAllBytes(Path.Combine(src, "sub", "data.bin"), [10, 20, 30, 40, 50]);

        var svc = new BackupArchiveService();

        // 1. Standard compressed ZIP backup & restore
        string zipFile = Path.Combine(dir, "out", "app.zip");
        var zipRes = await svc.BackupFolderAsync(src, zipFile, "MyBackupApp", password: null);
        Assert(zipRes.Success && File.Exists(zipFile) && zipRes.ArchiveBytes < zipRes.OriginalBytes,
            $"ZIP backup failed or did not compress: {zipRes.Message}");

        string zipRestoreDir = Path.Combine(dir, "RestoredZip");
        var zipRestore = await svc.RestoreFromArchiveAsync(zipFile, zipRestoreDir);
        Assert(zipRestore.Success && File.ReadAllText(Path.Combine(zipRestoreDir, "config.ini")).Length == 16384,
            $"ZIP restore failed: {zipRestore.Message}");

        // 2. Encrypted AES-256-GCM (.amenc) backup, wrong password check, tamper check, & restore
        string encFile = Path.Combine(dir, "out", "app.amenc");
        var encRes = await svc.BackupFolderAsync(src, encFile, "SecretApp", password: "CorrectHorseBatteryStaple!");
        Assert(encRes.Success && BackupArchiveService.IsEncryptedArchive(encFile),
            $"Encrypted backup failed: {encRes.Message}");

        var wrongPw = await svc.InspectArchiveAsync(encFile, "WrongPassword");
        Assert(!wrongPw.Success, "Wrong password must be rejected.");

        var rightPw = await svc.InspectArchiveAsync(encFile, "CorrectHorseBatteryStaple!");
        Assert(rightPw.Success && rightPw.Manifest?.DisplayName == "SecretApp" && rightPw.Manifest.FileCount == 2,
            $"Encrypted inspect failed: {rightPw.Message}");

        string encRestoreDir = Path.Combine(dir, "RestoredEnc");
        var encRestore = await svc.RestoreFromArchiveAsync(encFile, encRestoreDir, "CorrectHorseBatteryStaple!");
        Assert(encRestore.Success && File.ReadAllBytes(Path.Combine(encRestoreDir, "sub", "data.bin")).SequenceEqual(new byte[] { 10, 20, 30, 40, 50 }),
            $"Encrypted restore failed: {encRestore.Message}");

        // Tamper 1 byte in encrypted file and confirm GCM authentication rejects it
        string tampered = Path.Combine(dir, "out", "tampered.amenc");
        byte[] raw = File.ReadAllBytes(encFile);
        raw[^1] ^= 0xFF;
        File.WriteAllBytes(tampered, raw);
        var tamperRes = await svc.InspectArchiveAsync(tampered, "CorrectHorseBatteryStaple!");
        Assert(!tamperRes.Success, "Tampered encrypted archive must fail GCM authentication.");
    }

    private static async Task TestOfflineWindowsAsync(string root)
    {
        string dir = Path.Combine(root, "offline_os_test");
        string fakeOsRoot = Path.Combine(dir, "OfflineOS");
        Directory.CreateDirectory(Path.Combine(fakeOsRoot, "Windows"));
        File.WriteAllBytes(Path.Combine(fakeOsRoot, "Windows", "explorer.exe"), [0x4D, 0x5A]);

        string pfApp = Path.Combine(fakeOsRoot, "Program Files", "LegacyCAD");
        Directory.CreateDirectory(pfApp);
        File.WriteAllBytes(Path.Combine(pfApp, "LegacyCAD.exe"), [0x4D, 0x5A, 0x90, 0x00]);
        File.WriteAllText(Path.Combine(pfApp, "license.txt"), "cad-ok");

        string userApp = Path.Combine(fakeOsRoot, "Users", "Alex", "AppData", "Local", "Programs", "NotePadPro");
        Directory.CreateDirectory(userApp);
        File.WriteAllBytes(Path.Combine(userApp, "NotePadPro.exe"), [0x4D, 0x5A, 0x90, 0x00]);

        var svc = new OfflineWindowsService(new AppMoveEngine(new MoveHistoryStore(Path.Combine(dir, "hist.json"))));
        var install = svc.InspectOfflineRoot(fakeOsRoot);
        Assert(install != null && install.UserProfiles.Contains("Alex"), "Failed to inspect simulated offline Windows install.");

        var offlineApps = await svc.ScanOfflineAppsAsync(install!, calculateExactSizes: true);
        Assert(offlineApps.Any(a => FormatHelper.PathsEqual(a.FullPath, pfApp)), "Offline Program Files app not found.");
        Assert(offlineApps.Any(a => FormatHelper.PathsEqual(a.FullPath, userApp) && a.UserProfileName == "Alex"), "Offline user AppData app not found.");

        // Transfer FROM offline OS -> Live destination (Move + offline junction)
        string liveDest = Path.Combine(dir, "LiveMoved", "LegacyCAD");
        var fromRes = await svc.TransferFromOfflineAsync(
            pfApp,
            liveDest,
            moveInsteadOfCopy: true,
            createJunctionOnOfflineOs: true,
            offlineBootTargetPath: liveDest,
            displayName: "LegacyCAD");

        Assert(fromRes.Success, $"TransferFromOffline failed: {fromRes.Message}");
        Assert(JunctionPoint.IsJunction(pfApp) && FormatHelper.PathsEqual(JunctionPoint.GetTarget(pfApp), liveDest),
            "Offline junction was not created properly.");
        Assert(File.ReadAllText(Path.Combine(liveDest, "license.txt")) == "cad-ok", "Transferred offline file missing.");

        // Transfer TO offline OS (Copy mode)
        string liveSource = Path.Combine(dir, "LiveApp");
        Directory.CreateDirectory(liveSource);
        File.WriteAllText(Path.Combine(liveSource, "tool.cfg"), "exported-to-offline");
        string offlineDest = Path.Combine(fakeOsRoot, "Program Files", "LiveApp");

        var toRes = await svc.TransferToOfflineAsync(liveSource, offlineDest, moveWithLiveJunction: false);
        Assert(toRes.Success && File.ReadAllText(Path.Combine(offlineDest, "tool.cfg")) == "exported-to-offline",
            $"TransferToOffline failed: {toRes.Message}");

        JunctionPoint.Delete(pfApp);
    }

    private static Task TestSpaceProjectionsAsync()
    {
        var drives = new List<DriveInfoModel>
        {
            new() { Name = @"C:\", TotalBytes = 1000, FreeBytes = 200, DriveFormat = "NTFS" },
            new() { Name = @"D:\", TotalBytes = 2000, FreeBytes = 800, DriveFormat = "NTFS" }
        };
        var queue = new List<BatchMoveItem>
        {
            new() { SourcePath = @"C:\Apps\A", DestinationPath = @"D:\Moved\A", EstimatedBytes = 150 },
            new() { SourcePath = @"C:\Apps\B", DestinationPath = @"D:\Moved\B", EstimatedBytes = 50 }
        };

        var proj = AppMoveEngine.CalculateSpaceProjections(queue, drives);
        var cProj = proj.First(p => p.DriveName == @"C:\");
        var dProj = proj.First(p => p.DriveName == @"D:\");

        Assert(cProj.DeltaBytes == 200 && cProj.ProjectedFreeBytes == 400, "C: free space projection mismatch.");
        Assert(dProj.DeltaBytes == -200 && dProj.ProjectedFreeBytes == 600, "D: free space projection mismatch.");
        return Task.CompletedTask;
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }

    private static void SafeCleanup(string root)
    {
        if (!Directory.Exists(root))
            return;

        try
        {
            DeleteTreeSafely(root);
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    private static void DeleteTreeSafely(string path)
    {
        foreach (string sub in Directory.EnumerateDirectories(path))
        {
            if (JunctionPoint.IsJunction(sub))
                JunctionPoint.Delete(sub);
            else
                DeleteTreeSafely(sub);
        }

        foreach (string file in Directory.EnumerateFiles(path))
        {
            try { File.SetAttributes(file, FileAttributes.Normal); } catch { }
            File.Delete(file);
        }

        Directory.Delete(path, recursive: false);
    }
}
