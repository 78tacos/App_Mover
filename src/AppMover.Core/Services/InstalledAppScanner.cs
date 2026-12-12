using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using AppMover.Core.Models;
using AppMover.Core.Native;

namespace AppMover.Core.Services;

public sealed partial class InstalledAppScanner
{
    private const string UninstallSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    private static readonly HashSet<string> ExcludedAppDataFolderNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Programs",
        "Temp",
        "Packages",
        "Package Cache",
        "Microsoft",
        "Windows",
        "AppMover",
        "CrashDumps",
        "D3DSCache",
        "Diagnostics",
        "ElevatedDiagnostics",
        "FontCache",
        "IconCache",
        "Comms",
        "ConnectedDevicesPlatform",
        "PeerDistRepub",
        "PlaceholderTileLogoFolder",
        "Publishers",
        "Speech",
        "VirtualStore",
        "SquirrelTemp",
        "NuGet",
        "npm-cache",
        "pip",
        "Cache",
        "Caches",
        "NVIDIA",
        "NVIDIA Corporation",
        "AMD",
        "Intel",
        "Identities"
    };

    private static readonly HashSet<string> ExcludedProgramFilesFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Common Files",
        "WindowsApps",
        "ModifiableWindowsApps",
        "Windows Defender",
        "Windows Defender Advanced Threat Protection",
        "Windows Mail",
        "Windows Media Player",
        "Windows Multimedia Platform",
        "Windows NT",
        "Windows Photo Viewer",
        "Windows Portable Devices",
        "Windows Security",
        "Windows Sidebar",
        "WindowsPowerShell",
        "Internet Explorer",
        "Reference Assemblies",
        "MSBuild",
        "dotnet",
        "Uninstall Information",
        "Microsoft Update Health Tools"
    };

    private static readonly string[] IgnoredExecutablePrefixes =
    [
        "unins",
        "uninstall",
        "setup",
        "install",
        "crashpad",
        "crashreporter",
        "createdump",
        "squirrel"
    ];

    private static readonly (string RelativePath, string SourceLabel, bool IsGameLibrary)[] MultiDriveContainers =
    [
        ("Program Files", "Program Files", false),
        ("Program Files (x86)", "Program Files (x86)", false),
        ("Games", "Games Folder", true),
        ("XboxGames", "Xbox Games", true),
        ("GOG Games", "GOG Games", true),
        ("Riot Games", "Riot Games", true),
        ("EA Games", "EA Games", true),
        ("Origin Games", "EA / Origin Games", true),
        ("Battle.net", "Battle.net Games", true),
        ("Epic Games", "Epic Games", true),
        (@"Ubisoft\Ubisoft Game Launcher\games", "Ubisoft Games", true),
        ("Apps", "Custom Apps Folder", false),
        ("Programs", "Custom Programs Folder", false),
        ("Portable", "Portable Apps", false),
        ("PortableApps", "PortableApps", false),
        ("Tools", "Tools Folder", false),
        ("Software", "Software Folder", false)
    ];

    [GeneratedRegex("\"path\"\\s+\"([^\"]+)\"", RegexOptions.IgnoreCase)]
    private static partial Regex SteamLibraryPathRegex();

    [GeneratedRegex("\"\\d+\"\\s+\"([A-Za-z]:[^\"]+)\"", RegexOptions.IgnoreCase)]
    private static partial Regex SteamLegacyLibraryPathRegex();

    [GeneratedRegex("\"([A-Za-z0-9_]+)\"\\s+\"([^\"]*)\"")]
    private static partial Regex SteamAcfKeyValueRegex();

    public Task<List<InstalledAppInfo>> ScanInstalledAppsAsync(
        bool calculateExactSizes = false,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default,
        IEnumerable<string>? customScanFolders = null,
        bool scanStartMenuShortcuts = true)
    {
        return Task.Run(() =>
        {
            var foundByPath = new Dictionary<string, InstalledAppInfo>(StringComparer.OrdinalIgnoreCase);

            // 1. Registry Uninstall entries (Machine 64/32 + Current User 64/32)
            ScanRegistryHive(RegistryHive.LocalMachine, RegistryView.Registry64, "Machine (64-bit)", foundByPath, cancellationToken);
            ScanRegistryHive(RegistryHive.LocalMachine, RegistryView.Registry32, "Machine (32-bit)", foundByPath, cancellationToken);
            ScanRegistryHive(RegistryHive.CurrentUser, RegistryView.Registry64, "Current User", foundByPath, cancellationToken);
            ScanRegistryHive(RegistryHive.CurrentUser, RegistryView.Registry32, "Current User (32-bit)", foundByPath, cancellationToken);

            // 2. Game Launchers (Steam across all drives + Epic Games manifests)
            ScanSteamLibraries(foundByPath, cancellationToken);
            string epicManifests = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "Epic", "EpicGamesLauncher", "Data", "Manifests");
            ScanEpicManifestsDir(epicManifests, foundByPath, cancellationToken);

            // 3. Programs installed in AppData (Local\Programs, Local, Roaming)
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string roamingAppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            ScanAppDataLocations(localAppData, roamingAppData, foundByPath, cancellationToken);

            // 4. Scoop user apps (%USERPROFILE%\scoop\apps)
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                string scoopApps = Path.Combine(userProfile, "scoop", "apps");
                if (Directory.Exists(scoopApps))
                    ScanProgramsContainer(scoopApps, "Scoop", foundByPath, cancellationToken, allowDepth2Subdirs: true);
            }

            // 5. Unregistered Program Files, Game Libraries, and Portable/Custom app folders across ALL fixed drives
            ScanAllFixedDrives(foundByPath, cancellationToken);

            // 6. User-configured custom scan folders
            if (customScanFolders != null)
            {
                foreach (string customRoot in customScanFolders)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (!string.IsNullOrWhiteSpace(customRoot) && Directory.Exists(customRoot))
                        ScanProgramsContainer(customRoot, "Custom Folder", foundByPath, cancellationToken, allowDepth2Subdirs: true);
                }
            }

            // 7. Start Menu shortcuts (.lnk) to catch portable apps placed in arbitrary directories
            if (scanStartMenuShortcuts)
            {
                ScanStartMenuShortcuts(foundByPath, cancellationToken);
            }

            var apps = foundByPath.Values
                .OrderByDescending(a => a.SizeBytes ?? 0)
                .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (calculateExactSizes)
            {
                var fsScanner = new FileSystemScanner();
                int idx = 0;
                foreach (var app in apps)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    idx++;
                    progress?.Report($"Sizing {idx}/{apps.Count}: {app.Name}");

                    if (!app.IsAlreadyMoved)
                    {
                        var (bytes, _, _) = fsScanner.CalculateDirectorySize(app.InstallLocation, cancellationToken);
                        if (bytes > 0)
                            app.SizeBytes = bytes;
                    }
                    else if (!string.IsNullOrEmpty(app.JunctionTarget) && Directory.Exists(app.JunctionTarget))
                    {
                        var (bytes, _, _) = fsScanner.CalculateDirectorySize(app.JunctionTarget, cancellationToken);
                        if (bytes > 0)
                            app.SizeBytes = bytes;
                    }
                }

                apps = apps
                    .OrderByDescending(a => a.SizeBytes ?? 0)
                    .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
                    .ToList();
            }

            return apps;
        }, cancellationToken);
    }

    private static void ScanAllFixedDrives(
        Dictionary<string, InstalledAppInfo> foundByPath,
        CancellationToken cancellationToken)
    {
        foreach (var drive in DriveInfo.GetDrives())
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                if (!drive.IsReady || drive.DriveType != DriveType.Fixed)
                    continue;

                string root = drive.Name;
                foreach (var (relPath, label, isGameLib) in MultiDriveContainers)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string candidate = Path.Combine(root, relPath);
                    if (!Directory.Exists(candidate))
                        continue;

                    bool isProgramFiles = relPath.StartsWith("Program Files", StringComparison.OrdinalIgnoreCase);
                    ScanProgramsContainer(
                        candidate,
                        label,
                        foundByPath,
                        cancellationToken,
                        skipProgramFilesSystemFolders: isProgramFiles,
                        allowDepth2Subdirs: isGameLib);
                }
            }
            catch
            {
                // Skip inaccessible drive
            }
        }
    }

    private static void ScanSteamLibraries(
        Dictionary<string, InstalledAppInfo> foundByPath,
        CancellationToken cancellationToken)
    {
        var steamRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAddSteamRoot(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return;
            string cleaned = path.Trim().Trim('"').Replace('/', '\\');
            if (Directory.Exists(cleaned))
                steamRoots.Add(FormatHelper.NormalizePath(cleaned));
        }

        try
        {
            using var hkcu = Registry.CurrentUser.OpenSubKey(@"Software\Valve\Steam");
            TryAddSteamRoot(hkcu?.GetValue("SteamPath")?.ToString());
        }
        catch { }

        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32)
                .OpenSubKey(@"SOFTWARE\Valve\Steam");
            TryAddSteamRoot(hklm?.GetValue("InstallPath")?.ToString());
        }
        catch { }

        TryAddSteamRoot(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Steam"));

        var libraryRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string steamRoot in steamRoots)
        {
            libraryRoots.Add(steamRoot);
            string vdfPath = Path.Combine(steamRoot, "steamapps", "libraryfolders.vdf");
            foreach (string libPath in ParseSteamLibraryFoldersVdf(vdfPath))
                libraryRoots.Add(libPath);
        }

        // Also check common secondary-drive SteamLibrary roots even if not listed in VDF
        foreach (var drive in DriveInfo.GetDrives())
        {
            try
            {
                if (!drive.IsReady || drive.DriveType != DriveType.Fixed)
                    continue;
                string lib = Path.Combine(drive.Name, "SteamLibrary");
                if (Directory.Exists(Path.Combine(lib, "steamapps")))
                    libraryRoots.Add(FormatHelper.NormalizePath(lib));
            }
            catch { }
        }

        foreach (string libRoot in libraryRoots)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ScanSteamLibraryPath(libRoot, foundByPath, cancellationToken);
        }
    }

    internal static List<string> ParseSteamLibraryFoldersVdf(string vdfPath)
    {
        var libraries = new List<string>();
        if (!File.Exists(vdfPath))
            return libraries;

        try
        {
            string content = File.ReadAllText(vdfPath);
            foreach (Match m in SteamLibraryPathRegex().Matches(content))
            {
                string raw = m.Groups[1].Value.Replace(@"\\", @"\");
                if (Directory.Exists(raw))
                    libraries.Add(FormatHelper.NormalizePath(raw));
            }
            foreach (Match m in SteamLegacyLibraryPathRegex().Matches(content))
            {
                string raw = m.Groups[1].Value.Replace(@"\\", @"\");
                if (Directory.Exists(raw))
                    libraries.Add(FormatHelper.NormalizePath(raw));
            }
        }
        catch { }

        return libraries;
    }

    internal static void ScanSteamLibraryPath(
        string libraryRoot,
        Dictionary<string, InstalledAppInfo> foundByPath,
        CancellationToken cancellationToken)
    {
        string steamAppsDir = Path.Combine(libraryRoot, "steamapps");
        string commonDir = Path.Combine(steamAppsDir, "common");
        if (!Directory.Exists(steamAppsDir))
            return;

        // 1. Parse appmanifest_*.acf for exact game titles & SizeOnDisk
        try
        {
            foreach (string acfFile in Directory.EnumerateFiles(steamAppsDir, "appmanifest_*.acf"))
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    string text = File.ReadAllText(acfFile);
                    string? name = null;
                    string? installDir = null;
                    long? sizeOnDisk = null;

                    foreach (Match m in SteamAcfKeyValueRegex().Matches(text))
                    {
                        string key = m.Groups[1].Value;
                        string val = m.Groups[2].Value;
                        if (key.Equals("name", StringComparison.OrdinalIgnoreCase))
                            name = val.Trim();
                        else if (key.Equals("installdir", StringComparison.OrdinalIgnoreCase))
                            installDir = val.Trim();
                        else if (key.Equals("SizeOnDisk", StringComparison.OrdinalIgnoreCase) &&
                                 long.TryParse(val, out long parsed) && parsed > 0)
                            sizeOnDisk = parsed;
                    }

                    if (string.IsNullOrWhiteSpace(installDir))
                        continue;

                    string fullGameDir = Path.Combine(commonDir, installDir);
                    if (!Directory.Exists(fullGameDir))
                        continue;

                    string normalized = FormatHelper.NormalizePath(fullGameDir);
                    if (foundByPath.ContainsKey(normalized))
                    {
                        // Enrich size if Registry entry lacked one
                        if (foundByPath[normalized].SizeBytes == null && sizeOnDisk.HasValue)
                            foundByPath[normalized].SizeBytes = sizeOnDisk;
                        continue;
                    }

                    bool isJunction = JunctionPoint.IsJunction(normalized);
                    foundByPath[normalized] = new InstalledAppInfo
                    {
                        Name = string.IsNullOrWhiteSpace(name) ? installDir : name,
                        Publisher = "Steam",
                        InstallLocation = normalized,
                        Source = "Steam Library",
                        SizeBytes = sizeOnDisk,
                        IsAlreadyMoved = isJunction,
                        JunctionTarget = isJunction ? JunctionPoint.GetTarget(normalized) : null,
                        RequiresElevation = PrivilegeHelper.PathLikelyRequiresElevation(normalized)
                    };
                }
                catch { }
            }
        }
        catch { }

        // 2. Catch any extra folders directly inside steamapps\common without manifests
        if (Directory.Exists(commonDir))
            ScanProgramsContainer(commonDir, "Steam Library", foundByPath, cancellationToken, allowDepth2Subdirs: true);
    }

    internal static void ScanEpicManifestsDir(
        string manifestsDir,
        Dictionary<string, InstalledAppInfo> foundByPath,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(manifestsDir) || !Directory.Exists(manifestsDir))
            return;

        IEnumerable<string> itemFiles;
        try { itemFiles = Directory.EnumerateFiles(manifestsDir, "*.item"); }
        catch { return; }

        foreach (string itemFile in itemFiles)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(itemFile));
                var root = doc.RootElement;

                string? installLoc = root.TryGetProperty("InstallLocation", out var locProp) ? locProp.GetString() : null;
                if (string.IsNullOrWhiteSpace(installLoc) || !Directory.Exists(installLoc))
                    continue;

                if (SafetyValidator.IsProtectedSystemPath(installLoc, out _))
                    continue;

                string normalized = FormatHelper.NormalizePath(installLoc);
                long? installSize = null;
                if (root.TryGetProperty("InstallSize", out var sizeProp) && sizeProp.TryGetInt64(out long bytes) && bytes > 0)
                    installSize = bytes;

                if (foundByPath.ContainsKey(normalized))
                {
                    if (foundByPath[normalized].SizeBytes == null && installSize.HasValue)
                        foundByPath[normalized].SizeBytes = installSize;
                    continue;
                }

                string displayName = root.TryGetProperty("DisplayName", out var nameProp) && !string.IsNullOrWhiteSpace(nameProp.GetString())
                    ? nameProp.GetString()!.Trim()
                    : Path.GetFileName(normalized);

                string version = root.TryGetProperty("AppVersionString", out var verProp)
                    ? verProp.GetString()?.Trim() ?? string.Empty
                    : string.Empty;

                bool isJunction = JunctionPoint.IsJunction(normalized);
                foundByPath[normalized] = new InstalledAppInfo
                {
                    Name = displayName,
                    Publisher = "Epic Games",
                    Version = version,
                    InstallLocation = normalized,
                    Source = "Epic Games",
                    SizeBytes = installSize,
                    IsAlreadyMoved = isJunction,
                    JunctionTarget = isJunction ? JunctionPoint.GetTarget(normalized) : null,
                    RequiresElevation = PrivilegeHelper.PathLikelyRequiresElevation(normalized)
                };
            }
            catch { }
        }
    }

    internal static void ScanAppDataLocations(
        string? localAppData,
        string? roamingAppData,
        Dictionary<string, InstalledAppInfo> foundByPath,
        CancellationToken cancellationToken)
    {
        // A. %LocalAppData%\Programs — official per-user install root (VS Code, Python, Cursor, Obsidian, etc.)
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            string localPrograms = Path.Combine(localAppData, "Programs");
            if (Directory.Exists(localPrograms))
                ScanProgramsContainer(localPrograms, "AppData (Local\\Programs)", foundByPath, cancellationToken);

            // B. %LocalAppData%\<App> — direct per-user installs (Discord, Slack, Roblox, Spotify, Notion, etc.)
            if (Directory.Exists(localAppData))
                ScanDirectAppDataRoot(localAppData, "AppData (Local)", foundByPath, cancellationToken);
        }

        // C. %AppData%\<App> — Roaming installs with executables (Zoom, Telegram, portable tools, etc.)
        if (!string.IsNullOrWhiteSpace(roamingAppData) && Directory.Exists(roamingAppData))
        {
            ScanDirectAppDataRoot(roamingAppData, "AppData (Roaming)", foundByPath, cancellationToken);
        }
    }

    internal static void ScanStartMenuShortcuts(
        Dictionary<string, InstalledAppInfo> foundByPath,
        CancellationToken cancellationToken,
        IEnumerable<string>? overrideRoots = null)
    {
        IEnumerable<string> roots = overrideRoots ??
        [
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu),
            Environment.GetFolderPath(Environment.SpecialFolder.StartMenu)
        ];

        foreach (string root in roots)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
                continue;

            IEnumerable<string> links;
            try
            {
                links = Directory.EnumerateFiles(root, "*.lnk", new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = true
                });
            }
            catch
            {
                continue;
            }

            foreach (string lnk in links)
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    string lnkName = Path.GetFileNameWithoutExtension(lnk);
                    if (IgnoredExecutablePrefixes.Any(p => lnkName.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
                        continue;

                    string? target = ShellLinkParser.TryResolveTargetPath(lnk);
                    if (string.IsNullOrWhiteSpace(target) ||
                        !target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                        !File.Exists(target))
                        continue;

                    string? parentDir = Path.GetDirectoryName(target);
                    if (string.IsNullOrWhiteSpace(parentDir) || !Directory.Exists(parentDir))
                        continue;

                    if (SafetyValidator.IsProtectedSystemPath(parentDir, out _))
                        continue;

                    string normDir = FormatHelper.NormalizePath(parentDir);
                    if (IsAlreadyTrackedOrOverlapping(normDir, foundByPath))
                        continue;

                    AddDiscoveredAppEntry(normDir, target, "Start Menu Shortcut", foundByPath);
                }
                catch { }
            }
        }
    }

    internal static void ScanProgramsContainer(
        string programsRoot,
        string sourceLabel,
        Dictionary<string, InstalledAppInfo> foundByPath,
        CancellationToken cancellationToken,
        bool skipProgramFilesSystemFolders = false,
        bool allowDepth2Subdirs = false)
    {
        IEnumerable<string> topDirs;
        try { topDirs = Directory.EnumerateDirectories(programsRoot); }
        catch { return; }

        foreach (string dir in topDirs)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                string folderName = Path.GetFileName(dir);
                if (string.IsNullOrWhiteSpace(folderName) ||
                    folderName.StartsWith('.') ||
                    folderName.EndsWith("-updater", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (skipProgramFilesSystemFolders && ExcludedProgramFilesFolders.Contains(folderName))
                    continue;

                if (SafetyValidator.IsProtectedSystemPath(dir, out _))
                    continue;

                string normalized = FormatHelper.NormalizePath(dir);
                if (IsAlreadyTrackedOrOverlapping(normalized, foundByPath))
                    continue;

                // If this folder itself has an executable right at its root (depth 0), treat it as an app
                string? directExe = FindPrimaryExecutable(normalized, maxDepth: 0);
                if (directExe != null)
                {
                    AddDiscoveredAppEntry(normalized, directExe, sourceLabel, foundByPath);
                    continue;
                }

                // For game libraries or Scoop, the top-level folder is almost always the game/app itself
                // (e.g., Games\Cyberpunk\bin\x64\Cyberpunk2077.exe or scoop\apps\ripgrep\current\rg.exe)
                if (allowDepth2Subdirs)
                {
                    string? gameExe = FindPrimaryExecutable(normalized, maxDepth: 3);
                    if (gameExe != null)
                        AddDiscoveredAppEntry(normalized, gameExe, sourceLabel, foundByPath);
                    continue;
                }

                // Otherwise check if it is a vendor container (e.g., LocalAppData\Programs\Python\Python312 or Program Files\Adobe\Photoshop)
                bool foundChildApp = false;
                if (!JunctionPoint.IsReparsePoint(normalized))
                {
                    foreach (string childDir in Directory.EnumerateDirectories(normalized))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        string childName = Path.GetFileName(childDir);
                        if (childName.Equals("bin", StringComparison.OrdinalIgnoreCase) ||
                            childName.Equals("app", StringComparison.OrdinalIgnoreCase) ||
                            childName.Equals("Application", StringComparison.OrdinalIgnoreCase) ||
                            childName.Equals("resources", StringComparison.OrdinalIgnoreCase) ||
                            childName.Equals("current", StringComparison.OrdinalIgnoreCase) ||
                            childName.StartsWith("app-", StringComparison.OrdinalIgnoreCase))
                            continue;

                        string normChild = FormatHelper.NormalizePath(childDir);
                        if (IsAlreadyTrackedOrOverlapping(normChild, foundByPath))
                            continue;

                        string? childExe = FindPrimaryExecutable(normChild, maxDepth: 1);
                        if (childExe != null)
                        {
                            AddDiscoveredAppEntry(normChild, childExe, sourceLabel, foundByPath);
                            foundChildApp = true;
                        }
                    }
                }

                // Fallback: app whose executables live in a subfolder like bin/ or app-x.y.z/
                if (!foundChildApp)
                {
                    string? deepExe = FindPrimaryExecutable(normalized, maxDepth: 2);
                    if (deepExe != null)
                        AddDiscoveredAppEntry(normalized, deepExe, sourceLabel, foundByPath);
                }
            }
            catch
            {
                // Skip unreadable folders
            }
        }
    }

    private static void ScanDirectAppDataRoot(
        string appDataRoot,
        string sourceLabel,
        Dictionary<string, InstalledAppInfo> foundByPath,
        CancellationToken cancellationToken)
    {
        IEnumerable<string> topDirs;
        try { topDirs = Directory.EnumerateDirectories(appDataRoot); }
        catch { return; }

        foreach (string dir in topDirs)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                string folderName = Path.GetFileName(dir);
                if (string.IsNullOrWhiteSpace(folderName) ||
                    folderName.StartsWith('.') ||
                    folderName.EndsWith("-updater", StringComparison.OrdinalIgnoreCase) ||
                    ExcludedAppDataFolderNames.Contains(folderName))
                    continue;

                if (SafetyValidator.IsProtectedSystemPath(dir, out _))
                    continue;

                string normalized = FormatHelper.NormalizePath(dir);
                if (IsAlreadyTrackedOrOverlapping(normalized, foundByPath))
                    continue;

                // Only surface AppData folders that actually contain an application executable (depth 0-2)
                string? primaryExe = FindPrimaryExecutable(normalized, maxDepth: 2);
                if (primaryExe == null)
                    continue;

                AddDiscoveredAppEntry(normalized, primaryExe, sourceLabel, foundByPath);
            }
            catch
            {
                // Skip unreadable folders
            }
        }
    }

    private static void AddDiscoveredAppEntry(
        string normalizedDir,
        string primaryExePath,
        string sourceLabel,
        Dictionary<string, InstalledAppInfo> foundByPath)
    {
        string folderName = Path.GetFileName(normalizedDir);
        string exeBaseName = Path.GetFileNameWithoutExtension(primaryExePath);
        bool exeAtRoot = FormatHelper.PathsEqual(Path.GetDirectoryName(primaryExePath), normalizedDir);
        bool exeMatchesFolder =
            exeBaseName.Equals(folderName, StringComparison.OrdinalIgnoreCase) ||
            exeBaseName.Contains(folderName, StringComparison.OrdinalIgnoreCase) ||
            folderName.Contains(exeBaseName, StringComparison.OrdinalIgnoreCase);

        string displayName = folderName;
        string publisher = string.Empty;
        string version = string.Empty;

        try
        {
            var info = FileVersionInfo.GetVersionInfo(primaryExePath);
            if (exeAtRoot || exeMatchesFolder)
            {
                if (!string.IsNullOrWhiteSpace(info.ProductName))
                    displayName = info.ProductName.Trim();
                else if (!string.IsNullOrWhiteSpace(info.FileDescription))
                    displayName = info.FileDescription.Trim();
            }

            if (!string.IsNullOrWhiteSpace(info.CompanyName))
                publisher = info.CompanyName.Trim();

            if (!string.IsNullOrWhiteSpace(info.ProductVersion))
                version = info.ProductVersion.Trim();
            else if (!string.IsNullOrWhiteSpace(info.FileVersion))
                version = info.FileVersion.Trim();
        }
        catch
        {
            // Keep folder name fallback
        }

        // Guard against generic placeholder ProductNames like "Application" or "Update"
        if (displayName.Length < 2 ||
            displayName.Equals("Update", StringComparison.OrdinalIgnoreCase) ||
            displayName.Equals("Application", StringComparison.OrdinalIgnoreCase) ||
            displayName.Equals("Squirrel", StringComparison.OrdinalIgnoreCase))
        {
            displayName = folderName;
        }

        bool isJunction = JunctionPoint.IsJunction(normalizedDir);
        string? junctionTarget = isJunction ? JunctionPoint.GetTarget(normalizedDir) : null;

        foundByPath[normalizedDir] = new InstalledAppInfo
        {
            Name = displayName,
            Publisher = publisher,
            Version = version,
            InstallLocation = normalizedDir,
            Source = sourceLabel,
            SizeBytes = null,
            IsAlreadyMoved = isJunction,
            JunctionTarget = junctionTarget,
            RequiresElevation = PrivilegeHelper.PathLikelyRequiresElevation(normalizedDir)
        };
    }

    private static bool IsAlreadyTrackedOrOverlapping(
        string normalizedDir,
        Dictionary<string, InstalledAppInfo> foundByPath)
    {
        if (foundByPath.ContainsKey(normalizedDir))
            return true;

        foreach (string existing in foundByPath.Keys)
        {
            if (FormatHelper.IsSubPathOf(normalizedDir, existing) ||
                FormatHelper.IsSubPathOf(existing, normalizedDir))
                return true;
        }

        return false;
    }

    private static string? FindPrimaryExecutable(string rootDir, int maxDepth)
    {
        string folderName = Path.GetFileName(rootDir);
        string? bestMatch = null;
        int bestScore = int.MinValue;

        var queue = new Queue<(string Dir, int Depth)>();
        queue.Enqueue((rootDir, 0));

        int dirsVisited = 0;
        const int maxDirsToInspect = 45;

        while (queue.Count > 0 && dirsVisited < maxDirsToInspect)
        {
            var (currentDir, depth) = queue.Dequeue();
            dirsVisited++;

            try
            {
                foreach (string file in Directory.EnumerateFiles(currentDir, "*.exe"))
                {
                    string exeName = Path.GetFileNameWithoutExtension(file);
                    if (string.IsNullOrWhiteSpace(exeName))
                        continue;

                    bool isIgnoredHelper = IgnoredExecutablePrefixes.Any(p =>
                        exeName.StartsWith(p, StringComparison.OrdinalIgnoreCase));
                    if (isIgnoredHelper)
                        continue;

                    // Skip 0-byte Windows execution aliases
                    long fileLen = 0;
                    try { fileLen = new FileInfo(file).Length; } catch { }
                    if (fileLen == 0)
                        continue;

                    int score = 0;
                    if (exeName.Equals(folderName, StringComparison.OrdinalIgnoreCase))
                        score += 100;
                    else if (folderName.Contains(exeName, StringComparison.OrdinalIgnoreCase) ||
                             exeName.Contains(folderName, StringComparison.OrdinalIgnoreCase))
                        score += 40;

                    if (exeName.Equals("Update", StringComparison.OrdinalIgnoreCase))
                        score -= 40;

                    score -= depth * 10;

                    if (score > bestScore)
                    {
                        bestScore = score;
                        bestMatch = file;
                    }
                }

                if (depth < maxDepth)
                {
                    foreach (string subDir in Directory.EnumerateDirectories(currentDir))
                    {
                        string subName = Path.GetFileName(subDir);
                        if (subName.Equals("Cache", StringComparison.OrdinalIgnoreCase) ||
                            subName.Equals("Code Cache", StringComparison.OrdinalIgnoreCase) ||
                            subName.Equals("GPUCache", StringComparison.OrdinalIgnoreCase) ||
                            subName.Equals("User Data", StringComparison.OrdinalIgnoreCase) ||
                            subName.Equals("pending", StringComparison.OrdinalIgnoreCase) ||
                            subName.Equals("node_modules", StringComparison.OrdinalIgnoreCase))
                            continue;

                        if (!JunctionPoint.IsReparsePoint(subDir))
                            queue.Enqueue((subDir, depth + 1));
                    }
                }
            }
            catch
            {
                // Skip unreadable subdirectories
            }
        }

        return bestScore > -60 ? bestMatch : null;
    }

    private static void ScanRegistryHive(
        RegistryHive hive,
        RegistryView view,
        string sourceLabel,
        Dictionary<string, InstalledAppInfo> foundByPath,
        CancellationToken cancellationToken)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var uninstallKey = baseKey.OpenSubKey(UninstallSubKey);
            if (uninstallKey == null)
                return;

            foreach (string subKeyName in uninstallKey.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    using var appKey = uninstallKey.OpenSubKey(subKeyName);
                    if (appKey == null)
                        continue;

                    if (Convert.ToInt32(appKey.GetValue("SystemComponent") ?? 0) == 1)
                        continue;
                    if (!string.IsNullOrWhiteSpace(appKey.GetValue("ParentKeyName")?.ToString()))
                        continue;

                    string? displayName = appKey.GetValue("DisplayName")?.ToString()?.Trim();
                    if (string.IsNullOrWhiteSpace(displayName))
                        continue;

                    string? installDir = ResolveInstallDirectory(appKey);
                    if (string.IsNullOrWhiteSpace(installDir))
                        continue;

                    if (!Directory.Exists(installDir))
                        continue;

                    if (SafetyValidator.IsProtectedSystemPath(installDir, out _))
                        continue;

                    string normalizedDir = FormatHelper.NormalizePath(installDir);
                    if (foundByPath.ContainsKey(normalizedDir))
                        continue;

                    long? estimatedBytes = null;
                    object? estSizeObj = appKey.GetValue("EstimatedSize");
                    if (estSizeObj != null && long.TryParse(estSizeObj.ToString(), out long sizeKb) && sizeKb > 0)
                        estimatedBytes = sizeKb * 1024L;

                    bool isJunction = JunctionPoint.IsJunction(normalizedDir);
                    string? junctionTarget = isJunction ? JunctionPoint.GetTarget(normalizedDir) : null;

                    foundByPath[normalizedDir] = new InstalledAppInfo
                    {
                        Name = displayName,
                        Publisher = appKey.GetValue("Publisher")?.ToString()?.Trim() ?? string.Empty,
                        Version = appKey.GetValue("DisplayVersion")?.ToString()?.Trim() ?? string.Empty,
                        InstallLocation = normalizedDir,
                        Source = sourceLabel,
                        SizeBytes = estimatedBytes,
                        IsAlreadyMoved = isJunction,
                        JunctionTarget = junctionTarget,
                        RequiresElevation = PrivilegeHelper.PathLikelyRequiresElevation(normalizedDir)
                    };
                }
                catch { }
            }
        }
        catch { }
    }

    private static string? ResolveInstallDirectory(RegistryKey appKey)
    {
        string? installLoc = CleanPath(appKey.GetValue("InstallLocation")?.ToString());
        if (!string.IsNullOrWhiteSpace(installLoc) && Directory.Exists(installLoc))
            return installLoc;

        string? displayIcon = CleanExecutablePath(appKey.GetValue("DisplayIcon")?.ToString());
        if (!string.IsNullOrWhiteSpace(displayIcon) && File.Exists(displayIcon))
        {
            string? parent = Path.GetDirectoryName(displayIcon);
            if (!string.IsNullOrWhiteSpace(parent) && !SafetyValidator.IsProtectedSystemPath(parent, out _))
                return parent;
        }

        string? uninstall = CleanExecutablePath(appKey.GetValue("UninstallString")?.ToString());
        if (!string.IsNullOrWhiteSpace(uninstall) && File.Exists(uninstall) &&
            !uninstall.EndsWith("msiexec.exe", StringComparison.OrdinalIgnoreCase))
        {
            string? parent = Path.GetDirectoryName(uninstall);
            if (!string.IsNullOrWhiteSpace(parent) && !SafetyValidator.IsProtectedSystemPath(parent, out _))
                return parent;
        }

        return null;
    }

    private static string? CleanPath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        string trimmed = raw.Trim().Trim('"');
        if (trimmed.Length < 3)
            return null;

        try { return FormatHelper.NormalizePath(trimmed); }
        catch { return null; }
    }

    private static string? CleanExecutablePath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;

        string s = raw.Trim();
        if (s.StartsWith('"'))
        {
            int endQuote = s.IndexOf('"', 1);
            if (endQuote > 1)
                s = s[1..endQuote];
        }
        else
        {
            int commaIdx = s.IndexOf(',');
            if (commaIdx > 0)
                s = s[..commaIdx];

            int exeIdx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeIdx > 0)
                s = s[..(exeIdx + 4)];
        }

        s = Environment.ExpandEnvironmentVariables(s.Trim().Trim('"'));
        return s.Length >= 4 ? s : null;
    }
}
