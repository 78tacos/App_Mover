using AppMover.Core.Models;
using AppMover.Core.Native;

namespace AppMover.Core.Services;

/// <summary>
/// Discovers accompanying data, cache, mod, or AI model folders associated with an installed app
/// (e.g., %AppData%, %LocalAppData%, %ProgramData%, and %USERPROFILE%\.<app> dotfiles).
/// </summary>
public sealed class CompanionDataFinder
{
    private readonly FileSystemScanner _scanner;

    // Known apps that keep multi-GB models/caches/mods in separate data locations
    private static readonly Dictionary<string, string[]> KnownCompanionRelPaths = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ollama"] = [@".ollama"],
        ["lm studio"] = [@".lmstudio", @".cache\lm-studio"],
        ["lm-studio"] = [@".lmstudio", @".cache\lm-studio"],
        ["docker"] = [@"AppData\Local\Docker", @"AppData\Roaming\Docker"],
        ["vortex"] = [@"AppData\Roaming\Vortex"],
        ["r2modman"] = [@"AppData\Roaming\r2modmanPlus-local"],
        ["unity"] = [@"AppData\Local\Unity", @"AppData\Roaming\UnityHub"],
        ["cursor"] = [@".cursor", @"AppData\Roaming\Cursor"],
        ["antigravity"] = [@".gemini\antigravity", @"AppData\Roaming\Antigravity"],
        ["visual studio code"] = [@".vscode", @"AppData\Roaming\Code"],
        ["discord"] = [@"AppData\Roaming\discord"],
        ["spotify"] = [@"AppData\Local\Spotify"],
        ["brave"] = [@"AppData\Local\BraveSoftware"],
        ["obsidian"] = [@"AppData\Roaming\obsidian"],
        ["blender"] = [@"AppData\Roaming\Blender Foundation"],
        ["android"] = [@".android", @".gradle", @"AppData\Local\Android"],
        ["jetbrains"] = [@"AppData\Local\JetBrains", @"AppData\Roaming\JetBrains"]
    };

    public CompanionDataFinder(FileSystemScanner? scanner = null)
    {
        _scanner = scanner ?? new FileSystemScanner();
    }

    public Task<List<CompanionDataFolder>> FindCompanionsAsync(
        InstalledAppInfo app,
        CancellationToken cancellationToken = default)
    {
        return FindCompanionsAsync(app.Name, app.Publisher, app.InstallLocation, cancellationToken);
    }

    public Task<List<CompanionDataFolder>> FindCompanionsAsync(
        string appName,
        string? publisher,
        string installLocation,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() => FindCompanions(appName, publisher, installLocation, cancellationToken), cancellationToken);
    }

    internal List<CompanionDataFolder> FindCompanions(
        string appName,
        string? publisher,
        string installLocation,
        CancellationToken cancellationToken,
        string? overrideUserProfile = null,
        string? overrideLocalAppData = null,
        string? overrideRoamingAppData = null,
        string? overrideProgramData = null)
    {
        string userProfile = overrideUserProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string localAppData = overrideLocalAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string roamingAppData = overrideRoamingAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string programData = overrideProgramData ?? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string localLow = string.IsNullOrWhiteSpace(userProfile) ? string.Empty : Path.Combine(userProfile, "AppData", "LocalLow");

        string normInstall = string.IsNullOrWhiteSpace(installLocation) ? string.Empty : FormatHelper.NormalizePath(installLocation);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var results = new List<CompanionDataFolder>();

        void TryAddCandidate(string path, string category)
        {
            if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
                return;

            string norm = FormatHelper.NormalizePath(path);
            if (!seen.Add(norm))
                return;

            // Skip the app's own install directory or parent/child of it
            if (!string.IsNullOrEmpty(normInstall) &&
                (FormatHelper.PathsEqual(norm, normInstall) ||
                 FormatHelper.IsSubPathOf(norm, normInstall) ||
                 FormatHelper.IsSubPathOf(normInstall, norm)))
                return;

            if (SafetyValidator.IsProtectedSystemPath(norm, out _))
                return;

            bool isJunction = JunctionPoint.IsJunction(norm);
            string? target = isJunction ? JunctionPoint.GetTarget(norm) : null;
            var (bytes, files, _) = isJunction
                ? (0L, 0L, false)
                : _scanner.CalculateDirectorySize(norm, cancellationToken);

            // Skip empty folders
            if (!isJunction && bytes == 0 && files == 0)
                return;

            results.Add(new CompanionDataFolder
            {
                Name = Path.GetFileName(norm),
                FullPath = norm,
                Category = category,
                SizeBytes = bytes,
                FileCount = files,
                IsJunction = isJunction,
                JunctionTarget = target
            });
        }

        // 1. Curated high-impact companion locations (AI models, mods, Docker, etc.)
        foreach (var (key, relPaths) in KnownCompanionRelPaths)
        {
            if (appName.Contains(key, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrWhiteSpace(normInstall) && normInstall.Contains(key, StringComparison.OrdinalIgnoreCase)))
            {
                foreach (string rel in relPaths)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (!string.IsNullOrWhiteSpace(userProfile))
                        TryAddCandidate(Path.Combine(userProfile, rel), "Known App Data / Models");
                }
            }
        }

        // 2. Token-based matching across AppData Roaming, Local, LocalLow, ProgramData, and UserProfile dotfiles
        var tokens = ExtractSearchTokens(appName, publisher, normInstall);
        var roots = new (string Root, string Category)[]
        {
            (roamingAppData, "AppData (Roaming)"),
            (localAppData, "AppData (Local)"),
            (localLow, "AppData (LocalLow)"),
            (programData, "ProgramData")
        };

        foreach (var (root, category) in roots)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
                continue;

            IEnumerable<string> subDirs;
            try { subDirs = Directory.EnumerateDirectories(root); }
            catch { continue; }

            foreach (string subDir in subDirs)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string folderName = Path.GetFileName(subDir);
                if (IsStrongTokenMatch(folderName, tokens))
                    TryAddCandidate(subDir, category);
            }
        }

        // Check %USERPROFILE%\.<token> folders (e.g. .ollama, .vscode, .lmstudio)
        if (!string.IsNullOrWhiteSpace(userProfile) && Directory.Exists(userProfile))
        {
            foreach (string token in tokens)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string dotDir = Path.Combine(userProfile, "." + token.ToLowerInvariant());
                if (Directory.Exists(dotDir))
                    TryAddCandidate(dotDir, "User Profile Data");
            }
        }

        return results.OrderByDescending(r => r.SizeBytes).ToList();
    }

    private static List<string> ExtractSearchTokens(string appName, string? publisher, string installLocation)
    {
        var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddClean(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw))
                return;

            // Strip version numbers like "1.2.3" or "(64-bit)"
            string cleaned = System.Text.RegularExpressions.Regex.Replace(raw, @"\b(version|v?\d+(\.\d+)+|x64|x86|64-bit|32-bit|user|preview|desktop|inc\.?|llc|ltd\.?|corp\.?|corporation|gmbh)\b", "", System.Text.RegularExpressions.RegexOptions.IgnoreCase)
                .Replace("(", "").Replace(")", "").Trim(' ', '-', '_', ',');

            if (cleaned.Length >= 4)
                tokens.Add(cleaned);

            string compact = cleaned.Replace(" ", "");
            if (compact.Length >= 4)
                tokens.Add(compact);

            string firstWord = cleaned.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
            if (firstWord.Length >= 4 && !IsGenericWord(firstWord))
                tokens.Add(firstWord);
        }

        AddClean(appName);
        if (!string.IsNullOrWhiteSpace(installLocation))
            AddClean(Path.GetFileName(installLocation));
        if (!string.IsNullOrWhiteSpace(publisher) && !IsGenericPublisher(publisher))
            AddClean(publisher);

        return tokens.ToList();
    }

    private static bool IsStrongTokenMatch(string folderName, List<string> tokens)
    {
        if (string.IsNullOrWhiteSpace(folderName) || folderName.Length < 3)
            return false;

        foreach (string token in tokens)
        {
            if (folderName.Equals(token, StringComparison.OrdinalIgnoreCase))
                return true;
            if (token.Length >= 5 && folderName.Contains(token, StringComparison.OrdinalIgnoreCase))
                return true;
            if (folderName.Length >= 5 && token.Contains(folderName, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool IsGenericWord(string word) =>
        word.Equals("microsoft", StringComparison.OrdinalIgnoreCase) ||
        word.Equals("windows", StringComparison.OrdinalIgnoreCase) ||
        word.Equals("google", StringComparison.OrdinalIgnoreCase) ||
        word.Equals("adobe", StringComparison.OrdinalIgnoreCase) ||
        word.Equals("app", StringComparison.OrdinalIgnoreCase) ||
        word.Equals("live", StringComparison.OrdinalIgnoreCase) ||
        word.Equals("application", StringComparison.OrdinalIgnoreCase) ||
        word.Equals("software", StringComparison.OrdinalIgnoreCase) ||
        word.Equals("games", StringComparison.OrdinalIgnoreCase);

    private static bool IsGenericPublisher(string publisher) =>
        publisher.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ||
        publisher.Contains("Google", StringComparison.OrdinalIgnoreCase) ||
        publisher.Contains("Valve", StringComparison.OrdinalIgnoreCase) ||
        publisher.Contains("Epic Games", StringComparison.OrdinalIgnoreCase);
}
