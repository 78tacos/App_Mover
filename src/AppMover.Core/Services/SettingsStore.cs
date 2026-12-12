using System.Text.Json;
using AppMover.Core.Models;

namespace AppMover.Core.Services;

public sealed class SettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly object _lock = new();
    public string SettingsFilePath { get; }

    public SettingsStore(string? settingsFilePath = null)
    {
        SettingsFilePath = string.IsNullOrWhiteSpace(settingsFilePath)
            ? GetDefaultPath()
            : Path.GetFullPath(settingsFilePath);
    }

    public static string GetDefaultPath()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(localAppData, "AppMover", "settings.json");
    }

    public AppMoverSettings Load()
    {
        lock (_lock)
        {
            if (!File.Exists(SettingsFilePath))
                return new AppMoverSettings();

            try
            {
                string json = File.ReadAllText(SettingsFilePath);
                return JsonSerializer.Deserialize<AppMoverSettings>(json, JsonOptions) ?? new AppMoverSettings();
            }
            catch
            {
                return new AppMoverSettings();
            }
        }
    }

    public void Save(AppMoverSettings settings)
    {
        lock (_lock)
        {
            string? dir = Path.GetDirectoryName(SettingsFilePath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            string tmp = SettingsFilePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(settings, JsonOptions));
            File.Move(tmp, SettingsFilePath, overwrite: true);
        }
    }
}
