using System.Text.Json;
using System.Text.Json.Serialization;
using AppMover.Core.Models;
using AppMover.Core.Native;

namespace AppMover.Core.Services;

public sealed class MoveHistoryStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly object _lock = new();
    public string StoreFilePath { get; }

    public MoveHistoryStore(string? storeFilePath = null)
    {
        StoreFilePath = string.IsNullOrWhiteSpace(storeFilePath)
            ? GetDefaultStorePath()
            : Path.GetFullPath(storeFilePath);
    }

    public static string GetDefaultStorePath()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(localAppData, "AppMover", "history.json");
    }

    public List<MoveRecord> GetAll()
    {
        lock (_lock)
        {
            return LoadInternal()
                .OrderByDescending(r => r.MovedAtUtc)
                .ToList();
        }
    }

    public List<MoveRecordWithHealth> GetAllWithHealth()
    {
        return GetAll().Select(EvaluateHealth).ToList();
    }

    public MoveRecord? FindByIdOrPath(string query)
    {
        if (string.IsNullOrWhiteSpace(query))
            return null;

        string trimmed = query.Trim();
        var all = GetAll();

        // Exact ID match first
        var byId = all.FirstOrDefault(r => string.Equals(r.Id, trimmed, StringComparison.OrdinalIgnoreCase));
        if (byId != null)
            return byId;

        // Prefix ID match
        var byPrefix = all.FirstOrDefault(r => r.Id.StartsWith(trimmed, StringComparison.OrdinalIgnoreCase));
        if (byPrefix != null)
            return byPrefix;

        // Active path match (original or destination)
        var byPath = all.FirstOrDefault(r =>
            r.Status == MoveRecordStatus.Active &&
            (FormatHelper.PathsEqual(r.OriginalPath, trimmed) || FormatHelper.PathsEqual(r.DestinationPath, trimmed)));
        if (byPath != null)
            return byPath;

        return all.FirstOrDefault(r =>
            FormatHelper.PathsEqual(r.OriginalPath, trimmed) || FormatHelper.PathsEqual(r.DestinationPath, trimmed));
    }

    public void AddOrUpdate(MoveRecord record)
    {
        lock (_lock)
        {
            var records = LoadInternal();
            int idx = records.FindIndex(r => string.Equals(r.Id, record.Id, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0)
                records[idx] = record;
            else
                records.Add(record);

            SaveInternal(records);
        }
    }

    public void MarkRestored(string id)
    {
        lock (_lock)
        {
            var records = LoadInternal();
            var match = records.FirstOrDefault(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase));
            if (match != null)
            {
                match.Status = MoveRecordStatus.Restored;
                match.RestoredAtUtc = DateTime.UtcNow;
                SaveInternal(records);
            }
        }
    }

    public bool Remove(string id)
    {
        lock (_lock)
        {
            var records = LoadInternal();
            int removed = records.RemoveAll(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase));
            if (removed > 0)
            {
                SaveInternal(records);
                return true;
            }
            return false;
        }
    }

    public static MoveRecordWithHealth EvaluateHealth(MoveRecord record)
    {
        if (record.Status == MoveRecordStatus.Restored)
        {
            return new MoveRecordWithHealth
            {
                Record = record,
                Health = LinkHealthStatus.Restored,
                HealthDetails = record.RestoredAtUtc.HasValue
                    ? $"Restored on {record.RestoredAtUtc.Value.ToLocalTime():g}"
                    : "Restored to original location"
            };
        }

        bool destExists = Directory.Exists(record.DestinationPath);
        bool origExists = Directory.Exists(record.OriginalPath);

        if (!destExists)
        {
            return new MoveRecordWithHealth
            {
                Record = record,
                Health = LinkHealthStatus.DestinationMissing,
                HealthDetails = $"Destination folder is missing: {record.DestinationPath}"
            };
        }

        if (!origExists)
        {
            return new MoveRecordWithHealth
            {
                Record = record,
                Health = LinkHealthStatus.JunctionMissing,
                HealthDetails = $"Junction is missing at original path: {record.OriginalPath}"
            };
        }

        if (!JunctionPoint.IsJunction(record.OriginalPath))
        {
            return new MoveRecordWithHealth
            {
                Record = record,
                Health = LinkHealthStatus.OriginalIsNotJunction,
                HealthDetails = $"Original path is a regular directory rather than a junction."
            };
        }

        string? target = JunctionPoint.GetTarget(record.OriginalPath);
        if (!FormatHelper.PathsEqual(target, record.DestinationPath))
        {
            return new MoveRecordWithHealth
            {
                Record = record,
                Health = LinkHealthStatus.JunctionTargetMismatch,
                HealthDetails = $"Junction points to '{target ?? "unknown"}' instead of '{record.DestinationPath}'."
            };
        }

        return new MoveRecordWithHealth
        {
            Record = record,
            Health = LinkHealthStatus.Healthy,
            HealthDetails = "Junction active and destination verified"
        };
    }

    private List<MoveRecord> LoadInternal()
    {
        if (!File.Exists(StoreFilePath))
            return new List<MoveRecord>();

        try
        {
            string json = File.ReadAllText(StoreFilePath);
            return JsonSerializer.Deserialize<List<MoveRecord>>(json, JsonOptions) ?? new List<MoveRecord>();
        }
        catch
        {
            return new List<MoveRecord>();
        }
    }

    private void SaveInternal(List<MoveRecord> records)
    {
        string? dir = Path.GetDirectoryName(StoreFilePath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        string tempPath = StoreFilePath + ".tmp";
        string json = JsonSerializer.Serialize(records, JsonOptions);
        File.WriteAllText(tempPath, json);
        File.Move(tempPath, StoreFilePath, overwrite: true);
    }
}
