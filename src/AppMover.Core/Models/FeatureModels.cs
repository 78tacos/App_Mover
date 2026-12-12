namespace AppMover.Core.Models;

public sealed class CompanionDataFolder
{
    public required string Name { get; init; }
    public required string FullPath { get; init; }
    public required string Category { get; init; }
    public long SizeBytes { get; init; }
    public long FileCount { get; init; }
    public bool IsJunction { get; init; }
    public string? JunctionTarget { get; init; }
}

public sealed class DiscoveredJunction
{
    public required string JunctionPath { get; init; }
    public required string TargetPath { get; init; }
    public bool IsTargetValid { get; init; }
    public string? TrackedRecordId { get; init; }
    public string Status => IsTargetValid ? "Healthy" : "Broken Target";
}

public sealed class DriveSpaceProjection
{
    public required string DriveName { get; init; }
    public long TotalBytes { get; init; }
    public long CurrentFreeBytes { get; init; }
    public long DeltaBytes { get; init; } // positive = freed, negative = consumed
    public long ProjectedFreeBytes => CurrentFreeBytes + DeltaBytes;
    public bool HasInsufficientSpace => ProjectedFreeBytes < 0;
}

public sealed class UwpAppInfo
{
    public required string Name { get; init; }
    public required string PackageFullName { get; init; }
    public string Publisher { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public string InstallLocation { get; init; } = string.Empty;
    public string VolumeName { get; init; } = string.Empty;
}

public sealed class KnownUserFolderInfo
{
    public required string Id { get; init; }
    public required string DisplayName { get; init; }
    public required Guid FolderGuid { get; init; }
    public required string CurrentPath { get; init; }
    public long? SizeBytes { get; set; }
}

public sealed class OfflineWindowsInstall
{
    public required string RootPath { get; init; }
    public required string WindowsPath { get; init; }
    public string OsName { get; init; } = "Offline Windows";
    public string OsVersion { get; init; } = string.Empty;
    public List<string> UserProfiles { get; init; } = new();
    public bool RegistryHiveExists { get; init; }

    public string DisplaySummary => string.IsNullOrWhiteSpace(OsVersion)
        ? $"{RootPath} — {OsName} ({UserProfiles.Count} user(s))"
        : $"{RootPath} — {OsName} ({OsVersion}, {UserProfiles.Count} user(s))";
}

public sealed class OfflineAppInfo
{
    public required string Name { get; init; }
    public string Publisher { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public required string FullPath { get; init; }
    public required string RelativeOsPath { get; init; }
    public string Source { get; init; } = string.Empty;
    public string UserProfileName { get; init; } = string.Empty;
    public long? SizeBytes { get; set; }
    public bool IsJunction { get; init; }
    public string? JunctionTarget { get; init; }
}

public sealed class BackupNestedJunction
{
    public string RelativePath { get; set; } = string.Empty;
    public string TargetPath { get; set; } = string.Empty;
}

public sealed class BackupArchiveManifest
{
    public int FormatVersion { get; set; } = 1;
    public string DisplayName { get; set; } = string.Empty;
    public string OriginalPath { get; set; } = string.Empty;
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public long FileCount { get; set; }
    public long TotalBytes { get; set; }
    public bool IsEncrypted { get; set; }
    public string CompressionLevel { get; set; } = "Optimal";
    public List<BackupNestedJunction> NestedJunctions { get; set; } = new();
}

public sealed class BackupOperationResult
{
    public bool Success { get; init; }
    public string Message { get; init; } = string.Empty;
    public string ArchivePath { get; init; } = string.Empty;
    public string OutputPath { get; init; } = string.Empty;
    public long OriginalBytes { get; init; }
    public long ArchiveBytes { get; init; }
    public BackupArchiveManifest? Manifest { get; init; }
    public Exception? Exception { get; init; }

    public double CompressionSavingsPercent =>
        OriginalBytes > 0 ? Math.Round((1.0 - (double)ArchiveBytes / OriginalBytes) * 100.0, 1) : 0;
}
