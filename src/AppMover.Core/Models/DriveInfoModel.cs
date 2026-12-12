namespace AppMover.Core.Models;

public sealed class DriveInfoModel
{
    public required string Name { get; init; }
    public string VolumeLabel { get; init; } = string.Empty;
    public string DriveFormat { get; init; } = string.Empty;
    public string DriveType { get; init; } = string.Empty;
    public long TotalBytes { get; init; }
    public long FreeBytes { get; init; }
    public long UsedBytes => Math.Max(0, TotalBytes - FreeBytes);
    public double UsedPercent => TotalBytes > 0 ? Math.Round((double)UsedBytes / TotalBytes * 100.0, 1) : 0;
    public bool IsNtfs => string.Equals(DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase);

    public string DisplayName => string.IsNullOrWhiteSpace(VolumeLabel)
        ? $"{Name.TrimEnd('\\')} ({DriveFormat})"
        : $"{Name.TrimEnd('\\')} {VolumeLabel} ({DriveFormat})";
}
