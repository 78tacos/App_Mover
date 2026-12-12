namespace AppMover.Core.Models;

public enum MoveRecordStatus
{
    Active,
    Restored
}

public enum LinkHealthStatus
{
    Healthy,
    Restored,
    JunctionMissing,
    JunctionTargetMismatch,
    DestinationMissing,
    OriginalIsNotJunction
}

public sealed class MoveRecord
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public string DisplayName { get; set; } = string.Empty;
    public string OriginalPath { get; set; } = string.Empty;
    public string DestinationPath { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public long FileCount { get; set; }
    public DateTime MovedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime? RestoredAtUtc { get; set; }
    public MoveRecordStatus Status { get; set; } = MoveRecordStatus.Active;
    public string LinkType { get; set; } = "NTFS Junction";
}

public sealed class MoveRecordWithHealth
{
    public required MoveRecord Record { get; init; }
    public required LinkHealthStatus Health { get; init; }
    public string HealthDetails { get; init; } = string.Empty;
    public bool CanRestore => Record.Status == MoveRecordStatus.Active && Health == LinkHealthStatus.Healthy;
}
