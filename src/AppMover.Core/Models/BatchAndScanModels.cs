namespace AppMover.Core.Models;

public enum BatchItemStatus
{
    Pending,
    Checking,
    Moving,
    Completed,
    DryRunPassed,
    Failed,
    Skipped,
    Cancelled
}

public sealed class BatchMoveItem
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N")[..8];
    public string DisplayName { get; set; } = string.Empty;
    public required string SourcePath { get; set; }
    public required string DestinationPath { get; set; }
    public long? EstimatedBytes { get; set; }
    public BatchItemStatus Status { get; set; } = BatchItemStatus.Pending;
    public string StatusMessage { get; set; } = "Queued";
    public double ProgressPercent { get; set; }
}

public sealed class SpaceScanEntry
{
    public required string FullPath { get; init; }
    public required string Name { get; init; }
    public long SizeBytes { get; init; }
    public long FileCount { get; init; }
    public bool IsJunction { get; init; }
    public string? JunctionTarget { get; init; }
    public bool AccessDenied { get; init; }
}
