namespace AppMover.Core.Models;

public sealed class LockedProcessInfo
{
    public int ProcessId { get; init; }
    public required string ProcessName { get; init; }
    public string ExecutablePath { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;
}

public sealed class SafetyCheckResult
{
    public string SourcePath { get; init; } = string.Empty;
    public string DestinationPath { get; init; } = string.Empty;
    public long EstimatedBytes { get; init; }
    public long EstimatedFileCount { get; init; }
    public long DestinationFreeBytes { get; init; }
    public bool RequiresElevation { get; init; }
    public List<string> Errors { get; } = new();
    public List<string> Warnings { get; } = new();
    public List<LockedProcessInfo> LockingProcesses { get; } = new();

    public bool IsSafe => Errors.Count == 0 && LockingProcesses.Count == 0;
}
