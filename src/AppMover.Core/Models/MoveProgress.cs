using AppMover.Core.Services;

namespace AppMover.Core.Models;

public enum MovePhase
{
    Idle,
    Validating,
    Scanning,
    Copying,
    Compressing,
    Encrypting,
    Decrypting,
    Extracting,
    Verifying,
    Swapping,
    Linking,
    CleaningUp,
    RollingBack,
    Completed,
    Failed,
    Cancelled
}

public sealed class MoveProgress
{
    public MovePhase Phase { get; init; }
    public string Message { get; init; } = string.Empty;
    public string CurrentFile { get; init; } = string.Empty;
    public long FilesProcessed { get; init; }
    public long TotalFiles { get; init; }
    public long BytesProcessed { get; init; }
    public long TotalBytes { get; init; }
    public double BytesPerSecond { get; init; }
    public TimeSpan? EstimatedRemaining { get; init; }

    public double PercentComplete
    {
        get
        {
            if (TotalBytes > 0)
                return Math.Clamp((double)BytesProcessed / TotalBytes * 100.0, 0, 100);
            if (TotalFiles > 0)
                return Math.Clamp((double)FilesProcessed / TotalFiles * 100.0, 0, 100);
            return Phase == MovePhase.Completed ? 100 : 0;
        }
    }

    public string SpeedAndEtaSummary
    {
        get
        {
            if (BytesPerSecond <= 1)
                return string.Empty;
            string speed = $"{FormatHelper.FormatBytes((long)BytesPerSecond)}/s";
            if (EstimatedRemaining.HasValue && EstimatedRemaining.Value.TotalSeconds >= 1)
            {
                var eta = EstimatedRemaining.Value;
                string etaText = eta.TotalHours >= 1
                    ? $"{(int)eta.TotalHours}h {eta.Minutes}m"
                    : eta.TotalMinutes >= 1
                        ? $"{eta.Minutes}m {eta.Seconds}s"
                        : $"{eta.Seconds}s";
                return $"{speed} • ETA {etaText}";
            }
            return speed;
        }
    }
}

public sealed class MoveOperationResult
{
    public bool Success { get; init; }
    public bool DryRun { get; init; }
    public string Message { get; init; } = string.Empty;
    public MoveRecord? Record { get; init; }
    public SafetyCheckResult? SafetyCheck { get; init; }
    public Exception? Exception { get; init; }
}
