using AppMover.Core.Models;

namespace AppMover.Core.Services;

public sealed class BatchRunSummary
{
    public int Total { get; init; }
    public int Succeeded { get; init; }
    public int Failed { get; init; }
    public int Skipped { get; init; }
    public bool WasCancelled { get; init; }
}

public sealed class BatchQueueRunner
{
    private readonly AppMoveEngine _engine;

    public BatchQueueRunner(AppMoveEngine? engine = null)
    {
        _engine = engine ?? new AppMoveEngine();
    }

    public async Task<BatchRunSummary> RunAsync(
        IList<BatchMoveItem> items,
        bool dryRun = false,
        bool verifyHashes = false,
        bool continueOnError = true,
        Action<BatchMoveItem, MoveProgress>? onItemProgress = null,
        Action<BatchMoveItem>? onItemStateChanged = null,
        CancellationToken cancellationToken = default)
    {
        int succeeded = 0;
        int failed = 0;
        int skipped = 0;
        bool wasCancelled = false;

        foreach (var item in items)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                wasCancelled = true;
                if (item.Status == BatchItemStatus.Pending)
                {
                    item.Status = BatchItemStatus.Cancelled;
                    item.StatusMessage = "Cancelled";
                    onItemStateChanged?.Invoke(item);
                }
                continue;
            }

            if (item.Status is BatchItemStatus.Completed or BatchItemStatus.Skipped)
            {
                skipped++;
                continue;
            }

            item.Status = BatchItemStatus.Moving;
            item.StatusMessage = dryRun ? "Running dry-run check..." : "Moving...";
            item.ProgressPercent = 0;
            onItemStateChanged?.Invoke(item);

            var itemProgress = new Progress<MoveProgress>(p =>
            {
                item.ProgressPercent = p.PercentComplete;
                item.StatusMessage = p.Message;
                onItemProgress?.Invoke(item, p);
            });

            var result = await _engine.MoveAsync(
                item.SourcePath,
                item.DestinationPath,
                item.DisplayName,
                dryRun: dryRun,
                verifyHashes: verifyHashes,
                progress: itemProgress,
                cancellationToken: cancellationToken);

            if (result.Success)
            {
                item.Status = dryRun ? BatchItemStatus.DryRunPassed : BatchItemStatus.Completed;
                item.ProgressPercent = 100;
                item.StatusMessage = result.Message;
                succeeded++;
                onItemStateChanged?.Invoke(item);
            }
            else if (cancellationToken.IsCancellationRequested)
            {
                item.Status = BatchItemStatus.Cancelled;
                item.StatusMessage = result.Message;
                wasCancelled = true;
                onItemStateChanged?.Invoke(item);
            }
            else
            {
                item.Status = BatchItemStatus.Failed;
                item.StatusMessage = result.Message;
                failed++;
                onItemStateChanged?.Invoke(item);

                if (!continueOnError)
                    break;
            }
        }

        return new BatchRunSummary
        {
            Total = items.Count,
            Succeeded = succeeded,
            Failed = failed,
            Skipped = skipped,
            WasCancelled = wasCancelled
        };
    }
}
