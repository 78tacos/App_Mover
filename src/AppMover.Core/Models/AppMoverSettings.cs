namespace AppMover.Core.Models;

public sealed class AppMoverSettings
{
    public string DefaultDestinationRoot { get; set; } = string.Empty;
    public List<string> CustomScanFolders { get; set; } = new();
    public bool ScanStartMenuShortcuts { get; set; } = true;
    public bool VerifyHashesByDefault { get; set; }
    public bool ContinueBatchOnError { get; set; } = true;
}
