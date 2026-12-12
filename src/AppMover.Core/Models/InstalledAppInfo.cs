namespace AppMover.Core.Models;

public sealed class InstalledAppInfo
{
    public required string Name { get; init; }
    public string Publisher { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public required string InstallLocation { get; init; }
    public string Source { get; init; } = "Registry";
    public long? SizeBytes { get; set; }
    public bool IsAlreadyMoved { get; set; }
    public string? JunctionTarget { get; set; }
    public bool RequiresElevation { get; init; }
}
