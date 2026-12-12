using System.Diagnostics;
using System.Security.Principal;
using AppMover.Core.Services;

namespace AppMover.Core.Native;

public static class PrivilegeHelper
{
    public static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool PathLikelyRequiresElevation(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;

        string normalized = FormatHelper.NormalizePath(path);
        string[] elevatedRoots =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
        ];

        foreach (string root in elevatedRoots)
        {
            if (string.IsNullOrWhiteSpace(root))
                continue;

            if (FormatHelper.PathsEqual(normalized, root) || FormatHelper.IsSubPathOf(normalized, root))
                return true;
        }

        return false;
    }

    public static bool CanWriteToDirectory(string directoryPath)
    {
        try
        {
            if (!Directory.Exists(directoryPath))
                return false;

            string probe = Path.Combine(directoryPath, $".appmover_write_probe_{Guid.NewGuid():N}.tmp");
            using (File.Create(probe, 1, FileOptions.DeleteOnClose))
            {
                // Success
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static bool TryRestartElevated(string? arguments = null)
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath))
            return false;

        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = arguments ?? string.Empty,
                UseShellExecute = true,
                Verb = "runas"
            };
            Process.Start(startInfo);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
