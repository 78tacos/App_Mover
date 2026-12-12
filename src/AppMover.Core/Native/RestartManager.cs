using System.Diagnostics;
using System.Runtime.InteropServices;
using AppMover.Core.Models;
using AppMover.Core.Services;

namespace AppMover.Core.Native;

/// <summary>
/// Detects running processes executing from or holding file locks inside a target directory
/// using process inspection and Windows Restart Manager (rstrtmgr.dll).
/// </summary>
public static class RestartManager
{
    private const int ERROR_MORE_DATA = 234;
    private const int CCH_RM_MAX_APP_NAME = 255;
    private const int CCH_RM_MAX_SVC_NAME = 63;

    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_APP_NAME + 1)]
        public string strAppName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_SVC_NAME + 1)]
        public string strServiceShortName;

        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;

        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, string strSessionKey);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(
        uint pSessionHandle,
        uint nFiles,
        string[] rgsFileNames,
        uint nApplications,
        [In] RM_UNIQUE_PROCESS[]? rgApplications,
        uint nServices,
        string[]? rgsServiceNames);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(
        uint dwSessionHandle,
        out uint pnProcInfoNeeded,
        ref uint pnProcInfo,
        [In, Out] RM_PROCESS_INFO[]? rgAffectedApps,
        ref uint lpdwRebootReasons);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint pSessionHandle);

    /// <summary>
    /// Finds processes running from inside <paramref name="directoryPath"/> or locking files within it.
    /// </summary>
    public static List<LockedProcessInfo> FindLockingProcesses(string directoryPath, int maxFilesToInspect = 128)
    {
        var results = new Dictionary<int, LockedProcessInfo>();
        string normalizedDir = FormatHelper.NormalizePath(directoryPath);
        int currentPid = Environment.ProcessId;

        // 1. Check all running processes whose main executable lives under directoryPath
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (proc.Id == currentPid)
                    continue;

                string? exePath = proc.MainModule?.FileName;
                if (!string.IsNullOrWhiteSpace(exePath) &&
                    (FormatHelper.PathsEqual(exePath, normalizedDir) || FormatHelper.IsSubPathOf(exePath, normalizedDir)))
                {
                    results[proc.Id] = new LockedProcessInfo
                    {
                        ProcessId = proc.Id,
                        ProcessName = proc.ProcessName,
                        ExecutablePath = exePath,
                        Reason = "Running executable inside target folder"
                    };
                }
            }
            catch
            {
                // Access denied for elevated/system processes or process already exited
            }
            finally
            {
                proc.Dispose();
            }
        }

        // 2. Query Windows Restart Manager for open file locks on candidate files inside directoryPath
        if (Directory.Exists(normalizedDir))
        {
            var candidateFiles = CollectCandidateFiles(normalizedDir, maxFilesToInspect);
            if (candidateFiles.Count > 0)
            {
                foreach (var info in QueryRestartManager(candidateFiles))
                {
                    if (info.ProcessId != currentPid && !results.ContainsKey(info.ProcessId))
                        results[info.ProcessId] = info;
                }
            }
        }

        return results.Values.OrderBy(p => p.ProcessName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// Attempts to gracefully close locking processes (via CloseMainWindow), and optionally
    /// terminates stubborn ones if <paramref name="forceKillIfStillRunning"/> is true.
    /// </summary>
    public static async Task<(int ClosedCount, List<string> Failures)> CloseProcessesAsync(
        IEnumerable<int> processIds,
        bool forceKillIfStillRunning = false,
        CancellationToken cancellationToken = default)
    {
        int closed = 0;
        var failures = new List<string>();
        int currentPid = Environment.ProcessId;

        foreach (int pid in processIds.Distinct())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (pid == currentPid || pid <= 4)
                continue;

            try
            {
                using var proc = Process.GetProcessById(pid);
                if (proc.HasExited)
                {
                    closed++;
                    continue;
                }

                bool requestedClose = false;
                try { requestedClose = proc.CloseMainWindow(); } catch { }

                if (requestedClose)
                {
                    using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    waitCts.CancelAfter(TimeSpan.FromSeconds(3));
                    try { await proc.WaitForExitAsync(waitCts.Token); } catch (OperationCanceledException) { }
                }

                if (proc.HasExited)
                {
                    closed++;
                    continue;
                }

                if (forceKillIfStillRunning)
                {
                    proc.Kill(entireProcessTree: true);
                    using var killCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    killCts.CancelAfter(TimeSpan.FromSeconds(3));
                    try { await proc.WaitForExitAsync(killCts.Token); } catch (OperationCanceledException) { }

                    if (proc.HasExited)
                        closed++;
                    else
                        failures.Add($"{proc.ProcessName} (PID {pid}) did not exit.");
                }
                else
                {
                    failures.Add($"{proc.ProcessName} (PID {pid}) ignored close request (background/tray process — use Force Close if needed).");
                }
            }
            catch (ArgumentException)
            {
                // Already exited
                closed++;
            }
            catch (Exception ex)
            {
                failures.Add($"PID {pid}: {ex.Message}");
            }
        }

        return (closed, failures);
    }

    private static List<string> CollectCandidateFiles(string rootDir, int maxFiles)
    {
        var priorityFiles = new List<string>();
        var otherFiles = new List<string>();
        var stack = new Stack<string>();
        stack.Push(rootDir);

        while (stack.Count > 0 && priorityFiles.Count < maxFiles)
        {
            string dir = stack.Pop();
            try
            {
                foreach (string file in Directory.EnumerateFiles(dir))
                {
                    string ext = Path.GetExtension(file);
                    if (ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".db", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".sqlite", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".lock", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".log", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".pak", StringComparison.OrdinalIgnoreCase) ||
                        ext.Equals(".dat", StringComparison.OrdinalIgnoreCase))
                    {
                        priorityFiles.Add(file);
                        if (priorityFiles.Count >= maxFiles)
                            break;
                    }
                    else if (otherFiles.Count < maxFiles)
                    {
                        otherFiles.Add(file);
                    }
                }

                foreach (string subDir in Directory.EnumerateDirectories(dir))
                {
                    if (!JunctionPoint.IsReparsePoint(subDir))
                        stack.Push(subDir);
                }
            }
            catch
            {
                // Ignore unreadable folders during heuristic lock scan
            }
        }

        if (priorityFiles.Count < maxFiles)
        {
            int remaining = maxFiles - priorityFiles.Count;
            priorityFiles.AddRange(otherFiles.Take(remaining));
        }

        return priorityFiles;
    }

    private static List<LockedProcessInfo> QueryRestartManager(List<string> files)
    {
        var locked = new List<LockedProcessInfo>();
        string sessionKey = Guid.NewGuid().ToString("N");

        int res = RmStartSession(out uint handle, 0, sessionKey);
        if (res != 0)
            return locked;

        try
        {
            res = RmRegisterResources(handle, (uint)files.Count, files.ToArray(), 0, null, 0, null);
            if (res != 0)
                return locked;

            uint pnProcInfo = 0;
            uint lpdwRebootReasons = 0;
            res = RmGetList(handle, out uint pnProcInfoNeeded, ref pnProcInfo, null, ref lpdwRebootReasons);

            if (res == ERROR_MORE_DATA && pnProcInfoNeeded > 0)
            {
                var processInfo = new RM_PROCESS_INFO[pnProcInfoNeeded];
                pnProcInfo = pnProcInfoNeeded;

                res = RmGetList(handle, out pnProcInfoNeeded, ref pnProcInfo, processInfo, ref lpdwRebootReasons);
                if (res == 0)
                {
                    for (int i = 0; i < pnProcInfo; i++)
                    {
                        var item = processInfo[i];
                        string exePath = string.Empty;
                        try
                        {
                            using var p = Process.GetProcessById(item.Process.dwProcessId);
                            exePath = p.MainModule?.FileName ?? string.Empty;
                        }
                        catch
                        {
                            // Process may be elevated or exited
                        }

                        locked.Add(new LockedProcessInfo
                        {
                            ProcessId = item.Process.dwProcessId,
                            ProcessName = string.IsNullOrWhiteSpace(item.strAppName)
                                ? $"PID {item.Process.dwProcessId}"
                                : item.strAppName,
                            ExecutablePath = exePath,
                            Reason = "Holding open file handle"
                        });
                    }
                }
            }
        }
        finally
        {
            RmEndSession(handle);
        }

        return locked;
    }
}
