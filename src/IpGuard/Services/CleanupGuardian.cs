using System.Diagnostics;
using System.Runtime.InteropServices;
using IpGuard.Models;
using Microsoft.Win32.SafeHandles;

namespace IpGuard.Services;

public static class CleanupGuardian
{
    public static string BuildCleanExitEventName(int parentPid) => $"Local\\IpGuard_CleanExit_{parentPid}";

    public static void CleanupNetworkLocks(
        ConfigStore? configStore = null,
        IHostsFileBackend? hostsBackend = null,
        ISystemProxyBackend? proxyBackend = null,
        ISystemGeoBackend? geoBackend = null,
        bool terminateOrphanEngines = false)
    {
        if (terminateOrphanEngines)
        {
            try
            {
                TerminateOrphanBridgeEngines();
            }
            catch
            {
                // Best-effort bridge/TUN cleanup.
            }
        }

        try
        {
            new HostsSiteBlocker(hostsBackend).ClearBlockedDomains();
        }
        catch
        {
            // Best-effort hosts cleanup.
        }

        try
        {
            ConfigStore store = configStore ?? new ConfigStore();
            if (File.Exists(store.FilePath))
            {
                GuardConfig cfg = store.LoadOrCreateDefault();
                bool changed = false;

                bool ownedPac = cfg.OwnedAutoConfigUrl;
                string? prevPac = cfg.PreviousAutoConfigUrl;
                if (SiteGuardProxy.CleanupOwnedSystemPac(ref ownedPac, ref prevPac, proxyBackend))
                {
                    cfg.OwnedAutoConfigUrl = ownedPac;
                    cfg.PreviousAutoConfigUrl = prevPac;
                    changed = true;
                }

                bool ownedManual = cfg.OwnedManualSystemProxy;
                bool prevManualEnabled = cfg.PreviousManualProxyEnabled;
                string? prevManualServer = cfg.PreviousManualProxyServer;
                string? prevManualOverride = cfg.PreviousManualProxyOverride;
                if (SiteGuardProxy.CleanupOwnedSystemProxy(ref ownedManual, ref prevManualEnabled, ref prevManualServer, ref prevManualOverride, proxyBackend))
                {
                    cfg.OwnedManualSystemProxy = ownedManual;
                    cfg.PreviousManualProxyEnabled = prevManualEnabled;
                    cfg.PreviousManualProxyServer = prevManualServer;
                    cfg.PreviousManualProxyOverride = prevManualOverride;
                    changed = true;
                }

                if (!string.IsNullOrWhiteSpace(cfg.OriginalWindowsTimezoneId) ||
                    !string.IsNullOrWhiteSpace(cfg.OriginalWindowsGeoId))
                {
                    string? origTz = cfg.OriginalWindowsTimezoneId;
                    string? origGeo = cfg.OriginalWindowsGeoId;
                    if (new SystemGeoShield(geoBackend).ApplyOsGeoSync(false, null, ref origTz, ref origGeo))
                    {
                        cfg.OriginalWindowsTimezoneId = origTz;
                        cfg.OriginalWindowsGeoId = origGeo;
                        changed = true;
                    }
                }

                if (changed)
                {
                    store.Save(cfg);
                }

                return;
            }
        }
        catch
        {
            // Fall through to blind PAC cleanup below.
        }

        try
        {
            bool ownedPac = false;
            string? prevPac = null;
            SiteGuardProxy.CleanupOwnedSystemPac(ref ownedPac, ref prevPac, proxyBackend);

            bool ownedManual = false;
            bool prevManualEnabled = false;
            string? prevManualServer = null;
            string? prevManualOverride = null;
            SiteGuardProxy.CleanupOwnedSystemProxy(ref ownedManual, ref prevManualEnabled, ref prevManualServer, ref prevManualOverride, proxyBackend);
        }
        catch
        {
            // Ignore registry cleanup errors.
        }
    }

    public static EventWaitHandle? SpawnForCurrentProcess(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
        {
            return null;
        }

        EventWaitHandle? cleanExitEvent = null;
        try
        {
            int pid = Environment.ProcessId;
            cleanExitEvent = new EventWaitHandle(false, EventResetMode.ManualReset, BuildCleanExitEventName(pid));
            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = $"--cleanup-guardian {pid}",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            return cleanExitEvent;
        }
        catch
        {
            cleanExitEvent?.Dispose();
            return null;
        }
    }

    public static int RunGuardianLoop(int parentPid)
    {
        if (parentPid <= 0)
        {
            return 0;
        }

        try
        {
            using EventWaitHandle cleanExitEvent = new(false, EventResetMode.ManualReset, BuildCleanExitEventName(parentPid));
            Process? parentProcess = null;
            try
            {
                parentProcess = Process.GetProcessById(parentPid);
            }
            catch
            {
                if (!cleanExitEvent.WaitOne(0))
                {
                    CleanupNetworkLocks(terminateOrphanEngines: true);
                }

                return 0;
            }

            using (parentProcess)
            {
                if (parentProcess.HasExited)
                {
                    if (!cleanExitEvent.WaitOne(0))
                    {
                        CleanupNetworkLocks(terminateOrphanEngines: true);
                    }

                    return 0;
                }

                using BorrowedProcessWaitHandle parentWaitHandle = new(parentProcess.SafeHandle);
                TrimCurrentProcessWorkingSet();
                int signaled = WaitHandle.WaitAny([cleanExitEvent, parentWaitHandle]);
                if (signaled == 1 && !cleanExitEvent.WaitOne(0))
                {
                    CleanupNetworkLocks(terminateOrphanEngines: true);
                }
            }
        }
        catch
        {
            // Keep guardian exit completely quiet.
        }

        return 0;
    }

    internal static void TerminateOrphanBridgeEngines()
    {
        string progDataEngines = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "IpGuard", "Engines");
        string localAppEngines = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IpGuard", "Engines");

        foreach (string procName in new[] { "sing-box", "awg-wireproxy" })
        {
            Process[] procs;
            try
            {
                procs = Process.GetProcessesByName(procName);
            }
            catch
            {
                continue;
            }

            foreach (Process p in procs)
            {
                try
                {
                    string? exePath = p.MainModule?.FileName;
                    if (!string.IsNullOrWhiteSpace(exePath) &&
                        (exePath.StartsWith(progDataEngines + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) ||
                         exePath.StartsWith(localAppEngines + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
                    {
                        p.Kill(entireProcessTree: true);
                    }
                }
                catch
                {
                    // Ignore protected or already-exited engine processes.
                }
                finally
                {
                    p.Dispose();
                }
            }
        }
    }

    private static void TrimCurrentProcessWorkingSet()
    {
        try
        {
            _ = SetProcessWorkingSetSize(GetCurrentProcess(), new nint(-1), new nint(-1));
        }
        catch
        {
            // Working set trimming is strictly a memory optimization.
        }
    }

    [DllImport("kernel32.dll")]
    private static extern nint GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetProcessWorkingSetSize(nint hProcess, nint dwMinimumWorkingSetSize, nint dwMaximumWorkingSetSize);

    private sealed class BorrowedProcessWaitHandle : WaitHandle
    {
        public BorrowedProcessWaitHandle(SafeProcessHandle parentHandle)
        {
            SafeWaitHandle = new SafeWaitHandle(parentHandle.DangerousGetHandle(), ownsHandle: false);
        }
    }
}
