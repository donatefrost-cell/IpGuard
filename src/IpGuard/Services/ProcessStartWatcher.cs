using System.Diagnostics;
using System.Runtime.InteropServices;

namespace IpGuard.Services;

public sealed class ProcessStartWatcher : IDisposable
{
    private const int WbemErrTimedOut = unchecked((int)0x80043001);
    private const uint ProcessSuspendResume = 0x0800;

    private readonly Func<string, bool>? _shouldInterceptExe;
    private readonly CancellationTokenSource _cts = new();
    private readonly ManualResetEventSlim _hasWatchedSignal = new(false);
    private HashSet<string> _watchedExeNames = new(StringComparer.OrdinalIgnoreCase);
    private Thread? _workerThread;
    private bool _disposed;

    public event Action<string, int, string?, string?>? WatchedProcessStarted;

    public ProcessStartWatcher(Func<string, bool>? shouldInterceptExe = null)
    {
        _shouldInterceptExe = shouldInterceptExe;
    }

    public void SetWatchedExeNames(IEnumerable<string> exeNames)
    {
        HashSet<string> next = new(
            exeNames.Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => Path.GetFileName(e.Trim())),
            StringComparer.OrdinalIgnoreCase);
        Volatile.Write(ref _watchedExeNames, next);
        if (next.Count > 0)
        {
            _hasWatchedSignal.Set();
        }
        else
        {
            _hasWatchedSignal.Reset();
        }
    }

    public void Start()
    {
        if (_disposed || _workerThread is not null)
        {
            return;
        }

        _workerThread = new Thread(RunLoop)
        {
            IsBackground = true,
            Name = "IpGuard.ProcessStartWatcher"
        };
        _workerThread.SetApartmentState(ApartmentState.MTA);
        _workerThread.Start();
    }

    private void RunLoop()
    {
        if (TryRunWmiEventLoop())
        {
            return;
        }

        RunFallbackPollingLoop();
    }

    private bool TryRunWmiEventLoop()
    {
        try
        {
            // Avoid waking up WmiPrvSE.exe on boot or idle systems when zero guarded apps are enabled.
            _hasWatchedSignal.Wait(_cts.Token);

            Type? locType = Type.GetTypeFromProgID("WbemScripting.SWbemLocator");
            if (locType is null)
            {
                return false;
            }

            dynamic locator = Activator.CreateInstance(locType)!;
            dynamic service = locator.ConnectServer(".", @"root\cimv2");
            dynamic eventSource = service.ExecNotificationQuery("SELECT ProcessID, ParentProcessID, ProcessName FROM Win32_ProcessStartTrace");

            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    dynamic ev = eventSource.NextEvent(3000);
                    string? procName = ev.Properties_.Item("ProcessName").Value as string;
                    if (string.IsNullOrWhiteSpace(procName))
                    {
                        continue;
                    }

                    HashSet<string> watched = Volatile.Read(ref _watchedExeNames);
                    if (!watched.Contains(procName))
                    {
                        continue;
                    }

                    int pid = Convert.ToInt32(ev.Properties_.Item("ProcessID").Value);
                    int parentPid = 0;
                    try
                    {
                        parentPid = Convert.ToInt32(ev.Properties_.Item("ParentProcessID").Value);
                    }
                    catch
                    {
                        // ParentProcessID may be unavailable on restricted traces.
                    }

                    // Freeze unexpected launches within ~5ms before Chromium/Electron paints a single frame or opens a socket.
                    if (_shouldInterceptExe is null || _shouldInterceptExe(procName))
                    {
                        TrySuspendProcess(pid);
                    }

                    string? parentExeName = TryResolveParentExeName(service, parentPid);
                    string? cmdLine = TryQueryCommandLine(service, pid);
                    WatchedProcessStarted?.Invoke(procName, pid, parentExeName, cmdLine);
                }
                catch (COMException ex) when (ex.HResult == WbemErrTimedOut)
                {
                    // Normal 400ms wait timeout so cancellation checks run promptly.
                }
                catch (COMException) when (_cts.IsCancellationRequested)
                {
                    break;
                }
                catch
                {
                    if (_cts.IsCancellationRequested)
                    {
                        break;
                    }
                }
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void TrySuspendProcess(int pid)
    {
        if (pid <= 0 || pid == Environment.ProcessId)
        {
            return;
        }

        nint hProc = OpenProcess(ProcessSuspendResume, false, (uint)pid);
        if (hProc == nint.Zero)
        {
            return;
        }

        try
        {
            _ = NtSuspendProcess(hProc);
        }
        finally
        {
            _ = CloseHandle(hProc);
        }
    }

    private static string? TryResolveParentExeName(dynamic service, int parentPid)
    {
        if (parentPid <= 0)
        {
            return null;
        }

        try
        {
            using Process parent = Process.GetProcessById(parentPid);
            if (!string.IsNullOrWhiteSpace(parent.ProcessName))
            {
                return $"{parent.ProcessName}.exe";
            }
        }
        catch
        {
            // Parent process may have exited or require WMI fallback.
        }

        try
        {
            dynamic results = service.ExecQuery($"SELECT Name FROM Win32_Process WHERE ProcessId = {parentPid}");
            foreach (dynamic item in results)
            {
                return item.Name as string;
            }
        }
        catch
        {
            // Ignore transient WMI errors.
        }

        return null;
    }

    private static string? TryQueryCommandLine(dynamic service, int pid)
    {
        try
        {
            dynamic results = service.ExecQuery($"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {pid}");
            foreach (dynamic item in results)
            {
                return item.CommandLine as string;
            }
        }
        catch
        {
            // Process may have already exited.
        }

        return null;
    }

    private void RunFallbackPollingLoop()
    {
        HashSet<int> knownPids = [];

        while (!_cts.IsCancellationRequested)
        {
            HashSet<string> watched = Volatile.Read(ref _watchedExeNames);
            HashSet<int> currentPids = [];

            foreach (string exeName in watched)
            {
                string stem = Path.GetFileNameWithoutExtension(exeName);
                try
                {
                    Process[] procs = Process.GetProcessesByName(stem);
                    try
                    {
                        foreach (Process p in procs)
                        {
                            currentPids.Add(p.Id);
                            if (knownPids.Add(p.Id))
                            {
                                if (_shouldInterceptExe is null || _shouldInterceptExe(exeName))
                                {
                                    TrySuspendProcess(p.Id);
                                }

                                WatchedProcessStarted?.Invoke(exeName, p.Id, null, null);
                            }
                        }
                    }
                    finally
                    {
                        foreach (Process p in procs)
                        {
                            p.Dispose();
                        }
                    }
                }
                catch
                {
                    // Ignore transient errors.
                }
            }

            knownPids.IntersectWith(currentPids);
            Thread.Sleep(watched.Count == 0 ? 500 : 90);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts.Cancel();
        _hasWatchedSignal.Set();
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);

    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(nint processHandle);
}
