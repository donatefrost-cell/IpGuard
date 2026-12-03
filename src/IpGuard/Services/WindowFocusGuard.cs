using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace IpGuard.Services;

public interface IWindowInspector
{
    bool HasTaskbarWindow(string exeName);
    bool HasVisibleWindow(string exeName);
    IReadOnlyList<nint> GetVisibleWindows(string exeName);
    void HideWindow(nint hwnd);
    void MinimizeWindow(nint hwnd);
    void RestoreAndFocusWindow(nint hwnd);
}

public sealed class WindowsWindowInspector : IWindowInspector
{
    private const int SwHide = 0;
    private const int SwShow = 5;
    private const int SwMinimize = 6;
    private const int SwRestore = 9;
    private const uint GwOwner = 4;
    private const int GwlExStyle = -20;
    private const int WsExToolWindow = 0x00000080;
    private const int MinWindowWidth = 200;
    private const int MinWindowHeight = 140;

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    private delegate bool EnumWindowsProc(nint hWnd, nint lParam);

    public static bool IsValidWindow(nint hwnd) => hwnd != nint.Zero && IsWindow(hwnd);

    public static bool IsMainAppWindow(nint hwnd)
    {
        if (hwnd == nint.Zero)
        {
            return false;
        }

        if (GetWindow(hwnd, GwOwner) != nint.Zero)
        {
            return false;
        }

        int exStyle = GetWindowLong(hwnd, GwlExStyle);
        return (exStyle & WsExToolWindow) == 0;
    }

    public bool HasTaskbarWindow(string exeName)
    {
        HashSet<uint> targetPids = GetTargetPids(exeName);
        if (targetPids.Count == 0)
        {
            return false;
        }

        bool found = false;
        EnumWindows((hWnd, lParam) =>
        {
            _ = GetWindowThreadProcessId(hWnd, out uint pid);
            if (!targetPids.Contains(pid))
            {
                return true;
            }

            if (!IsMainAppWindow(hWnd) || !IsWindowVisible(hWnd))
            {
                return true;
            }

            // Minimized taskbar windows have off-screen coordinates (-32000,-32000), so allow IsIconic directly.
            if (IsIconic(hWnd))
            {
                found = true;
                return false;
            }

            if (GetWindowRect(hWnd, out RECT rect) &&
                (rect.Right - rect.Left) >= MinWindowWidth &&
                (rect.Bottom - rect.Top) >= MinWindowHeight)
            {
                found = true;
                return false;
            }

            return true;
        }, nint.Zero);

        return found;
    }

    public bool HasVisibleWindow(string exeName) => GetVisibleWindows(exeName).Count > 0;

    public IReadOnlyList<nint> GetVisibleWindows(string exeName)
    {
        HashSet<uint> targetPids = GetTargetPids(exeName);
        if (targetPids.Count == 0)
        {
            return [];
        }

        List<nint> windows = [];
        EnumWindows((hWnd, lParam) =>
        {
            _ = GetWindowThreadProcessId(hWnd, out uint pid);
            if (!targetPids.Contains(pid))
            {
                return true;
            }

            if (!IsMainAppWindow(hWnd) || !IsWindowVisible(hWnd) || IsIconic(hWnd))
            {
                return true;
            }

            if (!GetWindowRect(hWnd, out RECT rect))
            {
                return true;
            }

            int w = rect.Right - rect.Left;
            int h = rect.Bottom - rect.Top;
            if (w >= MinWindowWidth && h >= MinWindowHeight)
            {
                windows.Add(hWnd);
            }

            return true;
        }, nint.Zero);

        return windows;
    }

    public static (int Pid, string? ProcessName, string WindowTitle) GetForegroundWindowInfo()
    {
        try
        {
            nint hwnd = GetForegroundWindow();
            if (hwnd == nint.Zero)
            {
                return (0, null, string.Empty);
            }

            _ = GetWindowThreadProcessId(hwnd, out uint pid);
            int len = GetWindowTextLengthW(hwnd);
            string title = string.Empty;
            if (len > 0)
            {
                int bufLen = Math.Min(len + 1, 512);
                System.Text.StringBuilder sb = new(bufLen);
                int copied = GetWindowTextW(hwnd, sb, bufLen);
                if (copied > 0)
                {
                    title = sb.ToString();
                }
            }

            string? procName = null;
            if (pid > 0)
            {
                try
                {
                    using Process p = Process.GetProcessById((int)pid);
                    if (!string.IsNullOrWhiteSpace(p.ProcessName))
                    {
                        procName = $"{p.ProcessName}.exe";
                    }
                }
                catch
                {
                    procName = null;
                }
            }

            return ((int)pid, procName, title);
        }
        catch
        {
            return (0, null, string.Empty);
        }
    }

    public void HideWindow(nint hwnd)
    {
        if (hwnd != nint.Zero)
        {
            _ = ShowWindow(hwnd, SwHide);
        }
    }

    public void MinimizeWindow(nint hwnd)
    {
        if (hwnd != nint.Zero)
        {
            _ = ShowWindow(hwnd, SwMinimize);
        }
    }

    public void RestoreAndFocusWindow(nint hwnd)
    {
        if (hwnd == nint.Zero)
        {
            return;
        }

        if (!IsWindowVisible(hwnd))
        {
            _ = ShowWindow(hwnd, SwShow);
        }

        if (IsIconic(hwnd))
        {
            _ = ShowWindow(hwnd, SwRestore);
        }

        _ = SetForegroundWindow(hwnd);
    }

    private static HashSet<uint> GetTargetPids(string exeName)
    {
        string procName = Path.GetFileNameWithoutExtension(exeName);
        if (string.IsNullOrWhiteSpace(procName))
        {
            return [];
        }

        HashSet<uint> targetPids = [];
        Process[] procs = Process.GetProcessesByName(procName);
        try
        {
            foreach (Process p in procs)
            {
                try
                {
                    targetPids.Add((uint)p.Id);
                }
                catch
                {
                    // Skip exited process.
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

        return targetPids;
    }

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, nint lParam);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(nint hWnd);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(nint hWnd);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(nint hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(nint hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint hWnd);

    [DllImport("user32.dll")]
    private static extern nint GetWindow(nint hWnd, uint uCmd);

    [DllImport("user32.dll")]
    private static extern int GetWindowLong(nint hWnd, int nIndex);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindow(nint hWnd);

    [DllImport("user32.dll")]
    private static extern nint GetForegroundWindow();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextLengthW(nint hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowTextW(nint hWnd, System.Text.StringBuilder lpString, int nMaxCount);
}

public sealed class WindowFocusGuard : IDisposable
{
    private const uint EventSystemForeground = 0x0003;
    private const uint EventSystemMenuPopupStart = 0x0006;
    private const uint EventSystemMenuPopupEnd = 0x0007;
    private const uint EventSystemMinimizeEnd = 0x0017;
    private const uint EventObjectDestroy = 0x8001;
    private const uint EventObjectShow = 0x8002;
    private const uint EventObjectHide = 0x8003;
    private const int ObjidWindow = 0;
    private const int ChildIdSelf = 0;
    private const uint WineventOutOfContext = 0x0000;
    private const uint WineventSkipOwnProcess = 0x0002;
    private const int MinWindowWidth = 200;
    private const int MinWindowHeight = 140;

    private delegate void WinEventDelegate(
        nint hWinEventHook,
        uint eventType,
        nint hwnd,
        int idObject,
        int idChild,
        uint dwEventThread,
        uint dwmsEventTime);

    private readonly WinEventDelegate _hookProc;
    private readonly List<nint> _hooks = [];
    private readonly ConcurrentDictionary<uint, (string? ExeName, long ExpireTicks)> _pidExeCache = new();
    private HashSet<string>? _watchedExeNames;
    private HashSet<string>? _vpnExeNames;
    private bool _disposed;

    public event Action<string, nint>? GuardedWindowActivated;
    public event Action<string, nint>? GuardedWindowHidden;
    public event Action<bool>? VpnWindowActivityChanged;

    public WindowFocusGuard()
    {
        // Keep delegate rooted in field so GC cannot collect callback while WinEventHook is active.
        _hookProc = OnWinEvent;
    }

    public void SetWatchedExeNames(IEnumerable<string> exeNames)
    {
        HashSet<string> next = new(
            exeNames.Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => Path.GetFileName(e.Trim())),
            StringComparer.OrdinalIgnoreCase);
        Volatile.Write(ref _watchedExeNames, next);
    }

    public void SetVpnExeNames(IEnumerable<string> exeNames)
    {
        HashSet<string> next = new(
            exeNames.Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => Path.GetFileName(e.Trim())),
            StringComparer.OrdinalIgnoreCase);
        Volatile.Write(ref _vpnExeNames, next);
    }

    public void Start()
    {
        if (_hooks.Count > 0 || _disposed)
        {
            return;
        }

        uint flags = WineventOutOfContext | WineventSkipOwnProcess;
        TryInstallHook(EventSystemForeground, EventSystemForeground, flags);
        TryInstallHook(EventSystemMenuPopupStart, EventSystemMenuPopupEnd, flags);
        TryInstallHook(EventSystemMinimizeEnd, EventSystemMinimizeEnd, flags);
        TryInstallHook(EventObjectDestroy, EventObjectHide, flags);
    }

    private void TryInstallHook(uint eventMin, uint eventMax, uint flags)
    {
        nint hook = SetWinEventHook(eventMin, eventMax, nint.Zero, _hookProc, 0, 0, flags);
        if (hook != nint.Zero)
        {
            _hooks.Add(hook);
        }
    }

    private void OnWinEvent(
        nint hWinEventHook,
        uint eventType,
        nint hwnd,
        int idObject,
        int idChild,
        uint dwEventThread,
        uint dwmsEventTime)
    {
        if (_disposed || hwnd == nint.Zero)
        {
            return;
        }

        bool isMenuEvent = eventType is EventSystemMenuPopupStart or EventSystemMenuPopupEnd;
        bool isHideOrDestroyEvent = eventType is EventObjectHide or EventObjectDestroy;
        bool isShowOrFocusEvent = eventType is EventSystemForeground or EventSystemMinimizeEnd or EventObjectShow;

        if (!isHideOrDestroyEvent && !isShowOrFocusEvent && !isMenuEvent)
        {
            return;
        }

        if (eventType is EventObjectShow or EventObjectHide or EventObjectDestroy)
        {
            if (idObject != ObjidWindow || idChild != ChildIdSelf)
            {
                return;
            }
        }

        _ = GetWindowThreadProcessId(hwnd, out uint pid);
        if (pid == 0 || pid == Environment.ProcessId)
        {
            return;
        }

        string? exeName = TryGetProcessExeName(pid);
        if (string.IsNullOrWhiteSpace(exeName))
        {
            return;
        }

        // Notify VpnClickGuard immediately when a tracked VPN client opens/focuses or closes its UI/menu,
        // without requiring IsMainAppWindow so Qt/Electron tray menus also arm the shield on demand.
        HashSet<string>? vpnExes = Volatile.Read(ref _vpnExeNames);
        if (vpnExes is not null && vpnExes.Contains(exeName))
        {
            if (eventType is EventSystemMenuPopupStart or EventSystemForeground or EventSystemMinimizeEnd)
            {
                VpnWindowActivityChanged?.Invoke(true);
            }
            else if (eventType == EventObjectShow)
            {
                if (IsWindowVisible(hwnd) && !IsIconic(hwnd) &&
                    GetWindowRect(hwnd, out RECT vr) &&
                    (vr.Right - vr.Left) >= 40 &&
                    (vr.Bottom - vr.Top) >= 24)
                {
                    VpnWindowActivityChanged?.Invoke(true);
                }
            }
            else if (eventType is EventObjectHide or EventObjectDestroy or EventSystemMenuPopupEnd)
            {
                VpnWindowActivityChanged?.Invoke(false);
            }
        }

        if (isMenuEvent)
        {
            return;
        }

        if (!WindowsWindowInspector.IsMainAppWindow(hwnd))
        {
            return;
        }

        if (isShowOrFocusEvent)
        {
            if (!IsWindowVisible(hwnd) || IsIconic(hwnd))
            {
                return;
            }

            if (!GetWindowRect(hwnd, out RECT rect) ||
                (rect.Right - rect.Left) < MinWindowWidth ||
                (rect.Bottom - rect.Top) < MinWindowHeight)
            {
                return;
            }
        }

        if (IfeoManager.IsProtectedSystemExe(exeName))
        {
            return;
        }

        HashSet<string>? watched = Volatile.Read(ref _watchedExeNames);
        if (watched is not null && (watched.Count == 0 || !watched.Contains(exeName)))
        {
            return;
        }

        if (isHideOrDestroyEvent)
        {
            GuardedWindowHidden?.Invoke(exeName, hwnd);
        }
        else
        {
            GuardedWindowActivated?.Invoke(exeName, hwnd);
        }
    }

    private string? TryGetProcessExeName(uint pid)
    {
        long nowTicks = DateTime.UtcNow.Ticks;
        if (_pidExeCache.TryGetValue(pid, out (string? ExeName, long ExpireTicks) cached) &&
            nowTicks < cached.ExpireTicks)
        {
            return cached.ExeName;
        }

        string? resolved = null;
        try
        {
            using Process proc = Process.GetProcessById((int)pid);
            if (!string.IsNullOrWhiteSpace(proc.ProcessName))
            {
                resolved = $"{proc.ProcessName}.exe";
            }
        }
        catch
        {
            resolved = null;
        }

        if (_pidExeCache.Count > 512)
        {
            _pidExeCache.Clear();
        }

        _pidExeCache[pid] = (resolved, nowTicks + TimeSpan.FromSeconds(30).Ticks);
        return resolved;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        foreach (nint hook in _hooks)
        {
            _ = UnhookWinEvent(hook);
        }

        _hooks.Clear();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [DllImport("user32.dll")]
    private static extern nint SetWinEventHook(
        uint eventMin,
        uint eventMax,
        nint hmodWinEventProc,
        WinEventDelegate lpfnWinEventProc,
        uint idProcess,
        uint idThread,
        uint dwFlags);

    [DllImport("user32.dll")]
    private static extern bool UnhookWinEvent(nint hWinEventHook);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(nint hWnd);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(nint hWnd);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(nint hWnd, out RECT lpRect);
}
