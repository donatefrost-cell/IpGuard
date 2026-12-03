using System.Diagnostics;
using System.Runtime.InteropServices;
using IpGuard.Models;

namespace IpGuard.Services;

public sealed class VpnClickGuard : IDisposable
{
    public const long ReplayMagicTag = 0x49504755; // "IPGU"

    private const int WhKeyboardLl = 13;
    private const int WhMouseLl = 14;
    private const int WmKeyDown = 0x0100;
    private const int WmSysKeyDown = 0x0104;
    private const uint VkReturn = 0x0D;
    private const uint VkSpace = 0x20;
    private const uint KeyEventFKeyUp = 0x0002;
    private const int WmLButtonDown = 0x0201;
    private const int WmLButtonUp = 0x0202;
    private const uint WmNcHitTest = 0x0084;
    private const uint SmtoAbortIfHung = 0x0002;
    private const uint GaRoot = 2;

    private const int HtClient = 1;
    private const int HtCaption = 2;
    private const int HtSysMenu = 3;
    private const int HtMinButton = 8;
    private const int HtMaxButton = 9;
    private const int HtLeft = 10;
    private const int HtBottomRight = 17;
    private const int HtClose = 20;

    private const uint WmQuit = 0x0012;
    private const uint WmSyncHooks = 0x8001;
    private const uint PmNoRemove = 0x0000;

    private readonly Func<bool> _shouldInterceptVpnActions;
    private readonly Func<string, Task<bool>> _confirmAndPrepareForVpnActionAsync;
    private readonly Func<bool>? _hasVisibleVpnWindowOverride;
    private readonly LowLevelProc _mouseProcDelegate;
    private readonly LowLevelProc _keyboardProcDelegate;
    private readonly object _hookLifecycleLock = new();

    private nint _mouseHookHandle;
    private nint _keyboardHookHandle;
    private Thread? _hookThread;
    private uint _hookThreadId;
    private volatile bool _uninstallRequested;
    private volatile bool _hasVisibleVpnWindow;
    private int _inFlight;
    private int _swallowNextUp;
    private volatile bool _enabled;
    private Dictionary<int, string> _vpnPidNames = new();

    public bool IsInstalled => _hookThread is not null;
    public bool AreOsHooksActive => _mouseHookHandle != nint.Zero || _keyboardHookHandle != nint.Zero;

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (_enabled != value)
            {
                _enabled = value;
                SyncHookState();
            }
        }
    }

    public VpnClickGuard(
        Func<bool> shouldInterceptVpnActions,
        Func<string, Task<bool>> confirmAndPrepareForVpnActionAsync,
        Func<bool>? hasVisibleVpnWindow = null)
    {
        _shouldInterceptVpnActions = shouldInterceptVpnActions;
        _confirmAndPrepareForVpnActionAsync = confirmAndPrepareForVpnActionAsync;
        _hasVisibleVpnWindowOverride = hasVisibleVpnWindow;
        _mouseProcDelegate = OnMouseHook;
        _keyboardProcDelegate = OnKeyboardHook;
    }

    public void NotifyVpnWindowVisibilityChanged(bool? visibleHint = null)
    {
        if (_hasVisibleVpnWindowOverride is not null)
        {
            _hasVisibleVpnWindow = visibleHint ?? _hasVisibleVpnWindowOverride();
        }
        else if (visibleHint == true)
        {
            _hasVisibleVpnWindow = true;
        }
        else
        {
            _hasVisibleVpnWindow = CheckHasVisibleVpnWindow();
        }

        SyncHookState();
    }

    public void Install()
    {
        lock (_hookLifecycleLock)
        {
            if (_hookThread is not null)
            {
                SyncHookState();
                return;
            }

            _uninstallRequested = false;
            using ManualResetEventSlim ready = new(false);
            Thread thread = new(() => HookPumpThreadMain(ready))
            {
                IsBackground = true,
                Name = "IpGuard.VpnHookPump",
                Priority = ThreadPriority.AboveNormal
            };
            _hookThread = thread;
            thread.Start();
            ready.Wait(TimeSpan.FromSeconds(2));
        }

        SyncHookState();
    }

    public void SyncHookState()
    {
        uint tid = Volatile.Read(ref _hookThreadId);
        if (tid != 0 && !_uninstallRequested)
        {
            _ = PostThreadMessageW(tid, WmSyncHooks, nuint.Zero, nint.Zero);
        }
    }

    public void Uninstall()
    {
        Thread? thread;
        lock (_hookLifecycleLock)
        {
            _uninstallRequested = true;
            uint tid = Volatile.Read(ref _hookThreadId);
            if (tid != 0)
            {
                _ = PostThreadMessageW(tid, WmQuit, nuint.Zero, nint.Zero);
            }

            thread = _hookThread;
            _hookThread = null;
        }

        if (thread is not null && Thread.CurrentThread != thread)
        {
            thread.Join(TimeSpan.FromSeconds(2));
        }

        Interlocked.Exchange(ref _swallowNextUp, 0);
    }

    private void HookPumpThreadMain(ManualResetEventSlim ready)
    {
        _ = PeekMessageW(out _, nint.Zero, 0, 0, PmNoRemove);
        uint tid = GetCurrentThreadId();
        Volatile.Write(ref _hookThreadId, tid);
        ready.Set();

        ApplyHookDesiredState();

        while (GetMessageW(out MSG msg, nint.Zero, 0, 0) > 0)
        {
            if (msg.message == WmSyncHooks)
            {
                ApplyHookDesiredState();
                continue;
            }

            _ = TranslateMessage(ref msg);
            _ = DispatchMessageW(ref msg);
        }

        UnhookOsHooks();
        Volatile.Write(ref _hookThreadId, 0);
    }

    private void ApplyHookDesiredState()
    {
        bool wantHooks = !_uninstallRequested &&
                         _enabled &&
                         Volatile.Read(ref _vpnPidNames).Count > 0 &&
                         _hasVisibleVpnWindow &&
                         _shouldInterceptVpnActions();

        if (!wantHooks)
        {
            UnhookOsHooks();
            return;
        }

        nint mod = GetModuleHandleW(null);
        if (_mouseHookHandle == nint.Zero)
        {
            _mouseHookHandle = SetWindowsHookExW(WhMouseLl, _mouseProcDelegate, mod, 0);
        }

        if (_keyboardHookHandle == nint.Zero)
        {
            _keyboardHookHandle = SetWindowsHookExW(WhKeyboardLl, _keyboardProcDelegate, mod, 0);
        }
    }

    private void UnhookOsHooks()
    {
        if (_mouseHookHandle != nint.Zero)
        {
            _ = UnhookWindowsHookEx(_mouseHookHandle);
            _mouseHookHandle = nint.Zero;
        }

        if (_keyboardHookHandle != nint.Zero)
        {
            _ = UnhookWindowsHookEx(_keyboardHookHandle);
            _keyboardHookHandle = nint.Zero;
        }
    }

    public void RefreshVpnClientPids(IEnumerable<VpnClientApp> clients)
    {
        Dictionary<int, string> next = new();
        List<VpnClientApp> activeClients = clients
            .Where(c => c.Enabled && !string.IsNullOrWhiteSpace(c.ExeName))
            .ToList();

        if (activeClients.Count > 0)
        {
            foreach (VpnClientApp client in activeClients)
            {
                string stem = Path.GetFileNameWithoutExtension(client.ExeName);
                try
                {
                    foreach (Process proc in Process.GetProcessesByName(stem))
                    {
                        try
                        {
                            next[proc.Id] = string.IsNullOrWhiteSpace(client.DisplayName)
                                ? client.ExeName
                                : client.DisplayName;
                        }
                        finally
                        {
                            proc.Dispose();
                        }
                    }
                }
                catch
                {
                    // Ignore inaccessible processes.
                }
            }
        }

        Volatile.Write(ref _vpnPidNames, next);
        _hasVisibleVpnWindow = _hasVisibleVpnWindowOverride?.Invoke() ?? CheckHasVisibleVpnWindow();
        SyncHookState();
    }

    private bool CheckHasVisibleVpnWindow()
    {
        Dictionary<int, string> pidNames = Volatile.Read(ref _vpnPidNames);
        if (pidNames.Count == 0)
        {
            return false;
        }

        bool found = false;
        EnumWindows((hWnd, lParam) =>
        {
            if (!IsWindowVisible(hWnd) || IsIconic(hWnd))
            {
                return true;
            }

            _ = GetWindowThreadProcessId(hWnd, out uint pid);
            if (!pidNames.ContainsKey((int)pid))
            {
                return true;
            }

            if (GetWindowRect(hWnd, out RECT rect) &&
                (rect.Right - rect.Left) >= 40 &&
                (rect.Bottom - rect.Top) >= 24)
            {
                found = true;
                return false;
            }

            return true;
        }, nint.Zero);

        return found;
    }

    internal static bool IsNonInterceptableHitTest(nint hitTest)
    {
        int code = unchecked((int)hitTest);
        return code == HtCaption ||
               code == HtSysMenu ||
               code == HtMinButton ||
               code == HtMaxButton ||
               (code >= HtLeft && code <= HtBottomRight);
    }

    internal static bool IsFramelessDragHeaderStrip(POINT point, RECT windowRect, nint hitTest)
    {
        if (unchecked((int)hitTest) != HtClient)
        {
            return false;
        }

        int width = windowRect.Right - windowRect.Left;
        int height = windowRect.Bottom - windowRect.Top;
        // Small windows (such as tray context popups) have no drag bar — always intercept.
        if (width < 260 || height < 220)
        {
            return false;
        }

        int relY = point.Y - windowRect.Top;
        int distFromRight = windowRect.Right - point.X;
        // Keep the top drag strip of frameless Qt/Electron windows draggable while still
        // intercepting top-right close/action buttons and the full client area below.
        return relY >= 0 && relY < 28 && distFromRight > 96;
    }

    private nint OnMouseHook(int nCode, nint wParam, nint lParam)
    {
        int msg = unchecked((int)wParam);
        if (nCode < 0 || (msg != WmLButtonDown && msg != WmLButtonUp))
        {
            return CallNextHookEx(_mouseHookHandle, nCode, wParam, lParam);
        }

        if (_enabled)
        {
            MSLLHOOKSTRUCT info = Marshal.PtrToStructure<MSLLHOOKSTRUCT>(lParam);

            if (info.dwExtraInfo == (nuint)ReplayMagicTag)
            {
                return CallNextHookEx(_mouseHookHandle, nCode, wParam, lParam);
            }

            if (msg == WmLButtonUp)
            {
                if (Interlocked.Exchange(ref _swallowNextUp, 0) == 1)
                {
                    return (nint)1;
                }

                return CallNextHookEx(_mouseHookHandle, nCode, wParam, lParam);
            }

            Dictionary<int, string> pidNames = Volatile.Read(ref _vpnPidNames);
            if (pidNames.Count == 0)
            {
                return CallNextHookEx(_mouseHookHandle, nCode, wParam, lParam);
            }

            // If confirmation dialog is already open, swallow ONLY clicks targeting the VPN window itself,
            // never clicks on IpGuard's confirmation dialog or other desktop windows.
            if (Volatile.Read(ref _inFlight) == 1)
            {
                if (TryMatchInterceptTarget(info.pt, pidNames, out _, out _))
                {
                    Interlocked.Exchange(ref _swallowNextUp, 1);
                    return (nint)1;
                }

                return CallNextHookEx(_mouseHookHandle, nCode, wParam, lParam);
            }

            if (_shouldInterceptVpnActions() &&
                TryMatchInterceptTarget(info.pt, pidNames, out nint rootHwnd, out string vpnName))
            {
                if (Interlocked.CompareExchange(ref _inFlight, 1, 0) == 0)
                {
                    Interlocked.Exchange(ref _swallowNextUp, 1);
                    POINT capturedPt = info.pt;
                    _ = Task.Run(() => HandleInterceptedClickAsync(rootHwnd, vpnName, capturedPt));
                    return (nint)1;
                }
            }
        }

        return CallNextHookEx(_mouseHookHandle, nCode, wParam, lParam);
    }

    private nint OnKeyboardHook(int nCode, nint wParam, nint lParam)
    {
        int msg = unchecked((int)wParam);
        if (nCode < 0 || (msg != WmKeyDown && msg != WmSysKeyDown))
        {
            return CallNextHookEx(_keyboardHookHandle, nCode, wParam, lParam);
        }

        if (_enabled)
        {
            KBDLLHOOKSTRUCT info = Marshal.PtrToStructure<KBDLLHOOKSTRUCT>(lParam);
            if (info.dwExtraInfo != (nuint)ReplayMagicTag && (info.vkCode == VkReturn || info.vkCode == VkSpace))
            {
                Dictionary<int, string> pidNames = Volatile.Read(ref _vpnPidNames);
                if (pidNames.Count == 0)
                {
                    return CallNextHookEx(_keyboardHookHandle, nCode, wParam, lParam);
                }

                nint fg = GetForegroundWindow();
                if (fg != nint.Zero)
                {
                    GetWindowThreadProcessId(fg, out uint fgPid);
                    if (pidNames.TryGetValue((int)fgPid, out string? vpnName))
                    {
                        if (Volatile.Read(ref _inFlight) == 1)
                        {
                            return (nint)1;
                        }

                        if (_shouldInterceptVpnActions() &&
                            Interlocked.CompareExchange(ref _inFlight, 1, 0) == 0)
                        {
                            ushort vk = (ushort)info.vkCode;
                            _ = Task.Run(() => HandleInterceptedKeyAsync(fg, vpnName, vk));
                            return (nint)1;
                        }
                    }
                }
            }
        }

        return CallNextHookEx(_keyboardHookHandle, nCode, wParam, lParam);
    }

    private static bool TryMatchInterceptTarget(
        POINT pt,
        Dictionary<int, string> vpnPidNames,
        out nint rootHwnd,
        out string vpnName)
    {
        rootHwnd = nint.Zero;
        vpnName = string.Empty;

        nint hwndAtPoint = WindowFromPoint(pt);
        if (hwndAtPoint == nint.Zero)
        {
            return false;
        }

        nint root = GetAncestor(hwndAtPoint, GaRoot);
        if (root == nint.Zero)
        {
            root = hwndAtPoint;
        }

        GetWindowThreadProcessId(root, out uint pid);
        if (!vpnPidNames.TryGetValue((int)pid, out string? foundName))
        {
            GetWindowThreadProcessId(hwndAtPoint, out uint childPid);
            if (!vpnPidNames.TryGetValue((int)childPid, out foundName))
            {
                return false;
            }
        }

        nint lParamPt = (nint)((pt.Y << 16) | (pt.X & 0xFFFF));
        nint lr = SendMessageTimeoutW(
            root,
            WmNcHitTest,
            nint.Zero,
            lParamPt,
            SmtoAbortIfHung,
            15,
            out nint hitTest);

        if (lr != nint.Zero)
        {
            if (IsNonInterceptableHitTest(hitTest))
            {
                return false;
            }

            if (unchecked((int)hitTest) != HtClose &&
                GetWindowRect(root, out RECT rect) &&
                IsFramelessDragHeaderStrip(pt, rect, hitTest))
            {
                return false;
            }
        }

        rootHwnd = root;
        vpnName = foundName;
        return true;
    }

    private async Task HandleInterceptedClickAsync(nint rootHwnd, string vpnName, POINT screenPt)
    {
        try
        {
            bool proceed = await _confirmAndPrepareForVpnActionAsync(vpnName).ConfigureAwait(false);
            if (proceed)
            {
                await Task.Delay(50).ConfigureAwait(false);
                await ReplayLeftClickAsync(rootHwnd, screenPt).ConfigureAwait(false);
            }
        }
        catch
        {
            // Keep hook state consistent even if cleanup or replay encounters an error.
        }
        finally
        {
            Interlocked.Exchange(ref _inFlight, 0);
        }
    }

    private async Task HandleInterceptedKeyAsync(nint fgHwnd, string vpnName, ushort vk)
    {
        try
        {
            bool proceed = await _confirmAndPrepareForVpnActionAsync(vpnName).ConfigureAwait(false);
            if (!proceed)
            {
                return;
            }

            await Task.Delay(50).ConfigureAwait(false);
            if (fgHwnd != nint.Zero && IsWindow(fgHwnd))
            {
                SetForegroundWindow(fgHwnd);
                await Task.Delay(35).ConfigureAwait(false);
            }

            INPUT[] keys =
            [
                new INPUT
                {
                    type = 1, // INPUT_KEYBOARD
                    u = new InputUnion
                    {
                        ki = new KEYBDINPUT
                        {
                            wVk = vk,
                            wScan = 0,
                            dwFlags = 0,
                            time = 0,
                            dwExtraInfo = (nuint)ReplayMagicTag
                        }
                    }
                },
                new INPUT
                {
                    type = 1, // INPUT_KEYBOARD
                    u = new InputUnion
                    {
                        ki = new KEYBDINPUT
                        {
                            wVk = vk,
                            wScan = 0,
                            dwFlags = KeyEventFKeyUp,
                            time = 0,
                            dwExtraInfo = (nuint)ReplayMagicTag
                        }
                    }
                }
            ];

            SendInput((uint)keys.Length, keys, Marshal.SizeOf<INPUT>());
        }
        catch
        {
            // Keep hook state consistent.
        }
        finally
        {
            Interlocked.Exchange(ref _inFlight, 0);
        }
    }

    private static async Task ReplayLeftClickAsync(nint rootHwnd, POINT screenPt)
    {
        if (rootHwnd != nint.Zero && IsWindow(rootHwnd))
        {
            SetForegroundWindow(rootHwnd);
            await Task.Delay(35).ConfigureAwait(false);
        }

        int virtualLeft = GetSystemMetrics(76); // SM_XVIRTUALSCREEN
        int virtualTop = GetSystemMetrics(77);  // SM_YVIRTUALSCREEN
        int virtualWidth = Math.Max(1, GetSystemMetrics(78));  // SM_CXVIRTUALSCREEN
        int virtualHeight = Math.Max(1, GetSystemMetrics(79)); // SM_CYVIRTUALSCREEN

        int absX = (int)Math.Round(((screenPt.X - virtualLeft) * 65535.0) / Math.Max(1, virtualWidth - 1));
        int absY = (int)Math.Round(((screenPt.Y - virtualTop) * 65535.0) / Math.Max(1, virtualHeight - 1));

        const uint MouseEventFMove = 0x0001;
        const uint MouseEventFLeftDown = 0x0002;
        const uint MouseEventFLeftUp = 0x0004;
        const uint MouseEventFVirtualDesk = 0x4000;
        const uint MouseEventFAbsolute = 0x8000;

        INPUT[] downInputs =
        [
            new INPUT
            {
                type = 0, // INPUT_MOUSE
                u = new InputUnion
                {
                    mi = new MOUSEINPUT
                    {
                        dx = absX,
                        dy = absY,
                        mouseData = 0,
                        dwFlags = MouseEventFMove | MouseEventFAbsolute | MouseEventFVirtualDesk,
                        time = 0,
                        dwExtraInfo = (nuint)ReplayMagicTag
                    }
                }
            },
            new INPUT
            {
                type = 0,
                u = new InputUnion
                {
                    mi = new MOUSEINPUT
                    {
                        dx = absX,
                        dy = absY,
                        mouseData = 0,
                        dwFlags = MouseEventFLeftDown | MouseEventFAbsolute | MouseEventFVirtualDesk,
                        time = 0,
                        dwExtraInfo = (nuint)ReplayMagicTag
                    }
                }
            }
        ];

        SendInput((uint)downInputs.Length, downInputs, Marshal.SizeOf<INPUT>());
        await Task.Delay(25).ConfigureAwait(false);

        INPUT[] upInputs =
        [
            new INPUT
            {
                type = 0,
                u = new InputUnion
                {
                    mi = new MOUSEINPUT
                    {
                        dx = absX,
                        dy = absY,
                        mouseData = 0,
                        dwFlags = MouseEventFLeftUp | MouseEventFAbsolute | MouseEventFVirtualDesk,
                        time = 0,
                        dwExtraInfo = (nuint)ReplayMagicTag
                    }
                }
            }
        ];

        SendInput((uint)upInputs.Length, upInputs, Marshal.SizeOf<INPUT>());
    }

    public void Dispose()
    {
        Uninstall();
    }

    private delegate nint LowLevelProc(int nCode, nint wParam, nint lParam);
    private delegate bool EnumWindowsProc(nint hWnd, nint lParam);

    [StructLayout(LayoutKind.Sequential)]
    internal struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSLLHOOKSTRUCT
    {
        public POINT pt;
        public uint mouseData;
        public uint flags;
        public uint time;
        public nuint dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KBDLLHOOKSTRUCT
    {
        public uint vkCode;
        public uint scanCode;
        public uint flags;
        public uint time;
        public nuint dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MOUSEINPUT
    {
        public int dx;
        public int dy;
        public uint mouseData;
        public uint dwFlags;
        public uint time;
        public nuint dwExtraInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct KEYBDINPUT
    {
        public ushort wVk;
        public ushort wScan;
        public uint dwFlags;
        public uint time;
        public nuint dwExtraInfo;
    }

    [StructLayout(LayoutKind.Explicit)]
    internal struct InputUnion
    {
        [FieldOffset(0)] public MOUSEINPUT mi;
        [FieldOffset(0)] public KEYBDINPUT ki;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct INPUT
    {
        public uint type;
        public InputUnion u;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern nint SetWindowsHookExW(int idHook, LowLevelProc lpfn, nint hMod, uint dwThreadId);

    [DllImport("user32.dll")]
    private static extern nint GetForegroundWindow();

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnhookWindowsHookEx(nint hhk);

    [DllImport("user32.dll")]
    private static extern nint CallNextHookEx(nint hhk, int nCode, nint wParam, nint lParam);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern nint GetModuleHandleW(string? lpModuleName);

    [DllImport("user32.dll")]
    private static extern nint WindowFromPoint(POINT point);

    [DllImport("user32.dll")]
    private static extern nint GetAncestor(nint hwnd, uint gaFlags);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    private static extern nint SendMessageTimeoutW(
        nint hWnd,
        uint msg,
        nint wParam,
        nint lParam,
        uint fuFlags,
        uint uTimeout,
        out nint lpdwResult);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetWindowRect(nint hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindow(nint hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(nint hWnd);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public nint hwnd;
        public uint message;
        public nuint wParam;
        public nint lParam;
        public uint time;
        public POINT pt;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern int GetMessageW(out MSG lpMsg, nint hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PeekMessageW(out MSG lpMsg, nint hWnd, uint wMsgFilterMin, uint wMsgFilterMax, uint wRemoveMsg);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TranslateMessage(ref MSG lpMsg);

    [DllImport("user32.dll")]
    private static extern nint DispatchMessageW(ref MSG lpMsg);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostThreadMessageW(uint idThread, uint Msg, nuint wParam, nint lParam);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, nint lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(nint hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsIconic(nint hWnd);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);
}
