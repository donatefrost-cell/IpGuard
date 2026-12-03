using System.Runtime.InteropServices;

namespace IpGuard.Services;

public static class TrayGhostCleaner
{
    private const uint WmMouseMove = 0x0200;

    /// <summary>
    /// Sweeps Windows Explorer tray toolbars with WM_MOUSEMOVE so terminated apps
    /// do not leave stale ghost icons in the notification area or overflow popup.
    /// </summary>
    public static void SweepDeadIcons()
    {
        try
        {
            nint shellTray = FindWindowW("Shell_TrayWnd", null);
            if (shellTray != nint.Zero)
            {
                nint trayNotify = FindWindowExW(shellTray, nint.Zero, "TrayNotifyWnd", null);
                if (trayNotify != nint.Zero)
                {
                    SweepToolbar(FindWindowExW(trayNotify, nint.Zero, "ToolbarWindow32", null));

                    nint sysPager = FindWindowExW(trayNotify, nint.Zero, "SysPager", null);
                    if (sysPager != nint.Zero)
                    {
                        SweepToolbar(FindWindowExW(sysPager, nint.Zero, "ToolbarWindow32", null));
                    }
                }
            }

            nint overflow = FindWindowW("NotifyIconOverflowWindow", null);
            if (overflow != nint.Zero)
            {
                SweepToolbar(FindWindowExW(overflow, nint.Zero, "ToolbarWindow32", null));
            }
        }
        catch
        {
            // Tray notification structure can differ across Explorer restarts; non-fatal.
        }
    }

    private static void SweepToolbar(nint toolbarHwnd)
    {
        if (toolbarHwnd == nint.Zero || !GetClientRect(toolbarHwnd, out RECT rect))
        {
            return;
        }

        int width = rect.Right - rect.Left;
        int height = rect.Bottom - rect.Top;
        if (width <= 0 || height <= 0 || width > 4096 || height > 4096)
        {
            return;
        }

        for (int y = 4; y < height; y += 16)
        {
            for (int x = 4; x < width; x += 16)
            {
                nint lParam = (nint)((y << 16) | (x & 0xFFFF));
                PostMessageW(toolbarHwnd, WmMouseMove, nint.Zero, lParam);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint FindWindowW(string? lpClassName, string? lpWindowName);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint FindWindowExW(nint hwndParent, nint hwndChildAfter, string? lpszClass, string? lpszWindow);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetClientRect(nint hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessageW(nint hWnd, uint msg, nint wParam, nint lParam);
}
