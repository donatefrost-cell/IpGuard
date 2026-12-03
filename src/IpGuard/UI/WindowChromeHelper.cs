using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Threading;

namespace IpGuard.UI;

public static class WindowChromeHelper
{
    private const int DwmwaUseImmersiveDarkModeBefore20H1 = 19;
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaBorderColor = 34;
    private const int DwmwaCaptionColor = 35;
    private const int DwmwaTextColor = 36;

    // COLORREF is 0x00BBGGRR
    private const int DarkCaptionColorRef = 0x00140E0B; // #0B0E14
    private const int DarkTextColorRef = 0x00F9F5F1;    // #F1F5F9
    private const int DarkBorderColorRef = 0x0033241E;  // #1E2433

    public static void EnableDarkTitleBar(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);

        nint hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd != nint.Zero)
        {
            ApplyAttributes(hwnd);
            return;
        }

        window.SourceInitialized += OnSourceInitialized;
    }

    private static void OnSourceInitialized(object? sender, EventArgs e)
    {
        if (sender is not Window window)
        {
            return;
        }

        window.SourceInitialized -= OnSourceInitialized;
        nint hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd != nint.Zero)
        {
            ApplyAttributes(hwnd);
        }
    }

    private static void ApplyAttributes(nint hwnd)
    {
        try
        {
            int useDark = 1;
            _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref useDark, sizeof(int));
            _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkModeBefore20H1, ref useDark, sizeof(int));

            int caption = DarkCaptionColorRef;
            _ = DwmSetWindowAttribute(hwnd, DwmwaCaptionColor, ref caption, sizeof(int));

            int text = DarkTextColorRef;
            _ = DwmSetWindowAttribute(hwnd, DwmwaTextColor, ref text, sizeof(int));

            int border = DarkBorderColorRef;
            _ = DwmSetWindowAttribute(hwnd, DwmwaBorderColor, ref border, sizeof(int));
        }
        catch
        {
            // Ignore on older Windows versions that do not support DWM caption color attributes.
        }
    }

    public static void ForceFocusInput(Window window, UIElement inputControl)
    {
        ArgumentNullException.ThrowIfNull(window);
        ArgumentNullException.ThrowIfNull(inputControl);

        window.Dispatcher.BeginInvoke(() =>
        {
            try
            {
                nint hwnd = new WindowInteropHelper(window).Handle;
                if (hwnd != nint.Zero)
                {
                    nint fg = GetForegroundWindow();
                    uint fgThread = fg != nint.Zero ? GetWindowThreadProcessId(fg, out _) : 0;
                    uint curThread = GetCurrentThreadId();
                    bool attached = false;

                    if (fgThread != 0 && fgThread != curThread)
                    {
                        attached = AttachThreadInput(curThread, fgThread, true);
                    }

                    try
                    {
                        _ = BringWindowToTop(hwnd);
                        _ = SetForegroundWindow(hwnd);
                    }
                    finally
                    {
                        if (attached)
                        {
                            _ = AttachThreadInput(curThread, fgThread, false);
                        }
                    }
                }

                window.Activate();
                window.Focus();
                FocusManager.SetFocusedElement(window, inputControl);
                inputControl.Focus();
                Keyboard.Focus(inputControl);
            }
            catch
            {
                // Ignore transient activation restrictions.
            }
        }, DispatcherPriority.Input);
    }

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(
        nint hwnd,
        int attr,
        ref int attrValue,
        int attrSize);

    [DllImport("user32.dll")]
    private static extern nint GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(nint hWnd, out uint processId);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, [MarshalAs(UnmanagedType.Bool)] bool fAttach);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool BringWindowToTop(nint hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(nint hWnd);
}
