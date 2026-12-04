using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;

namespace IpGuard.UI;

public partial class SiteCheckToast : Window
{
    private const int GwlExStyle = -20;
    private const int WsExTransparent = 0x00000020;
    private const int WsExToolWindow = 0x00000080;
    private const int WsExNoActivate = 0x08000000;

    private readonly DispatcherTimer _closeTimer;

    public SiteCheckToast(string domain, string detectedIp, Action? onClosed = null)
    {
        InitializeComponent();
        ToastDetailText.Text = $"{domain} • IP {detectedIp} подтверждён";

        _closeTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(1800)
        };
        _closeTimer.Tick += (_, _) =>
        {
            _closeTimer.Stop();
            Close();
        };

        Loaded += (_, _) =>
        {
            Rect work = SystemParameters.WorkArea;
            Left = Math.Max(work.Left + 12, work.Right - ActualWidth - 14);
            Top = Math.Max(work.Top + 12, work.Bottom - ActualHeight - 14);
            _closeTimer.Start();
        };

        Closed += (_, _) =>
        {
            _closeTimer.Stop();
            onClosed?.Invoke();
        };
    }

    public void UpdateNotification(string domain, string detectedIp)
    {
        ToastDetailText.Text = $"{domain} • IP {detectedIp} подтверждён";
        _closeTimer.Stop();
        _closeTimer.Start();
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        nint hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd != nint.Zero)
        {
            int exStyle = GetWindowLong(hwnd, GwlExStyle);
            _ = SetWindowLong(hwnd, GwlExStyle, exStyle | WsExNoActivate | WsExTransparent | WsExToolWindow);
        }
    }

    [DllImport("user32.dll")]
    private static extern int GetWindowLong(nint hWnd, int nIndex);

    [DllImport("user32.dll")]
    private static extern int SetWindowLong(nint hWnd, int nIndex, int dwNewLong);
}
