using IpGuard.Resources;

namespace IpGuard.UI;

public sealed class TrayManager : IDisposable
{
    private static readonly TimeSpan MinBalloonInterval = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan IdenticalBalloonInterval = TimeSpan.FromSeconds(90);

    private readonly System.Windows.Forms.NotifyIcon _notifyIcon;
    private readonly System.Windows.Forms.ContextMenuStrip _menu;
    private System.Drawing.Icon? _currentIcon;
    private ShieldVisualState? _lastState;
    private string? _lastTooltip;
    private DateTime _lastBalloonUtc = DateTime.MinValue;
    private string? _lastBalloonKey;
    private DateTime _lastSameBalloonUtc = DateTime.MinValue;
    private bool _disposed;

    public TrayManager(
        Action onOpenRequested,
        Action onRefreshIpRequested,
        Action onExitRequested)
    {
        _menu = new System.Windows.Forms.ContextMenuStrip();
        _menu.Items.Add("Открыть IpGuard", null, (_, _) => onOpenRequested());
        _menu.Items.Add("Проверить IP сейчас", null, (_, _) => onRefreshIpRequested());
        _menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        _menu.Items.Add("Выход (по коду)", null, (_, _) => onExitRequested());

        _currentIcon = AppIconGenerator.CreateTrayIcon(ShieldVisualState.Inactive);
        _notifyIcon = new System.Windows.Forms.NotifyIcon
        {
            Icon = _currentIcon,
            Text = "IpGuard — запускается...",
            ContextMenuStrip = _menu,
            Visible = true
        };

        _notifyIcon.DoubleClick += (_, _) => onOpenRequested();
    }

    public void UpdateState(ShieldVisualState state, string tooltipText)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            // NotifyIcon.Text max length is 63 characters on Windows.
            string trimmed = tooltipText.Length > 63 ? tooltipText[..63] : tooltipText;
            bool stateChanged = _lastState != state;
            bool tooltipChanged = !string.Equals(_lastTooltip, trimmed, StringComparison.Ordinal);

            if (!stateChanged && !tooltipChanged)
            {
                return;
            }

            if (stateChanged)
            {
                System.Drawing.Icon newIcon = AppIconGenerator.CreateTrayIcon(state);
                System.Drawing.Icon? oldIcon = _currentIcon;
                _currentIcon = newIcon;
                _notifyIcon.Icon = newIcon;
                _lastState = state;
                oldIcon?.Dispose();
            }

            if (tooltipChanged)
            {
                _notifyIcon.Text = trimmed;
                _lastTooltip = trimmed;
            }
        }
        catch
        {
            // Explorer restarts or WinForms handle disposal can transiently fail.
        }
    }

    public void ShowBalloon(string title, string message, System.Windows.Forms.ToolTipIcon icon = System.Windows.Forms.ToolTipIcon.Info)
    {
        if (_disposed)
        {
            return;
        }

        DateTime now = DateTime.UtcNow;
        string key = $"{title}\n{message}";
        if (now - _lastBalloonUtc < MinBalloonInterval)
        {
            return;
        }

        if (string.Equals(_lastBalloonKey, key, StringComparison.Ordinal) &&
            now - _lastSameBalloonUtc < IdenticalBalloonInterval)
        {
            return;
        }

        try
        {
            _lastBalloonUtc = now;
            _lastBalloonKey = key;
            _lastSameBalloonUtc = now;
            _notifyIcon.ShowBalloonTip(3000, title, message, icon);
        }
        catch
        {
            // Ignore transient shell balloon errors.
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
        }
        catch
        {
            // Ignore shell cleanup errors during shutdown.
        }

        try
        {
            _menu.Dispose();
        }
        catch
        {
            // Ignore menu disposal errors.
        }

        _currentIcon?.Dispose();
        _currentIcon = null;
    }
}
