using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Windows;
using System.Windows.Media;
using IpGuard.Models;
using IpGuard.Resources;
using IpGuard.Services;

namespace IpGuard.UI;

public partial class MainWindow : Window
{
    public sealed class GuardedAppRow
    {
        public required string Id { get; init; }
        public required string DisplayName { get; init; }
        public required string KindLabel { get; init; }
        public required string PathLine { get; init; }
        public required bool Enabled { get; init; }
        public required string StatusText { get; init; }
        public required System.Windows.Media.Brush StatusBg { get; init; }
        public required System.Windows.Media.Brush StatusFg { get; init; }
        public Visibility RelaunchTzVisibility { get; init; } = Visibility.Collapsed;
        public ImageSource? IconSource { get; init; }
    }

    public sealed class VpnClientRow
    {
        public required string Id { get; init; }
        public required string DisplayName { get; init; }
        public required string Subtitle { get; init; }
        public required bool Enabled { get; init; }
        public required string StatusText { get; init; }
        public required System.Windows.Media.Brush StatusBg { get; init; }
        public required System.Windows.Media.Brush StatusFg { get; init; }
        public Visibility RelaunchTzVisibility { get; init; } = Visibility.Collapsed;
        public ImageSource? IconSource { get; init; }
    }

    public sealed class BrowserChoiceItem
    {
        public required string DisplayName { get; init; }
        public required string ExePath { get; init; }
        public override string ToString() => DisplayName;
    }

    public sealed class VpnDelayChoiceItem
    {
        public required int Seconds { get; init; }
        public required string Label { get; init; }
        public override string ToString() => Label;
    }

    public sealed class AppTimezoneChoiceItem
    {
        public required string Iana { get; init; }
        public required string Label { get; init; }
        public override string ToString() => Label;
    }

    public sealed class FolderDomainRow
    {
        public required string FolderId { get; init; }
        public required string Domain { get; init; }
        public required string SubdomainLabel { get; init; }
        public required string StatusText { get; init; }
        public required System.Windows.Media.Brush StatusBg { get; init; }
        public required System.Windows.Media.Brush StatusFg { get; init; }
    }

    public sealed class SiteFolderRow
    {
        public required string Id { get; init; }
        public required string Name { get; init; }
        public required bool Enabled { get; init; }
        public required string ChevronText { get; init; }
        public required string DomainCountLabel { get; init; }
        public required System.Windows.Media.Brush FolderIconBrush { get; init; }
        public required string StatusText { get; init; }
        public required System.Windows.Media.Brush StatusBg { get; init; }
        public required System.Windows.Media.Brush StatusFg { get; init; }
        public required bool BlockInYandexBrowser { get; init; }
        public required string YandexChipText { get; init; }
        public required System.Windows.Media.Brush YandexChipBg { get; init; }
        public required System.Windows.Media.Brush YandexChipBorder { get; init; }
        public required System.Windows.Media.Brush YandexChipFg { get; init; }
        public required Visibility ExpandedVisibility { get; init; }
        public required IReadOnlyList<FolderDomainRow> DomainRows { get; init; }
    }

    public sealed class CleanRouteAppRow
    {
        public required string ExeName { get; init; }
        public required string DisplayLabel { get; init; }
        public required string TooltipText { get; init; }
        public required bool IsEnabled { get; init; }
    }

    public sealed class SitePackRow
    {
        public required string Id { get; init; }
        public required string ButtonText { get; init; }
        public required string TooltipText { get; init; }
        public required System.Windows.Media.Brush BgBrush { get; init; }
        public required System.Windows.Media.Brush BorderBrush { get; init; }
        public required System.Windows.Media.Brush FgBrush { get; init; }
    }

    public sealed class LogRow
    {
        public required string TimeText { get; init; }
        public required string Message { get; init; }
        public required System.Windows.Media.Brush MessageBrush { get; init; }
    }

    public sealed class TraceFindingRow
    {
        public required TraceFinding Finding { get; init; }
        public required string CategoryLabel { get; init; }
        public required System.Windows.Media.Brush CategoryBg { get; init; }
        public required System.Windows.Media.Brush CategoryFg { get; init; }
        public required string LocationHeader { get; init; }
        public required string MaskedPreview { get; init; }
        public required Visibility RemoveButtonVisibility { get; init; }
    }

    public sealed class VpsBridgeProfileRow
    {
        public required string Id { get; init; }
        public required string Name { get; init; }
        public required string EndpointSummary { get; init; }
        public required string KindLabel { get; init; }
        public required string SelectButtonText { get; init; }
        public required System.Windows.Media.Brush CardBg { get; init; }
        public required System.Windows.Media.Brush CardBorder { get; init; }
    }

    public sealed class BridgeAppIconItem
    {
        public required string DisplayName { get; init; }
        public required ImageSource IconSource { get; init; }
    }

    private readonly GuardDaemon _daemon;
    private readonly IfeoManager _ifeoManager;
    private readonly IFirewallManager _firewallManager;
    private readonly Action _exitApplication;
    private readonly System.Windows.Threading.DispatcherTimer _refreshDebounceTimer;
    private readonly System.Windows.Threading.DispatcherTimer _logDebounceTimer;

    private DateTime _settingsUnlockedUntilUtc = DateTime.MinValue;
    private bool _allowRealClose;
    private bool _trayHintShown;
    private bool _updatingBrowserCombo;
    private bool _updatingVpnDelayCombo;
    private bool _updatingAppTzCombo;
    private bool _refreshPending;
    private bool _logRefreshPending;
    private bool _browsersBound;
    private IReadOnlyList<AppLiveTimezoneStatus> _cachedTzStatuses = [];
    private DateTime _tzStatusesAtUtc = DateTime.MinValue;
    private string? _lastLogSignature;
    private string? _lastAppsSignature;
    private string? _lastVpnSignature;
    private string? _lastCleanRouteSignature;
    private string? _lastSitePacksSignature;
    private string? _lastSiteFoldersSignature;
    private List<BrowserChoiceItem>? _cachedBrowsers;
    private ShieldVisualState? _lastWindowIconState;
    private UpdateCheckResult? _latestUpdateResult;
    private bool _extrasLocalTraceScanMode = true;
    private string? _lastTraceZipPath;
    private readonly IpReputationChecker _ipReputationChecker = new();
    private readonly GitHubUpdateChecker _updateChecker = new();
    private readonly HashSet<string> _expandedFolderIds = new(StringComparer.OrdinalIgnoreCase);

    private static SolidColorBrush FreezeBrush(byte r, byte g, byte b)
    {
        SolidColorBrush brush = new(System.Windows.Media.Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }

    private static readonly SolidColorBrush BrushGreenBg = FreezeBrush(13, 38, 30);
    private static readonly SolidColorBrush BrushGreenBorder = FreezeBrush(25, 74, 59);
    private static readonly SolidColorBrush BrushGreenDot = FreezeBrush(52, 211, 153);
    private static readonly SolidColorBrush BrushGreenIcon = FreezeBrush(16, 185, 129);
    private static readonly SolidColorBrush BrushGreenText = FreezeBrush(110, 231, 183);

    private static readonly SolidColorBrush BrushSlateBg = FreezeBrush(28, 35, 50);
    private static readonly SolidColorBrush BrushSlateBorder = FreezeBrush(42, 51, 71);
    private static readonly SolidColorBrush BrushSlateDot = FreezeBrush(148, 163, 184);
    private static readonly SolidColorBrush BrushSlateText = FreezeBrush(203, 213, 225);
    private static readonly SolidColorBrush BrushMutedText = FreezeBrush(139, 149, 167);

    private static readonly SolidColorBrush BrushBlueBoxBg = FreezeBrush(18, 27, 45);
    private static readonly SolidColorBrush BrushBlueBoxBorder = FreezeBrush(36, 53, 84);
    private static readonly SolidColorBrush BrushBlueIcon = FreezeBrush(96, 165, 250);
    private static readonly SolidColorBrush BrushBluePillBg = FreezeBrush(21, 39, 68);
    private static readonly SolidColorBrush BrushBluePillBorder = FreezeBrush(36, 62, 102);
    private static readonly SolidColorBrush BrushBluePillText = FreezeBrush(147, 197, 253);

    private static readonly SolidColorBrush BrushAmberBg = FreezeBrush(54, 34, 14);
    private static readonly SolidColorBrush BrushAmberBorder = FreezeBrush(102, 62, 21);
    private static readonly SolidColorBrush BrushAmberDot = FreezeBrush(245, 158, 11);
    private static readonly SolidColorBrush BrushAmberText = FreezeBrush(253, 230, 138);
    private static readonly SolidColorBrush BrushAmberIp = FreezeBrush(251, 191, 36);

    private static readonly SolidColorBrush BrushRedBg = FreezeBrush(56, 21, 27);
    private static readonly SolidColorBrush BrushRedBorder = FreezeBrush(105, 34, 45);
    private static readonly SolidColorBrush BrushRedDot = FreezeBrush(239, 68, 68);
    private static readonly SolidColorBrush BrushRedIp = FreezeBrush(248, 113, 113);
    private static readonly SolidColorBrush BrushRedText = FreezeBrush(254, 202, 202);
    private static readonly SolidColorBrush BrushRedLogText = FreezeBrush(252, 165, 165);

    private static readonly SolidColorBrush BrushDarkAuditBg = FreezeBrush(14, 17, 26);
    private static readonly SolidColorBrush BrushDarkAuditBorder = FreezeBrush(28, 34, 48);
    private static readonly SolidColorBrush BrushPackIdleBg = FreezeBrush(20, 26, 40);
    private static readonly SolidColorBrush BrushPackIdleBorder = FreezeBrush(36, 46, 68);
    private static readonly SolidColorBrush BrushPurpleIcon = FreezeBrush(167, 139, 250);

    private static readonly VpnDelayChoiceItem[] VpnDelayChoices =
    [
        new() { Seconds = 0, Label = "0 сек" },
        new() { Seconds = 2, Label = "2 сек" },
        new() { Seconds = 3, Label = "3 сек" },
        new() { Seconds = 4, Label = "4 сек" },
        new() { Seconds = 5, Label = "5 сек" },
        new() { Seconds = 7, Label = "7 сек" },
        new() { Seconds = 10, Label = "10 сек" }
    ];

    private static readonly AppTimezoneChoiceItem[] DefaultAppTimezoneChoices =
    [
        new() { Iana = "", Label = "Авто по VPN" },
        new() { Iana = "Europe/Amsterdam", Label = "Europe/Amsterdam (Нидерланды)" },
        new() { Iana = "Europe/Berlin", Label = "Europe/Berlin (Германия)" },
        new() { Iana = "Europe/London", Label = "Europe/London (Великобритания)" },
        new() { Iana = "Europe/Paris", Label = "Europe/Paris (Франция)" },
        new() { Iana = "Europe/Stockholm", Label = "Europe/Stockholm (Швеция)" },
        new() { Iana = "Europe/Helsinki", Label = "Europe/Helsinki (Финляндия)" },
        new() { Iana = "America/New_York", Label = "America/New_York (США Восток)" },
        new() { Iana = "America/Los_Angeles", Label = "America/Los_Angeles (США Запад)" },
        new() { Iana = "Asia/Singapore", Label = "Asia/Singapore (Сингапур)" },
        new() { Iana = "Asia/Tokyo", Label = "Asia/Tokyo (Япония)" }
    ];

    public MainWindow(GuardDaemon daemon, IfeoManager ifeoManager, IFirewallManager firewallManager, Action exitApplication)
    {
        InitializeComponent();
        WindowChromeHelper.EnableDarkTitleBar(this);

        _daemon = daemon;
        _ifeoManager = ifeoManager;
        _firewallManager = firewallManager;
        _exitApplication = exitApplication;

        Icon = AppIconGenerator.CreateWindowIcon(ShieldVisualState.Inactive);
        _lastWindowIconState = ShieldVisualState.Inactive;

        _refreshDebounceTimer = new System.Windows.Threading.DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(250)
        };
        _refreshDebounceTimer.Tick += (_, _) =>
        {
            _refreshDebounceTimer.Stop();
            if (IsVisible && WindowState != WindowState.Minimized)
            {
                RefreshAll();
            }
            else
            {
                _refreshPending = true;
            }
        };

        _logDebounceTimer = new System.Windows.Threading.DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(200)
        };
        _logDebounceTimer.Tick += (_, _) =>
        {
            _logDebounceTimer.Stop();
            if (IsVisible && WindowState != WindowState.Minimized)
            {
                RefreshLogsOnly();
            }
            else
            {
                _logRefreshPending = true;
            }
        };

        _daemon.ActivityLogged += _ => Dispatcher.BeginInvoke(ScheduleLogRefresh);
        _daemon.IpStatusUpdated += _ => Dispatcher.BeginInvoke(ScheduleRefresh);
        _daemon.StateChanged += () => Dispatcher.BeginInvoke(ScheduleRefresh);
        _daemon.BridgeManager.StateChanged += () => Dispatcher.BeginInvoke(ScheduleRefresh);
        AppDiagnosticsLog.EntryAdded += OnDiagnosticEntryAdded;
        Closed += (_, _) => AppDiagnosticsLog.EntryAdded -= OnDiagnosticEntryAdded;

        Loaded += async (_, _) =>
        {
            RefreshAll();
            string? addDialogShot = Environment.GetEnvironmentVariable("IPGUARD_ADD_DIALOG_SCREENSHOT_PATH");
            if (!string.IsNullOrWhiteSpace(addDialogShot))
            {
                AddAppDialog dlg = new(_daemon.ConfigSnapshot.GuardedApps) { Owner = this };
                dlg.ShowDialog();
            }

            string? screenshotPath = Environment.GetEnvironmentVariable("IPGUARD_SCREENSHOT_PATH");
            string? tab2ScreenshotPath = Environment.GetEnvironmentVariable("IPGUARD_TAB2_SCREENSHOT_PATH");
            string? tab3ScreenshotPath = Environment.GetEnvironmentVariable("IPGUARD_TAB3_SCREENSHOT_PATH");
            string? tab4ScreenshotPath = Environment.GetEnvironmentVariable("IPGUARD_TAB4_SCREENSHOT_PATH");
            string? tab4BridgeScreenshotPath = Environment.GetEnvironmentVariable("IPGUARD_TAB4_BRIDGE_SCREENSHOT_PATH");
            if (!string.IsNullOrWhiteSpace(screenshotPath) ||
                !string.IsNullOrWhiteSpace(tab2ScreenshotPath) ||
                !string.IsNullOrWhiteSpace(tab3ScreenshotPath) ||
                !string.IsNullOrWhiteSpace(tab4ScreenshotPath) ||
                !string.IsNullOrWhiteSpace(tab4BridgeScreenshotPath))
            {
                await Task.Delay(2500);
                if (!string.IsNullOrWhiteSpace(screenshotPath))
                {
                    TabProtectionRadio.IsChecked = true;
                    RefreshAll();
                    UpdateLayout();
                    SaveClientScreenshot(screenshotPath);
                }

                if (!string.IsNullOrWhiteSpace(tab2ScreenshotPath))
                {
                    TabVpnIsolationRadio.IsChecked = true;
                    RefreshAll();
                    UpdateLayout();
                    SaveClientScreenshot(tab2ScreenshotPath);
                }

                if (!string.IsNullOrWhiteSpace(tab3ScreenshotPath))
                {
                    TabSitesRadio.IsChecked = true;
                    RefreshAll();
                    UpdateLayout();
                    SaveClientScreenshot(tab3ScreenshotPath);
                }

                if (!string.IsNullOrWhiteSpace(tab4ScreenshotPath))
                {
                    TabExtrasRadio.IsChecked = true;
                    RefreshAll();
                    UpdateLayout();
                    SaveClientScreenshot(tab4ScreenshotPath);
                }

                if (!string.IsNullOrWhiteSpace(tab4BridgeScreenshotPath))
                {
                    TabExtrasRadio.IsChecked = true;
                    RefreshAll();
                    UpdateLayout();
                    TabExtrasScrollViewer.ScrollToEnd();
                    UpdateLayout();
                    await Task.Delay(250);
                    SaveClientScreenshot(tab4BridgeScreenshotPath);
                }

                _allowRealClose = true;
                _exitApplication();
            }
            else if (!string.IsNullOrWhiteSpace(addDialogShot))
            {
                _allowRealClose = true;
                _exitApplication();
            }
        };
    }

    private void SaveClientScreenshot(string path)
    {
        if (Content is not FrameworkElement root)
        {
            return;
        }

        int width = Math.Max(1, (int)Math.Ceiling(root.ActualWidth));
        int height = Math.Max(1, (int)Math.Ceiling(root.ActualHeight));
        System.Windows.Media.Imaging.RenderTargetBitmap rtb = new(width, height, 96, 96, PixelFormats.Pbgra32);

        DrawingVisual dv = new();
        using (DrawingContext ctx = dv.RenderOpen())
        {
            ctx.DrawRectangle(Background, null, new Rect(0, 0, width, height));
            ctx.DrawRectangle(new VisualBrush(root), null, new Rect(0, 0, width, height));
        }
        rtb.Render(dv);

        System.Windows.Media.Imaging.PngBitmapEncoder encoder = new();
        encoder.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(rtb));
        Directory.CreateDirectory(Path.GetDirectoryName(path) ?? ".");
        using FileStream fs = File.Create(path);
        encoder.Save(fs);
    }

    public void ShowAndActivate()
    {
        _cachedBrowsers = null;
        _browsersBound = false;
        if (!IsVisible)
        {
            Show();
        }

        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
        RefreshAll();
    }

    protected override void OnStateChanged(EventArgs e)
    {
        base.OnStateChanged(e);
        if (WindowState != WindowState.Minimized && IsVisible)
        {
            if (_refreshPending)
            {
                RefreshAll();
            }
            else if (_logRefreshPending)
            {
                RefreshLogsOnly();
            }
        }
    }

    private void ScheduleRefresh()
    {
        if (!IsVisible || WindowState == WindowState.Minimized)
        {
            _refreshPending = true;
            return;
        }

        if (!_refreshDebounceTimer.IsEnabled)
        {
            _refreshDebounceTimer.Start();
        }
    }

    private void ScheduleLogRefresh()
    {
        if (!IsVisible || WindowState == WindowState.Minimized)
        {
            _logRefreshPending = true;
            return;
        }

        if (!_logDebounceTimer.IsEnabled)
        {
            _logDebounceTimer.Start();
        }
    }

    public void PrepareForRealExit()
    {
        _allowRealClose = true;
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowRealClose)
        {
            e.Cancel = true;
            Hide();
            if (!_trayHintShown)
            {
                _trayHintShown = true;
                (System.Windows.Application.Current as App)?.ShowTrayHint(
                    "IpGuard продолжает работать в фоне",
                    "Окно свернуто в системный трей. Защита остаётся активной.");
            }
            return;
        }

        base.OnClosing(e);
    }

    private void RefreshAll()
    {
        _refreshPending = false;
        _refreshDebounceTimer.Stop();

        GuardConfig cfg = _daemon.ConfigSnapshot;
        bool isAdmin = ElevationHelper.IsAdministrator();

        AdminElevateButton.Visibility = isAdmin ? Visibility.Collapsed : Visibility.Visible;
        FirstRunBanner.Visibility = !cfg.HasPin ? Visibility.Visible : Visibility.Collapsed;

        // Settings lock status
        bool unlocked = !cfg.HasPin || DateTime.UtcNow < _settingsUnlockedUntilUtc;
        SettingsLockButton.Visibility = cfg.HasPin ? Visibility.Visible : Visibility.Collapsed;
        SettingsLockText.Text = unlocked
            ? "Настройки разблокированы"
            : "Настройки под кодом";
        SettingsLockIcon.Fill = unlocked ? BrushGreenIcon : BrushSlateDot;

        // Protection badge, header shield & toggle button
        if (cfg.ProtectionEnabled)
        {
            ProtectionBadge.Background = BrushGreenBg;
            ProtectionBadge.BorderBrush = BrushGreenBorder;
            ProtectionDot.Fill = BrushGreenDot;
            ProtectionBadgeText.Text = "Защита активна";
            ProtectionBadgeText.Foreground = BrushGreenText;

            HeaderShieldBox.Background = BrushGreenBg;
            HeaderShieldBox.BorderBrush = BrushGreenBorder;
            HeaderShieldIcon.Fill = BrushGreenIcon;

            ToggleProtectionButton.Content = "Выключить защиту (по коду)";
            ToggleProtectionButton.Style = (Style)FindResource("DangerButton");
        }
        else
        {
            ProtectionBadge.Background = BrushSlateBg;
            ProtectionBadge.BorderBrush = BrushSlateBorder;
            ProtectionDot.Fill = BrushSlateDot;
            ProtectionBadgeText.Text = "Защита выключена";
            ProtectionBadgeText.Foreground = BrushSlateText;

            HeaderShieldBox.Background = BrushBlueBoxBg;
            HeaderShieldBox.BorderBrush = BrushBlueBoxBorder;
            HeaderShieldIcon.Fill = BrushBlueIcon;

            ToggleProtectionButton.Content = "Включить защиту";
            ToggleProtectionButton.Style = (Style)FindResource("PrimaryButton");
        }

        // IP status
        IpCheckResult? ip = _daemon.LastIpCheck;
        bool ipMatches = ip is { Success: true } && _daemon.IsIpAllowed(ip.DetectedIp);
        bool bridgeRunning = _daemon.BridgeManager.IsRunning && cfg.VpsBridgeEnabled;
        string? bridgeExitIp = _daemon.BridgeManager.LastBridgeExitIp;
        bool wholeDeviceBridgeActive = bridgeRunning &&
                                       cfg.BridgeWholeDeviceMode &&
                                       (!string.IsNullOrWhiteSpace(bridgeExitIp) || _daemon.BridgeManager.IsTunActive);
        bool selectiveBridgeActive = bridgeRunning && !cfg.BridgeWholeDeviceMode;

        if (wholeDeviceBridgeActive)
        {
            CurrentIpLabelText.Text = _daemon.BridgeManager.IsTunActive
                ? "Текущий внешний IP (TUN-мост VPS)"
                : "Текущий внешний IP (мост VPS • весь ПК)";
            CurrentIpValueText.Text = !string.IsNullOrWhiteSpace(bridgeExitIp)
                ? bridgeExitIp
                : (ip is { Success: true } ? ip.DetectedIp! : "Подключение...");
            CurrentIpValueText.Foreground = BrushGreenDot;
            BridgeIpCard.Visibility = Visibility.Collapsed;

            IpMatchBadge.Background = BrushGreenBg;
            IpMatchBadge.BorderBrush = BrushGreenBorder;
            IpMatchDot.Fill = BrushGreenIcon;
            IpMatchBadgeText.Text = _daemon.BridgeManager.IsTunActive
                ? "Мост VPS • Весь ПК (TUN)"
                : "Мост VPS • Весь ПК";
            IpMatchBadgeText.Foreground = BrushGreenText;
        }
        else if (selectiveBridgeActive)
        {
            CurrentIpLabelText.Text = "Основной IP ПК";
            if (ip is null)
            {
                CurrentIpValueText.Text = "Проверяю...";
                CurrentIpValueText.Foreground = BrushMutedText;
            }
            else if (!ip.Success)
            {
                CurrentIpValueText.Text = "Нет сети / Kill Switch";
                CurrentIpValueText.Foreground = BrushAmberIp;
            }
            else
            {
                CurrentIpValueText.Text = ip.DetectedIp!;
                CurrentIpValueText.Foreground = ipMatches ? BrushGreenDot : BrushAmberIp;
            }

            BridgeIpCard.Visibility = Visibility.Visible;
            BridgeIpValueText.Text = !string.IsNullOrWhiteSpace(bridgeExitIp) ? bridgeExitIp : "Проверка...";
            BridgeIpValueText.Foreground = !string.IsNullOrWhiteSpace(bridgeExitIp) ? BrushGreenDot : BrushAmberIp;
            VpnGeoProfile? bridgeGeo = _daemon.BridgeManager.LastBridgeGeo;
            BridgeIpGeoText.Text = bridgeGeo is not null
                ? $"{bridgeGeo.CountryCode} • Мост"
                : "Мост VPS";

            if (!string.IsNullOrWhiteSpace(bridgeExitIp))
            {
                IpMatchBadge.Background = BrushGreenBg;
                IpMatchBadge.BorderBrush = BrushGreenBorder;
                IpMatchDot.Fill = BrushGreenIcon;
                IpMatchBadgeText.Text = ipMatches ? "VPS + Мост" : "Мост активен";
                IpMatchBadgeText.Foreground = BrushGreenText;
            }
            else
            {
                IpMatchBadge.Background = BrushAmberBg;
                IpMatchBadge.BorderBrush = BrushAmberBorder;
                IpMatchDot.Fill = BrushAmberDot;
                IpMatchBadgeText.Text = "Мост запускается";
                IpMatchBadgeText.Foreground = BrushAmberText;
            }
        }
        else
        {
            CurrentIpLabelText.Text = "Текущий внешний IP";
            BridgeIpCard.Visibility = Visibility.Collapsed;

            if (ip is null)
            {
                CurrentIpValueText.Text = "Проверяю...";
                CurrentIpValueText.Foreground = BrushMutedText;
                IpMatchBadge.Background = BrushSlateBg;
                IpMatchBadge.BorderBrush = BrushSlateBorder;
                IpMatchDot.Fill = BrushSlateDot;
                IpMatchBadgeText.Text = "Ожидание";
                IpMatchBadgeText.Foreground = BrushSlateText;
            }
            else if (!ip.Success)
            {
                CurrentIpValueText.Text = "Нет сети / Kill Switch";
                CurrentIpValueText.Foreground = BrushAmberIp;
                IpMatchBadge.Background = BrushAmberBg;
                IpMatchBadge.BorderBrush = BrushAmberBorder;
                IpMatchDot.Fill = BrushAmberDot;
                IpMatchBadgeText.Text = "Сеть закрыта";
                IpMatchBadgeText.Foreground = BrushAmberText;
            }
            else if (ipMatches)
            {
                CurrentIpValueText.Text = ip.DetectedIp!;
                CurrentIpValueText.Foreground = BrushGreenDot;
                IpMatchBadge.Background = BrushGreenBg;
                IpMatchBadge.BorderBrush = BrushGreenBorder;
                IpMatchDot.Fill = BrushGreenIcon;
                IpMatchBadgeText.Text = "Нужный VPS";
                IpMatchBadgeText.Foreground = BrushGreenText;
            }
            else
            {
                CurrentIpValueText.Text = ip.DetectedIp!;
                CurrentIpValueText.Foreground = BrushRedIp;
                IpMatchBadge.Background = BrushRedBg;
                IpMatchBadge.BorderBrush = BrushRedBorder;
                IpMatchDot.Fill = BrushRedDot;
                IpMatchBadgeText.Text = "Чужой IP";
                IpMatchBadgeText.Foreground = BrushRedText;
            }
        }

        bool shieldOk = ipMatches || wholeDeviceBridgeActive || (selectiveBridgeActive && !string.IsNullOrWhiteSpace(bridgeExitIp));

        if (!AllowedIpsBox.IsKeyboardFocusWithin)
        {
            AllowedIpsBox.Text = string.Join(", ", cfg.AllowedIps);
        }

        BlockBackgroundTrafficCheck.IsChecked = cfg.BlockBackgroundTraffic;
        CloseOnTrayHideCheck.IsChecked = cfg.CloseProcessOnTrayHide;
        BlockAutostartCheck.IsChecked = cfg.BlockGuardedAutostart;
        IsolateAppsCheck.IsChecked = cfg.IsolateGuardedApps;
        VpnGuardCheck.IsChecked = cfg.VpnGuardEnabled;
        RequirePinForVpnActionCheck.IsChecked = cfg.RequirePinForVpnAction;
        BlockDnsLeaksCheck.IsChecked = cfg.BlockDnsLeaks;
        MaskAppGeoCheck.IsChecked = cfg.MaskAppGeoAndWebRtc;
        ForceEnglishBrowserUiCheck.IsChecked = cfg.ForceEnglishBrowserUi;
        QuietNotificationsCheck.IsChecked = cfg.QuietNotifications;
        KillOnIpMismatchCheck.IsChecked = cfg.KillRunningOnIpMismatch;
        AutoStartCheck.IsChecked = cfg.StartWithWindows;

        TabAppsCountText.Text = cfg.GuardedApps.Count(a => a.Enabled).ToString();
        TabVpnCountText.Text = cfg.VpnClients.Count(v => v.Enabled).ToString();
        TabSitesCountText.Text = cfg.GetEffectiveGuardedDomains().Count.ToString();
        UpdateHeaderErrorBadge();

        // Window icon (only regenerate when state actually changes)
        ShieldVisualState visual = !cfg.ProtectionEnabled
            ? ShieldVisualState.Inactive
            : (shieldOk ? ShieldVisualState.ArmedOk : ShieldVisualState.ArmedMismatch);
        if (_lastWindowIconState != visual)
        {
            Icon = AppIconGenerator.CreateWindowIcon(visual);
            _lastWindowIconState = visual;
        }

        if (TabProtectionRadio.IsChecked == true)
        {
            IReadOnlyDictionary<string, DisarmedSession> sessions = _daemon.ActiveSessions;
            if (DateTime.UtcNow - _tzStatusesAtUtc >= TimeSpan.FromSeconds(5))
            {
                _cachedTzStatuses = _daemon.InspectGuardedAppsTimezoneLive();
                _tzStatusesAtUtc = DateTime.UtcNow;
            }

            Dictionary<string, AppLiveTimezoneStatus> tzById = _cachedTzStatuses.ToDictionary(s => s.AppId, StringComparer.OrdinalIgnoreCase);

            List<GuardedAppRow> appRows = cfg.GuardedApps.Select(a =>
            {
                string statusText;
                System.Windows.Media.Brush bg;
                System.Windows.Media.Brush fg;
                Visibility relaunchTzVisibility = Visibility.Collapsed;
                bool fwBlocked = isAdmin && _firewallManager.IsBlocked(a.Id);

                if (!cfg.ProtectionEnabled || !a.Enabled)
                {
                    statusText = "Отключено";
                    bg = BrushSlateBg;
                    fg = BrushMutedText;
                }
                else if (cfg.MaskAppGeoAndWebRtc &&
                         tzById.TryGetValue(a.Id, out AppLiveTimezoneStatus? liveTz) &&
                         liveTz.State != LiveTimezoneMaskState.NotRunning &&
                         liveTz.State != LiveTimezoneMaskState.AccessDenied)
                {
                    if (liveTz.State == LiveTimezoneMaskState.Verified)
                    {
                        statusText = $"Открыто • {liveTz.ActualTz}";
                        bg = BrushGreenBg;
                        fg = BrushGreenText;
                    }
                    else
                    {
                        statusText = "Утечка пояса ПК";
                        bg = BrushRedBg;
                        fg = BrushRedText;
                        relaunchTzVisibility = Visibility.Visible;
                    }
                }
                else if (sessions.TryGetValue(a.Id, out DisarmedSession? session))
                {
                    if (session.BypassPinOnce)
                    {
                        statusText = "Открыто по коду";
                        bg = BrushGreenBg;
                        fg = BrushGreenText;
                    }
                    else if (session.RequiresRecheck || fwBlocked)
                    {
                        statusText = fwBlocked ? "В фоне • Сеть закрыта" : "Ждёт проверки IP";
                        bg = BrushAmberBg;
                        fg = BrushAmberText;
                    }
                    else
                    {
                        statusText = "Открыто • IP подтверждён";
                        bg = BrushGreenBg;
                        fg = BrushGreenText;
                    }
                }
                else if (!isAdmin)
                {
                    statusText = "Нужны права админа";
                    bg = BrushAmberBg;
                    fg = BrushAmberText;
                }
                else if (_ifeoManager.IsArmed(a.ExeName))
                {
                    statusText = fwBlocked ? "Под замком • Сеть закрыта" : "Под замком";
                    bg = BrushBluePillBg;
                    fg = BrushBluePillText;
                }
                else
                {
                    statusText = "Синхронизация...";
                    bg = BrushAmberBg;
                    fg = BrushAmberText;
                }

                return new GuardedAppRow
                {
                    Id = a.Id,
                    DisplayName = a.DisplayName,
                    KindLabel = cfg.IsAppRoutedThroughBridge(a) ? "Мост VPS" : a.KindLabel,
                    PathLine = string.IsNullOrWhiteSpace(a.ExecutablePath) ? a.ExeName : $"{a.ExeName} • {a.ExecutablePath}",
                    Enabled = a.Enabled,
                    StatusText = statusText,
                    StatusBg = bg,
                    StatusFg = fg,
                    RelaunchTzVisibility = relaunchTzVisibility,
                    IconSource = AppIconExtractor.GetIcon(a)
                };
            }).ToList();

            string appsSig = string.Join(";", appRows.Select(r => $"{r.Id}:{r.DisplayName}:{r.KindLabel}:{r.Enabled}:{r.StatusText}:{r.RelaunchTzVisibility}"));
            if (!string.Equals(_lastAppsSignature, appsSig, StringComparison.Ordinal))
            {
                _lastAppsSignature = appsSig;
                GuardedAppsList.ItemsSource = appRows;
            }
        }

        if (TabVpnIsolationRadio.IsChecked == true)
        {
            RefreshVpnDelayCombo(cfg);
            RefreshAppTimezoneCombo(cfg);
            RefreshBrowserComboAndLinkBadge(cfg);
            RefreshGeoAndLeakAudit(cfg, isAdmin);

            HashSet<string> runningNow = WindowsProcessInspector.GetRunningProcessNamesFast();
            List<VpnClientRow> vpnRows = cfg.VpnClients.Select(v =>
            {
                string exeKey = Path.GetFileName(v.ExeName.Trim());
                bool running = !string.IsNullOrWhiteSpace(exeKey) && runningNow.Contains(exeKey);
                string statusText;
                System.Windows.Media.Brush bg;
                System.Windows.Media.Brush fg;

                if (!cfg.ProtectionEnabled || !cfg.VpnGuardEnabled || !v.Enabled)
                {
                    statusText = "Пауза";
                    bg = BrushSlateBg;
                    fg = BrushMutedText;
                }
                else if (running)
                {
                    statusText = "Щит активен • Запущен";
                    bg = BrushGreenBg;
                    fg = BrushGreenText;
                }
                else
                {
                    statusText = "Ожидает запуска";
                    bg = BrushBluePillBg;
                    fg = BrushBluePillText;
                }

                return new VpnClientRow
                {
                    Id = v.Id,
                    DisplayName = v.DisplayName,
                    Subtitle = string.IsNullOrWhiteSpace(v.ExecutablePath) ? v.ExeName : $"{v.ExeName} • {v.ExecutablePath}",
                    Enabled = v.Enabled,
                    StatusText = statusText,
                    StatusBg = bg,
                    StatusFg = fg,
                    IconSource = AppIconExtractor.GetIcon(v)
                };
            }).ToList();

            string vpnSig = string.Join(";", vpnRows.Select(r => $"{r.Id}:{r.DisplayName}:{r.Enabled}:{r.StatusText}"));
            if (!string.Equals(_lastVpnSignature, vpnSig, StringComparison.Ordinal))
            {
                _lastVpnSignature = vpnSig;
                VpnClientsList.ItemsSource = vpnRows;
            }
        }

        if (TabSitesRadio.IsChecked == true)
        {
            RefreshSiteGuardSection(cfg);
        }

        if (TabExtrasRadio.IsChecked == true)
        {
            RefreshExtrasBridgeSection(cfg);
        }

        RefreshLogsOnly();
    }

    private void RefreshLogsOnly()
    {
        _logRefreshPending = false;
        _logDebounceTimer.Stop();

        IReadOnlyList<ActivityLogEntry> logs = _daemon.Logs;
        string sig = logs.Count == 0
            ? "0"
            : $"{logs.Count}|{logs[0].TimeText}|{logs[0].Message}";
        if (string.Equals(_lastLogSignature, sig, StringComparison.Ordinal))
        {
            return;
        }

        _lastLogSignature = sig;
        ActivityLogList.ItemsSource = logs.Select(l => new LogRow
        {
            TimeText = l.TimeText,
            Message = l.Message,
            MessageBrush = l.Level switch
            {
                ActivityLevel.Allow => BrushGreenText,
                ActivityLevel.Block => BrushRedLogText,
                ActivityLevel.Warn => BrushAmberText,
                _ => BrushSlateText
            }
        }).ToList();
    }

    private bool EnsureAuthorizedForSensitiveChange(string actionDescription)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (!cfg.HasPin)
        {
            return true;
        }

        if (DateTime.UtcNow < _settingsUnlockedUntilUtc)
        {
            return true;
        }

        bool ok = PinDialog.VerifyPin(
            this,
            (string pin, out string? error) => _daemon.VerifyPinWithError(pin, out error),
            "Подтвердите действие кодом",
            actionDescription);

        if (ok)
        {
            _settingsUnlockedUntilUtc = DateTime.UtcNow.AddMinutes(5);
            RefreshAll();
        }

        return ok;
    }

    private async void SetupPinAndEnable_Click(object sender, RoutedEventArgs e)
    {
        if (!EnsureAdminOrWarn())
        {
            return;
        }

        string? pin = PinDialog.PromptNewPin(this);
        if (pin is null)
        {
            return;
        }

        (string hash, string salt) = PinHasher.CreateHash(pin);
        GuardConfig cfg = _daemon.ConfigSnapshot;
        cfg.PinHash = hash;
        cfg.PinSalt = salt;
        cfg.ProtectionEnabled = PromptCaptureCurrentIpIfEmpty(cfg);

        await _daemon.ApplyConfigAsync(cfg);
        _settingsUnlockedUntilUtc = DateTime.UtcNow.AddMinutes(5);
        RefreshAll();
    }

    private bool PromptCaptureCurrentIpIfEmpty(GuardConfig cfg)
    {
        if (cfg.AllowedIps.Count > 0)
        {
            return true;
        }

        IpCheckResult? last = _daemon.LastIpCheck;
        if (last is { Success: true } && !string.IsNullOrWhiteSpace(last.DetectedIp))
        {
            string detected = last.DetectedIp.Trim();
            MessageBoxResult res = System.Windows.MessageBox.Show(
                this,
                $"Разрешённый IP-адрес ещё не задан.\n\nЗафиксировать ваш текущий внешний IP ({detected}) как разрешённый адрес VPN/VPS?\n\nЕсли VPN сейчас выключен — нажмите «Нет», включите VPN и нажмите «Текущий» → «Сохранить».",
                "IpGuard — Первый запуск",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (res == MessageBoxResult.Yes)
            {
                cfg.AllowedIps.Add(detected);
                return true;
            }

            return false;
        }

        System.Windows.MessageBox.Show(
            this,
            "Сначала укажите разрешённый IP-адрес вашего VPN/VPS (включите VPN и нажмите «Обновить» → «Текущий» → «Сохранить»).",
            "IpGuard",
            MessageBoxButton.OK,
            MessageBoxImage.Warning);
        return false;
    }

    private async void ToggleProtection_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (!cfg.ProtectionEnabled)
        {
            if (!EnsureAdminOrWarn())
            {
                return;
            }

            if (!cfg.HasPin)
            {
                string? pin = PinDialog.PromptNewPin(this, "Придумайте код перед включением", "Код защитит IpGuard от случайного отключения.");
                if (pin is null)
                {
                    return;
                }

                (string hash, string salt) = PinHasher.CreateHash(pin);
                cfg.PinHash = hash;
                cfg.PinSalt = salt;
            }

            if (!PromptCaptureCurrentIpIfEmpty(cfg))
            {
                await _daemon.ApplyConfigAsync(cfg);
                RefreshAll();
                return;
            }

            cfg.ProtectionEnabled = true;
            await _daemon.ApplyConfigAsync(cfg);
            RefreshAll();
            return;
        }

        if (cfg.HasPin)
        {
            bool verified = PinDialog.VerifyPin(
                this,
                (string pin, out string? error) => _daemon.DisableProtectionWithPin(pin, out error),
                "Выключение защиты",
                "Введите ваш секретный код, чтобы полностью снять замок со всех приложений.");
            if (!verified)
            {
                return;
            }
        }
        else
        {
            _daemon.DisableProtectionWithPin(string.Empty, out _);
        }

        RefreshAll();
    }

    private async void CheckIpNow_Click(object sender, RoutedEventArgs e)
    {
        CurrentIpValueText.Text = "Проверяю...";
        if (_daemon.BridgeManager.IsRunning)
        {
            BridgeIpValueText.Text = "Проверка...";
            await Task.WhenAll(
                _daemon.RefreshIpNowAsync(),
                _daemon.BridgeManager.CheckBridgeExternalIpAsync());
        }
        else
        {
            await _daemon.RefreshIpNowAsync();
        }

        RefreshAll();
    }

    private void UseCurrentIp_Click(object sender, RoutedEventArgs e)
    {
        IpCheckResult? last = _daemon.LastIpCheck;
        if (last is not { Success: true } || string.IsNullOrWhiteSpace(last.DetectedIp))
        {
            System.Windows.MessageBox.Show(this, "Текущий внешний IP ещё не определён. Нажмите «Обновить» при включённом VPN.", "IpGuard", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        AllowedIpsBox.Text = last.DetectedIp;
    }

    private async void SaveAllowedIps_Click(object sender, RoutedEventArgs e)
    {
        List<string> parsed = [];
        foreach (string raw in AllowedIpsBox.Text.Split([',', ';', ' ', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (!IPAddress.TryParse(raw.Trim(), out IPAddress? ip))
            {
                System.Windows.MessageBox.Show(this, $"Некорректный IP-адрес: {raw}", "Ошибка", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            string normalized = ip.ToString();
            if (!parsed.Contains(normalized, StringComparer.OrdinalIgnoreCase))
            {
                parsed.Add(normalized);
            }
        }

        if (parsed.Count == 0)
        {
            System.Windows.MessageBox.Show(this, "Укажите хотя бы один IP-адрес.", "IpGuard", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Изменение списка разрешённых IP при активной защите."))
        {
            RefreshAll();
            return;
        }

        cfg.AllowedIps = parsed;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void BlockBackgroundTrafficCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = BlockBackgroundTrafficCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Отключение блокировки трафика в фоне и трее."))
        {
            BlockBackgroundTrafficCheck.IsChecked = cfg.BlockBackgroundTraffic;
            return;
        }

        cfg.BlockBackgroundTraffic = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void CloseOnTrayHideCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = CloseOnTrayHideCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Отключение завершения фонового процесса при закрытии в трей."))
        {
            CloseOnTrayHideCheck.IsChecked = cfg.CloseProcessOnTrayHide;
            return;
        }

        cfg.CloseProcessOnTrayHide = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void BlockAutostartCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = BlockAutostartCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Разрешение автозагрузки для защищённых приложений."))
        {
            BlockAutostartCheck.IsChecked = cfg.BlockGuardedAutostart;
            return;
        }

        cfg.BlockGuardedAutostart = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void IsolateAppsCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = IsolateAppsCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Отключение изоляции приложений (геолокация, LAN, IPv6)."))
        {
            IsolateAppsCheck.IsChecked = cfg.IsolateGuardedApps;
            return;
        }

        cfg.IsolateGuardedApps = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void VpnGuardCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = VpnGuardCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Отключение перехвата клика в VPN-клиенте."))
        {
            VpnGuardCheck.IsChecked = cfg.VpnGuardEnabled;
            return;
        }

        cfg.VpnGuardEnabled = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void RequirePinForVpnActionCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = RequirePinForVpnActionCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Отключение запроса кода при выключении или смене VPN."))
        {
            RequirePinForVpnActionCheck.IsChecked = cfg.RequirePinForVpnAction;
            return;
        }

        cfg.RequirePinForVpnAction = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private void RefreshVpnDelayCombo(GuardConfig cfg)
    {
        _updatingVpnDelayCombo = true;
        try
        {
            VpnDelayCombo.ItemsSource = VpnDelayChoices;
            int target = Math.Clamp(cfg.VpnActionDelaySeconds, 0, 15);
            VpnDelayChoiceItem? selected = VpnDelayChoices.FirstOrDefault(x => x.Seconds == target)
                ?? VpnDelayChoices.OrderBy(x => Math.Abs(x.Seconds - target)).First();
            VpnDelayCombo.SelectedItem = selected;
        }
        finally
        {
            _updatingVpnDelayCombo = false;
        }
    }

    private async void VpnDelayCombo_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (_updatingVpnDelayCombo || VpnDelayCombo.SelectedItem is not VpnDelayChoiceItem item)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (cfg.VpnActionDelaySeconds == item.Seconds)
        {
            return;
        }

        if (item.Seconds < cfg.VpnActionDelaySeconds &&
            cfg.ProtectionEnabled &&
            !EnsureAuthorizedForSensitiveChange($"Уменьшение паузы перед переключением VPN до {item.Seconds} сек."))
        {
            RefreshVpnDelayCombo(cfg);
            return;
        }

        cfg.VpnActionDelaySeconds = item.Seconds;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void BlockDnsLeaksCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = BlockDnsLeaksCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Отключение блокировки DNS-утечек Windows."))
        {
            BlockDnsLeaksCheck.IsChecked = cfg.BlockDnsLeaks;
            return;
        }

        cfg.BlockDnsLeaks = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void MaskAppGeoCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = MaskAppGeoCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Отключение маскировки TZ и WebRTC для приложений."))
        {
            MaskAppGeoCheck.IsChecked = cfg.MaskAppGeoAndWebRtc;
            return;
        }

        cfg.MaskAppGeoAndWebRtc = desired;
        _tzStatusesAtUtc = DateTime.MinValue;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void AppTimezoneCombo_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (_updatingAppTzCombo || AppTimezoneCombo.SelectedItem is not AppTimezoneChoiceItem choice)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        string? desired = string.IsNullOrWhiteSpace(choice.Iana) ? null : choice.Iana.Trim();
        if (string.Equals(cfg.PinnedAppTimezone, desired, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        cfg.PinnedAppTimezone = desired;
        _tzStatusesAtUtc = DateTime.MinValue;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void RelaunchAppTimezone_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string appId)
        {
            return;
        }

        btn.IsEnabled = false;
        try
        {
            (bool ok, string message) = await _daemon.RelaunchAppWithMaskedTimezoneAsync(appId);
            _tzStatusesAtUtc = DateTime.MinValue;
            if (!ok)
            {
                System.Windows.MessageBox.Show(
                    this,
                    message,
                    "IpGuard (by frost)",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
        }
        finally
        {
            btn.IsEnabled = true;
            RefreshAll();
        }
    }

    private void RefreshAppTimezoneCombo(GuardConfig cfg)
    {
        _updatingAppTzCombo = true;
        try
        {
            List<AppTimezoneChoiceItem> choices = [.. DefaultAppTimezoneChoices];
            string current = cfg.PinnedAppTimezone?.Trim() ?? string.Empty;
            if (!string.IsNullOrWhiteSpace(current) &&
                !choices.Any(c => string.Equals(c.Iana, current, StringComparison.OrdinalIgnoreCase)))
            {
                choices.Add(new AppTimezoneChoiceItem { Iana = current, Label = current });
            }

            if (AppTimezoneCombo.ItemsSource is not List<AppTimezoneChoiceItem> existing ||
                existing.Count != choices.Count ||
                !existing.Select(x => x.Iana).SequenceEqual(choices.Select(x => x.Iana)))
            {
                AppTimezoneCombo.ItemsSource = choices;
            }

            AppTimezoneCombo.SelectedItem = choices.FirstOrDefault(c =>
                string.Equals(c.Iana, current, StringComparison.OrdinalIgnoreCase)) ?? choices[0];
        }
        finally
        {
            _updatingAppTzCombo = false;
        }
    }

    private async void ForceEnglishBrowserUiCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = ForceEnglishBrowserUiCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;

        cfg.ForceEnglishBrowserUi = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void QuietNotificationsCheck_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        cfg.QuietNotifications = QuietNotificationsCheck.IsChecked == true;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void RunFullSecurityAudit_Click(object sender, RoutedEventArgs e)
    {
        (bool ok, int _, int _, string summary) = await _daemon.RunFullSecurityAuditAsync();
        System.Windows.MessageBox.Show(
            this,
            summary,
            "IpGuard (by frost) — Полный аудит защиты",
            MessageBoxButton.OK,
            ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
        RefreshAll();
    }

    private async void CleanRouteAppToggle_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.CheckBox cb || cb.Tag is not string exeName)
        {
            return;
        }

        bool desired = cb.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (!desired && cfg.ProtectionEnabled &&
            (string.Equals(exeName, "Claude.exe", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(exeName, "ChatGPT.exe", StringComparison.OrdinalIgnoreCase)) &&
            !EnsureAuthorizedForSensitiveChange($"Отключение маршрутизации ссылок из {exeName} в чистый браузер."))
        {
            RefreshAll();
            return;
        }

        cfg.CleanBrowserSourceApps.RemoveAll(x => string.Equals(Path.GetFileName(x.Trim()), exeName, StringComparison.OrdinalIgnoreCase));
        if (string.Equals(exeName, "ChatGPT.exe", StringComparison.OrdinalIgnoreCase))
        {
            cfg.CleanBrowserSourceApps.RemoveAll(x => string.Equals(Path.GetFileName(x.Trim()), "Codex.exe", StringComparison.OrdinalIgnoreCase));
        }

        if (desired)
        {
            cfg.CleanBrowserSourceApps.Add(exeName);
            if (string.Equals(exeName, "ChatGPT.exe", StringComparison.OrdinalIgnoreCase))
            {
                cfg.CleanBrowserSourceApps.Add("Codex.exe");
            }
        }

        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void AddCleanRouteApp_Click(object sender, RoutedEventArgs e)
    {
        Microsoft.Win32.OpenFileDialog dlg = new()
        {
            Title = "Выберите приложение (.exe), ссылки из которого должны открываться в чистом браузере",
            Filter = "Программы (*.exe)|*.exe",
            CheckFileExists = true
        };

        if (dlg.ShowDialog(this) != true || string.IsNullOrWhiteSpace(dlg.FileName))
        {
            return;
        }

        string exeName = Path.GetFileName(dlg.FileName);
        if (IfeoManager.IsProtectedSystemExe(exeName))
        {
            System.Windows.MessageBox.Show(this, $"Системный процесс {exeName} нельзя добавить в список маршрутизации.", "IpGuard", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (!cfg.CleanBrowserSourceApps.Any(x => string.Equals(Path.GetFileName(x.Trim()), exeName, StringComparison.OrdinalIgnoreCase)))
        {
            cfg.CleanBrowserSourceApps.Add(exeName);
            await _daemon.ApplyConfigAsync(cfg);
            RefreshAll();
        }
    }

    private async void PreferredBrowserCombo_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (_updatingBrowserCombo || PreferredBrowserCombo.SelectedItem is not BrowserChoiceItem item)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (string.Equals(cfg.PreferredLinkBrowserPath, item.ExePath, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        cfg.PreferredLinkBrowserPath = item.ExePath;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void ProtectedSitesBrowserCombo_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (_updatingBrowserCombo || ProtectedSitesBrowserCombo.SelectedItem is not BrowserChoiceItem item)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (string.Equals(cfg.ProtectedSitesBrowserPath, item.ExePath, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        cfg.ProtectedSitesBrowserPath = item.ExePath;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void UseIsolatedProfileCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = UseIsolatedProfileCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Отключение изолированного профиля для ИИ."))
        {
            RefreshAll();
            return;
        }

        cfg.UseIsolatedProfileForProtectedSites = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void BlockYandexForProtectedSitesCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = BlockYandexForProtectedSitesCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Разрешение защищённых сайтов внутри Яндекс Браузера."))
        {
            RefreshAll();
            return;
        }

        cfg.BlockProtectedSitesInYandexBrowser = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void OpenCleanAiBrowser_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        string targetUrl = "https://claude.ai";
        SiteFolder? enabledFolder = cfg.SiteFolders.FirstOrDefault(f => f.Enabled && f.Domains.Count > 0);
        if (enabledFolder is not null)
        {
            string? firstDomain = enabledFolder.Domains.FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(firstDomain))
            {
                targetUrl = $"https://{firstDomain}";
            }
        }

        (bool launched, string? err, _) = await _daemon.TryLaunchCleanAiBrowserForUrlAsync(targetUrl);
        if (!launched)
        {
            System.Windows.MessageBox.Show(
                this,
                err ?? "Не удалось открыть чистый браузер: сначала подтвердите разрешённый IP.",
                "IpGuard (by frost)",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private void ConfigureLinkHandler_Click(object sender, RoutedEventArgs e)
    {
        string exePath = Environment.ProcessPath ?? string.Empty;
        bool registered = LinkHandlerRegistrar.Register(exePath);
        if (!registered)
        {
            System.Windows.MessageBox.Show(this, "Не удалось зарегистрировать IpGuardURL в реестре пользователя.", "IpGuard", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        LinkHandlerRegistrar.OpenDefaultAppsSettings();
        System.Windows.MessageBox.Show(
            this,
            "IpGuard зарегистрирован как обработчик ссылок (http/https).\n\nВ открывшемся окне «Приложения по умолчанию» выберите IpGuard Safe Link для HTTP/HTTPS — либо просто держите нужные браузеры в списке защиты, и переходы будут проверяться автоматически.",
            "IpGuard — Проверка ссылок",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
        RefreshAll();
    }

    private void RefreshBrowserComboAndLinkBadge(GuardConfig cfg)
    {
        _updatingBrowserCombo = true;
        try
        {
            List<BrowserChoiceItem> browsers = _cachedBrowsers ??= DiscoverAvailableBrowsers();
            if (browsers.Count == 0 && !string.IsNullOrWhiteSpace(cfg.PreferredLinkBrowserPath))
            {
                browsers.Add(new BrowserChoiceItem
                {
                    DisplayName = Path.GetFileNameWithoutExtension(cfg.PreferredLinkBrowserPath),
                    ExePath = cfg.PreferredLinkBrowserPath
                });
            }

            List<BrowserChoiceItem> cleanBrowsers = browsers
                .Where(b => !ProcessLauncher.IsYandexBrowserExe(b.ExePath))
                .ToList();
            if (cleanBrowsers.Count == 0)
            {
                cleanBrowsers = browsers;
            }

            if (!_browsersBound)
            {
                PreferredBrowserCombo.ItemsSource = browsers;
                ProtectedSitesBrowserCombo.ItemsSource = cleanBrowsers;
                _browsersBound = true;
            }

            BrowserChoiceItem? selected = browsers.FirstOrDefault(b =>
                string.Equals(b.ExePath, cfg.PreferredLinkBrowserPath, StringComparison.OrdinalIgnoreCase))
                ?? browsers.FirstOrDefault();
            PreferredBrowserCombo.SelectedItem = selected;

            BrowserChoiceItem? selectedClean = cleanBrowsers.FirstOrDefault(b =>
                string.Equals(b.ExePath, cfg.ProtectedSitesBrowserPath, StringComparison.OrdinalIgnoreCase))
                ?? cleanBrowsers.FirstOrDefault();
            ProtectedSitesBrowserCombo.SelectedItem = selectedClean;

            UseIsolatedProfileCheck.IsChecked = cfg.UseIsolatedProfileForProtectedSites;
            BlockYandexForProtectedSitesCheck.IsChecked = cfg.BlockProtectedSitesInYandexBrowser;
            RefreshCleanRouteAppsControl(cfg);

            bool isDefault = LinkHandlerRegistrar.IsDefaultHttpAndHttpsHandler();
            if (isDefault)
            {
                LinkHandlerBadge.Background = BrushGreenBg;
                LinkHandlerBadge.BorderBrush = BrushGreenBorder;
                LinkHandlerBadgeText.Text = "IpGuard по умолчанию";
                LinkHandlerBadgeText.Foreground = BrushGreenText;
            }
            else
            {
                LinkHandlerBadge.Background = BrushBluePillBg;
                LinkHandlerBadge.BorderBrush = BrushBluePillBorder;
                LinkHandlerBadgeText.Text = "Браузеры под защитой";
                LinkHandlerBadgeText.Foreground = BrushBluePillText;
            }
        }
        finally
        {
            _updatingBrowserCombo = false;
        }
    }

    private void RefreshGeoAndLeakAudit(GuardConfig cfg, bool isAdmin)
    {
        VpnGeoProfile? geo = _daemon.EffectiveVpnGeo;
        string? cc = geo?.CountryCode ?? cfg.LastVpnCountryCode;
        string? tz = _daemon.GetEffectiveTargetTimezone();

        if (!string.IsNullOrWhiteSpace(tz))
        {
            VpnCountryBadgeText.Text = !string.IsNullOrWhiteSpace(cc) ? $"{cc} • {tz}" : tz;
            VpnCountryBadge.Background = BrushGreenBg;
            VpnCountryBadge.BorderBrush = BrushGreenBorder;
            VpnCountryBadgeText.Foreground = BrushGreenText;
        }
        else
        {
            VpnCountryBadgeText.Text = "Определение при подключении";
            VpnCountryBadge.Background = BrushSlateBg;
            VpnCountryBadge.BorderBrush = BrushSlateBorder;
            VpnCountryBadgeText.Foreground = BrushSlateText;
        }

        List<GuardedApp> enabledApps = cfg.GuardedApps.Where(a => a.Enabled).ToList();
        bool fwIsoOk = cfg.ProtectionEnabled && cfg.IsolateGuardedApps && isAdmin &&
                       enabledApps.Count > 0 && enabledApps.All(a => _firewallManager.HasActiveIsolationRules(a.Id));
        bool dnsOk = cfg.ProtectionEnabled && _daemon.IsDnsLeakProtectionActive();
        bool sensorsOk = cfg.ProtectionEnabled && cfg.IsolateGuardedApps;
        bool appTzOk = cfg.ProtectionEnabled && cfg.MaskAppGeoAndWebRtc;

        SetAuditPill(AuditFirewallBox, AuditFirewallText, fwIsoOk ? "LAN/IPv6: Закрыто" : "LAN/IPv6: Ожидает", fwIsoOk);
        SetAuditPill(AuditDnsBox, AuditDnsText, dnsOk ? "DNS SMHNR: Закрыт" : "DNS SMHNR: Выкл", dnsOk);
        SetAuditPill(AuditConsentBox, AuditConsentText, sensorsOk ? "Сенсоры/Geo: Deny" : "Сенсоры/Geo: Выкл", sensorsOk);
        SetAuditPill(
            AuditTimezoneBox,
            AuditTimezoneText,
            appTzOk && !string.IsNullOrWhiteSpace(tz)
                ? $"Пояс: {tz}"
                : (appTzOk ? "Пояс: В программах" : "Пояс: Выкл"),
            appTzOk);
    }

    private void RefreshCleanRouteAppsControl(GuardConfig cfg)
    {
        List<(string Exe, string Label)> candidates =
        [
            ("Claude.exe", "Claude"),
            ("ChatGPT.exe", "ChatGPT")
        ];

        foreach (GuardedApp app in cfg.GuardedApps)
        {
            string exe = Path.GetFileName(app.ExeName.Trim());
            if (!string.IsNullOrWhiteSpace(exe) &&
                !candidates.Any(c => string.Equals(c.Exe, exe, StringComparison.OrdinalIgnoreCase)) &&
                !ProcessLauncher.IsYandexBrowserExe(exe))
            {
                candidates.Add((exe, app.DisplayName));
            }
        }

        foreach (string rawExe in cfg.CleanBrowserSourceApps)
        {
            string exe = Path.GetFileName(rawExe.Trim());
            if (string.IsNullOrWhiteSpace(exe) ||
                string.Equals(exe, "Codex.exe", StringComparison.OrdinalIgnoreCase) ||
                candidates.Any(c => string.Equals(c.Exe, exe, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            candidates.Add((exe, Path.GetFileNameWithoutExtension(exe)));
        }

        List<CleanRouteAppRow> cleanRows = candidates
            .Select(c => new CleanRouteAppRow
            {
                ExeName = c.Exe,
                DisplayLabel = c.Label,
                TooltipText = $"Все ссылки, открытые из {c.Exe}, пойдут в чистый браузер.",
                IsEnabled = GuardDaemon.IsCleanBrowserSourceApp(c.Exe, cfg.CleanBrowserSourceApps)
            })
            .ToList();

        string sig = string.Join(";", cleanRows.Select(r => $"{r.ExeName}:{r.DisplayLabel}:{r.IsEnabled}"));
        if (!string.Equals(_lastCleanRouteSignature, sig, StringComparison.Ordinal))
        {
            _lastCleanRouteSignature = sig;
            CleanRouteAppsControl.ItemsSource = cleanRows;
        }
    }

    private static void SetAuditPill(System.Windows.Controls.Border box, System.Windows.Controls.TextBlock text, string label, bool ok)
    {
        text.Text = label;
        if (ok)
        {
            box.Background = BrushGreenBg;
            box.BorderBrush = BrushGreenBorder;
            text.Foreground = BrushGreenText;
        }
        else
        {
            box.Background = BrushDarkAuditBg;
            box.BorderBrush = BrushDarkAuditBorder;
            text.Foreground = BrushSlateDot;
        }
    }

    private static List<BrowserChoiceItem> DiscoverAvailableBrowsers() =>
        AppCatalog.DiscoverInstalledBrowsers()
            .Select(b => new BrowserChoiceItem { DisplayName = b.DisplayName, ExePath = b.ExePath })
            .ToList();

    private void NavTab_Checked(object sender, RoutedEventArgs e)
    {
        if (TabProtectionPanel is null || TabVpnIsolationPanel is null || TabSitesPanel is null || TabExtrasPanel is null)
        {
            return;
        }

        TabProtectionPanel.Visibility = TabProtectionRadio.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        TabVpnIsolationPanel.Visibility = TabVpnIsolationRadio.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        TabSitesPanel.Visibility = TabSitesRadio.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        TabExtrasPanel.Visibility = TabExtrasRadio.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        if (TabExtrasRadio.IsChecked == true)
        {
            AppVersionBadgeText.Text = $"v{GitHubUpdateChecker.GetCurrentAppVersion()}";
        }

        RefreshAll();
    }

    private void RefreshSiteGuardSection(GuardConfig cfg)
    {
        SiteGuardEnabledCheck.IsChecked = cfg.SiteGuardEnabled;
        ShowSiteCheckBannerCheck.IsChecked = cfg.ShowSiteCheckBanner;
        SiteGuardProtectionOffBanner.Visibility = cfg.ProtectionEnabled ? Visibility.Collapsed : Visibility.Visible;

        List<SiteFolder> folders = cfg.SiteFolders.Count > 0
            ? cfg.SiteFolders
            : (cfg.GuardedDomains.Count > 0 ? ConfigStore.MigrateDomainsToFolders(cfg.GuardedDomains) : []);
        List<string> effectiveDomains = folders.Count > 0
            ? folders.Where(f => f.Enabled).SelectMany(f => f.Domains).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
            : cfg.GuardedDomains;

        bool proxyRunning = _daemon.IsSiteGuardActiveNow();
        int port = _daemon.SiteGuardListenPort;
        if (!cfg.ProtectionEnabled || !cfg.SiteGuardEnabled)
        {
            SiteGuardStatusBadge.Background = BrushSlateBg;
            SiteGuardStatusBadge.BorderBrush = BrushSlateBorder;
            SiteGuardStatusText.Text = cfg.SiteGuardEnabled ? "Пауза (защита выкл)" : "Выключено";
            SiteGuardStatusText.Foreground = BrushAmberText;
        }
        else if (effectiveDomains.Count == 0)
        {
            SiteGuardStatusBadge.Background = BrushAmberBg;
            SiteGuardStatusBadge.BorderBrush = BrushAmberBorder;
            SiteGuardStatusText.Text = "Нет активных доменов";
            SiteGuardStatusText.Foreground = BrushAmberText;
        }
        else
        {
            SiteGuardStatusBadge.Background = BrushGreenBg;
            SiteGuardStatusBadge.BorderBrush = BrushGreenBorder;
            SiteGuardStatusText.Text = proxyRunning && port > 0
                ? $"PAC 127.0.0.1:{port} + Hosts-щит"
                : "PAC + Hosts-щит готов";
            SiteGuardStatusText.Foreground = BrushGreenText;
        }

        List<SitePackRow> packRows = SiteGuardProxy.BuiltInPacks.Select(pack =>
        {
            bool complete = folders.Any(f =>
                string.Equals(f.BuiltInPackId, pack.Id, StringComparison.OrdinalIgnoreCase) &&
                pack.Domains.All(d => f.Domains.Contains(d, StringComparer.OrdinalIgnoreCase)));
            return new SitePackRow
            {
                Id = pack.Id,
                ButtonText = complete
                    ? $"✓ {pack.Label} ({pack.Domains.Count})"
                    : $"+ {pack.Label} ({pack.Domains.Count})",
                TooltipText = string.Join(", ", pack.Domains),
                BgBrush = complete ? BrushGreenBg : BrushPackIdleBg,
                BorderBrush = complete ? BrushGreenBorder : BrushPackIdleBorder,
                FgBrush = complete ? BrushGreenText : BrushSlateText
            };
        }).ToList();

        string packsSig = string.Join(";", packRows.Select(p => $"{p.Id}:{p.ButtonText}"));
        if (!string.Equals(_lastSitePacksSignature, packsSig, StringComparison.Ordinal))
        {
            _lastSitePacksSignature = packsSig;
            SitePacksControl.ItemsSource = packRows;
        }

        List<SiteFolderRow> folderRows = folders.Select(folder =>
        {
            bool expanded = _expandedFolderIds.Contains(folder.Id);
            bool folderActive = cfg.ProtectionEnabled && cfg.SiteGuardEnabled && folder.Enabled;

            string folderStatus;
            System.Windows.Media.Brush fBg;
            System.Windows.Media.Brush fFg;
            if (!cfg.ProtectionEnabled || !cfg.SiteGuardEnabled)
            {
                folderStatus = "Пауза";
                fBg = BrushSlateBg;
                fFg = BrushMutedText;
            }
            else if (!folder.Enabled)
            {
                folderStatus = "Выкл";
                fBg = BrushSlateBg;
                fFg = BrushMutedText;
            }
            else if (folder.Domains.Count == 0)
            {
                folderStatus = "Пусто";
                fBg = BrushAmberBg;
                fFg = BrushAmberText;
            }
            else
            {
                folderStatus = "Проверка IP активна";
                fBg = BrushGreenBg;
                fFg = BrushGreenText;
            }

            List<FolderDomainRow> domainRows = folder.Domains.Select(domain =>
            {
                DateTime? bypassUntil = _daemon.GetSiteTempBypassUntilUtc(domain);
                string dStatus;
                System.Windows.Media.Brush dBg;
                System.Windows.Media.Brush dFg;

                if (!folderActive)
                {
                    dStatus = folder.Enabled ? "Пауза" : "Папка выкл";
                    dBg = BrushSlateBg;
                    dFg = BrushMutedText;
                }
                else if (bypassUntil.HasValue)
                {
                    int mins = Math.Max(1, (int)Math.Ceiling((bypassUntil.Value - DateTime.UtcNow).TotalMinutes));
                    dStatus = $"По коду ({mins} мин)";
                    dBg = BrushAmberBg;
                    dFg = BrushAmberText;
                }
                else
                {
                    dStatus = "Активно";
                    dBg = BrushGreenBg;
                    dFg = BrushGreenText;
                }

                return new FolderDomainRow
                {
                    FolderId = folder.Id,
                    Domain = domain,
                    SubdomainLabel = $"*.{domain}",
                    StatusText = dStatus,
                    StatusBg = dBg,
                    StatusFg = dFg
                };
            }).ToList();

            bool yandexBlocked = cfg.BlockProtectedSitesInYandexBrowser && folder.BlockInYandexBrowser;
            return new SiteFolderRow
            {
                Id = folder.Id,
                Name = folder.Name,
                Enabled = folder.Enabled,
                ChevronText = expanded ? "▾" : "▸",
                DomainCountLabel = $"{folder.Domains.Count} дом.",
                FolderIconBrush = string.IsNullOrWhiteSpace(folder.BuiltInPackId) ? BrushPurpleIcon : BrushBlueIcon,
                StatusText = folderStatus,
                StatusBg = fBg,
                StatusFg = fFg,
                BlockInYandexBrowser = folder.BlockInYandexBrowser,
                YandexChipText = folder.BlockInYandexBrowser ? "Без Яндекса: ВКЛ" : "Без Яндекса: выкл",
                YandexChipBg = yandexBlocked ? BrushAmberBg : BrushDarkAuditBg,
                YandexChipBorder = yandexBlocked ? BrushAmberBorder : BrushDarkAuditBorder,
                YandexChipFg = yandexBlocked ? BrushAmberText : BrushMutedText,
                ExpandedVisibility = expanded ? Visibility.Visible : Visibility.Collapsed,
                DomainRows = domainRows
            };
        }).ToList();

        string foldersSig = string.Join("|", folderRows.Select(f =>
            $"{f.Id}:{f.Name}:{f.Enabled}:{f.BlockInYandexBrowser}:{f.ChevronText}:{f.StatusText}:" +
            string.Join(",", f.DomainRows.Select(d => $"{d.Domain}={d.StatusText}"))));
        if (!string.Equals(_lastSiteFoldersSignature, foldersSig, StringComparison.Ordinal))
        {
            _lastSiteFoldersSignature = foldersSig;
            SiteFoldersList.ItemsSource = folderRows;
        }
    }

    private static void EnsureFoldersInitialized(GuardConfig cfg)
    {
        if (cfg.SiteFolders.Count == 0 && cfg.GuardedDomains.Count > 0)
        {
            cfg.SiteFolders.AddRange(ConfigStore.MigrateDomainsToFolders(cfg.GuardedDomains));
            cfg.SyncFlatGuardedDomainsFromFolders();
        }
    }

    private async void SiteGuardEnabledCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = SiteGuardEnabledCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Отключение проверки IP для сайтов в браузерах."))
        {
            SiteGuardEnabledCheck.IsChecked = cfg.SiteGuardEnabled;
            return;
        }

        cfg.SiteGuardEnabled = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void ShowSiteCheckBannerCheck_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        cfg.ShowSiteCheckBanner = ShowSiteCheckBannerCheck.IsChecked == true;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private void EnableProtectionQuick_Click(object sender, RoutedEventArgs e)
    {
        ToggleProtection_Click(sender, e);
    }

    private async void TestSiteGuard_Click(object sender, RoutedEventArgs e)
    {
        (bool ok, string summary) = await _daemon.RunSiteGuardSelfTestAsync();
        System.Windows.MessageBox.Show(
            this,
            summary,
            "IpGuard (by frost) — Проверка щита сайтов",
            MessageBoxButton.OK,
            ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void NewFolderNameBox_TextChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        NewFolderNamePlaceholder.Visibility = string.IsNullOrEmpty(NewFolderNameBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private async void NewFolderNameBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == System.Windows.Input.Key.Enter)
        {
            e.Handled = true;
            await CreateSiteFolderFromInputAsync();
        }
    }

    private async void CreateSiteFolder_Click(object sender, RoutedEventArgs e)
    {
        await CreateSiteFolderFromInputAsync();
    }

    private async Task CreateSiteFolderFromInputAsync()
    {
        string raw = NewFolderNameBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            System.Windows.MessageBox.Show(
                this,
                "Введите название новой папки (например: Работа) или сразу домены (например: example.com).",
                "IpGuard — Папки сайтов",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        EnsureFoldersInitialized(cfg);

        string[] tokens = raw.Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        List<string> parsedDomains = [];
        bool allLookLikeDomains = tokens.Length > 0 && tokens.All(t => t.Contains('.') && SiteGuardProxy.NormalizeDomain(t) is not null);

        if (allLookLikeDomains)
        {
            foreach (string t in tokens)
            {
                string? norm = SiteGuardProxy.NormalizeDomain(t);
                if (norm is not null && !parsedDomains.Contains(norm, StringComparer.OrdinalIgnoreCase))
                {
                    parsedDomains.Add(norm);
                }
            }

            SiteFolder? customFolder = cfg.SiteFolders.FirstOrDefault(f =>
                string.IsNullOrWhiteSpace(f.BuiltInPackId) &&
                string.Equals(f.Name, "Свои сайты", StringComparison.OrdinalIgnoreCase));
            if (customFolder is null)
            {
                customFolder = new SiteFolder { Name = "Свои сайты", Enabled = true };
                cfg.SiteFolders.Add(customFolder);
            }

            foreach (string d in parsedDomains)
            {
                if (!customFolder.Domains.Contains(d, StringComparer.OrdinalIgnoreCase))
                {
                    customFolder.Domains.Add(d);
                }
            }

            _expandedFolderIds.Add(customFolder.Id);
            cfg.SyncFlatGuardedDomainsFromFolders();
            await _daemon.ApplyConfigAsync(cfg);
            NewFolderNameBox.Clear();
            RefreshAll();
            return;
        }

        if (cfg.SiteFolders.Any(f => string.Equals(f.Name, raw, StringComparison.OrdinalIgnoreCase)))
        {
            SiteFolder existing = cfg.SiteFolders.First(f => string.Equals(f.Name, raw, StringComparison.OrdinalIgnoreCase));
            _expandedFolderIds.Add(existing.Id);
            NewFolderNameBox.Clear();
            RefreshAll();
            return;
        }

        SiteFolder created = new()
        {
            Name = raw,
            Enabled = true,
            Domains = []
        };
        cfg.SiteFolders.Add(created);
        _expandedFolderIds.Add(created.Id);
        cfg.SyncFlatGuardedDomainsFromFolders();
        await _daemon.ApplyConfigAsync(cfg);
        NewFolderNameBox.Clear();
        RefreshAll();
    }

    private void ToggleFolderExpand_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string folderId)
        {
            return;
        }

        if (!_expandedFolderIds.Add(folderId))
        {
            _expandedFolderIds.Remove(folderId);
        }

        RefreshAll();
    }

    private async void SiteFolderToggle_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.CheckBox cb || cb.Tag is not string folderId)
        {
            return;
        }

        bool desired = cb.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;
        EnsureFoldersInitialized(cfg);
        SiteFolder? folder = cfg.SiteFolders.FirstOrDefault(f => string.Equals(f.Id, folderId, StringComparison.OrdinalIgnoreCase));
        if (folder is null)
        {
            return;
        }

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange($"Отключение защиты папки сайтов «{folder.Name}»."))
        {
            RefreshAll();
            return;
        }

        folder.Enabled = desired;
        cfg.SyncFlatGuardedDomainsFromFolders();
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void SiteFolderYandexToggle_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string folderId)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        EnsureFoldersInitialized(cfg);
        SiteFolder? folder = cfg.SiteFolders.FirstOrDefault(f => string.Equals(f.Id, folderId, StringComparison.OrdinalIgnoreCase));
        if (folder is null)
        {
            return;
        }

        if (folder.BlockInYandexBrowser && cfg.ProtectionEnabled &&
            !EnsureAuthorizedForSensitiveChange($"Разрешение папки «{folder.Name}» внутри Яндекс Браузера."))
        {
            return;
        }

        folder.BlockInYandexBrowser = !folder.BlockInYandexBrowser;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void RemoveSiteFolder_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string folderId)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        EnsureFoldersInitialized(cfg);
        SiteFolder? folder = cfg.SiteFolders.FirstOrDefault(f => string.Equals(f.Id, folderId, StringComparison.OrdinalIgnoreCase));
        if (folder is null)
        {
            return;
        }

        if (cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange($"Удаление папки сайтов «{folder.Name}»."))
        {
            return;
        }

        cfg.SiteFolders.RemoveAll(f => string.Equals(f.Id, folderId, StringComparison.OrdinalIgnoreCase));
        _expandedFolderIds.Remove(folderId);
        cfg.SyncFlatGuardedDomainsFromFolders();
        if (cfg.SiteFolders.Count == 0)
        {
            cfg.GuardedDomains.Clear();
        }

        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void AddDomainToFolder_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string folderId)
        {
            return;
        }

        System.Windows.Controls.TextBox? inputBox = (btn.Parent as System.Windows.Controls.Grid)?
            .Children.OfType<System.Windows.Controls.TextBox>().FirstOrDefault();
        if (inputBox is null)
        {
            return;
        }

        await AddDomainsToSpecificFolderAsync(folderId, inputBox.Text, inputBox);
    }

    private async void FolderDomainInput_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == System.Windows.Input.Key.Enter &&
            sender is System.Windows.Controls.TextBox tb &&
            tb.Tag is string folderId)
        {
            e.Handled = true;
            await AddDomainsToSpecificFolderAsync(folderId, tb.Text, tb);
        }
    }

    private async Task AddDomainsToSpecificFolderAsync(string folderId, string rawInput, System.Windows.Controls.TextBox inputBox)
    {
        string[] tokens = (rawInput ?? string.Empty).Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        List<string> valid = [];
        List<string> invalid = [];

        foreach (string raw in tokens)
        {
            string? norm = SiteGuardProxy.NormalizeDomain(raw);
            if (norm is not null)
            {
                if (!valid.Contains(norm, StringComparer.OrdinalIgnoreCase))
                {
                    valid.Add(norm);
                }
            }
            else if (!string.IsNullOrWhiteSpace(raw))
            {
                invalid.Add(raw.Trim());
            }
        }

        if (valid.Count == 0)
        {
            System.Windows.MessageBox.Show(
                this,
                "Введите корректный домен (например: claude.ai или example.com).",
                "IpGuard — Сайты",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        EnsureFoldersInitialized(cfg);
        SiteFolder? folder = cfg.SiteFolders.FirstOrDefault(f => string.Equals(f.Id, folderId, StringComparison.OrdinalIgnoreCase));
        if (folder is null)
        {
            return;
        }

        foreach (string d in valid)
        {
            if (!folder.Domains.Contains(d, StringComparer.OrdinalIgnoreCase))
            {
                folder.Domains.Add(d);
            }
        }

        _expandedFolderIds.Add(folder.Id);
        cfg.SyncFlatGuardedDomainsFromFolders();
        await _daemon.ApplyConfigAsync(cfg);

        if (invalid.Count == 0)
        {
            inputBox.Clear();
        }
        else
        {
            System.Windows.MessageBox.Show(
                this,
                $"Пропущены некорректные домены: {string.Join(", ", invalid)}",
                "IpGuard — Сайты",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }

        RefreshAll();
    }

    private async void RemoveDomainFromFolder_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not FolderDomainRow row)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        EnsureFoldersInitialized(cfg);
        SiteFolder? folder = cfg.SiteFolders.FirstOrDefault(f => string.Equals(f.Id, row.FolderId, StringComparison.OrdinalIgnoreCase));
        if (folder is null)
        {
            return;
        }

        if (cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange($"Удаление сайта {row.Domain} из папки «{folder.Name}»."))
        {
            return;
        }

        folder.Domains.RemoveAll(d => string.Equals(d, row.Domain, StringComparison.OrdinalIgnoreCase));
        cfg.SyncFlatGuardedDomainsFromFolders();
        if (cfg.GetEffectiveGuardedDomains().Count == 0)
        {
            cfg.GuardedDomains.Clear();
        }

        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void AddDomainPack_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string packId)
        {
            return;
        }

        SiteDomainPack? pack = SiteGuardProxy.BuiltInPacks.FirstOrDefault(p =>
            string.Equals(p.Id, packId, StringComparison.OrdinalIgnoreCase));
        if (pack is null)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        EnsureFoldersInitialized(cfg);

        SiteFolder? folder = cfg.SiteFolders.FirstOrDefault(f =>
            string.Equals(f.BuiltInPackId, pack.Id, StringComparison.OrdinalIgnoreCase));
        if (folder is null)
        {
            folder = new SiteFolder
            {
                Name = pack.Label,
                BuiltInPackId = pack.Id,
                Enabled = true,
                BlockInYandexBrowser = string.Equals(pack.Id, "claude", StringComparison.OrdinalIgnoreCase),
                Domains = [.. pack.Domains]
            };
            cfg.SiteFolders.Add(folder);
        }
        else
        {
            folder.Enabled = true;
            foreach (string d in pack.Domains)
            {
                if (!folder.Domains.Contains(d, StringComparer.OrdinalIgnoreCase))
                {
                    folder.Domains.Add(d);
                }
            }
        }

        _expandedFolderIds.Add(folder.Id);
        cfg.SyncFlatGuardedDomainsFromFolders();
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void ClearDomains_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (cfg.SiteFolders.Count == 0 && cfg.GuardedDomains.Count == 0)
        {
            return;
        }

        if (cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Очистка всех папок и сайтов из проверки IP."))
        {
            return;
        }

        cfg.SiteFolders.Clear();
        cfg.GuardedDomains.Clear();
        _expandedFolderIds.Clear();
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void AddVpnClient_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        AddAppDialog dlg = AddAppDialog.ForVpnClients(cfg.VpnClients);
        dlg.Owner = this;
        if (dlg.ShowDialog() != true || dlg.SelectedVpnClients.Count == 0)
        {
            return;
        }

        bool anyAdded = false;
        foreach (VpnClientApp vpn in dlg.SelectedVpnClients)
        {
            if (cfg.VpnClients.Any(v => string.Equals(v.ExeName, vpn.ExeName, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            cfg.VpnClients.Add(vpn);
            anyAdded = true;
        }

        if (!anyAdded)
        {
            return;
        }

        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void VpnClientToggle_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.CheckBox cb || cb.Tag is not string vpnId)
        {
            return;
        }

        bool desired = cb.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;
        VpnClientApp? target = cfg.VpnClients.FirstOrDefault(v => v.Id == vpnId);
        if (target is null)
        {
            return;
        }

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange($"Отключение VPN-щита для {target.DisplayName}."))
        {
            RefreshAll();
            return;
        }

        target.Enabled = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void RemoveVpnClient_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string vpnId)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        VpnClientApp? target = cfg.VpnClients.FirstOrDefault(v => v.Id == vpnId);
        if (target is null)
        {
            return;
        }

        if (cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange($"Удаление VPN-клиента {target.DisplayName}."))
        {
            return;
        }

        cfg.VpnClients.RemoveAll(v => v.Id == vpnId);
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private void EnforceAutostartNow_Click(object sender, RoutedEventArgs e)
    {
        AutostartCleanupResult res = _daemon.EnforceAutostartBlockingNow();
        RefreshAll();

        string msg = res.RemovedCount > 0
            ? $"Удалено записей автозагрузки: {res.RemovedCount}\n• {string.Join("\n• ", res.RemovedDescriptions)}"
            : "Активных записей автозагрузки у защищённых программ не найдено.";
        System.Windows.MessageBox.Show(this, msg, "IpGuard — Автозагрузка", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private async void KillOnIpMismatchCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = KillOnIpMismatchCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Отключение закрытия приложений при смене IP."))
        {
            KillOnIpMismatchCheck.IsChecked = cfg.KillRunningOnIpMismatch;
            return;
        }

        cfg.KillRunningOnIpMismatch = desired;
        await _daemon.ApplyConfigAsync(cfg);
    }

    private async void AutoStartCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = AutoStartCheck.IsChecked == true;
        if (!ElevationHelper.IsAdministrator())
        {
            AutoStartCheck.IsChecked = !desired;
            System.Windows.MessageBox.Show(this, "Для настройки автозапуска без UAC нужны права администратора.", "IpGuard", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        string exePath = Environment.ProcessPath ?? string.Empty;
        GuardConfig currentCfg = _daemon.ConfigSnapshot;
        if (!ElevationHelper.SetAutoStartScheduledTask(desired, exePath, out string? error, currentCfg.StartMinimizedToTray))
        {
            AutoStartCheck.IsChecked = !desired;
            System.Windows.MessageBox.Show(this, $"Не удалось настроить автозапуск: {error}", "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        cfg.StartWithWindows = desired;
        await _daemon.ApplyConfigAsync(cfg);
    }

    private async void ChangePin_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (cfg.HasPin && !EnsureAuthorizedForSensitiveChange("Подтвердите текущий код, чтобы задать новый."))
        {
            return;
        }

        string? newPin = PinDialog.PromptNewPin(this, "Новый код доступа", "Введите новый код (минимум 4 символа).");
        if (newPin is null)
        {
            return;
        }

        (string hash, string salt) = PinHasher.CreateHash(newPin);
        cfg.PinHash = hash;
        cfg.PinSalt = salt;
        await _daemon.ApplyConfigAsync(cfg);
        _settingsUnlockedUntilUtc = DateTime.UtcNow.AddMinutes(5);
        RefreshAll();
    }

    private async void AddApp_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        AddAppDialog dlg = new(cfg.GuardedApps) { Owner = this };
        if (dlg.ShowDialog() != true || dlg.SelectedApps.Count == 0)
        {
            return;
        }

        List<string> skippedVpnConflict = [];
        bool anyAdded = false;
        foreach (GuardedApp app in dlg.SelectedApps)
        {
            if (cfg.VpnClients.Any(v => string.Equals(v.ExeName, app.ExeName, StringComparison.OrdinalIgnoreCase)))
            {
                skippedVpnConflict.Add(app.DisplayName);
                continue;
            }

            if (cfg.GuardedApps.Any(a => string.Equals(a.ExeName, app.ExeName, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            cfg.GuardedApps.Add(app);
            anyAdded = true;
        }

        if (skippedVpnConflict.Count > 0)
        {
            System.Windows.MessageBox.Show(
                this,
                $"{string.Join(", ", skippedVpnConflict)} уже добавлено как VPN-клиент. Нельзя блокировать сам VPN как обычное приложение.",
                "IpGuard",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }

        if (!anyAdded)
        {
            return;
        }

        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void AppToggle_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.CheckBox cb || cb.Tag is not string appId)
        {
            return;
        }

        bool desired = cb.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;
        GuardedApp? target = cfg.GuardedApps.FirstOrDefault(a => a.Id == appId);
        if (target is null)
        {
            return;
        }

        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange($"Отключение защиты для {target.DisplayName}."))
        {
            RefreshAll();
            return;
        }

        target.Enabled = desired;
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private async void RemoveApp_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string appId)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        GuardedApp? target = cfg.GuardedApps.FirstOrDefault(a => a.Id == appId);
        if (target is null)
        {
            return;
        }

        if (cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange($"Удаление {target.DisplayName} из списка защиты."))
        {
            return;
        }

        cfg.GuardedApps.RemoveAll(a => a.Id == appId);
        await _daemon.ApplyConfigAsync(cfg);
        RefreshAll();
    }

    private void ToggleSettingsUnlock_Click(object sender, RoutedEventArgs e)
    {
        if (DateTime.UtcNow < _settingsUnlockedUntilUtc)
        {
            _settingsUnlockedUntilUtc = DateTime.MinValue;
            RefreshAll();
            return;
        }

        EnsureAuthorizedForSensitiveChange("Разблокировка настроек на 5 минут.");
    }

    private void Elevate_Click(object sender, RoutedEventArgs e)
    {
        if (ElevationHelper.RelaunchElevated(string.Empty))
        {
            _allowRealClose = true;
            _exitApplication();
        }
    }

    private void ExitApp_Click(object sender, RoutedEventArgs e) => _exitApplication();

    private bool EnsureAdminOrWarn()
    {
        if (ElevationHelper.IsAdministrator())
        {
            return true;
        }

        MessageBoxResult res = System.Windows.MessageBox.Show(
            this,
            "Чтобы перехватывать запуск приложений до их старта, IpGuard должен быть запущен от имени администратора.\n\nПерезапустить с правами администратора сейчас?",
            "IpGuard — нужны права администратора",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (res == MessageBoxResult.Yes && ElevationHelper.RelaunchElevated(string.Empty))
        {
            _allowRealClose = true;
            _exitApplication();
        }

        return false;
    }

    // ---- Tab 4: Extra Tools Handlers ----

    private async void CheckIpReputation_Click(object sender, RoutedEventArgs e)
    {
        CheckIpReputationButton.IsEnabled = false;
        IpReputationResultBox.Visibility = Visibility.Visible;
        IpReputationResultBox.Background = BrushSlateBg;
        IpReputationResultBox.BorderBrush = BrushSlateBorder;
        IpReputationResultText.Text = "Проверяю внешний IP по чёрным спискам DNSBL и 3 GeoIP-базам...";
        IpReputationResultText.Foreground = BrushSlateText;

        try
        {
            bool viaBridge = _daemon.BridgeManager.IsRunning;
            IpCheckResult ipCheck = viaBridge
                ? await _daemon.BridgeManager.CheckBridgeExternalIpAsync()
                : await _daemon.RefreshIpNowAsync();
            if (!ipCheck.Success || string.IsNullOrWhiteSpace(ipCheck.DetectedIp))
            {
                IpReputationResultBox.Background = BrushAmberBg;
                IpReputationResultBox.BorderBrush = BrushAmberBorder;
                IpReputationResultText.Foreground = BrushAmberText;
                IpReputationResultText.Text = $"Не удалось определить внешний IP: {ipCheck.ErrorMessage ?? "нет сети"}.";
                return;
            }

            IpReputationReport report = await _ipReputationChecker.CheckAsync(ipCheck.DetectedIp);
            IpReputationResultText.Text = viaBridge
                ? $"[Мост VPS] {report.Summary}"
                : report.Summary;
            if (report.IsClean)
            {
                IpReputationResultBox.Background = BrushGreenBg;
                IpReputationResultBox.BorderBrush = BrushGreenBorder;
                IpReputationResultText.Foreground = BrushGreenText;
            }
            else
            {
                IpReputationResultBox.Background = BrushAmberBg;
                IpReputationResultBox.BorderBrush = BrushAmberBorder;
                IpReputationResultText.Foreground = BrushAmberText;
            }
        }
        finally
        {
            CheckIpReputationButton.IsEnabled = true;
        }
    }

    private async void CheckUpdates_Click(object sender, RoutedEventArgs e)
    {
        CheckUpdatesButton.IsEnabled = false;
        UpdateStatusText.Visibility = Visibility.Visible;
        UpdateStatusText.Foreground = BrushSlateText;
        UpdateStatusText.Text = "Проверяю последний релиз на GitHub (donatefrost-cell/IpGuard)...";

        try
        {
            UpdateCheckResult res = await _updateChecker.CheckLatestAsync();
            _latestUpdateResult = res;
            if (!res.Success)
            {
                UpdateStatusText.Foreground = BrushAmberText;
                UpdateStatusText.Text = res.ErrorMessage ?? "Не удалось проверить обновления.";
                DownloadUpdateButton.Visibility = Visibility.Collapsed;
                return;
            }

            if (res.UpdateAvailable)
            {
                UpdateStatusText.Foreground = BrushGreenText;
                UpdateStatusText.Text = $"Доступна новая версия v{res.LatestVersion} (у вас v{res.CurrentVersion}).";
                DownloadUpdateButton.Visibility = !string.IsNullOrWhiteSpace(res.ZipDownloadUrl)
                    ? Visibility.Visible
                    : Visibility.Collapsed;
            }
            else
            {
                UpdateStatusText.Foreground = BrushGreenText;
                UpdateStatusText.Text = $"Установлена актуальная версия v{res.CurrentVersion} (на GitHub: v{res.LatestVersion}).";
                DownloadUpdateButton.Visibility = Visibility.Collapsed;
            }
        }
        finally
        {
            CheckUpdatesButton.IsEnabled = true;
        }
    }

    private async void DownloadUpdate_Click(object sender, RoutedEventArgs e)
    {
        if (_latestUpdateResult is null || !_latestUpdateResult.UpdateAvailable)
        {
            return;
        }

        DownloadUpdateButton.IsEnabled = false;
        UpdateStatusText.Visibility = Visibility.Visible;
        UpdateStatusText.Foreground = BrushSlateText;
        UpdateStatusText.Text = $"Скачиваю v{_latestUpdateResult.LatestVersion} и проверяю SHA-256...";

        try
        {
            string exeDir = Path.GetDirectoryName(Environment.ProcessPath ?? string.Empty) ?? AppContext.BaseDirectory;
            DirectoryInfo? exeDirInfo = new(exeDir);
            string repoOrBundleRoot = string.Equals(exeDirInfo.Name, "app", StringComparison.OrdinalIgnoreCase) && exeDirInfo.Parent is not null
                ? exeDirInfo.Parent.FullName
                : exeDir;
            string stagingDir = Path.Combine(repoOrBundleRoot, "staging");

            (bool ok, string msg) = await _updateChecker.DownloadAndStageUpdateAsync(_latestUpdateResult, stagingDir);
            UpdateStatusText.Foreground = ok ? BrushGreenText : BrushAmberText;
            UpdateStatusText.Text = msg;
            if (ok)
            {
                DownloadUpdateButton.Visibility = Visibility.Collapsed;
            }
        }
        finally
        {
            DownloadUpdateButton.IsEnabled = true;
        }
    }

    private void ResetClaudeDevice_Click(object sender, RoutedEventArgs e)
    {
        if (_daemon.ConfigSnapshot.ProtectionEnabled &&
            !EnsureAuthorizedForSensitiveChange("Сброс Device ID, кук и кэша Claude Desktop."))
        {
            return;
        }

        MessageBoxResult confirm = System.Windows.MessageBox.Show(
            this,
            "Закрыть Claude Desktop, сохранить резервную копию и очистить Device ID, куки и кэш?\n\nНастройки MCP-серверов (claude_desktop_config.json) останутся нетронутыми.",
            "IpGuard — Как новый ПК (Claude)",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        DeviceResetResult result = DeviceResetService.ResetClaudeDesktop();
        DeviceResetStatusText.Visibility = Visibility.Visible;
        DeviceResetStatusText.Foreground = result.Ok ? BrushGreenText : BrushAmberText;
        DeviceResetStatusText.Text = result.Message;
    }

    private void ResetCleanBrowser_Click(object sender, RoutedEventArgs e)
    {
        if (_daemon.ConfigSnapshot.ProtectionEnabled &&
            !EnsureAuthorizedForSensitiveChange("Сброс чистого профиля Chrome/Edge."))
        {
            return;
        }

        MessageBoxResult confirm = System.Windows.MessageBox.Show(
            this,
            "Очистить чистый профиль ИИ-браузера (куки, кэш и историю входов)?\n\nВаш обычный Яндекс Браузер не будет затронут.",
            "IpGuard — Сброс чистого профиля",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        DeviceResetResult result = DeviceResetService.ResetCleanAiBrowser();
        DeviceResetStatusText.Visibility = Visibility.Visible;
        DeviceResetStatusText.Foreground = result.Ok ? BrushGreenText : BrushAmberText;
        DeviceResetStatusText.Text = result.Message;
    }

    private void ResetClaudeCode_Click(object sender, RoutedEventArgs e)
    {
        if (_daemon.ConfigSnapshot.ProtectionEnabled &&
            !EnsureAuthorizedForSensitiveChange("Сброс Device ID и телеметрии Claude Code (~/.claude.json)."))
        {
            return;
        }

        MessageBoxResult confirm = System.Windows.MessageBox.Show(
            this,
            "Создать резервную копию и очистить следы устройства/телеметрии Claude Code (userID, anonymousId, statsig)?\n\nВаши проекты, история чатов и MCP-серверы останутся нетронутыми.",
            "IpGuard — Как новый ПК (Claude Code)",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        DeviceResetResult result = DeviceResetService.ResetClaudeCode();
        DeviceResetStatusText.Visibility = Visibility.Visible;
        DeviceResetStatusText.Foreground = result.Ok ? BrushGreenText : BrushAmberText;
        DeviceResetStatusText.Text = result.Message;
    }

    private void ApplyClaudeCodeStealth_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        string? activeTz = _daemon.BridgeManager.IsRunning && _daemon.BridgeManager.LastBridgeGeo is { } bridgeGeo
            ? bridgeGeo.IanaTimezone
            : _daemon.GetEffectiveTargetTimezone();

        string? proxyUrl = _daemon.BridgeManager.IsRunning && !cfg.BridgeWholeDeviceMode
            ? _daemon.BridgeManager.LocalHttpProxyUrl
            : null;

        ClaudeCodeStealthResult result = ClaudeCodeStealthService.ApplyStealthProfile(activeTz, proxyUrl);
        DeviceResetStatusText.Visibility = Visibility.Visible;
        DeviceResetStatusText.Foreground = result.Ok ? BrushGreenText : BrushAmberText;
        DeviceResetStatusText.Text = result.Message;
        RefreshExtrasBridgeSection(_daemon.ConfigSnapshot);
    }

    private void RemoveClaudeCodeStealth_Click(object sender, RoutedEventArgs e)
    {
        if (_daemon.ConfigSnapshot.ProtectionEnabled &&
            !EnsureAuthorizedForSensitiveChange("Снятие стелс-профиля Claude Code."))
        {
            return;
        }

        ClaudeCodeStealthResult result = ClaudeCodeStealthService.RemoveStealthProfile();
        DeviceResetStatusText.Visibility = Visibility.Visible;
        DeviceResetStatusText.Foreground = result.Ok ? BrushGreenText : BrushAmberText;
        DeviceResetStatusText.Text = result.Message;
        RefreshExtrasBridgeSection(_daemon.ConfigSnapshot);
    }

    private void ScanLocalTraces_Click(object sender, RoutedEventArgs e)
    {
        _extrasLocalTraceScanMode = true;
        _lastTraceZipPath = null;
        TraceScanReport report = LocalTraceScanner.ScanLocalClaudeMemory();
        BindTraceReport(report);
    }

    private void ScanZipTraces_Click(object sender, RoutedEventArgs e)
    {
        Microsoft.Win32.OpenFileDialog dlg = new()
        {
            Title = "Выберите выгрузку чатов Claude или ChatGPT (.zip)",
            Filter = "ZIP архивы (*.zip)|*.zip|Все файлы (*.*)|*.*",
            CheckFileExists = true
        };
        if (dlg.ShowDialog(this) != true)
        {
            return;
        }

        _extrasLocalTraceScanMode = false;
        _lastTraceZipPath = dlg.FileName;
        TraceScanReport report = LocalTraceScanner.ScanZipExport(dlg.FileName);
        BindTraceReport(report);
    }

    private void RemoveTraceLine_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not TraceFindingRow row)
        {
            return;
        }

        (bool ok, string msg, string? _) = LocalTraceScanner.RemoveFlaggedLine(row.Finding.SourcePath, row.Finding.LineNumber);
        TracesSummaryText.Visibility = Visibility.Visible;
        TracesSummaryText.Foreground = ok ? BrushGreenText : BrushAmberText;
        TracesSummaryText.Text = msg;

        TraceScanReport updated = _extrasLocalTraceScanMode
            ? LocalTraceScanner.ScanLocalClaudeMemory()
            : (!string.IsNullOrWhiteSpace(_lastTraceZipPath)
                ? LocalTraceScanner.ScanZipExport(_lastTraceZipPath)
                : new TraceScanReport(0, [], msg));
        BindTraceReport(updated, preserveSummary: true);
    }

    private void BindTraceReport(TraceScanReport report, bool preserveSummary = false)
    {
        if (!preserveSummary)
        {
            TracesSummaryText.Visibility = Visibility.Visible;
            TracesSummaryText.Foreground = report.Findings.Count == 0 ? BrushGreenText : BrushAmberText;
            TracesSummaryText.Text = report.Summary;
        }

        TraceFindingsList.ItemsSource = report.Findings.Select(f =>
        {
            (string catLabel, System.Windows.Media.Brush bg, System.Windows.Media.Brush fg) = f.Category switch
            {
                TraceCategory.Secret => ("Секрет", BrushRedBg, BrushRedText),
                TraceCategory.Personal => ("Личное", BrushAmberBg, BrushAmberText),
                _ => ("РФ / пояс", BrushBluePillBg, BrushBluePillText)
            };

            return new TraceFindingRow
            {
                Finding = f,
                CategoryLabel = catLabel,
                CategoryBg = bg,
                CategoryFg = fg,
                LocationHeader = $"{f.RuleName} • {f.SourceLabel}:{f.LineNumber}",
                MaskedPreview = f.MaskedPreview,
                RemoveButtonVisibility = f.CanRemoveLine ? Visibility.Visible : Visibility.Collapsed
            };
        }).ToList();
    }

    private void RefreshExtrasBridgeSection(GuardConfig cfg)
    {
        VpsBridgeEnabledCheck.IsChecked = cfg.VpsBridgeEnabled;
        BridgeWholeDeviceCheck.IsChecked = cfg.BridgeWholeDeviceMode;
        BridgeStealthTunCheck.IsChecked = cfg.BridgeStealthTunMode;
        ConfigureTunBypassButton.Content = $"Без VPN ({cfg.BridgeTunBypassExes.Count})...";

        ClaudeCodeStealthStatus stealthStatus = ClaudeCodeStealthService.InspectStatus();
        ClaudeCodeStealthStatusText.Text = stealthStatus.Summary;
        ClaudeCodeStealthStatusText.Foreground = stealthStatus.IsApplied ? BrushGreenText : BrushMutedText;

        string? selectedId = cfg.ActiveVpsBridgeProfileId;
        if (string.IsNullOrWhiteSpace(selectedId) && cfg.VpsBridgeProfiles.Count > 0)
        {
            selectedId = cfg.VpsBridgeProfiles[0].Id;
        }

        VpsBridgeProfile? activeProfile = cfg.VpsBridgeProfiles.FirstOrDefault(p => string.Equals(p.Id, selectedId, StringComparison.Ordinal))
            ?? cfg.VpsBridgeProfiles.FirstOrDefault();

        bool running = _daemon.BridgeManager.IsRunning;
        int port = _daemon.BridgeManager.ListenPort;
        string? exitIp = _daemon.BridgeManager.LastBridgeExitIp;
        VpnGeoProfile? bridgeGeo = _daemon.BridgeManager.LastBridgeGeo;

        if (activeProfile is not null)
        {
            VpsBridgeHeroTitle.Text = activeProfile.Name;
            VpsBridgeHeroKindBadge.Visibility = Visibility.Visible;
            VpsBridgeHeroKindText.Text = VpsConfigParser.GetKindBadgeLabel(activeProfile.Kind);
        }
        else
        {
            VpsBridgeHeroTitle.Text = "Нет сохранённого конфига";
            VpsBridgeHeroKindBadge.Visibility = Visibility.Collapsed;
        }

        if (running && port > 0)
        {
            bool tunActive = _daemon.BridgeManager.IsTunActive;
            VpsBridgeStatusBadge.Background = BrushGreenBg;
            VpsBridgeStatusBadge.BorderBrush = BrushGreenBorder;
            VpsBridgeStatusText.Foreground = BrushGreenText;
            VpsBridgeStatusText.Text = string.IsNullOrWhiteSpace(exitIp)
                ? $"Активен • 127.0.0.1:{port}"
                : (tunActive ? $"TUN • {exitIp}" : $"Активен • {exitIp}");

            VpsBridgeHeroDot.Fill = BrushGreenDot;
            int socksPort = _daemon.BridgeManager.SocksListenPort;
            string tunPart = tunActive ? $"TUN {_daemon.BridgeManager.ActiveTunInterfaceName} • " : string.Empty;
            string socksPart = socksPort > 0 ? $" (SOCKS5 :{socksPort})" : string.Empty;
            string geoPart = bridgeGeo is not null ? $" • {bridgeGeo.CountryCode} ({bridgeGeo.IanaTimezone})" : string.Empty;
            string ipPart = !string.IsNullOrWhiteSpace(exitIp) ? $" • IP {exitIp}" : string.Empty;
            VpsBridgeHeroSubtitle.Text = $"{tunPart}127.0.0.1:{port}{socksPart}{ipPart}{geoPart}";
            VpsBridgeHeroSubtitle.ToolTip = VpsBridgeHeroSubtitle.Text;

            ToggleVpsBridgeRunButton.Content = "Отключить";
            ToggleVpsBridgeRunButton.Style = FindResource("DangerButton") as Style;
        }
        else if (cfg.VpsBridgeEnabled)
        {
            VpsBridgeStatusBadge.Background = BrushAmberBg;
            VpsBridgeStatusBadge.BorderBrush = BrushAmberBorder;
            VpsBridgeStatusText.Foreground = BrushAmberText;
            VpsBridgeStatusText.Text = activeProfile is null ? "Нет конфига" : "Отключён";

            VpsBridgeHeroDot.Fill = BrushAmberDot;
            VpsBridgeHeroSubtitle.Text = activeProfile is not null
                ? $"{activeProfile.EndpointSummary} • нажмите «Подключить»"
                : "Добавьте .conf или ключ ниже";
            VpsBridgeHeroSubtitle.ToolTip = VpsBridgeHeroSubtitle.Text;

            ToggleVpsBridgeRunButton.Content = "Подключить";
            ToggleVpsBridgeRunButton.Style = FindResource("PrimaryButton") as Style;
        }
        else
        {
            VpsBridgeStatusBadge.Background = BrushSlateBg;
            VpsBridgeStatusBadge.BorderBrush = BrushSlateBorder;
            VpsBridgeStatusText.Foreground = BrushMutedText;
            VpsBridgeStatusText.Text = "Мост выкл";

            VpsBridgeHeroDot.Fill = BrushSlateDot;
            VpsBridgeHeroSubtitle.Text = activeProfile is not null
                ? activeProfile.EndpointSummary
                : "Добавьте .conf (AmneziaWG) или ссылку ниже";
            VpsBridgeHeroSubtitle.ToolTip = VpsBridgeHeroSubtitle.Text;

            ToggleVpsBridgeRunButton.Content = "Подключить";
            ToggleVpsBridgeRunButton.Style = FindResource("PrimaryButton") as Style;
        }

        string enginesDir = BridgeEngineDownloader.GetEnginesDirectory();
        bool hasAwg = File.Exists(BridgeEngineDownloader.GetAwgWireproxyPath());
        bool hasSing = File.Exists(BridgeEngineDownloader.GetSingBoxPath());
        bool hasWintun = File.Exists(BridgeEngineDownloader.GetWintunDllPath());
        DownloadBridgeEnginesButton.Content = $"Ядра: AWG {(hasAwg ? "✓" : "—")} • sing-box {(hasSing ? "✓" : "—")} • TUN {(hasWintun ? "✓" : "—")}";
        DownloadBridgeEnginesButton.ToolTip = $"Папка ядер: {enginesDir} (нажмите, чтобы скачать недостающие)";

        VpsBridgeProfilesList.ItemsSource = cfg.VpsBridgeProfiles.Select(p =>
        {
            bool isSelected = string.Equals(p.Id, selectedId, StringComparison.Ordinal);
            return new VpsBridgeProfileRow
            {
                Id = p.Id,
                Name = p.Name,
                EndpointSummary = string.IsNullOrWhiteSpace(p.EndpointSummary) ? "локальный конфиг" : p.EndpointSummary,
                KindLabel = VpsConfigParser.GetKindBadgeLabel(p.Kind),
                SelectButtonText = isSelected ? "Активен" : "Выбрать",
                CardBg = isSelected ? BrushBluePillBg : BrushSlateBg,
                CardBorder = isSelected ? BrushBluePillBorder : BrushSlateBorder
            };
        }).ToList();

        List<GuardedApp> routedApps = cfg.BridgeApplyToAllApps
            ? cfg.GuardedApps
            : cfg.GuardedApps.Where(a => a.UseVpsBridge).ToList();

        if (cfg.BridgeWholeDeviceMode)
        {
            string bypassSuffix = cfg.BridgeTunBypassExes.Count > 0
                ? $" (без VPN: {cfg.BridgeTunBypassExes.Count})"
                : string.Empty;
            BridgeAppsSummaryText.Text = _daemon.BridgeManager.IsTunActive
                ? $"TUN {_daemon.BridgeManager.ActiveTunInterfaceName} активен — весь ПК ({cfg.GuardedApps.Count} защищённых){bypassSuffix}"
                : $"Весь трафик устройства через мост + все программы ({cfg.GuardedApps.Count}) под замком 127.0.0.1";
        }
        else if (cfg.GuardedApps.Count == 0)
        {
            BridgeAppsSummaryText.Text = "Нет добавленных программ во вкладке «Защита и приложения»";
        }
        else if (cfg.BridgeApplyToAllApps)
        {
            BridgeAppsSummaryText.Text = $"Выбраны все приложения ({cfg.GuardedApps.Count}) — новые тоже идут через мост";
        }
        else
        {
            BridgeAppsSummaryText.Text = $"Выбрано {routedApps.Count} из {cfg.GuardedApps.Count} • остальные работают через системный VPN";
        }

        BridgeAppsIconStrip.ItemsSource = routedApps.Take(6).Select(a => new BridgeAppIconItem
        {
            DisplayName = a.DisplayName,
            IconSource = AppIconExtractor.GetIcon(a)
        }).ToList();

        int extraCount = Math.Max(0, routedApps.Count - 6);
        if (extraCount > 0)
        {
            BridgeAppsMoreBadge.Visibility = Visibility.Visible;
            BridgeAppsMoreText.Text = $"+{extraCount}";
        }
        else
        {
            BridgeAppsMoreBadge.Visibility = Visibility.Collapsed;
        }
    }

    private void ShowVpsBridgeBanner(string text, bool isError = false, bool isSuccess = false)
    {
        VpsBridgeFeedbackBanner.Visibility = Visibility.Visible;
        VpsBridgeFeedbackText.Text = text;
        if (isError)
        {
            VpsBridgeFeedbackBanner.Background = BrushRedBg;
            VpsBridgeFeedbackBanner.BorderBrush = BrushRedBorder;
            VpsBridgeFeedbackText.Foreground = BrushRedText;
        }
        else if (isSuccess)
        {
            VpsBridgeFeedbackBanner.Background = BrushGreenBg;
            VpsBridgeFeedbackBanner.BorderBrush = BrushGreenBorder;
            VpsBridgeFeedbackText.Foreground = BrushGreenText;
        }
        else
        {
            VpsBridgeFeedbackBanner.Background = BrushSlateBg;
            VpsBridgeFeedbackBanner.BorderBrush = BrushSlateBorder;
            VpsBridgeFeedbackText.Foreground = BrushSlateText;
        }
    }

    private void HideVpsBridgeBanner()
    {
        VpsBridgeFeedbackBanner.Visibility = Visibility.Collapsed;
    }

    private async void VpsBridgeEnabledCheck_Click(object sender, RoutedEventArgs e)
    {
        bool enable = VpsBridgeEnabledCheck.IsChecked == true;
        if (!enable && !EnsureAuthorizedForSensitiveChange("Выключение локального моста VPS"))
        {
            VpsBridgeEnabledCheck.IsChecked = _daemon.ConfigSnapshot.VpsBridgeEnabled;
            return;
        }

        VpsBridgeEnabledCheck.IsEnabled = false;
        try
        {
            GuardConfig cfg = _daemon.ConfigSnapshot;

            if (!enable)
            {
                if (_daemon.BridgeManager.IsRunning || _daemon.BridgeManager.IsTunActive)
                {
                    int sec = Math.Clamp(cfg.BridgeDisconnectDelaySeconds, 0, 15);
                    ShowVpsBridgeBanner(sec > 0
                        ? $"Закрываю защищённые программы и жду {sec} с перед отключением VPN (защита от утечек)..."
                        : "Закрываю защищённые программы перед отключением VPN...");
                    await _daemon.StopBridgeSafelyAsync(onCountdownTick: remainingSec =>
                        Dispatcher.BeginInvoke(() => ShowVpsBridgeBanner(
                            $"Закрываю защищённые программы и жду {remainingSec} с перед отключением VPN (защита от утечек)...")));
                }

                cfg = _daemon.ConfigSnapshot;
                cfg.VpsBridgeEnabled = false;
                cfg.BridgeWholeDeviceMode = false;
                await _daemon.ApplyConfigAsync(cfg);
                HideVpsBridgeBanner();
            }
            else
            {
                cfg.VpsBridgeEnabled = true;
                await _daemon.ApplyConfigAsync(cfg);

                VpsBridgeProfile? active = cfg.VpsBridgeProfiles.FirstOrDefault(p => p.Id == cfg.ActiveVpsBridgeProfileId)
                    ?? cfg.VpsBridgeProfiles.FirstOrDefault();
                if (active is not null && !_daemon.BridgeManager.IsRunning)
                {
                    (bool ok, _, _, string msg) = await _daemon.StartBridgeWithModeAsync(active);
                    ShowVpsBridgeBanner(msg, isError: !ok, isSuccess: ok);
                }
            }
        }
        finally
        {
            VpsBridgeEnabledCheck.IsEnabled = true;
            RefreshAll();
        }
    }

    private async void AddVpsBridgeProfile_Click(object sender, RoutedEventArgs e)
    {
        AddVpsConfigDialog dlg = new() { Owner = this };
        if (dlg.ShowDialog() != true || dlg.CreatedProfile is null)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        cfg.VpsBridgeProfiles.Add(dlg.CreatedProfile);
        if (string.IsNullOrWhiteSpace(cfg.ActiveVpsBridgeProfileId))
        {
            cfg.ActiveVpsBridgeProfileId = dlg.CreatedProfile.Id;
        }

        await _daemon.ApplyConfigAsync(cfg);
        ShowVpsBridgeBanner($"Конфиг «{dlg.CreatedProfile.Name}» сохранён.", isSuccess: true);
        RefreshAll();
    }

    private async void EditVpsBridgeProfile_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string id)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        int idx = cfg.VpsBridgeProfiles.FindIndex(p => string.Equals(p.Id, id, StringComparison.Ordinal));
        if (idx < 0)
        {
            return;
        }

        VpsBridgeProfile existing = cfg.VpsBridgeProfiles[idx];
        AddVpsConfigDialog dlg = new(existing) { Owner = this };
        if (dlg.ShowDialog() != true || dlg.CreatedProfile is null)
        {
            return;
        }

        cfg.VpsBridgeProfiles[idx] = dlg.CreatedProfile;
        await _daemon.ApplyConfigAsync(cfg);

        bool wasActiveRunning = _daemon.BridgeManager.IsRunning &&
            string.Equals(_daemon.BridgeManager.ActiveProfileId, id, StringComparison.Ordinal);
        if (wasActiveRunning)
        {
            (bool ok, _, _, string msg) = await _daemon.StartBridgeWithModeAsync(dlg.CreatedProfile);
            ShowVpsBridgeBanner(msg, isError: !ok, isSuccess: ok);
        }
        else
        {
            ShowVpsBridgeBanner($"Конфиг «{dlg.CreatedProfile.Name}» обновлён.", isSuccess: true);
        }

        RefreshAll();
    }

    private async void SelectVpsBridgeProfile_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string id)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        VpsBridgeProfile? chosen = cfg.VpsBridgeProfiles.FirstOrDefault(p => string.Equals(p.Id, id, StringComparison.Ordinal));
        if (chosen is null)
        {
            return;
        }

        cfg.ActiveVpsBridgeProfileId = chosen.Id;
        await _daemon.ApplyConfigAsync(cfg);

        if (_daemon.BridgeManager.IsRunning || cfg.VpsBridgeEnabled)
        {
            (bool ok, _, _, string msg) = await _daemon.StartBridgeWithModeAsync(chosen);
            ShowVpsBridgeBanner(msg, isError: !ok, isSuccess: ok);
        }
        else
        {
            HideVpsBridgeBanner();
        }

        RefreshAll();
    }

    private async void RemoveVpsBridgeProfile_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string id)
        {
            return;
        }

        if (!EnsureAuthorizedForSensitiveChange("Удаление профиля моста VPS"))
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        cfg.VpsBridgeProfiles.RemoveAll(p => string.Equals(p.Id, id, StringComparison.Ordinal));
        if (string.Equals(cfg.ActiveVpsBridgeProfileId, id, StringComparison.Ordinal))
        {
            cfg.ActiveVpsBridgeProfileId = cfg.VpsBridgeProfiles.FirstOrDefault()?.Id;
            if (string.Equals(_daemon.BridgeManager.ActiveProfileId, id, StringComparison.Ordinal))
            {
                await _daemon.StopBridgeSafelyAsync();
            }
        }

        await _daemon.ApplyConfigAsync(cfg);
        HideVpsBridgeBanner();
        RefreshAll();
    }

    private async void ToggleVpsBridgeRun_Click(object sender, RoutedEventArgs e)
    {
        if (_daemon.BridgeManager.IsRunning)
        {
            ToggleVpsBridgeRunButton.IsEnabled = false;
            int sec = Math.Clamp(_daemon.ConfigSnapshot.BridgeDisconnectDelaySeconds, 0, 15);
            ShowVpsBridgeBanner(sec > 0
                ? $"Закрываю защищённые программы и жду {sec} с перед отключением VPN (защита от утечек)..."
                : "Закрываю защищённые программы перед отключением VPN...");
            try
            {
                await _daemon.StopBridgeSafelyAsync(onCountdownTick: remainingSec =>
                    Dispatcher.BeginInvoke(() => ShowVpsBridgeBanner(
                        $"Закрываю защищённые программы и жду {remainingSec} с перед отключением VPN (защита от утечек)...")));
                ShowVpsBridgeBanner("Локальный мост VPS и TUN остановлены (Kill Switch защитил активные программы).");
            }
            finally
            {
                ToggleVpsBridgeRunButton.IsEnabled = true;
                RefreshAll();
            }
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        VpsBridgeProfile? active = cfg.VpsBridgeProfiles.FirstOrDefault(p => string.Equals(p.Id, cfg.ActiveVpsBridgeProfileId, StringComparison.Ordinal))
            ?? cfg.VpsBridgeProfiles.FirstOrDefault();

        if (active is null)
        {
            ShowVpsBridgeBanner("Сначала добавьте конфиг AmneziaWG (.conf / vpn://), VLESS, SSH или прокси.", isError: true);
            return;
        }

        ToggleVpsBridgeRunButton.IsEnabled = false;
        ShowVpsBridgeBanner($"Подключаю «{active.Name}» ({VpsConfigParser.GetKindBadgeLabel(active.Kind)})...");
        try
        {
            (bool ok, _, _, string msg) = await _daemon.StartBridgeWithModeAsync(active);
            ShowVpsBridgeBanner(msg, isError: !ok, isSuccess: ok);
        }
        finally
        {
            ToggleVpsBridgeRunButton.IsEnabled = true;
            RefreshAll();
        }
    }

    private async void CheckVpsBridgeIp_Click(object sender, RoutedEventArgs e)
    {
        CheckVpsBridgeIpButton.IsEnabled = false;
        ShowVpsBridgeBanner("Проверяю внешний IP через локальный мост...");
        try
        {
            IpCheckResult res = await _daemon.BridgeManager.CheckBridgeExternalIpAsync();
            VpnGeoProfile? geo = _daemon.BridgeManager.LastBridgeGeo;
            string? proxyUrl = _daemon.BridgeManager.LocalHttpProxyUrl;
            if (res.Success && geo is null && !string.IsNullOrWhiteSpace(res.DetectedIp))
            {
                geo = await GeoIpLookup.LookupAsync(res.DetectedIp, CancellationToken.None, proxyUrl);
            }

            string text = res.Success
                ? $"Внешний IP через мост: {res.DetectedIp}" + (geo is not null ? $" ({geo.CountryCode}, {geo.CountryName}, TZ: {geo.IanaTimezone})" : string.Empty)
                : $"Проверка моста не удалась: {res.ErrorMessage}";
            ShowVpsBridgeBanner(text, isError: !res.Success, isSuccess: res.Success);
        }
        finally
        {
            CheckVpsBridgeIpButton.IsEnabled = true;
            RefreshAll();
        }
    }

    private async void DownloadBridgeEngines_Click(object sender, RoutedEventArgs e)
    {
        DownloadBridgeEnginesButton.IsEnabled = false;
        ShowVpsBridgeBanner("Скачивание awg-wireproxy, sing-box и wintun.dll (с проверкой SHA-256)...");
        try
        {
            string? proxyUrl = _daemon.BridgeManager.LocalHttpProxyUrl;
            (bool awgOk, _, string awgMsg) = await BridgeEngineDownloader.EnsureAwgWireproxyAsync(proxyUrl);
            (bool singOk, _, string singMsg) = await BridgeEngineDownloader.EnsureSingBoxAsync(proxyUrl);
            (bool wtOk, _, string wtMsg) = await BridgeEngineDownloader.EnsureWintunAsync(proxyUrl);
            string summary = $"Ядра ({BridgeEngineDownloader.GetEnginesDirectory()}): awg-wireproxy {(awgOk ? "OK" : awgMsg)} | sing-box {(singOk ? "OK" : singMsg)} | wintun {(wtOk ? "OK" : wtMsg)}";
            ShowVpsBridgeBanner(summary, isError: !(awgOk && singOk && wtOk), isSuccess: awgOk && singOk && wtOk);
        }
        finally
        {
            DownloadBridgeEnginesButton.IsEnabled = true;
            RefreshAll();
        }
    }

    private async void ConfigureBridgeApps_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Настройка приложений для локального моста VPS"))
        {
            return;
        }

        BridgeAppsDialog dlg = new(cfg.GuardedApps, cfg.BridgeApplyToAllApps) { Owner = this };
        if (dlg.ShowDialog() != true)
        {
            return;
        }

        cfg.BridgeApplyToAllApps = dlg.ApplyToAllApps;
        foreach (GuardedApp app in cfg.GuardedApps)
        {
            app.UseVpsBridge = dlg.SelectedAppIds.Contains(app.Id);
        }

        await _daemon.ApplyConfigAsync(cfg);
        ShowVpsBridgeBanner(
            cfg.BridgeApplyToAllApps
                ? $"Через мост идут все приложения ({cfg.GuardedApps.Count})."
                : $"Выбрано приложений для моста: {dlg.SelectedAppIds.Count} из {cfg.GuardedApps.Count}.",
            isSuccess: true);
        RefreshAll();
    }

    private async void BridgeStealthTunCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = BridgeStealthTunCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Выключение стелс-режима TUN-адаптера"))
        {
            BridgeStealthTunCheck.IsChecked = cfg.BridgeStealthTunMode;
            return;
        }

        cfg.BridgeStealthTunMode = desired;
        await _daemon.ApplyConfigAsync(cfg);

        if (_daemon.BridgeManager.IsTunActive)
        {
            ShowVpsBridgeBanner("Применяю режим стелс-адаптера к TUN (без утечек)...");
            (bool ok, string msg) = await _daemon.ReloadWholeDeviceTunIfActiveAsync();
            ShowVpsBridgeBanner(msg, isError: !ok, isSuccess: ok);
        }
        else
        {
            ShowVpsBridgeBanner(desired
                ? "Стелс-адаптер TUN включён (имя LocalNet, MTU 1500)."
                : "Стелс-адаптер TUN выключен (стандартное имя IpGuardTun).",
                isSuccess: true);
        }

        RefreshAll();
    }

    private async void ConfigureTunBypass_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Настройка исключений «Без VPN» в режиме всего ПК"))
        {
            return;
        }

        TunBypassAppsDialog dlg = new(cfg.BridgeTunBypassExes, cfg.GuardedApps) { Owner = this };
        if (dlg.ShowDialog() != true)
        {
            return;
        }

        cfg.BridgeTunBypassExes = dlg.SelectedExeNames.ToList();
        await _daemon.ApplyConfigAsync(cfg);

        if (_daemon.BridgeManager.IsTunActive)
        {
            ShowVpsBridgeBanner("Обновляю исключения TUN (без утечек)...");
            (bool ok, string msg) = await _daemon.ReloadWholeDeviceTunIfActiveAsync();
            ShowVpsBridgeBanner(
                ok ? $"Исключения прямого выхода обновлены ({cfg.BridgeTunBypassExes.Count})." : msg,
                isError: !ok,
                isSuccess: ok);
        }
        else
        {
            ShowVpsBridgeBanner($"Прямой выход без VPN: выбрано программ — {cfg.BridgeTunBypassExes.Count}.", isSuccess: true);
        }

        RefreshAll();
    }

    private async void BridgeWholeDeviceCheck_Click(object sender, RoutedEventArgs e)
    {
        bool desired = BridgeWholeDeviceCheck.IsChecked == true;
        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (!desired && cfg.ProtectionEnabled && !EnsureAuthorizedForSensitiveChange("Выключение режима «Весь трафик устройства» через мост VPS"))
        {
            BridgeWholeDeviceCheck.IsChecked = cfg.BridgeWholeDeviceMode;
            return;
        }

        BridgeWholeDeviceCheck.IsEnabled = false;
        try
        {
            if (desired)
            {
                VpsBridgeProfile? active = cfg.VpsBridgeProfiles.FirstOrDefault(p => string.Equals(p.Id, cfg.ActiveVpsBridgeProfileId, StringComparison.Ordinal))
                    ?? cfg.VpsBridgeProfiles.FirstOrDefault();

                if (!_daemon.BridgeManager.IsRunning && active is null)
                {
                    BridgeWholeDeviceCheck.IsChecked = false;
                    ShowVpsBridgeBanner("Сначала добавьте конфиг ниже, затем включите режим «Весь трафик устройства».", isError: true);
                    return;
                }

                string targetTunName = cfg.BridgeStealthTunMode ? "LocalNet" : "IpGuardTun";
                if (!_daemon.BridgeManager.IsRunning && active is not null)
                {
                    await _daemon.SetBridgeWholeDeviceModeAsync(true);
                    ShowVpsBridgeBanner($"Запускаю мост «{active.Name}» и TUN {targetTunName} для всего устройства...");
                    (bool ok, _, bool tunOk, string msg) = await _daemon.StartBridgeWithModeAsync(active);
                    ShowVpsBridgeBanner(msg, isError: !ok, isSuccess: ok && tunOk);
                }
                else
                {
                    ShowVpsBridgeBanner($"Переключаю весь трафик устройства на TUN {targetTunName} (без утечек)...");
                    (bool ok, bool tunOk, string msg) = await _daemon.SetBridgeWholeDeviceModeAsync(true);
                    ShowVpsBridgeBanner(msg, isError: !ok && !_daemon.BridgeManager.IsRunning, isSuccess: tunOk);
                }
            }
            else
            {
                int sec = Math.Clamp(cfg.BridgeDisconnectDelaySeconds, 0, 15);
                ShowVpsBridgeBanner(sec > 0
                    ? $"Закрываю защищённые программы и жду {sec} с перед отключением «Весь трафик устройства»..."
                    : "Закрываю защищённые программы перед отключением «Весь трафик устройства»...");
                (bool ok, _, string msg) = await _daemon.SetBridgeWholeDeviceModeAsync(
                    false,
                    onCountdownTick: remainingSec => Dispatcher.BeginInvoke(() => ShowVpsBridgeBanner(
                        $"Закрываю защищённые программы и жду {remainingSec} с перед отключением «Весь трафик устройства»...")));
                ShowVpsBridgeBanner(msg, isError: !ok, isSuccess: ok);
            }
        }
        finally
        {
            BridgeWholeDeviceCheck.IsEnabled = true;
            RefreshAll();
        }
    }

    private void ConfigureTelegramProxy_Click(object sender, RoutedEventArgs e)
    {
        if (!_daemon.BridgeManager.IsRunning || _daemon.BridgeManager.ListenPort <= 0)
        {
            ShowVpsBridgeBanner("Сначала нажмите «Подключить», чтобы поднять локальный порт моста для Telegram.", isError: true);
            return;
        }

        int socksPort = _daemon.BridgeManager.SocksListenPort;
        string deepLink = socksPort > 0
            ? $"tg://socks?server=127.0.0.1&port={socksPort}"
            : $"tg://http?server=127.0.0.1&port={_daemon.BridgeManager.ListenPort}";

        try
        {
            Process.Start(new ProcessStartInfo(deepLink) { UseShellExecute = true });
            string label = socksPort > 0 ? $"SOCKS5 127.0.0.1:{socksPort}" : $"HTTP 127.0.0.1:{_daemon.BridgeManager.ListenPort}";
            ShowVpsBridgeBanner($"Открыто окно подключения прокси в Telegram ({label}) — нажмите «Подключить» в самом Telegram (настраивается один раз, порт постоянный).", isSuccess: true);
        }
        catch (Exception ex)
        {
            ShowVpsBridgeBanner($"Не удалось открыть ссылку {deepLink}: {ex.Message}", isError: true);
        }
    }

    private void OnDiagnosticEntryAdded(DiagnosticLogEntry entry)
    {
        if (entry.Severity == DiagnosticSeverity.Error)
        {
            _ = Dispatcher.BeginInvoke(UpdateHeaderErrorBadge);
        }
    }

    private void UpdateHeaderErrorBadge()
    {
        int errs = AppDiagnosticsLog.ErrorCount;
        if (errs > 0)
        {
            HeaderErrorBadge.Visibility = Visibility.Visible;
            HeaderErrorCountText.Text = errs > 99 ? "99+" : errs.ToString();
        }
        else
        {
            HeaderErrorBadge.Visibility = Visibility.Collapsed;
        }
    }

    private void OpenDiagnosticsLogs_Click(object sender, RoutedEventArgs e)
    {
        DiagnosticsLogWindow win = new(_daemon) { Owner = this };
        win.Show();
    }

    private void OpenClaudeBenchmark_Click(object sender, RoutedEventArgs e)
    {
        ClaudeBenchmarkWindow win = new(_daemon) { Owner = this };
        win.Show();
    }

    private async void OpenVpnSettings_Click(object sender, RoutedEventArgs e)
    {
        GuardConfig cfg = _daemon.ConfigSnapshot;
        VpnBridgeSettingsDialog dlg = new(cfg) { Owner = this };
        if (dlg.ShowDialog() != true)
        {
            return;
        }

        bool weakeningSecurity = cfg.ProtectionEnabled &&
            ((cfg.BridgeSoftKillSwitch && !dlg.BridgeSoftKillSwitch) ||
             dlg.BridgeDisconnectDelaySeconds < cfg.BridgeDisconnectDelaySeconds);
        if (weakeningSecurity && !EnsureAuthorizedForSensitiveChange("Ослабление KillSwitch или уменьшение таймера отключения моста"))
        {
            return;
        }

        bool dnsChanged =
            !string.Equals(cfg.BridgePrimaryDns, dlg.BridgePrimaryDns, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(cfg.BridgeSecondaryDns, dlg.BridgeSecondaryDns, StringComparison.OrdinalIgnoreCase) ||
            !cfg.BridgeDnsBypassIps.SequenceEqual(dlg.BridgeDnsBypassIps, StringComparer.OrdinalIgnoreCase);

        bool startupChanged =
            cfg.StartWithWindows != dlg.StartWithWindows ||
            cfg.StartMinimizedToTray != dlg.StartMinimizedToTray;

        if (startupChanged && ElevationHelper.IsAdministrator())
        {
            string exePath = Environment.ProcessPath ?? string.Empty;
            if (!ElevationHelper.SetAutoStartScheduledTask(dlg.StartWithWindows, exePath, out string? taskErr, dlg.StartMinimizedToTray))
            {
                ShowVpsBridgeBanner($"Не удалось обновить автозапуск: {taskErr}", isError: true);
            }
        }
        else if (startupChanged && !ElevationHelper.IsAdministrator())
        {
            ShowVpsBridgeBanner("Настройки автозапуска сохранены, но для задачи Windows без UAC нужен запуск от администратора.");
        }

        cfg.StartWithWindows = dlg.StartWithWindows;
        cfg.StartMinimizedToTray = dlg.StartMinimizedToTray;
        cfg.BridgeAutoConnectOnStart = dlg.BridgeAutoConnectOnStart;
        cfg.AutoCheckUpdates = dlg.AutoCheckUpdates;
        cfg.EnableFileLogging = dlg.EnableFileLogging;
        cfg.BridgeSoftKillSwitch = dlg.BridgeSoftKillSwitch;
        cfg.BridgeDisconnectDelaySeconds = dlg.BridgeDisconnectDelaySeconds;
        cfg.BridgePrimaryDns = dlg.BridgePrimaryDns;
        cfg.BridgeSecondaryDns = dlg.BridgeSecondaryDns;
        cfg.BridgeDnsBypassIps = dlg.BridgeDnsBypassIps;

        await _daemon.ApplyConfigAsync(cfg);

        if (dnsChanged && _daemon.BridgeManager.IsTunActive)
        {
            ShowVpsBridgeBanner("Применяю новые DNS-настройки к TUN (без утечек)...");
            (bool ok, string msg) = await _daemon.ReloadWholeDeviceTunIfActiveAsync();
            ShowVpsBridgeBanner(msg, isError: !ok, isSuccess: ok);
        }
        else
        {
            ShowVpsBridgeBanner(
                $"Настройки VPN сохранены (пауза: {cfg.BridgeDisconnectDelaySeconds} с, DNS: {cfg.BridgePrimaryDns}" +
                (string.IsNullOrWhiteSpace(cfg.BridgeSecondaryDns) ? "" : $", {cfg.BridgeSecondaryDns}") +
                ").",
                isSuccess: true);
        }

        RefreshAll();
    }
}
