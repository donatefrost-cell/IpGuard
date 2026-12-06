using System.Text;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using IpGuard.Models;
using IpGuard.Services;

namespace IpGuard.UI;

public partial class InterceptWindow : Window
{
    private enum InterceptMode
    {
        IfeoPreLaunch,
        InProcessPreLaunch,
        RestoreFromTray,
        OpenUrl,
        SiteBlocked
    }

    private readonly InterceptMode _mode;
    private readonly InterceptInvocation? _invocation;
    private readonly ConfigStore? _configStore;
    private readonly GuardDaemon? _daemon;
    private readonly Action? _onAllowedRestore;
    private readonly Action? _onFinished;
    private readonly GuardedApp _app;
    private readonly string _extraArgs;
    private readonly string? _targetUrl;
    private readonly string? _sourceAppExe;
    private readonly string? _blockedSiteDomain;
    private readonly string? _blockedClientProcess;
    private bool _hasCleanBrowserOption;
    private readonly string _pipeName = Environment.GetEnvironmentVariable("IPGUARD_PIPE_NAME") is { Length: > 0 } envPipe
        ? envPipe
        : IpcPipeServer.DefaultPipeName;

    // Mode 1: IFEO pre-launch interception (separate non-elevated process)
    public InterceptWindow(InterceptInvocation invocation, ConfigStore configStore, GuardedApp app)
    {
        InitializeComponent();
        _mode = InterceptMode.IfeoPreLaunch;
        _invocation = invocation;
        _configStore = configStore;
        _app = app;
        _extraArgs = invocation.ExtraArgs ?? string.Empty;

        AppNameText.Text = $"{app.DisplayName} ({app.ExeName})";
        ShowUrlBadgeIfPresent(ProcessLauncher.ExtractUrlFromArgs(_extraArgs));
        Loaded += async (_, _) => await RunCheckAsync();
    }

    // Mode 2: In-process restore verification when a guarded app is brought back from tray / background
    public InterceptWindow(
        GuardDaemon daemon,
        GuardedApp app,
        Action onAllowedRestore,
        Action onFinished)
    {
        InitializeComponent();
        _mode = InterceptMode.RestoreFromTray;
        _daemon = daemon;
        _app = app;
        _extraArgs = string.Empty;
        _onAllowedRestore = onAllowedRestore;
        _onFinished = onFinished;

        AppNameText.Text = $"{app.DisplayName} ({app.ExeName}) • Возврат из фона";
        Loaded += async (_, _) => await RunCheckAsync();
        Closed += (_, _) => _onFinished?.Invoke();
    }

    // Mode 3: In-process ETW/watcher interception (zero-flash for MSIX apps like Claude Desktop)
    public InterceptWindow(
        GuardDaemon daemon,
        GuardedApp app,
        string extraArgs,
        Action onFinished)
    {
        InitializeComponent();
        _mode = InterceptMode.InProcessPreLaunch;
        _daemon = daemon;
        _app = app;
        _extraArgs = extraArgs ?? string.Empty;
        _onFinished = onFinished;

        AppNameText.Text = $"{app.DisplayName} ({app.ExeName})";
        ShowUrlBadgeIfPresent(ProcessLauncher.ExtractUrlFromArgs(_extraArgs));
        Loaded += async (_, _) => await RunCheckAsync();
        Closed += (_, _) => _onFinished?.Invoke();
    }

    // Mode 4: Standalone URL interception (--open-url <url>)
    public InterceptWindow(string targetUrl, ConfigStore configStore, string? sourceAppExe = null)
    {
        InitializeComponent();
        _mode = InterceptMode.OpenUrl;
        _targetUrl = targetUrl;
        _sourceAppExe = sourceAppExe;
        _configStore = configStore;
        _extraArgs = string.Empty;
        string? browserPath = ConfigStore.FindDefaultBrowserPath();
        _app = new GuardedApp
        {
            Id = "url-guard",
            DisplayName = browserPath is null ? "Браузер" : Path.GetFileNameWithoutExtension(browserPath),
            ExeName = browserPath is null ? "browser.exe" : Path.GetFileName(browserPath),
            ExecutablePath = browserPath ?? string.Empty,
            Enabled = true
        };

        AppNameText.Text = !string.IsNullOrWhiteSpace(sourceAppExe)
            ? $"Ссылка из {sourceAppExe} → чистый браузер"
            : "Проверка IP перед переходом по ссылке";
        ShowUrlBadgeIfPresent(targetUrl);
        Loaded += async (_, _) => await RunCheckAsync();
    }

    // Mode 5: Per-site proxy block notification inside any browser
    public InterceptWindow(GuardDaemon daemon, SiteBlockEvent blockEvent, Action onFinished)
    {
        InitializeComponent();
        _mode = InterceptMode.SiteBlocked;
        _daemon = daemon;
        _extraArgs = string.Empty;
        _onFinished = onFinished;
        string domain = blockEvent.MatchedDomain ?? blockEvent.Host;
        _blockedSiteDomain = domain;
        _blockedClientProcess = blockEvent.ClientProcessName;
        _targetUrl = $"https://{blockEvent.Host}";
        _hasCleanBrowserOption = !string.IsNullOrWhiteSpace(ConfigStore.FindDefaultCleanAiBrowserPath());
        _app = new GuardedApp
        {
            Id = "site-guard",
            DisplayName = domain,
            ExeName = "browser",
            Enabled = true
        };

        AppNameText.Text = $"Сайт в браузере • {domain}";
        ShowUrlBadgeIfPresent(_targetUrl);
        Closed += (_, _) => _onFinished?.Invoke();

        bool isPolicyBlock = blockEvent.IsBrowserPolicyBlock || ProcessLauncher.IsYandexBrowserExe(blockEvent.ClientProcessName);
        string hintText = isPolicyBlock
            ? $"{blockEvent.Reason}"
            : $"{blockEvent.Reason}\n\nВключите нужный VPN и нажмите «Проверить IP снова», либо разрешите {domain} на 10 мин по коду.";

        SetBlockedState(new IpcResponse
        {
            Ok = true,
            Allowed = false,
            IsBrowserPolicyBlock = blockEvent.IsBrowserPolicyBlock,
            DetectedIp = blockEvent.DetectedIp,
            ExpectedIps = [.. blockEvent.ExpectedIps],
            ErrorMessage = hintText
        });
    }

    private void ShowUrlBadgeIfPresent(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return;
        }

        UrlPreviewText.Text = $"Ссылка: {url}";
        UrlPreviewBorder.Visibility = Visibility.Visible;
    }

    private async Task RunCheckAsync(string? pinCode = null, bool allowOnce = false)
    {
        SetCheckingState();

        if (_mode == InterceptMode.RestoreFromTray)
        {
            IpcResponse restoreResp = await _daemon!.HandleWindowRestoreCheckAsync(_app.Id, pinCode, allowOnce);
            if (restoreResp.Allowed)
            {
                SetAllowedState(restoreResp.DetectedIp);
                await Task.Delay(180);
                _onAllowedRestore?.Invoke();
                Close();
                return;
            }

            SetBlockedState(restoreResp, isWrongPin: allowOnce && !string.IsNullOrEmpty(pinCode));
            return;
        }

        if (_mode == InterceptMode.InProcessPreLaunch)
        {
            IpcResponse launchResp = await _daemon!.HandleLaunchRequestAsync(_app.Id, pinCode, allowOnce);
            if (launchResp.Allowed)
            {
                SetAllowedState(launchResp.DetectedIp);
                await Task.Delay(180);
                LaunchEnvironmentOptions envOpts = new(launchResp.VpnTimezone, launchResp.MaskAppGeoAndWebRtc, launchResp.ForceEnglishBrowserUi, launchResp.IcuTimezoneDir, ProxyServerUrl: launchResp.BridgeProxyUrl);
                if (!ProcessLauncher.Launch(_app, _app.ExecutablePath, _extraArgs, out string? launchError, envOpts))
                {
                    SetBlockedState(new IpcResponse
                    {
                        Ok = false,
                        Allowed = false,
                        DetectedIp = launchResp.DetectedIp,
                        ExpectedIps = launchResp.ExpectedIps,
                        ErrorMessage = launchError ?? "Не удалось запустить приложение."
                    });
                    return;
                }

                Close();
                return;
            }

            SetBlockedState(launchResp, isWrongPin: allowOnce && !string.IsNullOrEmpty(pinCode));
            return;
        }

        if (_mode == InterceptMode.OpenUrl)
        {
            await RunOpenUrlCheckAsync(pinCode, allowOnce);
            return;
        }

        if (_mode == InterceptMode.SiteBlocked)
        {
            string domain = _blockedSiteDomain ?? _app.DisplayName;
            if (allowOnce && !string.IsNullOrEmpty(pinCode))
            {
                if (_daemon!.AllowSiteTemporarilyWithPin(domain, pinCode, TimeSpan.FromMinutes(10), out string? pinErr))
                {
                    SetAllowedState(null, $"Доступ к {domain} открыт на 10 мин — обновите страницу в браузере.");
                    await Task.Delay(950);
                    Close();
                    return;
                }

                SetBlockedState(new IpcResponse
                {
                    Ok = true,
                    Allowed = false,
                    DetectedIp = _daemon.LastIpCheck?.DetectedIp,
                    ExpectedIps = _daemon.ConfigSnapshot.AllowedIps,
                    ErrorMessage = pinErr ?? "Неверный код доступа."
                }, isWrongPin: true);
                return;
            }

            SiteAccessDecision decision = await _daemon!.VerifySiteAccessAsync(domain, CancellationToken.None, forceFresh: true, clientProcessName: _blockedClientProcess);
            if (decision.Allowed)
            {
                SetAllowedState(decision.DetectedIp, $"Внешний IP {decision.DetectedIp} подтверждён — обновите страницу в браузере.");
                await Task.Delay(900);
                Close();
                return;
            }

            SetBlockedState(new IpcResponse
            {
                Ok = true,
                Allowed = false,
                IsBrowserPolicyBlock = decision.IsBrowserPolicyBlock,
                DetectedIp = decision.DetectedIp,
                ExpectedIps = [.. decision.ExpectedIps],
                ErrorMessage = decision.IsBrowserPolicyBlock
                    ? (decision.Reason ?? "Яндекс Браузер скрыт от этого сайта.")
                    : $"{decision.Reason ?? "IP не совпадает."}\n\nВключите нужный VPN и нажмите «Проверить IP снова», либо разрешите {domain} на 10 мин по коду."
            });
            return;
        }

        // IFEO pre-launch (separate process)
        IpcResponse? response = await IpcPipeClient.SendAsync(new IpcRequest
        {
            Action = IpcAction.RequestLaunch,
            AppId = _invocation!.AppId,
            PinCode = pinCode,
            AllowOnce = allowOnce
        }, _pipeName);

        if (response is null)
        {
            response = await EvaluateLocallyWithoutDaemonAsync(pinCode, allowOnce);
            if (response.Allowed)
            {
                if (ElevationHelper.IsAdministrator())
                {
                    IfeoManager ifeo = new();
                    ifeo.DisarmApp(_app.ExeName);
                    new WindowsFirewallManager().UnblockApp(_app.Id);
                }
                else
                {
                    IfeoManager ifeo = new();
                    if (ifeo.IsArmed(_app.ExeName))
                    {
                        string launchArgs = $"--daemon-and-launch {_app.Id}";
                        if (!string.IsNullOrWhiteSpace(_extraArgs))
                        {
                            string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(_extraArgs));
                            launchArgs += $" --launch-args-b64 {b64}";
                        }

                        bool started = ElevationHelper.RelaunchElevated(launchArgs);
                        if (!started)
                        {
                            SetBlockedState(new IpcResponse
                            {
                                Ok = true,
                                Allowed = false,
                                DetectedIp = response.DetectedIp,
                                ExpectedIps = response.ExpectedIps,
                                ErrorMessage = "Фоновая служба IpGuard не запущена, а права администратора не выданы. Запустите IpGuard с правами администратора."
                            });
                            return;
                        }

                        SetAllowedState(response.DetectedIp);
                        await Task.Delay(220);
                        Close();
                        return;
                    }
                }
            }
        }

        if (response.Allowed)
        {
            SetAllowedState(response.DetectedIp);
            await Task.Delay(200);
            LaunchEnvironmentOptions envOpts = new(response.VpnTimezone, response.MaskAppGeoAndWebRtc, response.ForceEnglishBrowserUi, response.IcuTimezoneDir, ProxyServerUrl: response.BridgeProxyUrl);
            if (!ProcessLauncher.Launch(_app, _invocation.RawTargetExe, _extraArgs, out string? launchError, envOpts))
            {
                SetBlockedState(new IpcResponse
                {
                    Ok = false,
                    Allowed = false,
                    DetectedIp = response.DetectedIp,
                    ExpectedIps = response.ExpectedIps,
                    ErrorMessage = launchError ?? "Не удалось запустить приложение."
                });
                return;
            }

            Close();
            return;
        }

        SetBlockedState(response, isWrongPin: allowOnce && !string.IsNullOrEmpty(pinCode));
    }

    private async Task RunOpenUrlCheckAsync(string? pinCode, bool allowOnce)
    {
        IpcResponse? response = await IpcPipeClient.SendAsync(new IpcRequest
        {
            Action = IpcAction.RequestOpenUrl,
            Url = _targetUrl,
            SourceAppExe = _sourceAppExe,
            PinCode = pinCode,
            AllowOnce = allowOnce
        }, _pipeName);

        if (response is null)
        {
            response = await EvaluateLocallyWithoutDaemonAsync(pinCode, allowOnce);
            GuardConfig cfg = _configStore!.LoadOrCreateDefault();
            bool isGuarded = GuardDaemon.IsGuardedUrl(_targetUrl, cfg.GetEffectiveGuardedDomains());
            bool routeToClean = isGuarded || GuardDaemon.IsCleanBrowserSourceApp(_sourceAppExe, cfg.CleanBrowserSourceApps);
            string? regularBrowser = !string.IsNullOrWhiteSpace(cfg.PreferredLinkBrowserPath) && File.Exists(cfg.PreferredLinkBrowserPath)
                ? cfg.PreferredLinkBrowserPath
                : ConfigStore.FindDefaultBrowserPath();
            string? cleanBrowser = !string.IsNullOrWhiteSpace(cfg.ProtectedSitesBrowserPath) &&
                                   File.Exists(cfg.ProtectedSitesBrowserPath) &&
                                   !ProcessLauncher.IsYandexBrowserExe(cfg.ProtectedSitesBrowserPath)
                ? cfg.ProtectedSitesBrowserPath
                : ConfigStore.FindDefaultCleanAiBrowserPath();
            string? targetBrowser = routeToClean && !string.IsNullOrWhiteSpace(cleanBrowser)
                ? cleanBrowser
                : regularBrowser;
            bool useIsolated = routeToClean &&
                               cfg.UseIsolatedProfileForProtectedSites &&
                               !ProcessLauncher.IsYandexBrowserExe(targetBrowser);

            response.TargetBrowserPath = targetBrowser;
            response.IsGuardedUrl = isGuarded;
            response.UseIsolatedBrowserProfile = useIsolated;
            response.VpnTimezone = cfg.LastVpnIanaTimezone;
            response.MaskAppGeoAndWebRtc = useIsolated || cfg.MaskAppGeoAndWebRtc;
            response.ForceEnglishBrowserUi = useIsolated || cfg.ForceEnglishBrowserUi;
            response.IcuTimezoneDir = (useIsolated || cfg.MaskAppGeoAndWebRtc)
                ? IcuTimezoneOverride.EnsureOverrideDirectory(cfg.LastVpnIanaTimezone)
                : null;
        }

        if (response.Allowed)
        {
            SetAllowedState(response.DetectedIp);
            await Task.Delay(180);
            string? userDataDir = response.UseIsolatedBrowserProfile
                ? ProcessLauncher.GetIsolatedAiBrowserProfileDir()
                : null;
            LaunchEnvironmentOptions envOpts = new(
                response.VpnTimezone,
                response.MaskAppGeoAndWebRtc,
                response.ForceEnglishBrowserUi,
                response.IcuTimezoneDir,
                userDataDir);
            if (!ProcessLauncher.LaunchUrlInBrowser(response.TargetBrowserPath, _targetUrl!, envOpts, out string? urlError))
            {
                SetBlockedState(new IpcResponse
                {
                    Ok = false,
                    Allowed = false,
                    DetectedIp = response.DetectedIp,
                    ExpectedIps = response.ExpectedIps,
                    ErrorMessage = urlError ?? "Не удалось открыть ссылку в браузере."
                });
                return;
            }

            Close();
            return;
        }

        SetBlockedState(response, isWrongPin: allowOnce && !string.IsNullOrEmpty(pinCode));
    }

    private async Task<IpcResponse> EvaluateLocallyWithoutDaemonAsync(string? pinCode, bool allowOnce)
    {
        GuardConfig cfg = _configStore!.LoadOrCreateDefault();
        string? icuDir = cfg.MaskAppGeoAndWebRtc
            ? IcuTimezoneOverride.EnsureOverrideDirectory(cfg.LastVpnIanaTimezone)
            : null;
        if (!cfg.ProtectionEnabled || (_mode != InterceptMode.OpenUrl && !_app.Enabled))
        {
            return new IpcResponse
            {
                Ok = true,
                Allowed = true,
                ExpectedIps = cfg.AllowedIps,
                VpnTimezone = cfg.LastVpnIanaTimezone,
                IcuTimezoneDir = icuDir,
                MaskAppGeoAndWebRtc = cfg.MaskAppGeoAndWebRtc,
                ForceEnglishBrowserUi = cfg.ForceEnglishBrowserUi
            };
        }

        if (allowOnce && !string.IsNullOrEmpty(pinCode))
        {
            bool validPin = !cfg.HasPin || PinHasher.Verify(pinCode, cfg.PinHash, cfg.PinSalt);
            return new IpcResponse
            {
                Ok = true,
                Allowed = validPin,
                ExpectedIps = cfg.AllowedIps,
                VpnTimezone = cfg.LastVpnIanaTimezone,
                IcuTimezoneDir = icuDir,
                MaskAppGeoAndWebRtc = cfg.MaskAppGeoAndWebRtc,
                ForceEnglishBrowserUi = cfg.ForceEnglishBrowserUi,
                ErrorMessage = validPin ? null : "Неверный код доступа."
            };
        }

        using HttpIpChecker checker = new();
        IpCheckResult check = await checker.CheckAsync();
        bool allowed = check.Success && cfg.AllowedIps.Any(ip =>
            string.Equals(ip.Trim(), check.DetectedIp?.Trim(), StringComparison.OrdinalIgnoreCase));

        return new IpcResponse
        {
            Ok = true,
            Allowed = allowed,
            DetectedIp = check.DetectedIp,
            ExpectedIps = cfg.AllowedIps,
            VpnTimezone = cfg.LastVpnIanaTimezone,
            IcuTimezoneDir = icuDir,
            MaskAppGeoAndWebRtc = cfg.MaskAppGeoAndWebRtc,
            ForceEnglishBrowserUi = cfg.ForceEnglishBrowserUi,
            ErrorMessage = allowed
                ? null
                : (check.Success
                    ? $"Текущий IP ({check.DetectedIp}) не совпадает с разрешённым."
                    : check.ErrorMessage)
        };
    }

    private static readonly Geometry CheckingGeometry = Geometry.Parse(
        "M12,2A10,10 0 1,0 22,12A10,10 0 0,0 12,2M12,6A1,1 0 0,1 13,7V11.58L16.24,13.45A1,1 0 1,1 15.24,15.18L11.5,13A1,1 0 0,1 11,12.13V7A1,1 0 0,1 12,6Z");

    private static readonly Geometry AllowedGeometry = Geometry.Parse(
        "M9,16.17L4.83,12L3.41,13.41L9,19L21,7L19.59,5.59L9,16.17Z");

    private static readonly Geometry BlockedGeometry = Geometry.Parse(
        "M18,8H17V6A5,5 0 0,0 7,6V8H6A2,2 0 0,0 4,10V20A2,2 0 0,0 6,22H18A2,2 0 0,0 20,20V10A2,2 0 0,0 18,8M8.9,6A3.1,3.1 0 0,1 12,2.9A3.1,3.1 0 0,1 15.1,6V8H8.9V6Z");

    private void SetCheckingState()
    {
        RootBorder.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(37, 45, 64));
        StatusBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(23, 32, 51));
        StatusBadge.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(36, 50, 77));
        StatusIconPath.Data = CheckingGeometry;
        StatusIconPath.Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(147, 197, 253));
        HeaderTitle.Text = _mode switch
        {
            InterceptMode.RestoreFromTray => "Проверяю IP перед возвратом...",
            InterceptMode.OpenUrl => "Проверяю IP перед открытием ссылки...",
            _ => "Проверяю IP перед запуском..."
        };
        DetailMessageText.Text = "Сверяю внешний IP с разрешённым адресом VPS...";
        IpComparisonGrid.Visibility = Visibility.Collapsed;
        ActionButtonsGrid.Visibility = Visibility.Collapsed;
        PinErrorText.Visibility = Visibility.Collapsed;
    }

    private void SetAllowedState(string? ip, string? customDetail = null)
    {
        RootBorder.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(16, 185, 129));
        StatusBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(13, 38, 30));
        StatusBadge.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(25, 74, 59));
        StatusIconPath.Data = AllowedGeometry;
        StatusIconPath.Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(52, 211, 153));
        HeaderTitle.Text = "IP подтверждён — открываю";
        DetailMessageText.Text = customDetail ?? (_mode == InterceptMode.OpenUrl
            ? (string.IsNullOrWhiteSpace(ip) ? "Открываю ссылку..." : $"Внешний IP {ip} подтверждён. Открываю ссылку...")
            : (string.IsNullOrWhiteSpace(ip) ? $"Открываю {_app.DisplayName}..." : $"Внешний IP {ip} совпадает. Открываю {_app.DisplayName}..."));
        IpComparisonGrid.Visibility = Visibility.Collapsed;
        ActionButtonsGrid.Visibility = Visibility.Collapsed;
        OpenInCleanBrowserButton.Visibility = Visibility.Collapsed;
        PinPanel.Visibility = Visibility.Collapsed;
    }

    private void SetBlockedState(IpcResponse response, bool isWrongPin = false)
    {
        RootBorder.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(239, 68, 68));
        StatusBadge.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(56, 21, 27));
        StatusBadge.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(105, 34, 45));
        StatusIconPath.Data = BlockedGeometry;
        StatusIconPath.Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(248, 113, 113));
        bool isPolicyBlock = response.IsBrowserPolicyBlock;
        bool ipMatches = !string.IsNullOrWhiteSpace(response.DetectedIp) &&
                         response.ExpectedIps.Any(ip => string.Equals(ip.Trim(), response.DetectedIp.Trim(), StringComparison.OrdinalIgnoreCase));

        HeaderTitle.Text = isPolicyBlock
            ? $"{_app.DisplayName} скрыт от Яндекс Браузера"
            : _mode switch
            {
                InterceptMode.OpenUrl => "Переход по ссылке заблокирован",
                InterceptMode.SiteBlocked => $"Доступ к {_app.DisplayName} закрыт",
                _ => $"Вход в {_app.DisplayName} закрыт"
            };
        DetailMessageText.Text = response.ErrorMessage ?? "Включите нужный VPS и повторите проверку.";

        CurrentIpText.Text = string.IsNullOrWhiteSpace(response.DetectedIp)
            ? "Нет сети / Kill Switch"
            : response.DetectedIp;
        CurrentIpText.Foreground = (System.Windows.Media.Brush)FindResource(ipMatches ? "EmeraldBrush" : "CrimsonBrush");
        ExpectedIpText.Text = response.ExpectedIps.Count > 0
            ? string.Join(", ", response.ExpectedIps)
            : "Не задан";

        IpComparisonGrid.Visibility = Visibility.Visible;
        ActionButtonsGrid.Visibility = Visibility.Visible;
        RetryCheckButton.Visibility = isPolicyBlock && ipMatches
            ? Visibility.Collapsed
            : Visibility.Visible;
        OpenInCleanBrowserButton.Visibility = _mode == InterceptMode.SiteBlocked && _hasCleanBrowserOption
            ? Visibility.Visible
            : Visibility.Collapsed;

        if (isWrongPin)
        {
            PinPanel.Visibility = Visibility.Visible;
            PinErrorText.Text = response.ErrorMessage ?? "Неверный код доступа.";
            PinErrorText.Visibility = Visibility.Visible;
            PinInputBox.SelectAll();
            WindowChromeHelper.ForceFocusInput(this, PinInputBox);
        }
    }

    private async void RetryCheck_Click(object sender, RoutedEventArgs e)
    {
        await RunCheckAsync();
    }

    private void TogglePinPanel_Click(object sender, RoutedEventArgs e)
    {
        PinPanel.Visibility = PinPanel.Visibility == Visibility.Visible
            ? Visibility.Collapsed
            : Visibility.Visible;

        if (PinPanel.Visibility == Visibility.Visible)
        {
            WindowChromeHelper.ForceFocusInput(this, PinInputBox);
        }
    }

    private async void AllowOnceWithPin_Click(object sender, RoutedEventArgs e)
    {
        string pin = PinInputBox.Password;
        if (string.IsNullOrWhiteSpace(pin))
        {
            PinErrorText.Text = "Введите код доступа.";
            PinErrorText.Visibility = Visibility.Visible;
            return;
        }

        await RunCheckAsync(pinCode: pin, allowOnce: true);
    }

    private async void DisableAllWithPin_Click(object sender, RoutedEventArgs e)
    {
        string pin = PinInputBox.Password;
        if (string.IsNullOrWhiteSpace(pin))
        {
            PinErrorText.Text = "Введите код доступа.";
            PinErrorText.Visibility = Visibility.Visible;
            return;
        }

        if (_daemon is not null)
        {
            if (!_daemon.DisableProtectionWithPin(pin, out string? error))
            {
                PinErrorText.Text = error ?? "Неверный код доступа.";
                PinErrorText.Visibility = Visibility.Visible;
                return;
            }

            SetAllowedState(null);
            await Task.Delay(180);
            if (_mode == InterceptMode.RestoreFromTray)
            {
                _onAllowedRestore?.Invoke();
            }
            else if (_mode == InterceptMode.InProcessPreLaunch)
            {
                ProcessLauncher.Launch(_app, _app.ExecutablePath, _extraArgs, out _);
            }

            Close();
            return;
        }

        IpcResponse? resp = await IpcPipeClient.SendAsync(new IpcRequest
        {
            Action = IpcAction.DisableProtectionWithPin,
            PinCode = pin
        }, _pipeName);

        if (resp is null)
        {
            GuardConfig cfg = _configStore!.LoadOrCreateDefault();
            if (cfg.HasPin && !PinHasher.Verify(pin, cfg.PinHash, cfg.PinSalt))
            {
                PinErrorText.Text = "Неверный код доступа.";
                PinErrorText.Visibility = Visibility.Visible;
                return;
            }

            cfg.ProtectionEnabled = false;
            _configStore.Save(cfg);
            if (!ElevationHelper.IsAdministrator())
            {
                ElevationHelper.RelaunchElevated("--emergency-unlock");
                Close();
                return;
            }

            new IfeoManager().DisarmAllOwned(cfg.GuardedApps);
            new WindowsFirewallManager().UnblockAllOwned();
            PrivacyIsolationManager privacyIsolation = new();
            foreach (GuardedApp guardedApp in cfg.GuardedApps)
            {
                privacyIsolation.RemoveIsolation(guardedApp);
            }

            SystemGeoShield geoShield = new();
            bool ownedDns = cfg.OwnedDnsSmhnrPolicy;
            geoShield.ApplyDnsLeakProtection(false, ref ownedDns);
            cfg.OwnedDnsSmhnrPolicy = ownedDns;
            bool ownedPac = cfg.OwnedAutoConfigUrl;
            string? prevPac = cfg.PreviousAutoConfigUrl;
            SiteGuardProxy.CleanupOwnedSystemPac(ref ownedPac, ref prevPac);
            new HostsSiteBlocker().ClearBlockedDomains();
            cfg.OwnedAutoConfigUrl = ownedPac;
            cfg.PreviousAutoConfigUrl = prevPac;

            bool ownedManual = cfg.OwnedManualSystemProxy;
            bool prevManualEnabled = cfg.PreviousManualProxyEnabled;
            string? prevManualServer = cfg.PreviousManualProxyServer;
            string? prevManualOverride = cfg.PreviousManualProxyOverride;
            SiteGuardProxy.CleanupOwnedSystemProxy(ref ownedManual, ref prevManualEnabled, ref prevManualServer, ref prevManualOverride);
            cfg.OwnedManualSystemProxy = ownedManual;
            cfg.PreviousManualProxyEnabled = prevManualEnabled;
            cfg.PreviousManualProxyServer = prevManualServer;
            cfg.PreviousManualProxyOverride = prevManualOverride;
            _configStore.Save(cfg);
        }
        else if (!resp.Ok)
        {
            PinErrorText.Text = resp.ErrorMessage ?? "Неверный код доступа.";
            PinErrorText.Visibility = Visibility.Visible;
            return;
        }

        SetAllowedState(null);
        await Task.Delay(180);
        if (_mode == InterceptMode.OpenUrl)
        {
            GuardConfig cfg = _configStore!.LoadOrCreateDefault();
            ProcessLauncher.LaunchUrlInBrowser(cfg.PreferredLinkBrowserPath, _targetUrl!, null, out _);
        }
        else if (_mode != InterceptMode.SiteBlocked)
        {
            ProcessLauncher.Launch(_app, _invocation?.RawTargetExe, _extraArgs, out _);
        }

        Close();
    }

    private async void PinInputBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            await RunCheckAsync(pinCode: PinInputBox.Password, allowOnce: true);
        }
        else if (e.Key == Key.Escape)
        {
            Close();
        }
    }

    private async void OpenInCleanBrowser_Click(object sender, RoutedEventArgs e)
    {
        if (_daemon is null || string.IsNullOrWhiteSpace(_targetUrl))
        {
            return;
        }

        SetCheckingState();
        (bool launched, string? err, IpcResponse? blocked) = await _daemon.TryLaunchCleanAiBrowserForUrlAsync(_targetUrl);
        if (launched)
        {
            SetAllowedState(_daemon.LastIpCheck?.DetectedIp, "Открываю в чистом изолированном браузере…");
            await Task.Delay(300);
            Close();
            return;
        }

        SetBlockedState(blocked ?? new IpcResponse
        {
            Ok = true,
            Allowed = false,
            DetectedIp = _daemon.LastIpCheck?.DetectedIp,
            ExpectedIps = _daemon.ConfigSnapshot.AllowedIps,
            ErrorMessage = err ?? "Не удалось открыть чистый браузер."
        });
    }

    private void Close_Click(object sender, RoutedEventArgs e)
    {
        Close();
    }
}
