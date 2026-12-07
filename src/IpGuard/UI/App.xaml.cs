using System.Text;
using System.Windows;
using IpGuard.Models;
using IpGuard.Resources;
using IpGuard.Services;
using Microsoft.Win32;

namespace IpGuard.UI;

public partial class App : System.Windows.Application
{
    private ConfigStore? _configStore;
    private HttpIpChecker? _ipChecker;
    private IfeoManager? _ifeoManager;
    private WindowsFirewallManager? _firewallManager;
    private GuardDaemon? _daemon;
    private IpcPipeServer? _pipeServer;
    private TrayManager? _trayManager;
    private MainWindow? _mainWindow;
    private WindowsWindowInspector? _windowInspector;
    private WindowFocusGuard? _focusGuard;
    private VpnClickGuard? _vpnClickGuard;
    private ProcessStartWatcher? _processStartWatcher;
    private SiteGuardProxy? _siteGuardProxy;
    private Timer? _vpnPidRefreshTimer;
    private readonly Dictionary<string, InterceptWindow> _activeRestoreWindows = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, InterceptWindow> _activePreLaunchWindows = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, InterceptWindow> _activeSiteBlockWindows = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _lastSiteBalloonUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _lastSitePopupClosedUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _guardianSpawnLock = new();
    private SiteCheckToast? _activeSiteToast;
    private EventWaitHandle? _cleanExitSignal;
    private volatile bool _cleanShutdownCompleted;
    private volatile bool _startedMinimized;
    private DateTime _daemonStartedUtc;
    private int _emergencyCleanupRan;
    private readonly string _pipeName = Environment.GetEnvironmentVariable("IPGUARD_PIPE_NAME") is { Length: > 0 } envPipe
        ? envPipe
        : IpcPipeServer.DefaultPipeName;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += (_, exArgs) =>
        {
            AppDiagnosticsLog.LogException("UI", exArgs.Exception, "Необработанное исключение UI");
            exArgs.Handled = true;
            EmergencyCleanupOnCrash();
            Shutdown(1);
        };
        AppDomain.CurrentDomain.UnhandledException += (_, exArgs) =>
        {
            if (exArgs.ExceptionObject is Exception ex)
            {
                AppDiagnosticsLog.LogException("System", ex, "Критическое исключение домена");
            }

            EmergencyCleanupOnCrash();
        };
        TaskScheduler.UnobservedTaskException += (_, taskArgs) =>
        {
            AppDiagnosticsLog.LogException("System", taskArgs.Exception, "Неотслеженная ошибка фоновой задачи");
            taskArgs.SetObserved();
        };
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            if (!_cleanShutdownCompleted)
            {
                EmergencyCleanupOnCrash();
            }
        };

        string rawCmd = Environment.CommandLine;
        _configStore = new ConfigStore();

        // 1. IFEO pre-launch interception mode (runs non-elevated asInvoker -> 0 UAC popups!)
        InterceptInvocation? invocation = IfeoManager.ParseInterceptCommandLine(rawCmd);
        if (invocation is not null)
        {
            await RunInterceptModeAsync(invocation);
            return;
        }

        // 2. Link interception mode (--open-url <url>, runs non-elevated asInvoker -> 0 UAC popups!)
        string? openUrlArg = GetArgValue(e.Args, "--open-url");
        if (!string.IsNullOrWhiteSpace(openUrlArg))
        {
            GuardConfig cfg = _configStore.LoadOrCreateDefault();
            string? callerExe = ProcessLauncher.DetectLinkCallerExeName(Environment.ProcessId);
            bool isCleanSourceApp = GuardDaemon.IsCleanBrowserSourceApp(callerExe, cfg.CleanBrowserSourceApps);
            bool isGuarded = GuardDaemon.IsGuardedUrl(openUrlArg, cfg.GetEffectiveGuardedDomains());

            if (cfg.RouteOnlyGuardedLinks && !isGuarded && !isCleanSourceApp)
            {
                string? regularBrowser = !string.IsNullOrWhiteSpace(cfg.PreferredLinkBrowserPath) && File.Exists(cfg.PreferredLinkBrowserPath)
                    ? cfg.PreferredLinkBrowserPath
                    : ConfigStore.FindDefaultBrowserPath();
                if (ProcessLauncher.LaunchUrlInBrowser(regularBrowser, openUrlArg, envOptions: null, out _))
                {
                    Shutdown(0);
                    return;
                }
            }

            InterceptWindow urlWindow = new(openUrlArg, _configStore, callerExe);
            urlWindow.Closed += (_, _) => Shutdown(0);
            urlWindow.Show();
            return;
        }

        // 3. Emergency unlock mode
        if (e.Args.Any(a => string.Equals(a, "--emergency-unlock", StringComparison.OrdinalIgnoreCase)))
        {
            RunEmergencyUnlock();
            return;
        }

        bool minimized = e.Args.Any(a => string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase));
        bool noElevate = e.Args.Any(a => string.Equals(a, "--no-elevate", StringComparison.OrdinalIgnoreCase));
        string? daemonLaunchAppId = GetArgValue(e.Args, "--daemon-and-launch");
        string daemonLaunchArgs = DecodeBase64Arg(GetArgValue(e.Args, "--launch-args-b64"));

        // 4. Single-instance check: if daemon already running, forward command & exit.
        IpcResponse? ping = await IpcPipeClient.SendAsync(new IpcRequest { Action = IpcAction.Ping }, _pipeName, connectTimeoutMs: 300);
        if (ping is { Ok: true })
        {
            if (!string.IsNullOrWhiteSpace(daemonLaunchAppId))
            {
                IpcResponse? launchResp = await IpcPipeClient.SendAsync(new IpcRequest
                {
                    Action = IpcAction.RequestLaunch,
                    AppId = daemonLaunchAppId
                }, _pipeName);
                if (launchResp is { Allowed: true })
                {
                    GuardConfig cfg = _configStore.LoadOrCreateDefault();
                    GuardedApp? target = cfg.GuardedApps.FirstOrDefault(a => a.Id == daemonLaunchAppId);
                    if (target is not null)
                    {
                        LaunchEnvironmentOptions envOpts = new(launchResp.VpnTimezone, launchResp.MaskAppGeoAndWebRtc, launchResp.ForceEnglishBrowserUi, launchResp.IcuTimezoneDir, ProxyServerUrl: launchResp.BridgeProxyUrl);
                        ProcessLauncher.Launch(target, target.ExecutablePath, daemonLaunchArgs, out _, envOpts);
                    }
                }
            }
            else if (!minimized)
            {
                await IpcPipeClient.SendAsync(new IpcRequest { Action = IpcAction.ShowWindow }, _pipeName);
            }

            Shutdown(0);
            return;
        }

        // 5. Elevate once if needed so daemon can manage HKLM IFEO keys and Windows Firewall rules.
        if (!ElevationHelper.IsAdministrator() && !noElevate)
        {
            string forwardArgs = string.Join(" ", e.Args.Select(QuoteIfNeeded));
            if (ElevationHelper.RelaunchElevated(forwardArgs))
            {
                Shutdown(0);
                return;
            }
        }

        await StartDaemonAndUiAsync(minimized, daemonLaunchAppId, daemonLaunchArgs);
    }

    private async Task RunInterceptModeAsync(InterceptInvocation invocation)
    {
        GuardConfig cfg = _configStore!.LoadOrCreateDefault();
        GuardedApp? app = cfg.GuardedApps.FirstOrDefault(a =>
            string.Equals(a.Id, invocation.AppId, StringComparison.OrdinalIgnoreCase));

        if (app is null)
        {
            Shutdown(0);
            return;
        }

        if (invocation.IsAutostart)
        {
            if (cfg.ProtectionEnabled && cfg.BlockGuardedAutostart)
            {
                Shutdown(0);
                return;
            }

            IpcResponse? resp = await IpcPipeClient.SendAsync(new IpcRequest
            {
                Action = IpcAction.RequestLaunch,
                AppId = app.Id
            }, _pipeName);

            if (resp is null)
            {
                using HttpIpChecker localChecker = new();
                IpCheckResult check = await localChecker.CheckAsync();
                bool ok = !cfg.ProtectionEnabled || !app.Enabled ||
                          (check.Success && cfg.AllowedIps.Any(ip => string.Equals(ip.Trim(), check.DetectedIp?.Trim(), StringComparison.OrdinalIgnoreCase)));
                if (!ok)
                {
                    Shutdown(0);
                    return;
                }

                if (ElevationHelper.IsAdministrator())
                {
                    new IfeoManager().DisarmApp(app.ExeName);
                    new WindowsFirewallManager().UnblockApp(app.Id);
                    LaunchEnvironmentOptions fallbackEnv = new(
                        cfg.LastVpnIanaTimezone,
                        cfg.MaskAppGeoAndWebRtc,
                        cfg.ForceEnglishBrowserUi,
                        cfg.MaskAppGeoAndWebRtc ? IcuTimezoneOverride.EnsureOverrideDirectory(cfg.LastVpnIanaTimezone) : null);
                    ProcessLauncher.Launch(app, invocation.RawTargetExe, invocation.ExtraArgs, out _, fallbackEnv);
                }

                Shutdown(0);
                return;
            }

            if (resp.Allowed)
            {
                LaunchEnvironmentOptions envOpts = new(resp.VpnTimezone, resp.MaskAppGeoAndWebRtc, resp.ForceEnglishBrowserUi, resp.IcuTimezoneDir);
                ProcessLauncher.Launch(app, invocation.RawTargetExe, invocation.ExtraArgs, out _, envOpts);
            }

            Shutdown(0);
            return;
        }

        InterceptWindow window = new(invocation, _configStore, app);
        window.Closed += (_, _) => Shutdown(0);
        window.Show();
    }

    private void RunEmergencyUnlock()
    {
        GuardConfig cfg = _configStore!.LoadOrCreateDefault();
        if (cfg.HasPin)
        {
            bool ok = PinDialog.VerifyPin(
                null,
                pin => PinHasher.Verify(pin, cfg.PinHash, cfg.PinSalt),
                "Аварийное снятие защиты",
                "Введите код доступа для отключения всех блокировок IpGuard.");
            if (!ok)
            {
                Shutdown(1);
                return;
            }
        }

        if (!ElevationHelper.IsAdministrator())
        {
            ElevationHelper.RelaunchElevated("--emergency-unlock");
            Shutdown(0);
            return;
        }

        new IfeoManager().DisarmAllOwned(cfg.GuardedApps);
        new WindowsFirewallManager().UnblockAllOwned();
        PrivacyIsolationManager privacyIsolation = new();
        foreach (GuardedApp app in cfg.GuardedApps)
        {
            privacyIsolation.RemoveIsolation(app);
        }
        SystemGeoShield geoShield = new();
        bool ownedDns = cfg.OwnedDnsSmhnrPolicy;
        geoShield.ApplyDnsLeakProtection(false, ref ownedDns);
        cfg.OwnedDnsSmhnrPolicy = ownedDns;
        string? origTz = cfg.OriginalWindowsTimezoneId;
        string? origGeo = cfg.OriginalWindowsGeoId;
        geoShield.ApplyOsGeoSync(false, null, ref origTz, ref origGeo);
        cfg.OriginalWindowsTimezoneId = origTz;
        cfg.OriginalWindowsGeoId = origGeo;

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

        cfg.ProtectionEnabled = false;
        _configStore.Save(cfg);
        System.Windows.MessageBox.Show("Все блокировки IpGuard (перехват запуска, файрвол, прокси сайтов, DNS/гео-защита и изоляция) сняты, защита выключена.", "IpGuard", MessageBoxButton.OK, MessageBoxImage.Information);
        Shutdown(0);
    }

    private async Task StartDaemonAndUiAsync(bool minimized, string? daemonLaunchAppId, string daemonLaunchArgs)
    {
        bool isAutomatedScreenshotRun =
            !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("IPGUARD_SCREENSHOT_PATH")) ||
            !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("IPGUARD_TAB2_SCREENSHOT_PATH")) ||
            !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("IPGUARD_TAB3_SCREENSHOT_PATH")) ||
            !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("IPGUARD_TAB4_SCREENSHOT_PATH")) ||
            !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("IPGUARD_TAB4_BRIDGE_SCREENSHOT_PATH")) ||
            !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("IPGUARD_ADD_DIALOG_SCREENSHOT_PATH"));

        _daemonStartedUtc = DateTime.UtcNow;
        _startedMinimized = minimized;
        _ipChecker = new HttpIpChecker();
        _ifeoManager = new IfeoManager();
        _firewallManager = new WindowsFirewallManager();
        AutostartBlocker autostartBlocker = new();
        PrivacyIsolationManager privacyIsolation = new();
        _windowInspector = new WindowsWindowInspector();
        HostsSiteBlocker? hostsSiteBlocker = null;
        if (!isAutomatedScreenshotRun)
        {
            _siteGuardProxy = new SiteGuardProxy((host, clientProc, ct) =>
                _daemon!.VerifySiteAccessAsync(host, ct, forceFresh: false, clientProcessName: clientProc));
            _siteGuardProxy.SiteBlocked += OnSiteBlocked;
            _siteGuardProxy.SiteAllowedDetailed += evt => _daemon?.LogSiteAllowed(evt);
            _siteGuardProxy.ActiveTunnelCountChanged += _ => _vpnClickGuard?.SyncHookState();
            hostsSiteBlocker = new HostsSiteBlocker();
        }

        GuardConfig startupCfg = _configStore!.LoadOrCreateDefault();
        AppDiagnosticsLog.SetFileLogging(startupCfg.EnableFileLogging);
        if (startupCfg.SyncWindowsTimezoneToVpn)
        {
            startupCfg.SyncWindowsTimezoneToVpn = false;
            _configStore.Save(startupCfg);
        }

        _daemon = new GuardDaemon(
            _configStore!,
            _ipChecker,
            _ifeoManager,
            firewallManager: _firewallManager,
            windowInspector: _windowInspector,
            autostartBlocker: autostartBlocker,
            privacyIsolationManager: privacyIsolation,
            trayGhostSweeper: () =>
            {
                TrayGhostCleaner.SweepDeadIcons();
                _ = Task.Run(async () =>
                {
                    await Task.Delay(150).ConfigureAwait(false);
                    TrayGhostCleaner.SweepDeadIcons();
                    await Task.Delay(250).ConfigureAwait(false);
                    TrayGhostCleaner.SweepDeadIcons();
                });
            },
            siteGuardProxy: _siteGuardProxy,
            hostsSiteBlocker: hostsSiteBlocker);

        if (!minimized || isAutomatedScreenshotRun)
        {
            _ = EnsureMainWindow();
        }

        _trayManager = new TrayManager(
            onOpenRequested: () => Dispatcher.BeginInvoke(() => EnsureMainWindow().ShowAndActivate()),
            onRefreshIpRequested: () => _ = _daemon.RefreshIpNowAsync(),
            onExitRequested: () => Dispatcher.BeginInvoke(RequestExitFromUi));

        _daemon.IpStatusUpdated += _ => Dispatcher.BeginInvoke(UpdateTrayVisual);
        _daemon.StateChanged += () => Dispatcher.BeginInvoke(() =>
        {
            UpdateTrayVisual();
            RefreshVpnGuardState();
            if (!isAutomatedScreenshotRun)
            {
                GuardConfig snap = _daemon.ConfigSnapshot;
                if (snap.ProtectionEnabled && snap.SiteGuardEnabled)
                {
                    EnsureCleanupGuardianSpawned();
                }
            }
        });
        _daemon.AppKilledOnIpChange += (appName, ipLabel) => Dispatcher.BeginInvoke(() =>
        {
            if (_startedMinimized && DateTime.UtcNow - _daemonStartedUtc < TimeSpan.FromSeconds(12))
            {
                return;
            }

            _trayManager.ShowBalloon(
                "IpGuard закрыл приложение",
                $"{appName}: закрыто, IP изменился ({ipLabel}).",
                System.Windows.Forms.ToolTipIcon.Warning);
        });
        _daemon.VpnPreClickClosedApps += (vpnName, count) => Dispatcher.BeginInvoke(() =>
        {
            if (_daemon?.ConfigSnapshot.QuietNotifications == true)
            {
                return;
            }

            _trayManager.ShowBalloon(
                "VPN-щит сработал",
                $"Перед переключением {vpnName} закрыты защищённые приложения ({count}).",
                System.Windows.Forms.ToolTipIcon.Info);
        });
        _daemon.SiteAllowedVerified += (domain, ip) =>
        {
            if (!isAutomatedScreenshotRun)
            {
                OnSiteAllowedVerified(domain, ip);
            }
        };

        _focusGuard = new WindowFocusGuard();
        _focusGuard.GuardedWindowActivated += OnGuardedWindowActivated;
        _focusGuard.GuardedWindowHidden += OnGuardedWindowHidden;
        _focusGuard.VpnWindowActivityChanged += visible => _vpnClickGuard?.NotifyVpnWindowVisibilityChanged(visible);
        _focusGuard.Start();

        if (!isAutomatedScreenshotRun)
        {
            _vpnClickGuard = new VpnClickGuard(
                shouldInterceptVpnActions: () => _daemon.HasAnyRunningNonBypassedGuardedApp() && _daemon.IsVpnCurrentlyConnected(),
                confirmAndPrepareForVpnActionAsync: ConfirmAndPrepareForVpnActionOnUiAsync);
            _vpnClickGuard.Install();

            _processStartWatcher = new ProcessStartWatcher(exe => _daemon.IsUnexpectedLaunchCandidate(exe));
            _processStartWatcher.WatchedProcessStarted += OnWatchedProcessStarted;
            _processStartWatcher.Start();

            if (!string.IsNullOrWhiteSpace(Environment.ProcessPath))
            {
                LinkHandlerRegistrar.Register(Environment.ProcessPath);
            }
        }

        SystemEvents.SessionEnding += OnSessionEnding;

        _pipeServer = new IpcPipeServer(async req =>
        {
            if (req.Action == IpcAction.ShowWindow)
            {
                await Dispatcher.InvokeAsync(() => EnsureMainWindow().ShowAndActivate());
                return new IpcResponse { Ok = true, ProtectionEnabled = _daemon.ConfigSnapshot.ProtectionEnabled };
            }

            return await _daemon.HandleIpcRequestAsync(req);
        }, _pipeName);
        _pipeServer.Start();

        await _daemon.StartAsync();
        UpdateTrayVisual();
        RefreshVpnGuardState();

        if (!isAutomatedScreenshotRun &&
            startupCfg.BridgeAutoConnectOnStart &&
            startupCfg.VpsBridgeProfiles.Count > 0 &&
            !_daemon.BridgeManager.IsRunning)
        {
            VpsBridgeProfile? autoProfile = startupCfg.VpsBridgeProfiles.FirstOrDefault(p =>
                string.Equals(p.Id, startupCfg.ActiveVpsBridgeProfileId, StringComparison.Ordinal))
                ?? startupCfg.VpsBridgeProfiles.FirstOrDefault();
            if (autoProfile is not null)
            {
                _ = Task.Run(async () =>
                {
                    await Task.Delay(700).ConfigureAwait(false);
                    if (!_cleanShutdownCompleted && _daemon is not null && !_daemon.BridgeManager.IsRunning)
                    {
                        (bool ok, _, _, string msg) = await _daemon.StartBridgeWithModeAsync(autoProfile).ConfigureAwait(false);
                        AppDiagnosticsLog.Log(ok ? DiagnosticSeverity.Info : DiagnosticSeverity.Warning, "Bridge", $"Автоподключение моста: {msg}");
                    }
                });
            }
        }

        if (!isAutomatedScreenshotRun && startupCfg.AutoCheckUpdates)
        {
            _ = Task.Run(async () =>
            {
                await Task.Delay(3500).ConfigureAwait(false);
                if (_cleanShutdownCompleted || _daemon is null)
                {
                    return;
                }

                try
                {
                    GitHubUpdateChecker checker = new();
                    UpdateCheckResult update = await checker.CheckLatestAsync().ConfigureAwait(false);
                    if (update.Success && update.UpdateAvailable)
                    {
                        AppDiagnosticsLog.LogInfo("System", $"Доступно обновление IpGuard v{update.LatestVersion} (установлена v{update.CurrentVersion}).");
                        _ = Dispatcher.BeginInvoke(() => _trayManager?.ShowBalloon(
                            "Доступно обновление IpGuard",
                            $"Вышла версия v{update.LatestVersion}. Обновить можно во вкладке «Доп. функции».",
                            System.Windows.Forms.ToolTipIcon.Info));
                    }
                }
                catch
                {
                    // Ignore startup update check error.
                }
            });
        }

        if (!isAutomatedScreenshotRun && ElevationHelper.IsAdministrator())
        {
            _ = Task.Run(async () =>
            {
                await Task.Delay(3000).ConfigureAwait(false);
                if (!_cleanShutdownCompleted && _daemon is not null)
                {
                    GuardConfig snap = _daemon.ConfigSnapshot;
                    if (snap.ProtectionEnabled && snap.SiteGuardEnabled)
                    {
                        EnsureCleanupGuardianSpawned();
                    }
                }
            });
        }

        if (_vpnClickGuard is not null)
        {
            _vpnPidRefreshTimer = new Timer(_ => RefreshVpnGuardState(), null, TimeSpan.FromSeconds(15), TimeSpan.FromSeconds(15));
        }

        if (!string.IsNullOrWhiteSpace(daemonLaunchAppId))
        {
            IpcResponse launchResp = await _daemon.HandleLaunchRequestAsync(daemonLaunchAppId, null, bypassOnce: false);
            if (launchResp.Allowed)
            {
                GuardConfig cfg = _daemon.ConfigSnapshot;
                GuardedApp? app = cfg.GuardedApps.FirstOrDefault(a => a.Id == daemonLaunchAppId);
                if (app is not null)
                {
                    LaunchEnvironmentOptions envOpts = new(launchResp.VpnTimezone, launchResp.MaskAppGeoAndWebRtc, launchResp.ForceEnglishBrowserUi, launchResp.IcuTimezoneDir, ProxyServerUrl: launchResp.BridgeProxyUrl);
                    ProcessLauncher.Launch(app, app.ExecutablePath, daemonLaunchArgs, out _, envOpts);
                }
            }
        }

        if (!minimized || isAutomatedScreenshotRun)
        {
            EnsureMainWindow().ShowAndActivate();
        }
    }

    private MainWindow EnsureMainWindow()
    {
        if (_mainWindow is null)
        {
            _mainWindow = new MainWindow(_daemon!, _ifeoManager!, _firewallManager!, RequestExitFromUi);
            MainWindow = _mainWindow;
        }

        return _mainWindow;
    }

    private void EnsureCleanupGuardianSpawned()
    {
        if (_cleanShutdownCompleted || _cleanExitSignal is not null || !ElevationHelper.IsAdministrator())
        {
            return;
        }

        lock (_guardianSpawnLock)
        {
            if (_cleanShutdownCompleted || _cleanExitSignal is not null)
            {
                return;
            }

            _cleanExitSignal = CleanupGuardian.SpawnForCurrentProcess(Environment.ProcessPath);
        }
    }

    private void OnGuardedWindowHidden(string exeName, nint hwnd)
    {
        if (_daemon is null)
        {
            return;
        }

        _daemon.OnGuardedWindowHidden(exeName);
        _ = Task.Run(async () =>
        {
            await Task.Delay(100).ConfigureAwait(false);
            if (_daemon is not null)
            {
                await _daemon.OnNetworkOrTimerTickAsync().ConfigureAwait(false);
            }
        });
    }

    private async Task<bool> ConfirmAndPrepareForVpnActionOnUiAsync(string vpnName)
    {
        if (_daemon is null)
        {
            return true;
        }

        return await Dispatcher.InvokeAsync(() =>
        {
            IReadOnlyList<string> runningApps = _daemon.GetRunningNonBypassedGuardedAppNames();
            if (runningApps.Count == 0 || !_daemon.IsVpnCurrentlyConnected())
            {
                return true;
            }

            GuardConfig cfg = _daemon.ConfigSnapshot;
            bool needPin = cfg.RequirePinForVpnAction && cfg.HasPin;

            VpnActionConfirmDialog dlg = new(
                vpnName,
                runningApps,
                needPin,
                (string pin, out string? error) => _daemon.VerifyPinWithError(pin, out error),
                () => _daemon.PrepareForVpnActionAsync(vpnName),
                safetyDelaySeconds: Math.Clamp(cfg.VpnActionDelaySeconds, 0, 15));

            return dlg.ShowDialog() == true;
        });
    }

    private void OnWatchedProcessStarted(string exeName, int pid, string? parentExeName, string? commandLine)
    {
        if (_daemon is null)
        {
            return;
        }

        (GuardedApp App, string ExtraArgs)? intercepted = _daemon.TryInterceptUnexpectedLaunch(exeName, pid, commandLine, parentExeName);
        if (intercepted is null)
        {
            return;
        }

        (GuardedApp app, string extraArgs) = intercepted.Value;
        Dispatcher.BeginInvoke(() =>
        {
            if (_activePreLaunchWindows.TryGetValue(app.Id, out InterceptWindow? existing))
            {
                existing.Activate();
                return;
            }

            InterceptWindow win = new(
                _daemon,
                app,
                extraArgs,
                onFinished: () => _activePreLaunchWindows.Remove(app.Id));
            _activePreLaunchWindows[app.Id] = win;
            win.Show();
            win.Activate();
        });
    }

    private void OnGuardedWindowActivated(string exeName, nint hwnd)
    {
        if (_daemon is null || _windowInspector is null || !WindowsWindowInspector.IsValidWindow(hwnd))
        {
            return;
        }

        (GuardedApp App, bool UseHideInsteadOfMinimize)? intercept = _daemon.ShouldInterceptWindow(exeName);
        if (intercept is null)
        {
            _daemon.OnGuardedWindowShown(exeName);
            return;
        }

        (GuardedApp app, bool useHide) = intercept.Value;

        // Hide (when restored from tray) or minimize (when IP mismatched while open) immediately before IP check.
        if (useHide)
        {
            _windowInspector.HideWindow(hwnd);
        }
        else
        {
            _windowInspector.MinimizeWindow(hwnd);
        }

        if (_activeRestoreWindows.TryGetValue(app.Id, out InterceptWindow? existing))
        {
            existing.Activate();
            return;
        }

        InterceptWindow lockWindow = new(
            _daemon,
            app,
            onAllowedRestore: () => _windowInspector.RestoreAndFocusWindow(hwnd),
            onFinished: () => _activeRestoreWindows.Remove(app.Id));

        _activeRestoreWindows[app.Id] = lockWindow;
        lockWindow.Show();
        lockWindow.Activate();
    }

    private void OnSiteAllowedVerified(string domain, string detectedIp)
    {
        if (_daemon is null)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (cfg.QuietNotifications || !cfg.ShowSiteCheckBanner)
        {
            return;
        }

        Dispatcher.BeginInvoke(() =>
        {
            if (_activeSiteToast is { IsLoaded: true })
            {
                _activeSiteToast.UpdateNotification(domain, detectedIp);
                return;
            }

            SiteCheckToast toast = new(domain, detectedIp, () =>
            {
                _activeSiteToast = null;
            });
            _activeSiteToast = toast;
            toast.Show();
        });
    }

    private void OnSiteBlocked(SiteBlockEvent evt)
    {
        if (_daemon is null)
        {
            return;
        }

        string domainKey = evt.MatchedDomain ?? evt.Host;
        bool isBrowserClient = SiteGuardProxy.IsBrowserProcessName(evt.ClientProcessName);
        string logKey = isBrowserClient
            ? $"browser:{domainKey}"
            : $"app:{(evt.ClientProcessName ?? "other").ToLowerInvariant()}:{domainKey}";
        TimeSpan logCooldown = isBrowserClient ? TimeSpan.FromSeconds(10) : TimeSpan.FromSeconds(60);

        DateTime now = DateTime.UtcNow;
        bool shouldLog;
        lock (_lastSiteBalloonUtc)
        {
            shouldLog = !_lastSiteBalloonUtc.TryGetValue(logKey, out DateTime prev) ||
                        (now - prev) >= logCooldown;
            if (shouldLog)
            {
                _lastSiteBalloonUtc[logKey] = now;
            }
        }

        if (shouldLog)
        {
            _daemon.LogSiteBlocked(evt);
        }

        // Background desktop apps (e.g., ChatGPT.exe, Claude.exe) are blocked silently via 403 + Hosts,
        // never popping up browser warnings or Action Center balloons.
        if (!isBrowserClient)
        {
            return;
        }

        if (_startedMinimized && DateTime.UtcNow - _daemonStartedUtc < TimeSpan.FromSeconds(12))
        {
            return;
        }

        Dispatcher.BeginInvoke(() =>
        {
            (int _, string? fgProc, string fgTitle) = WindowsWindowInspector.GetForegroundWindowInfo();
            bool isFgBrowser = !string.IsNullOrWhiteSpace(fgProc) && SiteGuardProxy.IsBrowserProcessName(fgProc);
            bool fgMatchesClient = string.IsNullOrWhiteSpace(evt.ClientProcessName) ||
                                   string.Equals(fgProc, evt.ClientProcessName, StringComparison.OrdinalIgnoreCase);
            bool titleMatches = isFgBrowser && SiteGuardProxy.DoesWindowTitleMatchDomain(fgTitle, domainKey);
            bool isNewTab = isFgBrowser && SiteGuardProxy.IsBlankOrNewTabTitle(fgTitle);

            if (!isFgBrowser || !fgMatchesClient || (!titleMatches && !isNewTab))
            {
                return;
            }

            if (_activeSiteBlockWindows.Count > 0)
            {
                return;
            }

            string popupGroupKey = GuardDaemon.ResolveSiteNotificationGroupKey(domainKey);
            TimeSpan popupCooldown = evt.IsBrowserPolicyBlock
                ? TimeSpan.FromSeconds(60)
                : (titleMatches ? TimeSpan.FromSeconds(20) : TimeSpan.FromSeconds(45));
            if (_lastSitePopupClosedUtc.TryGetValue(popupGroupKey, out DateTime closedAt) &&
                DateTime.UtcNow - closedAt < popupCooldown)
            {
                return;
            }

            InterceptWindow win = new(_daemon, evt, onFinished: () =>
            {
                _activeSiteBlockWindows.Remove(popupGroupKey);
                _lastSitePopupClosedUtc[popupGroupKey] = DateTime.UtcNow;
            });
            _activeSiteBlockWindows[popupGroupKey] = win;
            win.Show();
            win.Activate();
        });
    }

    private void OnSessionEnding(object sender, SessionEndingEventArgs e)
    {
        _daemon?.OnSystemSessionEnding();
        _daemon?.ShutdownSiteGuard();
    }

    public void ShowTrayHint(string title, string message)
    {
        if (_daemon?.ConfigSnapshot.QuietNotifications == true)
        {
            return;
        }

        _trayManager?.ShowBalloon(title, message);
    }

    private void UpdateTrayVisual()
    {
        if (_daemon is null || _trayManager is null)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        IpCheckResult? ip = _daemon.LastIpCheck;
        bool ipOk = ip is { Success: true } && _daemon.IsIpAllowed(ip.DetectedIp);

        ShieldVisualState state = !cfg.ProtectionEnabled
            ? ShieldVisualState.Inactive
            : (ipOk ? ShieldVisualState.ArmedOk : ShieldVisualState.ArmedMismatch);

        string ipText = ip is null ? "..." : (ip.Success ? ip.DetectedIp ?? "?" : "нет сети");
        string statusText = cfg.ProtectionEnabled ? "Защита ВКЛ" : "Защита ВЫКЛ";
        _trayManager.UpdateState(state, $"IpGuard: {statusText} | IP: {ipText}");
        _vpnClickGuard?.SyncHookState();
    }

    private void RequestExitFromUi()
    {
        if (_daemon is null)
        {
            Shutdown(0);
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        if (cfg.ProtectionEnabled)
        {
            if (cfg.HasPin)
            {
                MainWindow owner = EnsureMainWindow();
                owner.ShowAndActivate();
                bool ok = PinDialog.VerifyPin(
                    owner,
                    (string pin, out string? error) => _daemon.DisableProtectionForExitWithPin(pin, out error),
                    "Выход из IpGuard",
                    "На время выхода замки будут сняты, а при следующем запуске защита включится сама. Введите секретный код.");
                if (!ok)
                {
                    return;
                }
            }
            else
            {
                _daemon.DisableProtectionForExitWithPin(string.Empty, out _);
            }
        }

        if (_mainWindow is not null)
        {
            _mainWindow.PrepareForRealExit();
            _mainWindow.Close();
        }

        CleanupAndShutdown();
    }

    private void RefreshVpnGuardState()
    {
        if (_daemon is null)
        {
            return;
        }

        GuardConfig cfg = _daemon.ConfigSnapshot;
        bool vpnGuardActive = cfg.ProtectionEnabled && cfg.VpnGuardEnabled;
        if (_vpnClickGuard is not null)
        {
            _vpnClickGuard.Enabled = vpnGuardActive;
            if (vpnGuardActive)
            {
                _vpnClickGuard.RefreshVpnClientPids(cfg.VpnClients);
            }
        }

        _focusGuard?.SetVpnExeNames(vpnGuardActive
            ? cfg.VpnClients.Where(v => v.Enabled).Select(v => v.ExeName)
            : []);

        if (_processStartWatcher is not null)
        {
            List<string> watched = cfg.ProtectionEnabled
                ? cfg.GuardedApps.Where(a => a.Enabled).Select(a => a.ExeName).ToList()
                : [];
            _processStartWatcher.SetWatchedExeNames(watched);
            _focusGuard?.SetWatchedExeNames(watched);
        }

        _vpnClickGuard?.SyncHookState();
    }

    private void EmergencyCleanupOnCrash()
    {
        if (_daemon is null || Interlocked.Exchange(ref _emergencyCleanupRan, 1) != 0)
        {
            return;
        }

        try
        {
            _daemon.ShutdownSiteGuard();
        }
        catch
        {
            CleanupGuardian.CleanupNetworkLocks(_configStore);
        }
    }

    private void CleanupAndShutdown()
    {
        _cleanShutdownCompleted = true;
        SystemEvents.SessionEnding -= OnSessionEnding;
        _vpnPidRefreshTimer?.Dispose();
        _vpnPidRefreshTimer = null;
        _processStartWatcher?.Dispose();
        _processStartWatcher = null;
        _vpnClickGuard?.Dispose();
        _vpnClickGuard = null;
        _focusGuard?.Dispose();
        _focusGuard = null;
        _pipeServer?.Dispose();
        _pipeServer = null;
        _daemon?.ShutdownSiteGuard();
        _siteGuardProxy?.Dispose();
        _siteGuardProxy = null;
        _daemon?.Dispose();
        _daemon = null;
        _ipChecker?.Dispose();
        _ipChecker = null;
        _trayManager?.Dispose();
        _trayManager = null;
        try { _cleanExitSignal?.Set(); _cleanExitSignal?.Dispose(); } catch { }
        _cleanExitSignal = null;
        try { _activeSiteToast?.Close(); } catch { }
        _activeSiteToast = null;
        Shutdown(0);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _cleanShutdownCompleted = true;
        SystemEvents.SessionEnding -= OnSessionEnding;
        _vpnPidRefreshTimer?.Dispose();
        _vpnPidRefreshTimer = null;
        _processStartWatcher?.Dispose();
        _processStartWatcher = null;
        _vpnClickGuard?.Dispose();
        _vpnClickGuard = null;
        _focusGuard?.Dispose();
        _focusGuard = null;
        _pipeServer?.Dispose();
        _pipeServer = null;
        _daemon?.ShutdownSiteGuard();
        _siteGuardProxy?.Dispose();
        _siteGuardProxy = null;
        _daemon?.Dispose();
        _daemon = null;
        _ipChecker?.Dispose();
        _ipChecker = null;
        _trayManager?.Dispose();
        _trayManager = null;
        try { _cleanExitSignal?.Set(); _cleanExitSignal?.Dispose(); } catch { }
        _cleanExitSignal = null;
        base.OnExit(e);
    }

    private static string DecodeBase64Arg(string? b64)
    {
        if (string.IsNullOrWhiteSpace(b64))
        {
            return string.Empty;
        }

        try
        {
            return Encoding.UTF8.GetString(Convert.FromBase64String(b64));
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string? GetArgValue(string[] args, string key)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], key, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }

    private static string QuoteIfNeeded(string arg) =>
        arg.Contains(' ') && !arg.StartsWith('"') ? $"\"{arg}\"" : arg;
}
