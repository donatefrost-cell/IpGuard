using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using IpGuard.Models;
using Microsoft.Win32;

namespace IpGuard.Services;

public interface IProcessInspector
{
    bool IsProcessRunning(string exeName);
    int TerminateProcesses(string exeName);
    IReadOnlySet<string>? GetRunningProcessNames() => null;
}

public sealed class WindowsProcessInspector : IProcessInspector
{
    private const uint Th32csSnapProcess = 0x00000002;
    private static readonly nint InvalidHandleValue = new(-1);

    public IReadOnlySet<string> GetRunningProcessNames() => GetRunningProcessNamesFast();

    internal static HashSet<string> GetRunningProcessNamesFast()
    {
        HashSet<string> running = new(StringComparer.OrdinalIgnoreCase);
        nint snapshot = CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
        if (snapshot != nint.Zero && snapshot != InvalidHandleValue)
        {
            try
            {
                PROCESSENTRY32W entry = new()
                {
                    dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>()
                };
                if (Process32FirstW(snapshot, ref entry))
                {
                    do
                    {
                        if (!string.IsNullOrWhiteSpace(entry.szExeFile))
                        {
                            running.Add(entry.szExeFile);
                        }
                    }
                    while (Process32NextW(snapshot, ref entry));
                }

                return running;
            }
            catch
            {
                // Fall back to Process.GetProcesses() below.
            }
            finally
            {
                _ = CloseHandle(snapshot);
            }
        }

        Process[] all = Process.GetProcesses();
        try
        {
            foreach (Process p in all)
            {
                try
                {
                    if (!string.IsNullOrWhiteSpace(p.ProcessName))
                    {
                        running.Add($"{p.ProcessName}.exe");
                    }
                }
                catch
                {
                    // Skip exited or inaccessible process.
                }
            }
        }
        finally
        {
            foreach (Process p in all)
            {
                p.Dispose();
            }
        }

        return running;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public nint th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(nint hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(nint hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);

    public bool IsProcessRunning(string exeName)
    {
        string processName = Path.GetFileNameWithoutExtension(exeName);
        if (string.IsNullOrWhiteSpace(processName))
        {
            return false;
        }

        Process[] processes = Process.GetProcessesByName(processName);
        try
        {
            return processes.Length > 0;
        }
        finally
        {
            foreach (Process p in processes)
            {
                p.Dispose();
            }
        }
    }

    public int TerminateProcesses(string exeName)
    {
        string processName = Path.GetFileNameWithoutExtension(exeName);
        if (string.IsNullOrWhiteSpace(processName))
        {
            return 0;
        }

        int killed = 0;
        Process[] processes = Process.GetProcessesByName(processName);
        try
        {
            foreach (Process p in processes)
            {
                try
                {
                    if (!p.HasExited)
                    {
                        p.Kill(entireProcessTree: true);
                        killed++;
                    }
                }
                catch
                {
                    // Best-effort termination.
                }
            }
        }
        finally
        {
            foreach (Process p in processes)
            {
                p.Dispose();
            }
        }

        return killed;
    }
}

public sealed class DisarmedSession
{
    public required string AppId { get; init; }
    public required string DisplayName { get; init; }
    public required string ExeName { get; init; }
    public DateTime GraceUntilUtc { get; set; }
    public DateTime LaunchGraceUntilUtc { get; set; }
    public bool BypassPinOnce { get; set; }
    public bool RequiresRecheck { get; set; }
    public bool LockedFromTray { get; set; }
    public bool TrayHideProcessed { get; set; }
    public bool HasBeenSeenRunning { get; set; }
    public bool HasBeenSeenVisible { get; set; }
    public DateTime? FirstVisibleAtUtc { get; set; }
    public DateTime? HiddenSinceUtc { get; set; }
    public DateTime RestoreGraceUntilUtc { get; set; }
}

public sealed class GuardDaemon : IDisposable
{
    private static readonly TimeSpan LaunchGraceDuration = TimeSpan.FromSeconds(4);
    private static readonly TimeSpan WindowSettleDuration = TimeSpan.FromMilliseconds(1200);
    private static readonly TimeSpan RestoreGraceDuration = TimeSpan.FromMilliseconds(600);
    private static readonly TimeSpan HiddenDebounceDuration = TimeSpan.FromMilliseconds(80);
    private static readonly TimeSpan PostTerminateCooldown = TimeSpan.FromMilliseconds(700);
    private static readonly TimeSpan PostTerminateInteractiveShellGrace = TimeSpan.FromMilliseconds(300);

    private static readonly string[] NonInteractiveLaunchTokens =
    [
        "--type=",
        "--crash-dumps-dir",
        "crashpad",
        "--utility-sub-type",
        "--gpu-",
        "--renderer",
        "--squirrel",
        "-autostart",
        "--autostart",
        "-startintray",
        "--start-in-tray",
        "--background",
        "--hidden",
        "--silent",
        "--no-startup-window"
    ];

    private static readonly HashSet<string> InteractiveShellParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe",
        "StartMenuExperienceHost.exe",
        "SearchHost.exe",
        "SearchApp.exe",
        "ShellExperienceHost.exe",
        "RuntimeBroker.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "WindowsTerminal.exe"
    };

    private static readonly HashSet<string> BackgroundAutoLaunchParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe",
        "taskeng.exe",
        "WmiPrvSE.exe",
        "Update.exe",
        "Squirrel.exe",
        "msiexec.exe"
    };

    private readonly ConfigStore _configStore;
    private readonly IIpChecker _ipChecker;
    private readonly IfeoManager _ifeoManager;
    private readonly IProcessInspector _processInspector;
    private readonly IFirewallManager _firewallManager;
    private readonly IWindowInspector _windowInspector;
    private readonly AutostartBlocker _autostartBlocker;
    private readonly PrivacyIsolationManager _privacyIsolationManager;
    private readonly SystemGeoShield _systemGeoShield;
    private readonly IProcessEnvironmentInspector _processEnvInspector;
    private readonly LocalVpsBridgeManager _bridgeManager;
    private readonly Func<string, CancellationToken, Task<VpnGeoProfile?>> _geoLookup;
    private readonly Func<bool> _hasActiveVpnTunnel;
    private readonly Action? _trayGhostSweeper;
    private readonly string _ipGuardExePath;
    private readonly Func<DateTime> _utcNow;
    private readonly TimeSpan _gracePeriod;

    private readonly object _stateLock = new();
    private readonly object _ipRefreshCoalesceLock = new();
    private readonly SemaphoreSlim _checkLock = new(1, 1);

    private readonly Dictionary<string, DisarmedSession> _activeSessions = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _recentUnexpectedInterceptsUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _recentlyTerminatedUntilUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _recentlyTerminatedAtUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _siteTempBypassUntilUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _lastSiteIpVerifiedByDomainUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _lastAllowedSiteLogUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _lastAllowedSiteToastUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, LiveTimezoneMaskState> _lastTzLeakStates = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ActivityLogEntry> _logs = [];
    private readonly CancellationTokenSource _cts = new();

    private readonly SiteGuardProxy? _siteGuardProxy;
    private readonly HostsSiteBlocker? _hostsSiteBlocker;
    private GuardConfig _config;
    private Timer? _pollTimer;
    private Task<IpCheckResult>? _inflightIpCheckTask;
    private DateTime _lastIdleIpCheckUtc = DateTime.MinValue;
    private DateTime _lastRunningIpCheckUtc = DateTime.MinValue;
    private DateTime _lastSiteIpBlockedCheckedUtc = DateTime.MinValue;
    private DateTime _lastAutostartSweepUtc = DateTime.MinValue;
    private DateTime _lastAnySiteToastUtc = DateTime.MinValue;
    private DateTime _lastTzWatchdogUtc = DateTime.MinValue;
    private DateTime _ignoreNetworkTransitionUntilUtc = DateTime.MinValue;
    private long _lastVpnTunnelCheckTicks;
    private bool _cachedHasVpnTunnel;
    private bool _wasAllowedOnLastCheck;
    private int _consecutiveFailedPinAttempts;
    private DateTime _pinLockoutUntilUtc = DateTime.MinValue;
    private volatile bool _hasRunningNonBypassedGuardedApp;
    private volatile bool _isVpnCurrentlyConnected;
    private volatile bool _siteGuardEnabledAndProtected;
    private volatile bool _switchingWholeDeviceMode;
    private bool _wasWholeDeviceTunActive;
    private bool _disposed;

    public IpCheckResult? LastIpCheck { get; private set; }
    public VpnGeoProfile? CurrentVpnGeo { get; private set; }
    public VpnGeoProfile? EffectiveVpnGeo
    {
        get
        {
            lock (_stateLock)
            {
                return GetEffectiveVpnGeoLocked();
            }
        }
    }

    public LocalVpsBridgeManager BridgeManager => _bridgeManager;

    public GuardConfig ConfigSnapshot
    {
        get
        {
            lock (_stateLock)
            {
                return CloneConfig(_config);
            }
        }
    }

    public IReadOnlyDictionary<string, DisarmedSession> ActiveSessions
    {
        get
        {
            lock (_stateLock)
            {
                return _activeSessions.ToDictionary(
                    kvp => kvp.Key,
                    kvp => new DisarmedSession
                    {
                        AppId = kvp.Value.AppId,
                        DisplayName = kvp.Value.DisplayName,
                        ExeName = kvp.Value.ExeName,
                        GraceUntilUtc = kvp.Value.GraceUntilUtc,
                        LaunchGraceUntilUtc = kvp.Value.LaunchGraceUntilUtc,
                        BypassPinOnce = kvp.Value.BypassPinOnce,
                        RequiresRecheck = kvp.Value.RequiresRecheck,
                        LockedFromTray = kvp.Value.LockedFromTray,
                        TrayHideProcessed = kvp.Value.TrayHideProcessed,
                        HasBeenSeenRunning = kvp.Value.HasBeenSeenRunning,
                        HasBeenSeenVisible = kvp.Value.HasBeenSeenVisible,
                        FirstVisibleAtUtc = kvp.Value.FirstVisibleAtUtc,
                        HiddenSinceUtc = kvp.Value.HiddenSinceUtc,
                        RestoreGraceUntilUtc = kvp.Value.RestoreGraceUntilUtc
                    },
                    StringComparer.OrdinalIgnoreCase);
            }
        }
    }

    public IReadOnlyList<ActivityLogEntry> Logs
    {
        get
        {
            lock (_logs)
            {
                return _logs.ToList();
            }
        }
    }

    public event Action<ActivityLogEntry>? ActivityLogged;
    public event Action<IpCheckResult>? IpStatusUpdated;
    public event Action? StateChanged;
    public event Action<string, string>? AppKilledOnIpChange;
    public event Action<string, int>? VpnPreClickClosedApps;
    public event Action<string, string>? SiteAllowedVerified;

    public GuardDaemon(
        ConfigStore configStore,
        IIpChecker ipChecker,
        IfeoManager ifeoManager,
        IProcessInspector? processInspector = null,
        string? ipGuardExePath = null,
        Func<DateTime>? utcNow = null,
        TimeSpan? gracePeriod = null,
        IFirewallManager? firewallManager = null,
        IWindowInspector? windowInspector = null,
        AutostartBlocker? autostartBlocker = null,
        PrivacyIsolationManager? privacyIsolationManager = null,
        Action? trayGhostSweeper = null,
        SystemGeoShield? systemGeoShield = null,
        Func<string, CancellationToken, Task<VpnGeoProfile?>>? geoLookup = null,
        Func<bool>? hasActiveVpnTunnel = null,
        SiteGuardProxy? siteGuardProxy = null,
        HostsSiteBlocker? hostsSiteBlocker = null,
        IProcessEnvironmentInspector? processEnvInspector = null,
        LocalVpsBridgeManager? bridgeManager = null)
    {
        _configStore = configStore ?? throw new ArgumentNullException(nameof(configStore));
        _ipChecker = ipChecker ?? throw new ArgumentNullException(nameof(ipChecker));
        _ifeoManager = ifeoManager ?? throw new ArgumentNullException(nameof(ifeoManager));
        _processInspector = processInspector ?? new WindowsProcessInspector();
        _firewallManager = firewallManager ?? new WindowsFirewallManager();
        _windowInspector = windowInspector ?? new WindowsWindowInspector();
        _autostartBlocker = autostartBlocker ?? new AutostartBlocker();
        _privacyIsolationManager = privacyIsolationManager ?? new PrivacyIsolationManager();
        _systemGeoShield = systemGeoShield ?? new SystemGeoShield();
        _processEnvInspector = processEnvInspector ?? (processInspector is null or WindowsProcessInspector
            ? new WindowsProcessEnvironmentInspector()
            : NullProcessEnvironmentInspector.Instance);
        _bridgeManager = bridgeManager ?? new LocalVpsBridgeManager();
        _bridgeManager.StateChanged += OnBridgeManagerStateChanged;
        _bridgeManager.DiagnosticLogged += OnBridgeDiagnosticLogged;
        _geoLookup = geoLookup ?? GeoIpLookup.LookupAsync;
        _hasActiveVpnTunnel = hasActiveVpnTunnel ?? (() => WindowsFirewallManager.DiscoverActiveVpnAddresses().Count > 0);
        _siteGuardProxy = siteGuardProxy;
        _hostsSiteBlocker = hostsSiteBlocker;
        _trayGhostSweeper = trayGhostSweeper;
        _ipGuardExePath = ipGuardExePath ?? Environment.ProcessPath ?? string.Empty;
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
        _gracePeriod = gracePeriod ?? TimeSpan.FromSeconds(3);

        _config = _configStore.LoadOrCreateDefault();
        _siteGuardEnabledAndProtected = _config.ProtectionEnabled && _config.SiteGuardEnabled;
        if (!string.IsNullOrWhiteSpace(_config.LastVpnCountryCode) &&
            !string.IsNullOrWhiteSpace(_config.LastVpnIanaTimezone))
        {
            string seedIp = _config.AllowedIps.FirstOrDefault() ?? string.Empty;
            CurrentVpnGeo = new VpnGeoProfile(
                seedIp,
                _config.LastVpnCountryCode,
                _config.LastVpnCountryName ?? _config.LastVpnCountryCode,
                _config.LastVpnIanaTimezone,
                GeoIpLookup.MapIanaToWindowsTimezone(_config.LastVpnIanaTimezone),
                GeoIpLookup.MapCountryCodeToGeoId(_config.LastVpnCountryCode));
        }
    }

    public bool HasAnyRunningNonBypassedGuardedApp() =>
        _hasRunningNonBypassedGuardedApp || HasActiveSiteGuardTunnels();

    private bool HasActiveSiteGuardTunnels() =>
        _siteGuardEnabledAndProtected && (_siteGuardProxy?.ActiveTunnelCount ?? 0) > 0;

    public bool IsVpnCurrentlyConnected() => _isVpnCurrentlyConnected;

    public bool IsUnexpectedLaunchCandidate(string exeName)
    {
        if (string.IsNullOrWhiteSpace(exeName))
        {
            return false;
        }

        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled)
            {
                return false;
            }

            GuardedApp? app = _config.GuardedApps.FirstOrDefault(a =>
                a.Enabled && string.Equals(a.ExeName, exeName, StringComparison.OrdinalIgnoreCase));
            return app is not null && !_activeSessions.ContainsKey(app.Id);
        }
    }

    public IReadOnlyList<string> GetRunningNonBypassedGuardedAppNames()
    {
        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled)
            {
                return [];
            }

            List<string> names = [];
            foreach (GuardedApp app in _config.GuardedApps.Where(a => a.Enabled))
            {
                if (_activeSessions.TryGetValue(app.Id, out DisarmedSession? s) && s.BypassPinOnce)
                {
                    continue;
                }

                if (_processInspector.IsProcessRunning(app.ExeName))
                {
                    names.Add(app.DisplayName);
                }
            }

            if (_config.SiteGuardEnabled && (_siteGuardProxy?.ActiveTunnelCount ?? 0) > 0)
            {
                names.Add("Сайты в браузере (активные вкладки)");
            }

            return names;
        }
    }

    public async Task StartAsync()
    {
        IfeoManager.GrantMsixReadAclIfNeeded(Path.GetDirectoryName(_ipGuardExePath) ?? string.Empty);

        bool autoRestored = false;
        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled && _config.RestoreProtectionOnNextStart && ElevationHelper.IsAdministrator())
            {
                _config.ProtectionEnabled = true;
                _config.RestoreProtectionOnNextStart = false;
                _configStore.Save(_config);
                autoRestored = true;
            }

            if (_config.ProtectionEnabled)
            {
                DateTime now = _utcNow();
                foreach (GuardedApp app in _config.GuardedApps.Where(a => a.Enabled))
                {
                    if (_processInspector.IsProcessRunning(app.ExeName))
                    {
                        bool hasTaskbar = _windowInspector.HasTaskbarWindow(app.ExeName);
                        if (!hasTaskbar && _config.CloseProcessOnTrayHide)
                        {
                            if (_config.BlockBackgroundTraffic)
                            {
                                TryBlockApp(app);
                            }
                            _processInspector.TerminateProcesses(app.ExeName);
                            MarkRecentlyTerminatedLocked(app.Id);
                            continue;
                        }

                        _activeSessions[app.Id] = new DisarmedSession
                        {
                            AppId = app.Id,
                            DisplayName = app.DisplayName,
                            ExeName = app.ExeName,
                            GraceUntilUtc = now,
                            LaunchGraceUntilUtc = now,
                            RestoreGraceUntilUtc = now,
                            HasBeenSeenRunning = true,
                            HasBeenSeenVisible = hasTaskbar,
                            FirstVisibleAtUtc = hasTaskbar ? now : null,
                            RequiresRecheck = true,
                            LockedFromTray = !hasTaskbar
                        };
                    }
                }
            }

            SyncRulesLocked(includeAutostartSweep: false);
            _lastAutostartSweepUtc = _utcNow().Subtract(TimeSpan.FromMinutes(5) - TimeSpan.FromSeconds(5));
            UpdateHasRunningFlagLocked();
        }

        NetworkChange.NetworkAddressChanged += OnNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
        SystemEvents.PowerModeChanged += OnPowerModeChanged;

        _pollTimer = new Timer(_ => _ = OnTimerAsync(), null, 600, Timeout.Infinite);

        _ = EnsureIcuTimezoneDirIfMasked(
            GetEffectiveTargetTimezone(),
            ConfigSnapshot.MaskAppGeoAndWebRtc);

        await RefreshIpNowAsync().ConfigureAwait(false);
        if (autoRestored)
        {
            Log(ActivityLevel.Info, "Защита автоматически восстановлена после перезапуска IpGuard.");
        }
        Log(ActivityLevel.Info, _config.ProtectionEnabled
            ? "Служба IpGuard запущена: защита включена."
            : "Служба IpGuard запущена: защита пока выключена.");
    }

    public Task<IpCheckResult> RefreshIpNowAsync(CancellationToken ct = default)
    {
        Task<IpCheckResult> task;
        lock (_ipRefreshCoalesceLock)
        {
            if (_inflightIpCheckTask is { IsCompleted: false } existing)
            {
                task = existing;
            }
            else
            {
                task = RefreshIpCoreAsync();
                _inflightIpCheckTask = task;
            }
        }

        return ct.CanBeCanceled ? task.WaitAsync(ct) : task;
    }

    private async Task<IpCheckResult> RefreshIpCoreAsync()
    {
        await _checkLock.WaitAsync(_cts.Token).ConfigureAwait(false);
        try
        {
            IpCheckResult result = await _ipChecker.CheckAsync(_cts.Token).ConfigureAwait(false);
            LastIpCheck = result;
            DateTime now = _utcNow();
            _lastIdleIpCheckUtc = now;
            _lastRunningIpCheckUtc = now;

            if (result.Success && !string.IsNullOrWhiteSpace(result.DetectedIp) && IsIpAllowed(result.DetectedIp))
            {
                bool switchedToAllowed = !_wasAllowedOnLastCheck;
                _wasAllowedOnLastCheck = true;
                _isVpnCurrentlyConnected = true;
                lock (_stateLock)
                {
                    _lastSiteIpBlockedCheckedUtc = DateTime.MinValue;
                    SyncHostsSiteBlockerLocked();
                    if (switchedToAllowed && _config.ProtectionEnabled && _config.IsolateGuardedApps)
                    {
                        foreach (GuardedApp app in _config.GuardedApps.Where(a => a.Enabled))
                        {
                            TryApplyIsolationFirewall(app);
                        }
                    }
                }

                await RefreshVpnGeoProfileIfNeededAsync(result.DetectedIp.Trim(), _cts.Token).ConfigureAwait(false);
                lock (_stateLock)
                {
                    if (SyncOsGeoLocked())
                    {
                        _configStore.Save(_config);
                    }
                }
            }
            else
            {
                _wasAllowedOnLastCheck = false;
                _isVpnCurrentlyConnected = HasActiveVpnTunnelCached();
                lock (_stateLock)
                {
                    _lastSiteIpVerifiedByDomainUtc.Clear();
                    SyncHostsSiteBlockerLocked();
                    if (SyncOsGeoLocked())
                    {
                        _configStore.Save(_config);
                    }
                }
            }

            IpStatusUpdated?.Invoke(result);
            return result;
        }
        finally
        {
            lock (_ipRefreshCoalesceLock)
            {
                _inflightIpCheckTask = null;
            }

            _checkLock.Release();
        }
    }

    private bool ShouldBlockDomainInYandexLocked(string matchedDomain)
    {
        if (!_config.BlockProtectedSitesInYandexBrowser)
        {
            return false;
        }

        if (_config.SiteFolders.Count > 0)
        {
            return _config.SiteFolders.Any(folder =>
                folder.Enabled &&
                folder.BlockInYandexBrowser &&
                SiteGuardProxy.MatchGuardedDomain(matchedDomain, folder.Domains) is not null);
        }

        SiteDomainPack claudePack = SiteGuardProxy.BuiltInPacks[0];
        return SiteGuardProxy.MatchGuardedDomain(matchedDomain, claudePack.Domains) is not null;
    }

    public async Task<SiteAccessDecision> VerifySiteAccessAsync(
        string host,
        CancellationToken ct = default,
        bool forceFresh = false,
        string? clientProcessName = null)
    {
        string? matchedDomain;
        List<string> expectedIps;
        bool bridgeCoversRequest = false;
        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled || !_config.SiteGuardEnabled)
            {
                return new SiteAccessDecision(true, null, LastIpCheck?.DetectedIp, [.. _config.AllowedIps], null);
            }

            matchedDomain = SiteGuardProxy.MatchGuardedDomain(host, _config.GetEffectiveGuardedDomains());
            expectedIps = [.. _config.AllowedIps];
            if (matchedDomain is null)
            {
                return new SiteAccessDecision(false, null, LastIpCheck?.DetectedIp, expectedIps, "Домен не входит в список разрешённых прокси IpGuard.");
            }

            DateTime now = _utcNow();
            if (_siteTempBypassUntilUtc.TryGetValue(matchedDomain, out DateTime bypassUntil) && now < bypassUntil)
            {
                return new SiteAccessDecision(true, matchedDomain, LastIpCheck?.DetectedIp, expectedIps, null);
            }

            if (ShouldBlockDomainInYandexLocked(matchedDomain) &&
                ProcessLauncher.IsYandexBrowserExe(clientProcessName) &&
                !string.IsNullOrWhiteSpace(ResolveCleanProtectedBrowserPathLocked()))
            {
                return new SiteAccessDecision(
                    false,
                    matchedDomain,
                    LastIpCheck?.DetectedIp,
                    expectedIps,
                    "Яндекс Браузер скрыт от этой папки сайтов для защиты аккаунта. Нажмите «Открыть в чистом браузере» или разрешите на 10 мин по коду.",
                    IsBrowserPolicyBlock: true);
            }

            if (!string.IsNullOrWhiteSpace(clientProcessName) &&
                _config.VpsBridgeEnabled &&
                _config.BridgeWholeDeviceMode)
            {
                string normClientExe = Path.GetFileName(clientProcessName.Trim());
                if (GetEffectiveTunBypassExesLocked().Any(b => string.Equals(b, normClientExe, StringComparison.OrdinalIgnoreCase)))
                {
                    return new SiteAccessDecision(
                        false,
                        matchedDomain,
                        LastIpCheck?.DetectedIp,
                        expectedIps,
                        $"Процесс {normClientExe} добавлен в исключения «Без VPN» — доступ к защищённым сайтам закрыт во избежание утечки РФ IP.",
                        IsBrowserPolicyBlock: true);
                }
            }

            bridgeCoversRequest = _config.VpsBridgeEnabled &&
                _bridgeManager.IsRunning &&
                (_config.BridgeWholeDeviceMode ||
                 (!string.IsNullOrWhiteSpace(clientProcessName) &&
                  _config.GuardedApps.Any(a =>
                      a.Enabled &&
                      _config.IsAppRoutedThroughBridge(a) &&
                      string.Equals(a.ExeName, clientProcessName, StringComparison.OrdinalIgnoreCase))));

            if (bridgeCoversRequest)
            {
                if (!forceFresh && !string.IsNullOrWhiteSpace(_bridgeManager.LastBridgeExitIp))
                {
                    return new SiteAccessDecision(true, matchedDomain, _bridgeManager.LastBridgeExitIp, expectedIps, null);
                }
            }
            else if (!forceFresh)
            {
                if (LastIpCheck is { Success: true } cached &&
                    IsIpAllowedLocked(cached.DetectedIp) &&
                    _lastSiteIpVerifiedByDomainUtc.TryGetValue(matchedDomain, out DateTime verifiedAt) &&
                    now - verifiedAt <= TimeSpan.FromMilliseconds(500))
                {
                    return new SiteAccessDecision(true, matchedDomain, cached.DetectedIp, expectedIps, null);
                }

                if (LastIpCheck is { } lastBlocked &&
                    !(lastBlocked.Success && IsIpAllowedLocked(lastBlocked.DetectedIp)) &&
                    _lastSiteIpBlockedCheckedUtc != DateTime.MinValue &&
                    now - _lastSiteIpBlockedCheckedUtc <= TimeSpan.FromSeconds(3))
                {
                    string cachedReason = lastBlocked.Success
                        ? $"Текущий IP ({lastBlocked.DetectedIp}) не совпадает с разрешённым."
                        : lastBlocked.ErrorMessage ?? "Нет сети / сработал Kill Switch.";
                    return new SiteAccessDecision(false, matchedDomain, lastBlocked.DetectedIp, expectedIps, cachedReason);
                }
            }
        }

        if (bridgeCoversRequest)
        {
            IpCheckResult bridgeSiteCheck = await _bridgeManager.CheckBridgeExternalIpAsync(ct).ConfigureAwait(false);
            lock (_stateLock)
            {
                if (bridgeSiteCheck.Success && !string.IsNullOrWhiteSpace(bridgeSiteCheck.DetectedIp))
                {
                    _lastSiteIpVerifiedByDomainUtc[matchedDomain] = _utcNow();
                    _lastSiteIpBlockedCheckedUtc = DateTime.MinValue;
                    return new SiteAccessDecision(true, matchedDomain, bridgeSiteCheck.DetectedIp, [.. _config.AllowedIps], null);
                }

                _lastSiteIpBlockedCheckedUtc = _utcNow();
                return new SiteAccessDecision(
                    false,
                    matchedDomain,
                    bridgeSiteCheck.DetectedIp,
                    [.. _config.AllowedIps],
                    bridgeSiteCheck.ErrorMessage ?? "Мост VPS недоступен — сайт заблокирован во избежание утечки.");
            }
        }

        IpCheckResult check = await RefreshIpNowAsync(ct).ConfigureAwait(false);
        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled || !_config.SiteGuardEnabled)
            {
                return new SiteAccessDecision(true, matchedDomain, check.DetectedIp, [.. _config.AllowedIps], null);
            }

            if (_siteTempBypassUntilUtc.TryGetValue(matchedDomain, out DateTime bypassUntil) && _utcNow() < bypassUntil)
            {
                return new SiteAccessDecision(true, matchedDomain, check.DetectedIp, [.. _config.AllowedIps], null);
            }

            if (check.Success && IsIpAllowedLocked(check.DetectedIp))
            {
                _lastSiteIpVerifiedByDomainUtc[matchedDomain] = _utcNow();
                _lastSiteIpBlockedCheckedUtc = DateTime.MinValue;
                return new SiteAccessDecision(true, matchedDomain, check.DetectedIp, [.. _config.AllowedIps], null);
            }

            _lastSiteIpBlockedCheckedUtc = _utcNow();
            string reason = check.Success
                ? $"Текущий IP ({check.DetectedIp}) не совпадает с разрешённым."
                : check.ErrorMessage ?? "Нет сети / сработал Kill Switch.";
            return new SiteAccessDecision(false, matchedDomain, check.DetectedIp, [.. _config.AllowedIps], reason);
        }
    }

    public bool AllowSiteTemporarilyWithPin(string domain, string pin, TimeSpan duration, out string? errorMessage)
    {
        string? normalized = SiteGuardProxy.NormalizeDomain(domain);
        if (normalized is null)
        {
            errorMessage = "Некорректный домен.";
            return false;
        }

        lock (_stateLock)
        {
            if (!VerifyPinWithRateLimitLocked(pin, out errorMessage))
            {
                Log(ActivityLevel.Block, $"Отклонён временный доступ к сайту {normalized}: {errorMessage}");
                return false;
            }

            _siteTempBypassUntilUtc[normalized] = _utcNow().Add(duration);
            _lastSiteIpBlockedCheckedUtc = DateTime.MinValue;
            SyncHostsSiteBlockerLocked();
            Log(ActivityLevel.Warn, $"Открыт временный доступ к {normalized} на {(int)Math.Ceiling(duration.TotalMinutes)} мин.");
        }

        StateChanged?.Invoke();
        return true;
    }

    public DateTime? GetSiteTempBypassUntilUtc(string domain)
    {
        string? normalized = SiteGuardProxy.NormalizeDomain(domain);
        if (normalized is null)
        {
            return null;
        }

        lock (_stateLock)
        {
            if (_siteTempBypassUntilUtc.TryGetValue(normalized, out DateTime until) && _utcNow() < until)
            {
                return until;
            }

            return null;
        }
    }

    public bool IsSiteGuardActiveNow()
    {
        lock (_stateLock)
        {
            return _config.ProtectionEnabled &&
                   _config.SiteGuardEnabled &&
                   _config.GetEffectiveGuardedDomains().Count > 0 &&
                   (_siteGuardProxy?.IsRunning == true);
        }
    }

    public int SiteGuardListenPort => _siteGuardProxy?.ListenPort ?? 0;

    public bool IsHostsSiteBlockerActive => _hostsSiteBlocker?.IsBlockingActive == true;

    public void LogSiteBlocked(SiteBlockEvent evt)
    {
        string target = evt.MatchedDomain ?? evt.Host;
        string ipText = string.IsNullOrWhiteSpace(evt.DetectedIp) ? "нет сети / Kill Switch" : evt.DetectedIp;
        string source = !SiteGuardProxy.IsBrowserProcessName(evt.ClientProcessName)
            ? $" ({evt.ClientProcessName})"
            : " в браузере";
        Log(ActivityLevel.Block, $"Сайт {target}{source} заблокирован (IP: {ipText}).");
    }

    public void LogSiteAllowed(string host, string matchedDomain, string detectedIp) =>
        LogSiteAllowed(new SiteAllowEvent(host, matchedDomain, detectedIp, 0, null, IsReusedTunnel: false, TriggerBytes: 0));

    public static string ResolveSiteNotificationGroupKey(string domain)
    {
        string? normalized = SiteGuardProxy.NormalizeDomain(domain);
        string key = normalized ?? domain.Trim().ToLowerInvariant();
        foreach (SiteDomainPack pack in SiteGuardProxy.BuiltInPacks)
        {
            if (pack.Domains.Contains(key, StringComparer.OrdinalIgnoreCase))
            {
                return $"pack:{pack.Id}";
            }
        }

        return key;
    }

    public void LogSiteAllowed(SiteAllowEvent evt)
    {
        string target = string.IsNullOrWhiteSpace(evt.MatchedDomain) ? evt.Host : evt.MatchedDomain;
        bool isBrowser = SiteGuardProxy.IsBrowserProcessName(evt.ClientProcessName);

        if (!isBrowser && evt.IsReusedTunnel)
        {
            return;
        }

        if (isBrowser && evt.IsReusedTunnel && evt.TriggerBytes < 256)
        {
            return;
        }

        string procTag = isBrowser ? "browser" : $"app:{(evt.ClientProcessName ?? "other").ToLowerInvariant()}";
        string dedupKey = $"{procTag}:{target}";
        TimeSpan logCooldown = isBrowser ? TimeSpan.FromSeconds(10) : TimeSpan.FromSeconds(30);

        DateTime now = _utcNow();
        bool shouldLog;
        bool shouldToast = false;
        lock (_lastAllowedSiteLogUtc)
        {
            shouldLog = !_lastAllowedSiteLogUtc.TryGetValue(dedupKey, out DateTime prev) ||
                        now - prev >= logCooldown;
            if (shouldLog)
            {
                _lastAllowedSiteLogUtc[dedupKey] = now;
            }

            if (isBrowser)
            {
                string groupKey = ResolveSiteNotificationGroupKey(target);
                bool groupReady = !_lastAllowedSiteToastUtc.TryGetValue(groupKey, out DateTime prevGroup) ||
                                  now - prevGroup >= TimeSpan.FromSeconds(30);
                bool globalReady = now - _lastAnySiteToastUtc >= TimeSpan.FromSeconds(5);
                if (groupReady && globalReady)
                {
                    _lastAllowedSiteToastUtc[groupKey] = now;
                    _lastAnySiteToastUtc = now;
                    shouldToast = true;
                }
            }
        }

        if (shouldLog)
        {
            string sourcePrefix = !string.IsNullOrWhiteSpace(evt.ClientProcessName)
                ? evt.ClientProcessName
                : "браузере";
            Log(ActivityLevel.Allow, $"Сайт {target} ({sourcePrefix}): IP {evt.DetectedIp} подтверждён.");
        }

        if (shouldToast)
        {
            SiteAllowedVerified?.Invoke(target, evt.DetectedIp);
        }
    }

    public async Task<(bool Ok, string Summary)> RunSiteGuardSelfTestAsync()
    {
        GuardConfig snap = ConfigSnapshot;
        List<string> domains = snap.GetEffectiveGuardedDomains();
        if (!snap.ProtectionEnabled)
        {
            return (false, "Общая защита IpGuard сейчас выключена.\nНажмите «Включить защиту», чтобы проверка сайтов начала работать.");
        }

        if (!snap.SiteGuardEnabled)
        {
            return (false, "Переключатель «Проверять IP (PAC + Hosts)» выключен.");
        }

        if (domains.Count == 0)
        {
            return (false, "Нет ни одного включённого домена. Включите папку (например, Claude) или добавьте свой домен.");
        }

        if (_siteGuardProxy is null || !_siteGuardProxy.IsRunning || _siteGuardProxy.ListenPort <= 0)
        {
            return (false, "Локальный прокси SiteGuardProxy не запущен.");
        }

        int port = _siteGuardProxy.ListenPort;
        string? regPac = new WindowsSystemProxyBackend().GetAutoConfigUrl();
        bool pacRegOk = SiteGuardProxy.IsOwnedPacUrl(regPac);
        bool pacHttpOk = false;
        try
        {
            using System.Net.Http.HttpClient client = new(new System.Net.Http.HttpClientHandler { UseProxy = false })
            {
                Timeout = TimeSpan.FromSeconds(3)
            };
            string body = await client.GetStringAsync($"http://127.0.0.1:{port}/proxy.pac").ConfigureAwait(false);
            pacHttpOk = body.Contains("FindProxyForURL", StringComparison.Ordinal);
        }
        catch
        {
            pacHttpOk = false;
        }

        IpCheckResult? ip = LastIpCheck;
        bool ipOk = ip is { Success: true } && IsIpAllowed(ip.DetectedIp);
        string ipText = ip is null ? "не проверен" : (ip.Success ? ip.DetectedIp ?? "?" : "нет сети");

        bool allGood = pacRegOk && pacHttpOk;
        string summary =
            $"• Защита сайтов: ВКЛ ({domains.Count} доменов)\n" +
            $"• Локальный прокси: 127.0.0.1:{port} ({(pacHttpOk ? "PAC отвечает HTTP 200 OK" : "PAC не отвечает")})\n" +
            $"• Системный AutoConfigURL: {(pacRegOk ? regPac : "не прописан")}\n" +
            $"• Внешний IP сейчас: {ipText} ({(ipOk ? "разрешённый VPS — сайты открываются" : "блокировка активна (403 + Hosts)")})\n" +
            $"• Hosts-блокировка сейчас: {(IsHostsSiteBlockerActive ? "активна" : "снята (VPN совпадает)")}";

        return (allGood, summary);
    }

    public async Task<(bool Ok, int PassedCount, int TotalCount, string Summary)> RunFullSecurityAuditAsync()
    {
        GuardConfig snap = ConfigSnapshot;
        bool isAdmin = ElevationHelper.IsAdministrator();
        IpCheckResult check = await RefreshIpNowAsync(_cts.Token).ConfigureAwait(false);
        bool ipOk = check.Success && IsIpAllowed(check.DetectedIp);

        VpnGeoProfile? geo = CurrentVpnGeo;
        string? tz = GetEffectiveTargetTimezone();
        string? cc = geo?.CountryCode ?? snap.LastVpnCountryCode;
        string? icuDir = EnsureIcuTimezoneDirIfMasked(tz, snap.MaskAppGeoAndWebRtc);
        bool icuOk = snap.MaskAppGeoAndWebRtc &&
                     !string.IsNullOrWhiteSpace(icuDir) &&
                     File.Exists(Path.Combine(icuDir, IcuTimezoneOverride.WindowsZonesFileName));

        bool dnsOk = snap.ProtectionEnabled && IsDnsLeakProtectionActive();

        List<GuardedApp> enabledApps = snap.GuardedApps.Where(a => a.Enabled).ToList();
        int isoCount = isAdmin ? enabledApps.Count(a => _firewallManager.HasActiveIsolationRules(a.Id)) : 0;
        bool fwIsoOk = snap.ProtectionEnabled && isAdmin && enabledApps.Count > 0 && isoCount == enabledApps.Count;

        bool pacHttpOk = false;
        int port = _siteGuardProxy?.ListenPort ?? 0;
        if (_siteGuardProxy is { IsRunning: true } && port > 0)
        {
            try
            {
                using System.Net.Http.HttpClient client = new(new System.Net.Http.HttpClientHandler { UseProxy = false })
                {
                    Timeout = TimeSpan.FromSeconds(2)
                };
                string body = await client.GetStringAsync($"http://127.0.0.1:{port}/proxy.pac").ConfigureAwait(false);
                pacHttpOk = body.Contains("FindProxyForURL", StringComparison.Ordinal);
            }
            catch
            {
                pacHttpOk = false;
            }
        }

        string? regPac = new WindowsSystemProxyBackend().GetAutoConfigUrl();
        bool pacRegOk = SiteGuardProxy.IsOwnedPacUrl(regPac);
        bool siteGuardOk = snap.ProtectionEnabled && snap.SiteGuardEnabled && pacHttpOk && pacRegOk;
        int yandexBlockedFolders = snap.BlockProtectedSitesInYandexBrowser
            ? snap.SiteFolders.Count(f => f.Enabled && f.BlockInYandexBrowser)
            : 0;

        bool isDefaultHandler = LinkHandlerRegistrar.IsDefaultHttpAndHttpsHandler();
        string? cleanBrowser = !string.IsNullOrWhiteSpace(snap.ProtectedSitesBrowserPath) &&
                               File.Exists(snap.ProtectedSitesBrowserPath) &&
                               !ProcessLauncher.IsYandexBrowserExe(snap.ProtectedSitesBrowserPath)
            ? snap.ProtectedSitesBrowserPath
            : ConfigStore.FindDefaultCleanAiBrowserPath();
        bool cleanProfileExists = Directory.Exists(ProcessLauncher.GetIsolatedAiBrowserProfileDir());
        bool routingOk = isDefaultHandler && !string.IsNullOrWhiteSpace(cleanBrowser);

        IReadOnlySet<string>? runningNow = _processInspector.GetRunningProcessNames();
        List<string> unguardedAi = [];
        foreach (string aiExe in new[] { "Claude.exe", "ChatGPT.exe", "Codex.exe" })
        {
            bool running = runningNow is not null
                ? runningNow.Contains(aiExe)
                : _processInspector.IsProcessRunning(aiExe);
            bool guarded = enabledApps.Any(a => string.Equals(a.ExeName, aiExe, StringComparison.OrdinalIgnoreCase));
            if (running && !guarded)
            {
                unguardedAi.Add(aiExe);
            }
        }
        bool noUnguardedAi = unguardedAi.Count == 0;

        IReadOnlyList<AppLiveTimezoneStatus> liveStatuses = InspectGuardedAppsTimezoneLive();
        List<AppLiveTimezoneStatus> tzLeaks = liveStatuses
            .Where(s => s.State is LiveTimezoneMaskState.UnmaskedLeak or LiveTimezoneMaskState.StaleTimezone)
            .ToList();
        List<AppLiveTimezoneStatus> tzVerified = liveStatuses
            .Where(s => s.State == LiveTimezoneMaskState.Verified)
            .ToList();
        bool liveTzOk = !snap.MaskAppGeoAndWebRtc || tzLeaks.Count == 0;
        string liveTzText = !snap.MaskAppGeoAndWebRtc
            ? "подмена TZ/ICU отключена в настройках"
            : tzLeaks.Count > 0
                ? $"{string.Join(", ", tzLeaks.Select(l => l.ExeName))} — утечка пояса ПК — нажмите «↻ Пояс VPN» в списке приложений"
                : tzVerified.Count > 0
                    ? string.Join(", ", tzVerified.Select(v => $"{v.ExeName} -> {v.ActualTz}"))
                    : $"программы не запущены (при старте получат {tz ?? "пояс VPN"})";

        bool[] checks = [isAdmin, ipOk, icuOk, dnsOk, fwIsoOk, siteGuardOk, routingOk, noUnguardedAi, liveTzOk];
        int passed = checks.Count(c => c);
        int total = checks.Length;

        string ipDisplay = check.Success ? (check.DetectedIp ?? "?") : "нет сети / Kill Switch";
        string cleanName = string.IsNullOrWhiteSpace(cleanBrowser) ? "не найден" : Path.GetFileNameWithoutExtension(cleanBrowser);
        string summary =
            $"Результат аудита: {passed} / {total}\n\n" +
            $"{(isAdmin ? "[OK]" : "[!!]")} 1. Права администратора: {(isAdmin ? "есть (IFEO и Firewall активны)" : "НЕТ — запустите от имени администратора")}\n" +
            $"{(ipOk ? "[OK]" : "[!!]")} 2. Внешний IP и GeoIP: {ipDisplay} ({(string.IsNullOrWhiteSpace(cc) ? "?" : cc)}, {(ipOk ? "совпадает" : "НЕ совпадает")})\n" +
            $"{(icuOk ? "[OK]" : "[!!]")} 3. Часовой пояс: {(icuOk ? $"ICU={tz}" : "ICU не готов")}, Windows TZ: не меняется\n" +
            $"{(dnsOk ? "[OK]" : "[!!]")} 4. DNS SMHNR-щит Windows: {(dnsOk ? "включён" : "выключен")}\n" +
            $"{(fwIsoOk ? "[OK]" : "[!!]")} 5. Firewall-изоляция (LAN/IPv6): {isoCount} из {enabledApps.Count} приложений\n" +
            $"{(siteGuardOk ? "[OK]" : "[!!]")} 6. Щит сайтов: {(pacHttpOk ? $"127.0.0.1:{port} OK" : "прокси выкл")}, Hosts={(IsHostsSiteBlockerActive ? "блок" : "открыто")}, папок без Яндекса={yandexBlockedFolders}\n" +
            $"{(routingOk ? "[OK]" : "[!!]")} 7. Маршрутизация ссылок: {(isDefaultHandler ? "IpGuard по умолчанию" : "НЕ по умолчанию")}, чистый={cleanName}, профиль={(cleanProfileExists ? "создан" : "будет создан при первом запуске")}, программ={snap.CleanBrowserSourceApps.Count}\n" +
            $"{(noUnguardedAi ? "[OK]" : "[!!]")} 8. Запущенные ИИ без защиты: {(noUnguardedAi ? "не обнаружены" : $"{string.Join(", ", unguardedAi)} — добавьте в список и перезапустите!")}\n" +
            $"{(liveTzOk ? "[OK]" : "[!!]")} 9. Пояс внутри программ (PEB): {liveTzText}";

        return (passed == total, passed, total, summary);
    }

    public static string? ResolveTargetTimezone(GuardConfig cfg, VpnGeoProfile? geo)
    {
        ArgumentNullException.ThrowIfNull(cfg);
        if (IcuTimezoneOverride.IsValidIanaTimezone(cfg.PinnedAppTimezone))
        {
            return cfg.PinnedAppTimezone!.Trim();
        }

        return geo?.IanaTimezone ?? cfg.LastVpnIanaTimezone;
    }

    private VpnGeoProfile? GetEffectiveVpnGeoLocked()
    {
        if (_config.VpsBridgeEnabled &&
            _bridgeManager.IsRunning &&
            _bridgeManager.LastBridgeGeo is { } bridgeGeo)
        {
            return bridgeGeo;
        }

        return CurrentVpnGeo;
    }

    public string? GetEffectiveTargetTimezone()
    {
        lock (_stateLock)
        {
            return ResolveTargetTimezone(_config, GetEffectiveVpnGeoLocked());
        }
    }

    public IReadOnlyList<AppLiveTimezoneStatus> InspectGuardedAppsTimezoneLive()
    {
        List<GuardedApp> chromiumApps;
        string? expectedTz;
        string? expectedIcu;
        lock (_stateLock)
        {
            expectedTz = ResolveTargetTimezone(_config, GetEffectiveVpnGeoLocked());
            expectedIcu = EnsureIcuTimezoneDirIfMasked(expectedTz, _config.MaskAppGeoAndWebRtc);
            chromiumApps = _config.GuardedApps
                .Where(a => a.Enabled && ProcessLauncher.IsChromiumOrElectronExe(a.ExeName))
                .Select(CloneApp)
                .ToList();
        }

        List<AppLiveTimezoneStatus> statuses = new(chromiumApps.Count);
        foreach (GuardedApp app in chromiumApps)
        {
            statuses.Add(_processEnvInspector.InspectProcessTimezone(app, expectedTz, expectedIcu));
        }

        return statuses;
    }

    public async Task<(bool Ok, string Message)> RelaunchAppWithMaskedTimezoneAsync(string appId, CancellationToken ct = default)
    {
        GuardConfig snap = ConfigSnapshot;
        GuardedApp? target = snap.GuardedApps.FirstOrDefault(a =>
            string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
        if (target is null)
        {
            return (false, "Приложение не найдено в списке IpGuard.");
        }

        bool useBridge = snap.IsAppRoutedThroughBridge(target);
        bool wholeDeviceTun = useBridge && snap.BridgeWholeDeviceMode && _bridgeManager.IsRunning && _bridgeManager.IsTunActive;
        string? tz = null;
        string? bridgeProxyUrl = null;
        if (useBridge)
        {
            if (!_bridgeManager.IsRunning || string.IsNullOrWhiteSpace(_bridgeManager.LocalHttpProxyUrl))
            {
                return (false, "Локальный мост VPS не запущен — включите его во вкладке «Доп. функции».");
            }

            IpCheckResult bridgeCheck = await _bridgeManager.CheckBridgeExternalIpAsync(ct).ConfigureAwait(false);
            if (!bridgeCheck.Success)
            {
                return (false, $"Нет выхода через мост VPS: {bridgeCheck.ErrorMessage ?? "проверьте конфиг"}.");
            }

            bridgeProxyUrl = wholeDeviceTun ? null : _bridgeManager.LocalHttpProxyUrl;
            VpnGeoProfile? bridgeGeo = _bridgeManager.LastBridgeGeo;
            if (bridgeGeo is null && !string.IsNullOrWhiteSpace(bridgeCheck.DetectedIp))
            {
                bridgeGeo = await GeoIpLookup.LookupAsync(bridgeCheck.DetectedIp, ct, bridgeProxyUrl).ConfigureAwait(false);
            }

            tz = ResolveTargetTimezone(snap, bridgeGeo ?? CurrentVpnGeo);
        }
        else
        {
            tz = GetEffectiveTargetTimezone();
            if (string.IsNullOrWhiteSpace(tz))
            {
                return (false, "Пояс VPN ещё не определён — выберите пояс во вкладке «VPN-щит и изоляция».");
            }

            if (snap.ProtectionEnabled)
            {
                IpCheckResult check = await RefreshIpNowAsync(ct).ConfigureAwait(false);
                if (!check.Success || !IsIpAllowed(check.DetectedIp))
                {
                    string reason = check.Success
                        ? $"Текущий IP ({check.DetectedIp}) не совпадает с разрешённым VPS IP."
                        : check.ErrorMessage ?? "Не удалось подтвердить внешний IP.";
                    return (false, $"Перезапуск отклонён: {reason}");
                }
            }
        }

        if (string.IsNullOrWhiteSpace(tz))
        {
            return (false, "Пояс VPS ещё не определён — выберите пояс во вкладке «VPN-щит и изоляция».");
        }

        GuardedApp launchedApp;
        bool maskGeo;
        bool forceEn;
        lock (_stateLock)
        {
            GuardedApp? liveApp = _config.GuardedApps.FirstOrDefault(a =>
                string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase)) ?? target;
            launchedApp = CloneApp(liveApp);
            maskGeo = _config.MaskAppGeoAndWebRtc;
            forceEn = _config.ForceEnglishBrowserUi;

            _ = _processInspector.TerminateProcesses(liveApp.ExeName);
            DisarmSessionLocked(liveApp, bypassPinOnce: false, isWindowRestore: false);
            TryUnblockApp(liveApp.Id);
            if (_config.IsAppRoutedThroughBridge(liveApp) && !IsWholeDeviceTunActiveLocked())
            {
                TryApplyBridgeOnlyFirewall(liveApp);
            }
            else
            {
                TryRemoveBridgeOnlyFirewall(liveApp.Id);
            }
            _lastTzLeakStates.Remove(liveApp.Id);
        }

        await Task.Delay(700, ct).ConfigureAwait(false);

        string? icuDir = EnsureIcuTimezoneDirIfMasked(tz, maskGeo);
        LaunchEnvironmentOptions envOpts = new(tz, maskGeo, forceEn, icuDir, ProxyServerUrl: bridgeProxyUrl);
        bool launched = ProcessLauncher.Launch(launchedApp, launchedApp.ExecutablePath, string.Empty, out string? error, envOpts);

        if (launched)
        {
            Log(ActivityLevel.Allow, $"{launchedApp.DisplayName}: перезапущен с поясом {tz} (часы Windows не менялись).");
            StateChanged?.Invoke();
            return (true, $"{launchedApp.DisplayName} перезапущен с поясом {tz}.");
        }

        string failMsg = error ?? $"Не удалось запустить {launchedApp.DisplayName}.";
        Log(ActivityLevel.Warn, $"{launchedApp.DisplayName}: {failMsg}");
        StateChanged?.Invoke();
        return (false, failMsg);
    }

    public void ShutdownSiteGuard()
    {
        _hostsSiteBlocker?.ClearBlockedDomains();

        if (_siteGuardProxy is null)
        {
            return;
        }

        lock (_stateLock)
        {
            _ = SyncBridgeSystemProxyLocked(forceOff: true);
            bool ownedPac = _config.OwnedAutoConfigUrl;
            string? prevPac = _config.PreviousAutoConfigUrl;
            _siteGuardProxy.ApplyConfiguration(false, [], ref ownedPac, ref prevPac);
            if (ownedPac != _config.OwnedAutoConfigUrl ||
                !string.Equals(prevPac, _config.PreviousAutoConfigUrl, StringComparison.Ordinal))
            {
                _config.OwnedAutoConfigUrl = ownedPac;
                _config.PreviousAutoConfigUrl = prevPac;
                _configStore.Save(_config);
            }
        }

        _siteGuardProxy.Dispose();
    }

    private async Task RefreshVpnGeoProfileIfNeededAsync(string allowedIp, CancellationToken ct)
    {
        VpnGeoProfile? existing = CurrentVpnGeo;
        if (existing is not null && string.Equals(existing.Ip, allowedIp, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        VpnGeoProfile? profile = await _geoLookup(allowedIp, ct).ConfigureAwait(false);
        if (profile is null)
        {
            return;
        }

        CurrentVpnGeo = profile;
        bool shouldPrewarmIcu = false;
        lock (_stateLock)
        {
            bool changed = !string.Equals(_config.LastVpnCountryCode, profile.CountryCode, StringComparison.OrdinalIgnoreCase) ||
                           !string.Equals(_config.LastVpnIanaTimezone, profile.IanaTimezone, StringComparison.Ordinal);
            _config.LastVpnCountryCode = profile.CountryCode;
            _config.LastVpnCountryName = profile.CountryName;
            _config.LastVpnIanaTimezone = profile.IanaTimezone;
            shouldPrewarmIcu = _config.MaskAppGeoAndWebRtc;
            changed |= SyncOsGeoLocked();

            if (changed)
            {
                _configStore.Save(_config);
            }
        }

        if (shouldPrewarmIcu)
        {
            _ = EnsureIcuTimezoneDirIfMasked(profile.IanaTimezone, maskAppGeoAndWebRtc: true);
        }
    }

    public bool IsIpAllowed(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip))
        {
            return false;
        }

        string trimmed = ip.Trim();
        lock (_stateLock)
        {
            return _config.AllowedIps.Any(allowed =>
                string.Equals(allowed.Trim(), trimmed, StringComparison.OrdinalIgnoreCase));
        }
    }

    public (GuardedApp App, bool UseHideInsteadOfMinimize)? ShouldInterceptWindow(string exeName)
    {
        if (string.IsNullOrWhiteSpace(exeName))
        {
            return null;
        }

        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled)
            {
                return null;
            }

            GuardedApp? app = _config.GuardedApps.FirstOrDefault(a =>
                a.Enabled && string.Equals(a.ExeName, exeName, StringComparison.OrdinalIgnoreCase));

            if (app is null)
            {
                return null;
            }

            DateTime now = _utcNow();
            if (_activeSessions.TryGetValue(app.Id, out DisarmedSession? session))
            {
                if (session.BypassPinOnce || now <= session.RestoreGraceUntilUtc)
                {
                    return null;
                }

                return session.RequiresRecheck
                    ? (CloneApp(app), session.LockedFromTray)
                    : null;
            }

            if (_recentlyTerminatedUntilUtc.TryGetValue(app.Id, out DateTime until) && now < until)
            {
                return null;
            }

            // App was already running before protection started or session expired -> require check (hide immediately to prevent flash).
            return (CloneApp(app), true);
        }
    }

    public async Task<IpcResponse> HandleIpcRequestAsync(IpcRequest request)
    {
        switch (request.Action)
        {
            case IpcAction.Ping:
            case IpcAction.GetStatus:
                GuardConfig snap = ConfigSnapshot;
                return new IpcResponse
                {
                    Ok = true,
                    ProtectionEnabled = snap.ProtectionEnabled,
                    DetectedIp = LastIpCheck?.DetectedIp,
                    ExpectedIps = snap.AllowedIps
                };

            case IpcAction.RequestLaunch:
                return await HandleLaunchRequestAsync(request.AppId ?? string.Empty, request.PinCode, request.AllowOnce).ConfigureAwait(false);

            case IpcAction.RequestOpenUrl:
                return await HandleOpenUrlRequestAsync(
                    request.Url ?? string.Empty,
                    request.PinCode,
                    request.AllowOnce,
                    forceCleanAiBrowser: false,
                    sourceAppExe: request.SourceAppExe).ConfigureAwait(false);

            case IpcAction.DisableProtectionWithPin:
                if (DisableProtectionWithPin(request.PinCode ?? string.Empty, out string? error))
                {
                    return new IpcResponse { Ok = true, ProtectionEnabled = false };
                }

                return new IpcResponse { Ok = false, ProtectionEnabled = ConfigSnapshot.ProtectionEnabled, ErrorMessage = error };

            case IpcAction.UpdateConfig:
                bool validPin;
                lock (_stateLock)
                {
                    validPin = VerifyPinWithRateLimitLocked(request.PinCode, out _);
                }

                if (request.Config is null || !validPin)
                {
                    return new IpcResponse { Ok = false, ErrorMessage = "Неверный код доступа." };
                }

                await ApplyConfigAsync(request.Config).ConfigureAwait(false);
                return new IpcResponse { Ok = true, ProtectionEnabled = ConfigSnapshot.ProtectionEnabled };

            case IpcAction.ShowWindow:
                return new IpcResponse { Ok = true, ProtectionEnabled = ConfigSnapshot.ProtectionEnabled };

            default:
                return new IpcResponse { Ok = false, ErrorMessage = "Неизвестная команда" };
        }
    }

    public Task<IpcResponse> HandleLaunchRequestAsync(string appId, string? pinCode, bool bypassOnce) =>
        EvaluateAccessAsync(appId, pinCode, bypassOnce, isWindowRestore: false);

    public Task<IpcResponse> HandleWindowRestoreCheckAsync(string appId, string? pinCode, bool bypassOnce) =>
        EvaluateAccessAsync(appId, pinCode, bypassOnce, isWindowRestore: true);

    public static bool IsGuardedUrl(string? url, IEnumerable<string> guardedDomains)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return false;
        }

        string candidate = url.Trim();
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out Uri? uri) || string.IsNullOrWhiteSpace(uri.Host))
        {
            if (!Uri.TryCreate($"https://{candidate}", UriKind.Absolute, out uri) || string.IsNullOrWhiteSpace(uri.Host))
            {
                return false;
            }
        }

        return SiteGuardProxy.MatchGuardedDomain(uri.Host, guardedDomains) is not null;
    }

    public static bool IsCleanBrowserSourceApp(string? sourceAppExe, IEnumerable<string>? configuredApps)
    {
        if (string.IsNullOrWhiteSpace(sourceAppExe) || configuredApps is null)
        {
            return false;
        }

        string normalizedSource = Path.GetFileName(sourceAppExe.Trim());
        if (string.IsNullOrWhiteSpace(normalizedSource))
        {
            return false;
        }

        foreach (string rawConfigured in configuredApps)
        {
            if (string.IsNullOrWhiteSpace(rawConfigured))
            {
                continue;
            }

            string normalizedTarget = Path.GetFileName(rawConfigured.Trim());
            if (string.Equals(normalizedSource, normalizedTarget, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            bool sourceIsClaude = string.Equals(normalizedSource, "Claude.exe", StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(normalizedSource, "claude-desktop.exe", StringComparison.OrdinalIgnoreCase);
            bool targetIsClaude = string.Equals(normalizedTarget, "Claude.exe", StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(normalizedTarget, "claude-desktop.exe", StringComparison.OrdinalIgnoreCase);
            if (sourceIsClaude && targetIsClaude)
            {
                return true;
            }

            bool sourceIsChatGpt = string.Equals(normalizedSource, "ChatGPT.exe", StringComparison.OrdinalIgnoreCase) ||
                                   string.Equals(normalizedSource, "chatgpt-desktop.exe", StringComparison.OrdinalIgnoreCase);
            bool targetIsChatGpt = string.Equals(normalizedTarget, "ChatGPT.exe", StringComparison.OrdinalIgnoreCase) ||
                                   string.Equals(normalizedTarget, "chatgpt-desktop.exe", StringComparison.OrdinalIgnoreCase);
            if (sourceIsChatGpt && targetIsChatGpt)
            {
                return true;
            }
        }

        return false;
    }

    private string? ResolveRegularBrowserPathLocked() =>
        !string.IsNullOrWhiteSpace(_config.PreferredLinkBrowserPath) && File.Exists(_config.PreferredLinkBrowserPath)
            ? _config.PreferredLinkBrowserPath
            : ConfigStore.FindDefaultBrowserPath();

    private string? ResolveCleanProtectedBrowserPathLocked() =>
        !string.IsNullOrWhiteSpace(_config.ProtectedSitesBrowserPath) &&
        File.Exists(_config.ProtectedSitesBrowserPath) &&
        !ProcessLauncher.IsYandexBrowserExe(_config.ProtectedSitesBrowserPath)
            ? _config.ProtectedSitesBrowserPath
            : ConfigStore.FindDefaultCleanAiBrowserPath();

    public async Task<(bool Launched, string? ErrorMessage, IpcResponse? BlockedResponse)> TryLaunchCleanAiBrowserForUrlAsync(string url)
    {
        IpcResponse resp = await HandleOpenUrlRequestAsync(url, pinCode: null, bypassOnce: false, forceCleanAiBrowser: true)
            .ConfigureAwait(false);
        if (!resp.Allowed)
        {
            return (false, resp.ErrorMessage, resp);
        }

        LaunchEnvironmentOptions envOpts = new(
            resp.VpnTimezone,
            MaskLocaleAndWebRtc: true,
            ForceEnglishBrowserUi: true,
            IcuTimezoneDir: resp.IcuTimezoneDir,
            UserDataDir: resp.UseIsolatedBrowserProfile ? ProcessLauncher.GetIsolatedAiBrowserProfileDir() : null);

        bool ok = ProcessLauncher.LaunchCleanAiBrowser(resp.TargetBrowserPath, url, envOpts, out string? error);
        return (ok, error, null);
    }

    public Task<IpcResponse> HandleOpenUrlRequestAsync(string url, string? pinCode, bool bypassOnce) =>
        HandleOpenUrlRequestAsync(url, pinCode, bypassOnce, forceCleanAiBrowser: false, sourceAppExe: null);

    public Task<IpcResponse> HandleOpenUrlRequestAsync(
        string url,
        string? pinCode,
        bool bypassOnce,
        bool forceCleanAiBrowser) =>
        HandleOpenUrlRequestAsync(url, pinCode, bypassOnce, forceCleanAiBrowser, sourceAppExe: null);

    public async Task<IpcResponse> HandleOpenUrlRequestAsync(
        string url,
        string? pinCode,
        bool bypassOnce,
        bool forceCleanAiBrowser,
        string? sourceAppExe)
    {
        GuardConfig snap = ConfigSnapshot;
        bool isGuarded = IsGuardedUrl(url, snap.GetEffectiveGuardedDomains());
        bool fromCleanSourceApp = IsCleanBrowserSourceApp(sourceAppExe, snap.CleanBrowserSourceApps);
        bool shouldUseCleanBrowser = forceCleanAiBrowser || isGuarded || fromCleanSourceApp;
        string? regularBrowserPath;
        string? cleanBrowserPath;
        lock (_stateLock)
        {
            regularBrowserPath = ResolveRegularBrowserPathLocked();
            cleanBrowserPath = ResolveCleanProtectedBrowserPathLocked();
        }

        if (snap.RouteOnlyGuardedLinks && !shouldUseCleanBrowser)
        {
            return new IpcResponse
            {
                Ok = true,
                Allowed = true,
                ProtectionEnabled = snap.ProtectionEnabled,
                DetectedIp = LastIpCheck?.DetectedIp,
                ExpectedIps = snap.AllowedIps,
                TargetBrowserPath = regularBrowserPath,
                UseIsolatedBrowserProfile = false,
                IsGuardedUrl = false,
                MaskAppGeoAndWebRtc = false,
                ForceEnglishBrowserUi = false
            };
        }

        string? browserPath = shouldUseCleanBrowser && !string.IsNullOrWhiteSpace(cleanBrowserPath)
            ? cleanBrowserPath
            : regularBrowserPath;
        bool useIsolated = shouldUseCleanBrowser &&
                           snap.UseIsolatedProfileForProtectedSites &&
                           !ProcessLauncher.IsYandexBrowserExe(browserPath);

        if (!snap.ProtectionEnabled)
        {
            string? activeTz = GetEffectiveTargetTimezone();
            return new IpcResponse
            {
                Ok = true,
                Allowed = true,
                DetectedIp = LastIpCheck?.DetectedIp,
                ExpectedIps = snap.AllowedIps,
                TargetBrowserPath = browserPath,
                UseIsolatedBrowserProfile = useIsolated,
                IsGuardedUrl = isGuarded,
                VpnTimezone = activeTz,
                IcuTimezoneDir = EnsureIcuTimezoneDirIfMasked(activeTz, useIsolated || snap.MaskAppGeoAndWebRtc),
                MaskAppGeoAndWebRtc = useIsolated || snap.MaskAppGeoAndWebRtc,
                ForceEnglishBrowserUi = useIsolated || snap.ForceEnglishBrowserUi
            };
        }

        if (bypassOnce && !string.IsNullOrEmpty(pinCode))
        {
            bool validPin;
            string? pinErr;
            lock (_stateLock)
            {
                validPin = VerifyPinWithRateLimitLocked(pinCode, out pinErr);
            }

            if (!validPin)
            {
                Log(ActivityLevel.Block, $"Отклонён переход по ссылке: {pinErr}");
                return new IpcResponse
                {
                    Ok = true,
                    Allowed = false,
                    ProtectionEnabled = true,
                    ExpectedIps = snap.AllowedIps,
                    DetectedIp = LastIpCheck?.DetectedIp,
                    IsGuardedUrl = isGuarded,
                    ErrorMessage = pinErr ?? "Неверный код доступа."
                };
            }

            DisarmBrowserForLinkIfGuardedLocked(browserPath, bypassPinOnce: true);
            Log(ActivityLevel.Warn, $"Одноразовый переход по ссылке по коду: {url}");
            StateChanged?.Invoke();
            string? activeTz = GetEffectiveTargetTimezone();
            return new IpcResponse
            {
                Ok = true,
                Allowed = true,
                ProtectionEnabled = true,
                DetectedIp = LastIpCheck?.DetectedIp,
                ExpectedIps = snap.AllowedIps,
                TargetBrowserPath = browserPath,
                UseIsolatedBrowserProfile = useIsolated,
                IsGuardedUrl = isGuarded,
                VpnTimezone = activeTz,
                IcuTimezoneDir = EnsureIcuTimezoneDirIfMasked(activeTz, useIsolated || snap.MaskAppGeoAndWebRtc),
                MaskAppGeoAndWebRtc = useIsolated || snap.MaskAppGeoAndWebRtc,
                ForceEnglishBrowserUi = useIsolated || snap.ForceEnglishBrowserUi
            };
        }

        IpCheckResult check = await RefreshIpNowAsync(_cts.Token).ConfigureAwait(false);
        lock (_stateLock)
        {
            if (check.Success && IsIpAllowedLocked(check.DetectedIp))
            {
                DisarmBrowserForLinkIfGuardedLocked(browserPath, bypassPinOnce: false);
                string? activeTz = GetEffectiveTargetTimezone();
                Log(ActivityLevel.Allow, $"Разрешён переход по ссылке (IP {check.DetectedIp} подтверждён).");
                StateChanged?.Invoke();
                return new IpcResponse
                {
                    Ok = true,
                    Allowed = true,
                    ProtectionEnabled = _config.ProtectionEnabled,
                    DetectedIp = check.DetectedIp,
                    ExpectedIps = [.. _config.AllowedIps],
                    TargetBrowserPath = browserPath,
                    UseIsolatedBrowserProfile = useIsolated,
                    IsGuardedUrl = isGuarded,
                    VpnTimezone = activeTz,
                    IcuTimezoneDir = EnsureIcuTimezoneDirIfMasked(activeTz, useIsolated || _config.MaskAppGeoAndWebRtc),
                    MaskAppGeoAndWebRtc = useIsolated || _config.MaskAppGeoAndWebRtc,
                    ForceEnglishBrowserUi = useIsolated || _config.ForceEnglishBrowserUi
                };
            }

            string reason = check.Success
                ? $"Текущий IP ({check.DetectedIp}) не совпадает с разрешённым."
                : check.ErrorMessage ?? "Не удалось подтвердить внешний IP.";
            Log(ActivityLevel.Block, $"Заблокирован переход по ссылке: {reason}");
            return new IpcResponse
            {
                Ok = true,
                Allowed = false,
                ProtectionEnabled = _config.ProtectionEnabled,
                DetectedIp = check.DetectedIp,
                ExpectedIps = [.. _config.AllowedIps],
                IsGuardedUrl = isGuarded,
                ErrorMessage = reason
            };
        }
    }

    private void DisarmBrowserForLinkIfGuardedLocked(string? browserPath, bool bypassPinOnce)
    {
        if (string.IsNullOrWhiteSpace(browserPath))
        {
            return;
        }

        string browserExe = Path.GetFileName(browserPath);
        GuardedApp? browserApp = _config.GuardedApps.FirstOrDefault(a =>
            a.Enabled && string.Equals(a.ExeName, browserExe, StringComparison.OrdinalIgnoreCase));
        if (browserApp is not null)
        {
            DisarmSessionLocked(browserApp, bypassPinOnce, isWindowRestore: false);
        }
    }

    public static bool IsNonInteractiveChildOrHelperLaunch(string? commandLine, string? parentExeName, string targetExeName)
    {
        if (!string.IsNullOrWhiteSpace(parentExeName))
        {
            string parentFile = Path.GetFileName(parentExeName.Trim());
            string targetFile = Path.GetFileName(targetExeName.Trim());
            if (!string.IsNullOrWhiteSpace(targetFile) &&
                string.Equals(parentFile, targetFile, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (string.Equals(parentFile, "crashpad_handler.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(parentFile, "WerFault.exe", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return false;
        }

        return NonInteractiveLaunchTokens.Any(token =>
            commandLine.Contains(token, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsInteractiveShellParent(string? parentExeName)
    {
        if (string.IsNullOrWhiteSpace(parentExeName))
        {
            return false;
        }

        return InteractiveShellParents.Contains(Path.GetFileName(parentExeName.Trim()));
    }

    private void MarkRecentlyTerminatedLocked(string appId)
    {
        DateTime now = _utcNow();
        _recentlyTerminatedAtUtc[appId] = now;
        _recentlyTerminatedUntilUtc[appId] = now.Add(PostTerminateCooldown);
    }

    public (GuardedApp App, string ExtraArgs)? TryInterceptUnexpectedLaunch(
        string exeName,
        int pid,
        string? commandLine,
        string? parentExeName = null)
    {
        if (string.IsNullOrWhiteSpace(exeName))
        {
            return null;
        }

        GuardedApp? intercepted = null;
        bool raised = false;
        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled)
            {
                return null;
            }

            GuardedApp? app = _config.GuardedApps.FirstOrDefault(a =>
                a.Enabled && string.Equals(a.ExeName, exeName, StringComparison.OrdinalIgnoreCase));
            if (app is null)
            {
                return null;
            }

            if (_activeSessions.ContainsKey(app.Id))
            {
                return null;
            }

            DateTime now = _utcNow();
            bool isHelper = IsNonInteractiveChildOrHelperLaunch(commandLine, parentExeName, app.ExeName);
            bool isBackgroundBootOrUpdater = !string.IsNullOrWhiteSpace(parentExeName) &&
                                             BackgroundAutoLaunchParents.Contains(Path.GetFileName(parentExeName.Trim()));
            bool inCooldown = _recentlyTerminatedUntilUtc.TryGetValue(app.Id, out DateTime cooldownUntil) && now < cooldownUntil;
            bool allowInteractiveShellInCooldown =
                inCooldown &&
                !isHelper &&
                !isBackgroundBootOrUpdater &&
                IsInteractiveShellParent(parentExeName) &&
                !string.IsNullOrWhiteSpace(commandLine) &&
                _recentlyTerminatedAtUtc.TryGetValue(app.Id, out DateTime killedAt) &&
                (now - killedAt) >= PostTerminateInteractiveShellGrace;

            if (isHelper || isBackgroundBootOrUpdater || (inCooldown && !allowInteractiveShellInCooldown))
            {
                if (_config.BlockBackgroundTraffic)
                {
                    TryBlockApp(app);
                }

                _processInspector.TerminateProcesses(app.ExeName);
                TryArmApp(app);
                UpdateHasRunningFlagLocked();
                raised = true;
                goto Done;
            }

            if (_recentUnexpectedInterceptsUtc.TryGetValue(app.Id, out DateTime lastIntercept) &&
                now - lastIntercept < TimeSpan.FromMilliseconds(400))
            {
                _processInspector.TerminateProcesses(app.ExeName);
                return null;
            }

            _recentUnexpectedInterceptsUtc[app.Id] = now;
            if (_config.BlockBackgroundTraffic)
            {
                TryBlockApp(app);
            }

            _processInspector.TerminateProcesses(app.ExeName);
            TryArmApp(app);
            UpdateHasRunningFlagLocked();
            intercepted = CloneApp(app);
            Log(ActivityLevel.Block, $"Перехвачен прямой запуск {app.DisplayName} до показа окна — проверяю IP.");
            raised = true;
        }

    Done:
        if (raised)
        {
            StateChanged?.Invoke();
        }

        string extraArgs = ProcessLauncher.ExtractUrlFromArgs(commandLine) is { } url
            ? $"\"{url}\""
            : string.Empty;
        return intercepted is null ? null : (intercepted, extraArgs);
    }

    private async Task<IpcResponse> EvaluateAccessAsync(
        string appId,
        string? pinCode,
        bool bypassOnce,
        bool isWindowRestore)
    {
        GuardedApp? appSnapshot;
        bool protectionEnabled;
        bool hasPin;
        string pinHash;
        string pinSalt;
        List<string> expectedIps;

        string? vpnTz;
        bool maskGeo;
        bool forceEnUi;
        lock (_stateLock)
        {
            GuardedApp? app = _config.GuardedApps.FirstOrDefault(a =>
                string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));

            if (app is null)
            {
                return new IpcResponse
                {
                    Ok = false,
                    Allowed = false,
                    ErrorMessage = "Приложение не найдено в списке IpGuard."
                };
            }

            if (!_config.ProtectionEnabled || !app.Enabled)
            {
                DisarmSessionLocked(app, bypassPinOnce: false, isWindowRestore);
                string? passthroughBridge = _config.IsAppRoutedThroughBridge(app) && _bridgeManager.IsRunning && !IsWholeDeviceTunActiveLocked()
                    ? _bridgeManager.LocalHttpProxyUrl
                    : null;
                return AllowedResponse(app, LastIpCheck?.DetectedIp, _config.ProtectionEnabled, _config.AllowedIps, ResolveTargetTimezone(_config, CurrentVpnGeo), _config.MaskAppGeoAndWebRtc, _config.ForceEnglishBrowserUi, passthroughBridge);
            }

            appSnapshot = CloneApp(app);
            protectionEnabled = _config.ProtectionEnabled;
            hasPin = _config.HasPin;
            pinHash = _config.PinHash;
            pinSalt = _config.PinSalt;
            expectedIps = [.. _config.AllowedIps];
            vpnTz = ResolveTargetTimezone(_config, CurrentVpnGeo);
            maskGeo = _config.MaskAppGeoAndWebRtc;
            forceEnUi = _config.ForceEnglishBrowserUi;
        }

        if (bypassOnce && !string.IsNullOrEmpty(pinCode))
        {
            bool validPin;
            string? pinError;
            lock (_stateLock)
            {
                validPin = VerifyPinWithRateLimitLocked(pinCode, out pinError);
            }

            if (!validPin)
            {
                Log(ActivityLevel.Block, $"Неверный код при попытке открыть {appSnapshot.DisplayName}.");
                return new IpcResponse
                {
                    Ok = true,
                    Allowed = false,
                    ProtectionEnabled = protectionEnabled,
                    ExpectedIps = expectedIps,
                    DetectedIp = LastIpCheck?.DetectedIp,
                    AppDisplayName = appSnapshot.DisplayName,
                    ExecutablePath = appSnapshot.ExecutablePath,
                    Aumid = appSnapshot.Aumid,
                    ErrorMessage = pinError ?? "Неверный код доступа."
                };
            }

            lock (_stateLock)
            {
                GuardedApp? liveApp = _config.GuardedApps.FirstOrDefault(a =>
                    string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
                if (liveApp is not null)
                {
                    DisarmSessionLocked(liveApp, bypassPinOnce: true, isWindowRestore);
                }
            }

            Log(ActivityLevel.Warn, $"Одноразовый вход по коду в {appSnapshot.DisplayName}.");
            StateChanged?.Invoke();
            return AllowedResponse(appSnapshot, LastIpCheck?.DetectedIp, protectionEnabled, expectedIps, vpnTz, maskGeo, forceEnUi);
        }

        bool useBridgeRoute;
        lock (_stateLock)
        {
            useBridgeRoute = _config.IsAppRoutedThroughBridge(appSnapshot);
        }

        if (useBridgeRoute)
        {
            if (!_bridgeManager.IsRunning || string.IsNullOrWhiteSpace(_bridgeManager.LocalHttpProxyUrl))
            {
                lock (_stateLock)
                {
                    if (_config.GuardedApps.FirstOrDefault(a => string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase)) is { } liveBridgeApp)
                    {
                        if (!isWindowRestore) TryArmApp(liveBridgeApp);
                        if (_config.BlockBackgroundTraffic) TryBlockApp(liveBridgeApp);
                    }
                }

                return new IpcResponse
                {
                    Ok = true,
                    Allowed = false,
                    ProtectionEnabled = true,
                    ExpectedIps = expectedIps,
                    DetectedIp = LastIpCheck?.DetectedIp,
                    AppDisplayName = appSnapshot.DisplayName,
                    ExecutablePath = appSnapshot.ExecutablePath,
                    Aumid = appSnapshot.Aumid,
                    ErrorMessage = "Локальный мост VPS не запущен — включите его во вкладке «Доп. функции» или переключите программу на системный VPN."
                };
            }

            IpCheckResult bridgeCheck = await _bridgeManager.CheckBridgeExternalIpAsync(_cts.Token).ConfigureAwait(false);
            VpnGeoProfile? bridgeGeo = _bridgeManager.LastBridgeGeo;
            if (bridgeCheck.Success && bridgeGeo is null && !string.IsNullOrWhiteSpace(bridgeCheck.DetectedIp))
            {
                bridgeGeo = await GeoIpLookup.LookupAsync(bridgeCheck.DetectedIp, _cts.Token, _bridgeManager.LocalHttpProxyUrl).ConfigureAwait(false);
            }

            lock (_stateLock)
            {
                GuardedApp? liveApp = _config.GuardedApps.FirstOrDefault(a =>
                    string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
                if (liveApp is null)
                {
                    return new IpcResponse { Ok = false, Allowed = false, ErrorMessage = "Приложение удалено." };
                }

                if (bridgeCheck.Success)
                {
                    bool tunActive = IsWholeDeviceTunActiveLocked();
                    if (_config.IsolateGuardedApps)
                    {
                        _privacyIsolationManager.ApplyIsolation(liveApp);
                        TryApplyIsolationFirewall(liveApp);
                    }

                    if (tunActive)
                    {
                        TryRemoveBridgeOnlyFirewall(liveApp.Id);
                    }
                    else
                    {
                        TryApplyBridgeOnlyFirewall(liveApp);
                    }

                    DisarmSessionLocked(liveApp, bypassPinOnce: false, isWindowRestore);
                    string? activeTz = ResolveTargetTimezone(_config, bridgeGeo ?? _bridgeManager.LastBridgeGeo ?? CurrentVpnGeo);
                    Log(ActivityLevel.Allow, tunActive
                        ? $"Разрешён запуск {liveApp.DisplayName} через TUN-мост VPS (IP {bridgeCheck.DetectedIp})."
                        : $"Разрешён запуск {liveApp.DisplayName} через мост VPS (IP {bridgeCheck.DetectedIp}).");
                    StateChanged?.Invoke();
                    return AllowedResponse(liveApp, bridgeCheck.DetectedIp, _config.ProtectionEnabled, _config.AllowedIps, activeTz, _config.MaskAppGeoAndWebRtc, _config.ForceEnglishBrowserUi, tunActive ? null : _bridgeManager.LocalHttpProxyUrl);
                }

                if (!isWindowRestore) TryArmApp(liveApp);
                if (_config.BlockBackgroundTraffic) TryBlockApp(liveApp);
                Log(ActivityLevel.Block, $"Заблокирован вход в {liveApp.DisplayName} через мост VPS: {bridgeCheck.ErrorMessage}");
                StateChanged?.Invoke();
                return new IpcResponse
                {
                    Ok = true,
                    Allowed = false,
                    ProtectionEnabled = _config.ProtectionEnabled,
                    DetectedIp = bridgeCheck.DetectedIp,
                    ExpectedIps = [.. _config.AllowedIps],
                    AppDisplayName = liveApp.DisplayName,
                    ExecutablePath = liveApp.ExecutablePath,
                    Aumid = liveApp.Aumid,
                    ErrorMessage = bridgeCheck.ErrorMessage ?? "Нет выхода через мост VPS."
                };
            }
        }

        IpCheckResult check = await RefreshIpNowAsync(_cts.Token).ConfigureAwait(false);

        lock (_stateLock)
        {
            GuardedApp? liveApp = _config.GuardedApps.FirstOrDefault(a =>
                string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
            if (liveApp is null)
            {
                return new IpcResponse { Ok = false, Allowed = false, ErrorMessage = "Приложение удалено." };
            }

            if (check.Success && IsIpAllowedLocked(check.DetectedIp))
            {
                if (_config.IsolateGuardedApps)
                {
                    _privacyIsolationManager.ApplyIsolation(liveApp);
                    TryApplyIsolationFirewall(liveApp);
                }

                DisarmSessionLocked(liveApp, bypassPinOnce: false, isWindowRestore);
                string actionWord = isWindowRestore ? "возврат из фона" : "запуск";
                string? activeTz = ResolveTargetTimezone(_config, GetEffectiveVpnGeoLocked());
                Log(ActivityLevel.Allow, $"Разрешён {actionWord} {liveApp.DisplayName} (IP {check.DetectedIp} подтверждён).");
                StateChanged?.Invoke();
                return AllowedResponse(liveApp, check.DetectedIp, _config.ProtectionEnabled, _config.AllowedIps, activeTz, _config.MaskAppGeoAndWebRtc, _config.ForceEnglishBrowserUi);
            }

            if (!isWindowRestore)
            {
                TryArmApp(liveApp);
            }

            if (_config.BlockBackgroundTraffic)
            {
                TryBlockApp(liveApp);
            }

            if (_activeSessions.TryGetValue(liveApp.Id, out DisarmedSession? existingSession))
            {
                existingSession.RequiresRecheck = true;
            }

            string reason = check.Success
                ? $"Текущий IP ({check.DetectedIp}) не совпадает с разрешённым."
                : check.ErrorMessage ?? "Не удалось подтвердить внешний IP.";

            Log(ActivityLevel.Block, $"Заблокирован вход в {liveApp.DisplayName}: {reason}");
            StateChanged?.Invoke();

            return new IpcResponse
            {
                Ok = true,
                Allowed = false,
                ProtectionEnabled = _config.ProtectionEnabled,
                DetectedIp = check.DetectedIp,
                ExpectedIps = [.. _config.AllowedIps],
                AppDisplayName = liveApp.DisplayName,
                ExecutablePath = liveApp.ExecutablePath,
                Aumid = liveApp.Aumid,
                ErrorMessage = reason
            };
        }
    }

    public void LockAllForNetworkTransition()
    {
        bool changed = false;
        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled)
            {
                return;
            }

            _lastSiteIpVerifiedByDomainUtc.Clear();
            _lastSiteIpBlockedCheckedUtc = DateTime.MinValue;
            Interlocked.Exchange(ref _lastVpnTunnelCheckTicks, 0);
            _siteGuardProxy?.CloseAllActiveTunnels();
            SyncHostsSiteBlockerLocked(forceFailClosed: true);

            DateTime now = _utcNow();
            bool bridgeRunning = _bridgeManager.IsRunning;
            bool wholeDeviceTun = IsWholeDeviceTunActiveLocked();
            foreach (GuardedApp app in _config.GuardedApps.Where(a => a.Enabled))
            {
                bool hasTaskbar = _windowInspector.HasTaskbarWindow(app.ExeName);
                bool appIsolatedOnLoopbackBridge = bridgeRunning &&
                                                   !wholeDeviceTun &&
                                                   _config.IsAppRoutedThroughBridge(app);
                if (appIsolatedOnLoopbackBridge && hasTaskbar)
                {
                    // Loopback bridge + IpGuard_BridgeOnly_* keep the app strictly off host NICs during network transitions.
                    continue;
                }

                if (_activeSessions.TryGetValue(app.Id, out DisarmedSession? session))
                {
                    if (session.BypassPinOnce)
                    {
                        continue;
                    }

                    // Only force recheck immediately if the app is currently hidden in tray.
                    // Open/taskbar apps get fail-closed firewall cut without UI bounce until IP mismatch is confirmed.
                    if (!hasTaskbar && !session.RequiresRecheck)
                    {
                        session.RequiresRecheck = true;
                        session.LockedFromTray = true;
                        changed = true;
                    }
                }
                else if (_processInspector.IsProcessRunning(app.ExeName))
                {
                    _activeSessions[app.Id] = new DisarmedSession
                    {
                        AppId = app.Id,
                        DisplayName = app.DisplayName,
                        ExeName = app.ExeName,
                        GraceUntilUtc = now,
                        LaunchGraceUntilUtc = now,
                        RestoreGraceUntilUtc = now,
                        HasBeenSeenRunning = true,
                        HasBeenSeenVisible = hasTaskbar,
                        RequiresRecheck = !hasTaskbar,
                        LockedFromTray = !hasTaskbar
                    };
                    changed = true;
                }

                if (_config.BlockBackgroundTraffic)
                {
                    TryBlockApp(app);
                }
            }

            if (SyncOsGeoLocked())
            {
                _configStore.Save(_config);
            }
        }

        if (changed)
        {
            StateChanged?.Invoke();
        }
    }

    public void OnGuardedWindowShown(string exeName)
    {
        if (string.IsNullOrWhiteSpace(exeName))
        {
            return;
        }

        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled)
            {
                return;
            }

            GuardedApp? app = _config.GuardedApps.FirstOrDefault(a =>
                a.Enabled && string.Equals(a.ExeName, exeName, StringComparison.OrdinalIgnoreCase));
            if (app is null)
            {
                return;
            }

            if (_activeSessions.TryGetValue(app.Id, out DisarmedSession? session) && !session.RequiresRecheck)
            {
                session.HasBeenSeenRunning = true;
                session.HasBeenSeenVisible = true;
                session.FirstVisibleAtUtc ??= _utcNow();
                session.HiddenSinceUtc = null;
            }

            UpdateHasRunningFlagLocked();
        }
    }

    public void OnGuardedWindowHidden(string exeName)
    {
        if (string.IsNullOrWhiteSpace(exeName))
        {
            return;
        }

        bool raised = false;
        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled)
            {
                return;
            }

            GuardedApp? app = _config.GuardedApps.FirstOrDefault(a =>
                a.Enabled && string.Equals(a.ExeName, exeName, StringComparison.OrdinalIgnoreCase));
            if (app is null || !_activeSessions.TryGetValue(app.Id, out DisarmedSession? session))
            {
                return;
            }

            DateTime now = _utcNow();
            if (!_processInspector.IsProcessRunning(app.ExeName) &&
                (session.HasBeenSeenRunning || session.HasBeenSeenVisible || now > session.GraceUntilUtc))
            {
                _activeSessions.Remove(app.Id);
                TryArmApp(app);
                if (_config.BlockBackgroundTraffic)
                {
                    TryBlockApp(app);
                }

                UpdateHasRunningFlagLocked();
                Log(ActivityLevel.Info, $"{app.DisplayName} закрыт — замок снова включён.");
                raised = true;
                goto Done;
            }

            if (session.TrayHideProcessed)
            {
                return;
            }

            // Keep open and taskbar-minimized windows unlocked (only lock when closed to tray).
            if (_windowInspector.HasTaskbarWindow(exeName))
            {
                return;
            }

            if (!CanEvaluateTrayHideLocked(session, now))
            {
                return;
            }

            // Seal the tray session immediately (0ms gap before debounce finishes) and end 1-time PIN bypass.
            session.RequiresRecheck = true;
            session.LockedFromTray = true;
            session.BypassPinOnce = false;
            session.HiddenSinceUtc ??= now;

            if (now - session.HiddenSinceUtc.Value < HiddenDebounceDuration)
            {
                raised = true;
                goto Done;
            }

            HandleAppClosedToTrayLocked(app, session);
            UpdateHasRunningFlagLocked();
            raised = true;
        }

    Done:
        if (raised)
        {
            StateChanged?.Invoke();
        }
    }

    private void HandleAppClosedToTrayLocked(GuardedApp app, DisarmedSession session)
    {
        session.BypassPinOnce = false;

        if (_config.BlockBackgroundTraffic)
        {
            TryBlockApp(app);
        }

        if (_config.CloseProcessOnTrayHide)
        {
            int killed = _processInspector.TerminateProcesses(app.ExeName);
            MarkRecentlyTerminatedLocked(app.Id);
            _activeSessions.Remove(app.Id);
            TryArmApp(app);
            InvokeTraySweep();
            Log(ActivityLevel.Info, killed > 0
                ? $"{app.DisplayName} закрыт в трей — мгновенно выгружен из трея, замок включён."
                : $"{app.DisplayName} закрыт — замок включён.");
            return;
        }

        session.RequiresRecheck = true;
        session.LockedFromTray = true;
        session.TrayHideProcessed = true;
        session.RestoreGraceUntilUtc = DateTime.MinValue;

        Log(ActivityLevel.Info, _config.BlockBackgroundTraffic
            ? $"{app.DisplayName} закрыт в трей — трафик заблокирован до повторной проверки IP."
            : $"{app.DisplayName} закрыт в трей — при открытии будет повторная проверка IP.");
    }

    private static bool CanEvaluateTrayHideLocked(DisarmedSession session, DateTime now)
    {
        if (now <= session.RestoreGraceUntilUtc)
        {
            return false;
        }

        if (session.HasBeenSeenVisible &&
            session.FirstVisibleAtUtc.HasValue &&
            now - session.FirstVisibleAtUtc.Value >= WindowSettleDuration)
        {
            return true;
        }

        return now > session.LaunchGraceUntilUtc;
    }

    private void InvokeTraySweep()
    {
        if (_trayGhostSweeper is null)
        {
            return;
        }

        try
        {
            _trayGhostSweeper();
        }
        catch
        {
            // Ignore transient Explorer sweep errors.
        }
    }

    public void OnSystemSessionEnding()
    {
        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled)
            {
                return;
            }

            _activeSessions.Clear();
            SyncRulesLocked();
        }
    }

    public async Task OnNetworkOrTimerTickAsync(bool forceIpCheck = false)
    {
        if (_disposed)
        {
            return;
        }

        bool stateChanged = false;
        bool needIpCheck;
        List<GuardedApp> runningGuarded = [];

        IReadOnlySet<string>? runningSnapshot = _processInspector.GetRunningProcessNames();

        lock (_stateLock)
        {
            DateTime now = _utcNow();

            // 1. Re-arm any disarmed app once its process has exited (immediately if already seen running, or after grace period).
            foreach (string appId in _activeSessions.Keys.ToList())
            {
                DisarmedSession session = _activeSessions[appId];
                bool isRunning = IsAppRunningFast(runningSnapshot, session.ExeName, _processInspector);

                if (!isRunning)
                {
                    if (!session.HasBeenSeenRunning && now <= session.GraceUntilUtc)
                    {
                        continue;
                    }

                    _activeSessions.Remove(appId);
                    GuardedApp? app = _config.GuardedApps.FirstOrDefault(a =>
                        string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));

                    if (_config.ProtectionEnabled && app is { Enabled: true })
                    {
                        TryArmApp(app);
                        if (_config.BlockBackgroundTraffic)
                        {
                            TryBlockApp(app);
                        }

                        Log(ActivityLevel.Info, $"{app.DisplayName} закрыт — замок снова включён.");
                    }

                    stateChanged = true;
                    continue;
                }

                session.HasBeenSeenRunning = true;

                // 2. Process is still running in background/tray: lock ONLY when closed to tray (HasTaskbarWindow == false).
                if (_config.ProtectionEnabled)
                {
                    bool hasTaskbar = _windowInspector.HasTaskbarWindow(session.ExeName);
                    if (hasTaskbar)
                    {
                        session.HasBeenSeenVisible = true;
                        session.FirstVisibleAtUtc ??= now;
                        session.HiddenSinceUtc = null;
                        session.TrayHideProcessed = false;
                    }
                    else if (!session.TrayHideProcessed && CanEvaluateTrayHideLocked(session, now))
                    {
                        session.RequiresRecheck = true;
                        session.LockedFromTray = true;
                        session.BypassPinOnce = false;
                        session.HiddenSinceUtc ??= now;
                        if (now - session.HiddenSinceUtc.Value >= HiddenDebounceDuration)
                        {
                            GuardedApp? app = _config.GuardedApps.FirstOrDefault(a =>
                                string.Equals(a.Id, appId, StringComparison.OrdinalIgnoreCase));
                            if (app is { Enabled: true })
                            {
                                HandleAppClosedToTrayLocked(app, session);
                            }

                            stateChanged = true;
                        }
                    }
                }
            }

            // 3. Collect all enabled non-PIN-bypassed guarded apps that are running.
            if (_config.ProtectionEnabled)
            {
                bool hasEnabledApps = _config.GuardedApps.Any(a => a.Enabled);
                if (hasEnabledApps)
                {
                    foreach (GuardedApp app in _config.GuardedApps.Where(a => a.Enabled))
                    {
                        bool bypassedByPin = _activeSessions.TryGetValue(app.Id, out DisarmedSession? s) && s.BypassPinOnce;
                        if (bypassedByPin)
                        {
                            continue;
                        }

                        if (IsAppRunningFast(runningSnapshot, app.ExeName, _processInspector))
                        {
                            runningGuarded.Add(CloneApp(app));
                        }
                    }

                    if (_config.BlockGuardedAutostart && now - _lastAutostartSweepUtc >= TimeSpan.FromMinutes(5))
                    {
                        EnforceAutostartBlockingLocked();
                    }

                    if (forceIpCheck && _config.IsolateGuardedApps)
                    {
                        foreach (GuardedApp app in _config.GuardedApps.Where(a => a.Enabled))
                        {
                            TryApplyIsolationFirewall(app);
                        }
                    }
                }
            }

            _hasRunningNonBypassedGuardedApp = _config.ProtectionEnabled && runningGuarded.Count > 0;
            bool hasActiveSiteTunnels = (_siteGuardProxy?.ActiveTunnelCount ?? 0) > 0;

            needIpCheck = forceIpCheck
                || ((runningGuarded.Count > 0 || hasActiveSiteTunnels) && now - _lastRunningIpCheckUtc >= TimeSpan.FromSeconds(10))
                || (now - _lastIdleIpCheckUtc >= TimeSpan.FromSeconds(30));
        }

        bool runTzWatchdog = false;
        lock (_stateLock)
        {
            DateTime nowWatch = _utcNow();
            if (_config.ProtectionEnabled &&
                _config.MaskAppGeoAndWebRtc &&
                runningGuarded.Count > 0 &&
                nowWatch - _lastTzWatchdogUtc >= TimeSpan.FromSeconds(30))
            {
                _lastTzWatchdogUtc = nowWatch;
                runTzWatchdog = true;
            }
        }

        if (runTzWatchdog)
        {
            IReadOnlyList<AppLiveTimezoneStatus> liveTz = InspectGuardedAppsTimezoneLive();
            lock (_stateLock)
            {
                foreach (AppLiveTimezoneStatus st in liveTz)
                {
                    if (st.State is LiveTimezoneMaskState.UnmaskedLeak or LiveTimezoneMaskState.StaleTimezone)
                    {
                        if (!_lastTzLeakStates.TryGetValue(st.AppId, out LiveTimezoneMaskState prev) || prev != st.State)
                        {
                            _lastTzLeakStates[st.AppId] = st.State;
                            Log(ActivityLevel.Warn, $"{st.DisplayName}: программа видит пояс ПК, а не VPN — нажмите «↻ Пояс VPN».");
                            stateChanged = true;
                        }
                    }
                    else if (_lastTzLeakStates.Remove(st.AppId))
                    {
                        stateChanged = true;
                    }
                }
            }
        }

        if (needIpCheck)
        {
            IpCheckResult check = await RefreshIpNowAsync(_cts.Token).ConfigureAwait(false);

            List<(string AppName, string IpLabel)> killedNotifications = [];
            lock (_stateLock)
            {
                bool allowedNow = check.Success && IsIpAllowedLocked(check.DetectedIp);
                bool wholeDeviceBridgeOk = _config.VpsBridgeEnabled &&
                                           _config.BridgeWholeDeviceMode &&
                                           _bridgeManager.IsRunning &&
                                           !string.IsNullOrWhiteSpace(_bridgeManager.LastBridgeExitIp);
                if (_config.ProtectionEnabled && !allowedNow && !wholeDeviceBridgeOk)
                {
                    if (_config.VpsBridgeEnabled && _bridgeManager.IsRunning && !string.IsNullOrWhiteSpace(_bridgeManager.LastBridgeExitIp))
                    {
                        HashSet<string> bridgeAppExes = _config.GuardedApps
                            .Where(a => a.Enabled && _config.IsAppRoutedThroughBridge(a) && !string.IsNullOrWhiteSpace(a.ExeName))
                            .Select(a => Path.GetFileName(a.ExeName.Trim()))
                            .ToHashSet(StringComparer.OrdinalIgnoreCase);
                        _siteGuardProxy?.CloseTunnelsExceptProcesses(bridgeAppExes);
                    }
                    else
                    {
                        _lastSiteIpVerifiedByDomainUtc.Clear();
                        _siteGuardProxy?.CloseAllActiveTunnels();
                    }
                }

                if (_config.ProtectionEnabled)
                {
                    SyncHostsSiteBlockerLocked();
                }

                if (_config.ProtectionEnabled && runningGuarded.Count > 0)
                {
                    foreach (GuardedApp app in runningGuarded)
                    {
                        bool appUsesBridge = _config.IsAppRoutedThroughBridge(app);
                        bool appNetOk = appUsesBridge ? _bridgeManager.IsRunning : allowedNow;
                        if (appNetOk)
                        {
                            bool hasTaskbar = _windowInspector.HasTaskbarWindow(app.ExeName);
                            if (_activeSessions.TryGetValue(app.Id, out DisarmedSession? s))
                            {
                                if (!s.RequiresRecheck)
                                {
                                    if (hasTaskbar)
                                    {
                                        if (appUsesBridge && !IsWholeDeviceTunActiveLocked())
                                        {
                                            TryApplyBridgeOnlyFirewall(app);
                                        }
                                        TryUnblockApp(app.Id);
                                    }
                                }
                                else if (hasTaskbar && s.HiddenSinceUtc is null)
                                {
                                    if (appUsesBridge && !IsWholeDeviceTunActiveLocked())
                                    {
                                        TryApplyBridgeOnlyFirewall(app);
                                    }
                                    s.RequiresRecheck = false;
                                    s.LockedFromTray = false;
                                    TryUnblockApp(app.Id);
                                    stateChanged = true;
                                }
                            }
                            else if (appUsesBridge && hasTaskbar)
                            {
                                if (!IsWholeDeviceTunActiveLocked())
                                {
                                    TryApplyBridgeOnlyFirewall(app);
                                }
                                DisarmSessionLocked(app, bypassPinOnce: false, isWindowRestore: true);
                                stateChanged = true;
                            }
                        }
                        else
                        {
                            string ipLabel = appUsesBridge
                                ? "мост VPS остановлен"
                                : (check.Success ? check.DetectedIp ?? "?" : "нет сети / Kill Switch");
                            if (_config.KillRunningOnIpMismatch)
                            {
                                int killed = _processInspector.TerminateProcesses(app.ExeName);
                                MarkRecentlyTerminatedLocked(app.Id);
                                _activeSessions.Remove(app.Id);
                                TryArmApp(app);
                                if (_config.BlockBackgroundTraffic)
                                {
                                    TryBlockApp(app);
                                }

                                Log(ActivityLevel.Warn, $"IP изменился ({ipLabel}) — {app.DisplayName} закрыт ({killed}), замок включён.");
                                killedNotifications.Add((app.DisplayName, ipLabel));
                                InvokeTraySweep();
                                UpdateHasRunningFlagLocked();
                                stateChanged = true;
                            }
                            else
                            {
                                bool wasAlreadyMarked = _activeSessions.TryGetValue(app.Id, out DisarmedSession? s) && s.RequiresRecheck;
                                if (s is null)
                                {
                                    DateTime now = _utcNow();
                                    s = new DisarmedSession
                                    {
                                        AppId = app.Id,
                                        DisplayName = app.DisplayName,
                                        ExeName = app.ExeName,
                                        GraceUntilUtc = now,
                                        RestoreGraceUntilUtc = now,
                                        RequiresRecheck = true
                                    };
                                    _activeSessions[app.Id] = s;
                                }
                                else
                                {
                                    s.RequiresRecheck = true;
                                    s.LockedFromTray = false;
                                }

                                if (_config.BlockBackgroundTraffic)
                                {
                                    TryBlockApp(app);
                                }

                                foreach (nint hwnd in _windowInspector.GetVisibleWindows(app.ExeName))
                                {
                                    _windowInspector.MinimizeWindow(hwnd);
                                }

                                if (!wasAlreadyMarked)
                                {
                                    Log(ActivityLevel.Warn, $"IP изменился ({ipLabel}) — доступ в сеть для {app.DisplayName} перекрыт.");
                                    stateChanged = true;
                                }
                            }
                        }
                    }
                }
            }

            if (killedNotifications.Count == 1)
            {
                AppKilledOnIpChange?.Invoke(killedNotifications[0].AppName, killedNotifications[0].IpLabel);
            }
            else if (killedNotifications.Count > 1)
            {
                string joinedNames = string.Join(
                    ", ",
                    killedNotifications.Select(k => k.AppName).Distinct(StringComparer.OrdinalIgnoreCase));
                AppKilledOnIpChange?.Invoke(joinedNames, killedNotifications[0].IpLabel);
            }
        }

        if (stateChanged)
        {
            StateChanged?.Invoke();
        }
    }

    public Task ApplyConfigAsync(GuardConfig updatedConfig)
    {
        ArgumentNullException.ThrowIfNull(updatedConfig);

        lock (_stateLock)
        {
            List<GuardedApp> removed = _config.GuardedApps
                .Where(oldApp => updatedConfig.GuardedApps.All(newApp =>
                    !string.Equals(newApp.ExeName, oldApp.ExeName, StringComparison.OrdinalIgnoreCase)))
                .ToList();

            foreach (GuardedApp app in removed)
            {
                _activeSessions.Remove(app.Id);
                TryDisarmApp(app.ExeName);
                TryUnblockApp(app.Id);
                TryRemoveIsolationFirewall(app.Id);
                _privacyIsolationManager.RemoveIsolation(app);
            }

            _config = CloneConfig(updatedConfig);
            _lastSiteIpBlockedCheckedUtc = DateTime.MinValue;
            _lastTzLeakStates.Clear();
            _configStore.Save(_config);
            AppDiagnosticsLog.SetFileLogging(_config.EnableFileLogging);
            _ = EnsureIcuTimezoneDirIfMasked(
                ResolveTargetTimezone(_config, GetEffectiveVpnGeoLocked()),
                _config.MaskAppGeoAndWebRtc);

            if (_config.ProtectionEnabled && _config.CloseProcessOnTrayHide)
            {
                foreach (GuardedApp app in _config.GuardedApps.Where(a => a.Enabled))
                {
                    if (_activeSessions.TryGetValue(app.Id, out DisarmedSession? s) && s.BypassPinOnce)
                    {
                        continue;
                    }

                    if (_processInspector.IsProcessRunning(app.ExeName) && !_windowInspector.HasTaskbarWindow(app.ExeName))
                    {
                        if (_config.BlockBackgroundTraffic)
                        {
                            TryBlockApp(app);
                        }

                        _processInspector.TerminateProcesses(app.ExeName);
                        MarkRecentlyTerminatedLocked(app.Id);
                        _activeSessions.Remove(app.Id);
                    }
                }
            }

            SyncRulesLocked();
            UpdateHasRunningFlagLocked();
        }

        StateChanged?.Invoke();
        return Task.CompletedTask;
    }

    public AutostartCleanupResult EnforceAutostartBlockingNow()
    {
        AutostartCleanupResult result;
        lock (_stateLock)
        {
            result = EnforceAutostartBlockingLocked();
        }

        StateChanged?.Invoke();
        return result;
    }

    public async Task PrepareForVpnActionAsync(string vpnAppName)
    {
        if (_disposed)
        {
            return;
        }

        List<string> closedNames = [];
        List<string> killedExeNames = [];
        bool hadActiveSiteTunnels;

        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled || !_config.VpnGuardEnabled)
            {
                return;
            }

            hadActiveSiteTunnels = (_siteGuardProxy?.ActiveTunnelCount ?? 0) > 0;
            _lastSiteIpVerifiedByDomainUtc.Clear();
            _lastSiteIpBlockedCheckedUtc = DateTime.MinValue;
            Interlocked.Exchange(ref _lastVpnTunnelCheckTicks, 0);
            _siteGuardProxy?.CloseAllActiveTunnels();
            SyncHostsSiteBlockerLocked(forceFailClosed: true);

            foreach (GuardedApp app in _config.GuardedApps.Where(a => a.Enabled))
            {
                if (_activeSessions.TryGetValue(app.Id, out DisarmedSession? s) && s.BypassPinOnce)
                {
                    continue;
                }

                if (_processInspector.IsProcessRunning(app.ExeName))
                {
                    if (_config.BlockBackgroundTraffic)
                    {
                        TryBlockApp(app);
                    }

                    _processInspector.TerminateProcesses(app.ExeName);
                    MarkRecentlyTerminatedLocked(app.Id);
                    _activeSessions.Remove(app.Id);
                    TryArmApp(app);
                    closedNames.Add(app.DisplayName);
                    killedExeNames.Add(app.ExeName);
                }
            }

            UpdateHasRunningFlagLocked();
        }

        string label = string.IsNullOrWhiteSpace(vpnAppName) ? "VPN" : vpnAppName;
        if (closedNames.Count == 0)
        {
            if (hadActiveSiteTunnels)
            {
                Log(ActivityLevel.Block, $"VPN-щит ({label}): разорваны соединения к защищённым сайтам и включена блокировка.");
                VpnPreClickClosedApps?.Invoke(label, 1);
                StateChanged?.Invoke();
            }

            return;
        }

        // Wait up to 1500ms for OS handles and sockets to close completely before releasing the VPN click.
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(1500);
        while (DateTime.UtcNow < deadline)
        {
            bool anyAlive = false;
            foreach (string exe in killedExeNames)
            {
                if (_processInspector.IsProcessRunning(exe))
                {
                    anyAlive = true;
                    _processInspector.TerminateProcesses(exe);
                }
            }

            if (!anyAlive)
            {
                await Task.Delay(100).ConfigureAwait(false);
                break;
            }

            await Task.Delay(25).ConfigureAwait(false);
        }

        InvokeTraySweep();
        Log(ActivityLevel.Block, $"VPN-щит ({label}): перед переключением закрыты {string.Join(", ", closedNames)}.");
        VpnPreClickClosedApps?.Invoke(label, closedNames.Count);
        StateChanged?.Invoke();
    }

    public bool DisableProtectionWithPin(string pin, out string? errorMessage) =>
        DisableProtectionCore(pin, preserveRestoreOnNextStart: false, out errorMessage);

    public bool DisableProtectionForExitWithPin(string pin, out string? errorMessage) =>
        DisableProtectionCore(pin, preserveRestoreOnNextStart: true, out errorMessage);

    private bool DisableProtectionCore(string pin, bool preserveRestoreOnNextStart, out string? errorMessage)
    {
        lock (_stateLock)
        {
            if (!_config.HasPin)
            {
                bool wasEnabled = _config.ProtectionEnabled;
                _config.ProtectionEnabled = false;
                _config.RestoreProtectionOnNextStart = preserveRestoreOnNextStart && wasEnabled;
                _activeSessions.Clear();
                TryDisarmAllOwned(_config.GuardedApps);
                TryUnblockAllOwned();
                RemoveAllPrivacyIsolation(_config.GuardedApps);
                RevertSystemGeoAndDnsLocked();
                SyncSiteGuardLocked();
                _hasRunningNonBypassedGuardedApp = false;
                _configStore.Save(_config);
                Log(ActivityLevel.Warn, "Защита выключена.");
                errorMessage = null;
            }
            else if (!VerifyPinWithRateLimitLocked(pin, out string? pinErr))
            {
                Log(ActivityLevel.Block, $"Отклонена попытка выключить защиту: {pinErr}");
                errorMessage = pinErr ?? "Неверный код доступа.";
                return false;
            }
            else
            {
                bool wasEnabled = _config.ProtectionEnabled;
                _config.ProtectionEnabled = false;
                _config.RestoreProtectionOnNextStart = preserveRestoreOnNextStart && wasEnabled;
                _activeSessions.Clear();
                TryDisarmAllOwned(_config.GuardedApps);
                TryUnblockAllOwned();
                RemoveAllPrivacyIsolation(_config.GuardedApps);
                RevertSystemGeoAndDnsLocked();
                SyncSiteGuardLocked();
                _hasRunningNonBypassedGuardedApp = false;
                _configStore.Save(_config);
                Log(ActivityLevel.Warn, "Защита выключена по коду доступа.");
                errorMessage = null;
            }
        }

        StateChanged?.Invoke();
        return true;
    }

    public bool VerifyPin(string? pin)
    {
        lock (_stateLock)
        {
            return VerifyPinWithRateLimitLocked(pin, out _);
        }
    }

    public bool VerifyPinWithError(string? pin, out string? errorMessage)
    {
        lock (_stateLock)
        {
            return VerifyPinWithRateLimitLocked(pin, out errorMessage);
        }
    }

    public bool IsDnsLeakProtectionActive() => _systemGeoShield.IsDnsLeakProtectionActive();

    public bool IsOsGeoSyncedNow() => _systemGeoShield.IsOsGeoSynced(CurrentVpnGeo);

    private bool VerifyPinWithRateLimitLocked(string? pin, out string? errorMessage)
    {
        if (!_config.HasPin)
        {
            _consecutiveFailedPinAttempts = 0;
            _pinLockoutUntilUtc = DateTime.MinValue;
            errorMessage = null;
            return true;
        }

        DateTime now = _utcNow();
        if (now < _pinLockoutUntilUtc)
        {
            int secs = Math.Max(1, (int)Math.Ceiling((_pinLockoutUntilUtc - now).TotalSeconds));
            errorMessage = $"Слишком много неверных попыток. Подождите {secs} сек.";
            return false;
        }

        if (PinHasher.Verify(pin, _config.PinHash, _config.PinSalt))
        {
            _consecutiveFailedPinAttempts = 0;
            _pinLockoutUntilUtc = DateTime.MinValue;
            errorMessage = null;
            return true;
        }

        _consecutiveFailedPinAttempts++;
        if (_consecutiveFailedPinAttempts >= 5)
        {
            _consecutiveFailedPinAttempts = 0;
            _pinLockoutUntilUtc = now.AddSeconds(15);
            errorMessage = "Слишком много неверных попыток. Подождите 15 сек.";
        }
        else
        {
            errorMessage = "Неверный код доступа.";
        }

        return false;
    }

    private void SyncSiteGuardLocked()
    {
        _siteGuardEnabledAndProtected = _config.ProtectionEnabled && _config.SiteGuardEnabled;
        SyncHostsSiteBlockerLocked();

        if (_siteGuardProxy is null)
        {
            return;
        }

        bool active = _config.ProtectionEnabled && _config.SiteGuardEnabled;
        bool ownedPac = _config.OwnedAutoConfigUrl;
        string? prevPac = _config.PreviousAutoConfigUrl;
        _siteGuardProxy.ApplyConfiguration(active, _config.GetEffectiveGuardedDomains(), ref ownedPac, ref prevPac);

        if (ownedPac != _config.OwnedAutoConfigUrl ||
            !string.Equals(prevPac, _config.PreviousAutoConfigUrl, StringComparison.Ordinal))
        {
            _config.OwnedAutoConfigUrl = ownedPac;
            _config.PreviousAutoConfigUrl = prevPac;
            _configStore.Save(_config);
        }
    }

    private void SyncHostsSiteBlockerLocked(bool forceFailClosed = false)
    {
        if (_hostsSiteBlocker is null)
        {
            return;
        }

        List<string> effectiveDomains = _config.GetEffectiveGuardedDomains();
        if (!_config.ProtectionEnabled || !_config.SiteGuardEnabled || effectiveDomains.Count == 0)
        {
            _hostsSiteBlocker.ClearBlockedDomains();
            return;
        }

        DateTime now = _utcNow();
        if (!forceFailClosed && LastIpCheck is null)
        {
            // Only defer writing hosts at startup if an active VPN tunnel is already up;
            // otherwise engage fail-closed hosts sinkhole immediately to block startup leaks.
            if (HasActiveVpnTunnelCached())
            {
                return;
            }
        }

        bool ipAllowedNow = !forceFailClosed &&
                            LastIpCheck is { Success: true } &&
                            IsIpAllowedLocked(LastIpCheck.DetectedIp);
        bool bridgeWholeDeviceAllowed = !forceFailClosed &&
                                        _config.VpsBridgeEnabled &&
                                        _config.BridgeWholeDeviceMode &&
                                        _bridgeManager.IsRunning &&
                                        !string.IsNullOrWhiteSpace(_bridgeManager.LastBridgeExitIp);
        if (ipAllowedNow || bridgeWholeDeviceAllowed)
        {
            _hostsSiteBlocker.ClearBlockedDomains();
            return;
        }

        List<string> domainsToBlock = effectiveDomains
            .Where(domain =>
            {
                string? norm = SiteGuardProxy.NormalizeDomain(domain);
                return norm is not null &&
                       !(_siteTempBypassUntilUtc.TryGetValue(norm, out DateTime until) && now < until);
            })
            .ToList();

        _hostsSiteBlocker.ApplyBlockedDomains(domainsToBlock);
    }

    private bool RevertSystemGeoAndDnsLocked()
    {
        bool prevOwnedDns = _config.OwnedDnsSmhnrPolicy;
        string? prevOrigTz = _config.OriginalWindowsTimezoneId;
        string? prevOrigGeo = _config.OriginalWindowsGeoId;

        bool ownedDns = prevOwnedDns;
        _systemGeoShield.ApplyDnsLeakProtection(false, ref ownedDns);
        _config.OwnedDnsSmhnrPolicy = ownedDns;

        string? origTz = prevOrigTz;
        string? origGeo = prevOrigGeo;
        _systemGeoShield.ApplyOsGeoSync(false, null, ref origTz, ref origGeo);
        _config.OriginalWindowsTimezoneId = origTz;
        _config.OriginalWindowsGeoId = origGeo;

        return prevOwnedDns != _config.OwnedDnsSmhnrPolicy ||
               !string.Equals(prevOrigTz, _config.OriginalWindowsTimezoneId, StringComparison.Ordinal) ||
               !string.Equals(prevOrigGeo, _config.OriginalWindowsGeoId, StringComparison.Ordinal);
    }

    private bool SyncOsGeoLocked()
    {
        string? prevOrigTz = _config.OriginalWindowsTimezoneId;
        string? prevOrigGeo = _config.OriginalWindowsGeoId;

        bool shouldSyncOsTz = _config.ProtectionEnabled &&
                              _config.SyncWindowsTimezoneToVpn &&
                              CurrentVpnGeo is not null &&
                              LastIpCheck is { Success: true } &&
                              IsIpAllowedLocked(LastIpCheck.DetectedIp);

        string? ot = prevOrigTz;
        string? og = prevOrigGeo;
        if (shouldSyncOsTz)
        {
            if (_systemGeoShield.ApplyOsGeoSync(true, CurrentVpnGeo, ref ot, ref og))
            {
                _config.OriginalWindowsTimezoneId = ot;
                _config.OriginalWindowsGeoId = og;
                if (!string.Equals(prevOrigTz, ot, StringComparison.Ordinal) ||
                    !string.Equals(prevOrigGeo, og, StringComparison.Ordinal))
                {
                    Log(ActivityLevel.Info, $"Часовой пояс Windows синхронизирован с VPN ({CurrentVpnGeo!.IanaTimezone}).");
                }
            }
        }
        else if (!string.IsNullOrWhiteSpace(prevOrigTz) || !string.IsNullOrWhiteSpace(prevOrigGeo))
        {
            if (_systemGeoShield.ApplyOsGeoSync(false, null, ref ot, ref og))
            {
                _config.OriginalWindowsTimezoneId = ot;
                _config.OriginalWindowsGeoId = og;
                Log(ActivityLevel.Info, "Системный часовой пояс Windows восстановлен.");
            }
        }

        return !string.Equals(prevOrigTz, _config.OriginalWindowsTimezoneId, StringComparison.Ordinal) ||
               !string.Equals(prevOrigGeo, _config.OriginalWindowsGeoId, StringComparison.Ordinal);
    }

    public void SyncIfeoRules()
    {
        lock (_stateLock)
        {
            SyncRulesLocked();
        }
    }

    private void SyncRulesLocked(bool includeAutostartSweep = true)
    {
        if (!_config.ProtectionEnabled)
        {
            TryDisarmAllOwned(_config.GuardedApps);
            TryUnblockAllOwned();
            RemoveAllPrivacyIsolation(_config.GuardedApps);
            if (RevertSystemGeoAndDnsLocked())
            {
                _configStore.Save(_config);
            }
            _ = SyncBridgeSystemProxyLocked();
            SyncSiteGuardLocked();
            return;
        }

        _ = SyncBridgeSystemProxyLocked();
        SyncSiteGuardLocked();

        bool prevOwnedDns = _config.OwnedDnsSmhnrPolicy;

        bool ownedDns = prevOwnedDns;
        _systemGeoShield.ApplyDnsLeakProtection(_config.BlockDnsLeaks, ref ownedDns);
        _config.OwnedDnsSmhnrPolicy = ownedDns;

        bool osGeoChanged = SyncOsGeoLocked();

        if (prevOwnedDns != _config.OwnedDnsSmhnrPolicy || osGeoChanged)
        {
            _configStore.Save(_config);
        }

        foreach (GuardedApp app in _config.GuardedApps)
        {
            if (!app.Enabled)
            {
                _activeSessions.Remove(app.Id);
                TryDisarmApp(app.ExeName);
                TryUnblockApp(app.Id);
                TryRemoveIsolationFirewall(app.Id);
                TryRemoveBridgeOnlyFirewall(app.Id);
                _privacyIsolationManager.RemoveIsolation(app);
                continue;
            }

            if (_config.IsolateGuardedApps)
            {
                _privacyIsolationManager.ApplyIsolation(app);
                TryApplyIsolationFirewall(app);
            }
            else
            {
                _privacyIsolationManager.RemoveIsolation(app);
                TryRemoveIsolationFirewall(app.Id);
            }

            bool appRoutedViaBridge = _config.IsAppRoutedThroughBridge(app);
            bool wholeDeviceTunActive = IsWholeDeviceTunActiveLocked();
            if (appRoutedViaBridge && !wholeDeviceTunActive)
            {
                TryApplyBridgeOnlyFirewall(app);
            }
            else
            {
                TryRemoveBridgeOnlyFirewall(app.Id);
            }

            bool bridgeNetReady = appRoutedViaBridge && _bridgeManager.IsRunning;
            if (_activeSessions.TryGetValue(app.Id, out DisarmedSession? session))
            {
                if (bridgeNetReady && session.RequiresRecheck && session.HiddenSinceUtc is null && _windowInspector.HasTaskbarWindow(app.ExeName))
                {
                    session.RequiresRecheck = false;
                    session.LockedFromTray = false;
                    TryUnblockApp(app.Id);
                }
                else if (_config.BlockBackgroundTraffic && session.RequiresRecheck && !session.BypassPinOnce)
                {
                    TryBlockApp(app);
                }
                else
                {
                    TryUnblockApp(app.Id);
                }

                continue;
            }

            if (bridgeNetReady &&
                _processInspector.IsProcessRunning(app.ExeName) &&
                _windowInspector.HasTaskbarWindow(app.ExeName))
            {
                DisarmSessionLocked(app, bypassPinOnce: false, isWindowRestore: true);
                continue;
            }

            TryArmApp(app);
            if (_config.BlockBackgroundTraffic)
            {
                TryBlockApp(app);
            }
            else
            {
                TryUnblockApp(app.Id);
            }
        }

        if (includeAutostartSweep && _config.BlockGuardedAutostart)
        {
            EnforceAutostartBlockingLocked();
        }
    }

    private AutostartCleanupResult EnforceAutostartBlockingLocked()
    {
        _lastAutostartSweepUtc = _utcNow();
        AutostartCleanupResult result = _autostartBlocker.DisableAutostartForApps(_config.GuardedApps);
        if (result.RemovedCount > 0)
        {
            Log(ActivityLevel.Info, $"Автозагрузка отключена: {string.Join(", ", result.RemovedDescriptions)}.");
        }

        return result;
    }

    private void RemoveAllPrivacyIsolation(IEnumerable<GuardedApp> apps)
    {
        foreach (GuardedApp app in apps)
        {
            _privacyIsolationManager.RemoveIsolation(app);
            TryRemoveIsolationFirewall(app.Id);
        }
    }

    private void UpdateHasRunningFlagLocked()
    {
        if (!_config.ProtectionEnabled)
        {
            _hasRunningNonBypassedGuardedApp = false;
            return;
        }

        bool any = false;
        foreach (GuardedApp app in _config.GuardedApps)
        {
            if (!app.Enabled)
            {
                continue;
            }

            if (_activeSessions.TryGetValue(app.Id, out DisarmedSession? s) && s.BypassPinOnce)
            {
                continue;
            }

            if (_processInspector.IsProcessRunning(app.ExeName))
            {
                any = true;
                break;
            }
        }

        _hasRunningNonBypassedGuardedApp = any;
        bool vpnByIp = LastIpCheck is { Success: true } && IsIpAllowedLocked(LastIpCheck.DetectedIp);
        _isVpnCurrentlyConnected = vpnByIp || HasActiveVpnTunnelCached();
    }

    private bool HasActiveVpnTunnelCached()
    {
        long nowTicks = _utcNow().Ticks;
        long lastTicks = Interlocked.Read(ref _lastVpnTunnelCheckTicks);
        if (lastTicks != 0 && nowTicks - lastTicks < TimeSpan.FromSeconds(2).Ticks)
        {
            return Volatile.Read(ref _cachedHasVpnTunnel);
        }

        bool active = _hasActiveVpnTunnel();
        Volatile.Write(ref _cachedHasVpnTunnel, active);
        Interlocked.Exchange(ref _lastVpnTunnelCheckTicks, nowTicks);
        return active;
    }

    private void DisarmSessionLocked(GuardedApp app, bool bypassPinOnce, bool isWindowRestore)
    {
        _recentlyTerminatedUntilUtc.Remove(app.Id);
        _recentlyTerminatedAtUtc.Remove(app.Id);
        TryDisarmApp(app.ExeName);
        TryUnblockApp(app.Id);

        DateTime now = _utcNow();
        if (_activeSessions.TryGetValue(app.Id, out DisarmedSession? existing))
        {
            existing.GraceUntilUtc = isWindowRestore ? existing.GraceUntilUtc : now.Add(_gracePeriod);
            existing.LaunchGraceUntilUtc = isWindowRestore ? existing.LaunchGraceUntilUtc : now.Add(LaunchGraceDuration);
            existing.RestoreGraceUntilUtc = isWindowRestore ? now.Add(RestoreGraceDuration) : DateTime.MinValue;
            existing.BypassPinOnce = bypassPinOnce;
            existing.RequiresRecheck = false;
            existing.LockedFromTray = false;
            existing.TrayHideProcessed = false;
            existing.HiddenSinceUtc = null;
            if (isWindowRestore)
            {
                existing.HasBeenSeenRunning = true;
                existing.HasBeenSeenVisible = true;
                existing.FirstVisibleAtUtc ??= now;
            }
            else
            {
                existing.HasBeenSeenRunning = false;
                existing.HasBeenSeenVisible = false;
                existing.FirstVisibleAtUtc = null;
            }
        }
        else
        {
            _activeSessions[app.Id] = new DisarmedSession
            {
                AppId = app.Id,
                DisplayName = app.DisplayName,
                ExeName = app.ExeName,
                GraceUntilUtc = now.Add(isWindowRestore ? RestoreGraceDuration : _gracePeriod),
                LaunchGraceUntilUtc = now.Add(isWindowRestore ? TimeSpan.Zero : LaunchGraceDuration),
                RestoreGraceUntilUtc = isWindowRestore ? now.Add(RestoreGraceDuration) : DateTime.MinValue,
                BypassPinOnce = bypassPinOnce,
                RequiresRecheck = false,
                LockedFromTray = false,
                HasBeenSeenRunning = isWindowRestore,
                HasBeenSeenVisible = isWindowRestore,
                FirstVisibleAtUtc = isWindowRestore ? now : null,
                HiddenSinceUtc = null
            };
        }

        if (!bypassPinOnce)
        {
            _hasRunningNonBypassedGuardedApp = true;
        }
        else
        {
            UpdateHasRunningFlagLocked();
        }
    }

    private bool IsIpAllowedLocked(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip))
        {
            return false;
        }

        string trimmed = ip.Trim();
        return _config.AllowedIps.Any(allowed =>
            string.Equals(allowed.Trim(), trimmed, StringComparison.OrdinalIgnoreCase));
    }

    private void TryArmApp(GuardedApp app)
    {
        try
        {
            _ifeoManager.ArmApp(app, _ipGuardExePath);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            Log(ActivityLevel.Warn, $"Нет прав администратора для блокировки {app.ExeName}. Перезапустите IpGuard от имени администратора.");
        }
    }

    private void TryDisarmApp(string exeName)
    {
        try
        {
            _ifeoManager.DisarmApp(exeName);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            Log(ActivityLevel.Warn, $"Нет прав администратора для снятия перехвата с {exeName}.");
        }
    }

    private void TryDisarmAllOwned(IEnumerable<GuardedApp> apps)
    {
        try
        {
            _ifeoManager.DisarmAllOwned(apps);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            Log(ActivityLevel.Warn, "Нет прав администратора для снятия системных правил перехвата.");
        }
    }

    private void TryBlockApp(GuardedApp app)
    {
        try
        {
            _firewallManager.BlockApp(app);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            Log(ActivityLevel.Warn, $"Нет прав администратора для блокировки сети {app.ExeName}.");
        }
        catch (COMException)
        {
            // Ignore transient COM firewall errors when non-elevated.
        }
    }

    private void TryUnblockApp(string appId)
    {
        try
        {
            _firewallManager.UnblockApp(appId);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or COMException)
        {
            // Non-elevated or transient COM error.
        }
    }

    private void TryUnblockAllOwned()
    {
        try
        {
            _firewallManager.UnblockAllOwned();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or COMException)
        {
            // Non-elevated or transient COM error.
        }
    }

    private void TryApplyIsolationFirewall(GuardedApp app)
    {
        try
        {
            _firewallManager.ApplyIsolationRules(app, blockIpv6: true);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Ignore elevation limits when running without admin.
        }
        catch (COMException ex)
        {
            Log(ActivityLevel.Warn, $"Ошибка изоляции Firewall для {app.DisplayName}: 0x{ex.HResult:X8}");
        }
    }

    private void TryRemoveIsolationFirewall(string appId)
    {
        try
        {
            _firewallManager.RemoveIsolationRules(appId);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or COMException)
        {
            // Ignore transient COM error.
        }
    }

    private void TryApplyBridgeOnlyFirewall(GuardedApp app)
    {
        try
        {
            _firewallManager.ApplyBridgeOnlyRules(app);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or COMException)
        {
            // Ignore elevation or transient COM limits.
        }
    }

    private void TryRemoveBridgeOnlyFirewall(string appId)
    {
        try
        {
            _firewallManager.RemoveBridgeOnlyRules(appId);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or COMException)
        {
            // Ignore transient COM error.
        }
    }

    private static string? EnsureIcuTimezoneDirIfMasked(string? ianaTimezone, bool maskAppGeoAndWebRtc) =>
        maskAppGeoAndWebRtc && !string.IsNullOrWhiteSpace(ianaTimezone)
            ? IcuTimezoneOverride.EnsureOverrideDirectory(ianaTimezone)
            : null;

    private static IpcResponse AllowedResponse(
        GuardedApp app,
        string? detectedIp,
        bool protectionEnabled,
        List<string> expectedIps,
        string? vpnTimezone,
        bool maskAppGeoAndWebRtc,
        bool forceEnglishBrowserUi,
        string? bridgeProxyUrl = null) => new()
    {
        Ok = true,
        Allowed = true,
        ProtectionEnabled = protectionEnabled,
        DetectedIp = detectedIp,
        ExpectedIps = [.. expectedIps],
        AppDisplayName = app.DisplayName,
        ExecutablePath = app.ExecutablePath,
        Aumid = app.Aumid,
        VpnTimezone = vpnTimezone,
        IcuTimezoneDir = EnsureIcuTimezoneDirIfMasked(vpnTimezone, maskAppGeoAndWebRtc),
        MaskAppGeoAndWebRtc = maskAppGeoAndWebRtc,
        ForceEnglishBrowserUi = forceEnglishBrowserUi,
        BridgeProxyUrl = bridgeProxyUrl
    };

    private void OnNetworkChanged(object? sender, EventArgs e)
    {
        if (_utcNow() < _ignoreNetworkTransitionUntilUtc)
        {
            return;
        }

        LockAllForNetworkTransition();
        _ = Task.Run(async () =>
        {
            await Task.Delay(350).ConfigureAwait(false);
            await OnNetworkOrTimerTickAsync(forceIpCheck: true).ConfigureAwait(false);
        });
    }

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        if (_utcNow() < _ignoreNetworkTransitionUntilUtc)
        {
            return;
        }

        LockAllForNetworkTransition();
        _ = Task.Run(() => OnNetworkOrTimerTickAsync(forceIpCheck: true));
    }

    private void OnPowerModeChanged(object? sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode is PowerModes.Suspend or PowerModes.Resume)
        {
            LockAllForNetworkTransition();
            if (e.Mode == PowerModes.Resume)
            {
                string? resumeTz;
                bool maskGeo;
                lock (_stateLock)
                {
                    resumeTz = ResolveTargetTimezone(_config, GetEffectiveVpnGeoLocked());
                    maskGeo = _config.MaskAppGeoAndWebRtc;
                }
                _ = EnsureIcuTimezoneDirIfMasked(resumeTz, maskGeo);

                _ = Task.Run(async () =>
                {
                    await Task.Delay(500).ConfigureAwait(false);
                    await OnNetworkOrTimerTickAsync(forceIpCheck: true).ConfigureAwait(false);
                });
            }
        }
    }

    private async Task OnTimerAsync()
    {
        try
        {
            await OnNetworkOrTimerTickAsync().ConfigureAwait(false);
        }
        catch
        {
            // Keep background timer resilient.
        }
        finally
        {
            ScheduleNextPollTimer();
        }
    }

    private void ScheduleNextPollTimer()
    {
        if (_disposed || _pollTimer is null)
        {
            return;
        }

        bool busy;
        lock (_stateLock)
        {
            busy = _activeSessions.Count > 0 ||
                   _hasRunningNonBypassedGuardedApp ||
                   (_siteGuardProxy?.ActiveTunnelCount ?? 0) > 0;
        }

        int nextDelayMs = busy ? 1500 : 4000;
        try
        {
            _pollTimer.Change(nextDelayMs, Timeout.Infinite);
        }
        catch (ObjectDisposedException)
        {
            // Ignore timer race during shutdown.
        }
    }

    private static bool IsAppRunningFast(IReadOnlySet<string>? runningSnapshot, string exeName, IProcessInspector fallback)
    {
        if (runningSnapshot is not null)
        {
            string file = Path.GetFileName(exeName.Trim());
            return !string.IsNullOrWhiteSpace(file) && runningSnapshot.Contains(file);
        }

        return fallback.IsProcessRunning(exeName);
    }

    private void Log(ActivityLevel level, string message)
    {
        AddUiActivityLogOnly(level, message);
        DiagnosticSeverity sev = level is ActivityLevel.Block or ActivityLevel.Warn
            ? DiagnosticSeverity.Warning
            : DiagnosticSeverity.Info;
        AppDiagnosticsLog.Log(sev, "Protection", message);
    }

    private void AddUiActivityLogOnly(ActivityLevel level, string message)
    {
        ActivityLogEntry entry = new(DateTime.Now, level, message);
        lock (_logs)
        {
            _logs.Insert(0, entry);
            if (_logs.Count > 100)
            {
                _logs.RemoveAt(_logs.Count - 1);
            }
        }

        ActivityLogged?.Invoke(entry);
    }

    private void OnBridgeDiagnosticLogged(string severity, string message)
    {
        ActivityLevel level = severity.Equals("Error", StringComparison.OrdinalIgnoreCase)
            ? ActivityLevel.Block
            : (severity.Equals("Warning", StringComparison.OrdinalIgnoreCase) ? ActivityLevel.Warn : ActivityLevel.Info);
        AddUiActivityLogOnly(level, message);
    }

    private static GuardedApp CloneApp(GuardedApp a) => new()
    {
        Id = a.Id,
        DisplayName = a.DisplayName,
        ExeName = a.ExeName,
        ExecutablePath = a.ExecutablePath,
        Aumid = a.Aumid,
        IconPath = a.IconPath,
        Enabled = a.Enabled,
        UseVpsBridge = a.UseVpsBridge
    };

    private static VpsBridgeProfile CloneVpsBridgeProfile(VpsBridgeProfile p) => new()
    {
        Id = p.Id,
        Name = p.Name,
        Kind = p.Kind,
        EndpointSummary = p.EndpointSummary,
        EncryptedPayloadBase64 = p.EncryptedPayloadBase64,
        ExpectedExitIp = p.ExpectedExitIp,
        ExpectedIanaTimezone = p.ExpectedIanaTimezone
    };

    private static VpnClientApp CloneVpnClient(VpnClientApp c) => new()
    {
        Id = c.Id,
        DisplayName = c.DisplayName,
        ExeName = c.ExeName,
        ExecutablePath = c.ExecutablePath,
        Enabled = c.Enabled
    };

    private static SiteFolder CloneSiteFolder(SiteFolder f) => new()
    {
        Id = f.Id,
        Name = f.Name,
        BuiltInPackId = f.BuiltInPackId,
        Enabled = f.Enabled,
        BlockInYandexBrowser = f.BlockInYandexBrowser,
        Domains = [.. f.Domains]
    };

    private static GuardConfig CloneConfig(GuardConfig src)
    {
        GuardConfig cloned = new()
        {
            AllowedIps = [.. src.AllowedIps],
            PinHash = src.PinHash,
            PinSalt = src.PinSalt,
            ProtectionEnabled = src.ProtectionEnabled,
            BlockBackgroundTraffic = src.BlockBackgroundTraffic,
            CloseProcessOnTrayHide = src.CloseProcessOnTrayHide,
            BlockGuardedAutostart = src.BlockGuardedAutostart,
            IsolateGuardedApps = src.IsolateGuardedApps,
            VpnGuardEnabled = src.VpnGuardEnabled,
            RequirePinForVpnAction = src.RequirePinForVpnAction,
            BlockDnsLeaks = src.BlockDnsLeaks,
            MaskAppGeoAndWebRtc = src.MaskAppGeoAndWebRtc,
            PinnedAppTimezone = src.PinnedAppTimezone,
            ForceEnglishBrowserUi = src.ForceEnglishBrowserUi,
            SyncWindowsTimezoneToVpn = src.SyncWindowsTimezoneToVpn,
            QuietNotifications = src.QuietNotifications,
            SiteGuardEnabled = src.SiteGuardEnabled,
            GuardedDomains = [.. src.GuardedDomains],
            SiteFolders = src.SiteFolders.Select(CloneSiteFolder).ToList(),
            VpnActionDelaySeconds = Math.Clamp(src.VpnActionDelaySeconds, 0, 15),
            ShowSiteCheckBanner = src.ShowSiteCheckBanner,
            RestoreProtectionOnNextStart = src.RestoreProtectionOnNextStart,
            OwnedAutoConfigUrl = src.OwnedAutoConfigUrl,
            PreviousAutoConfigUrl = src.PreviousAutoConfigUrl,
            PreferredLinkBrowserPath = src.PreferredLinkBrowserPath,
            ProtectedSitesBrowserPath = src.ProtectedSitesBrowserPath,
            UseIsolatedProfileForProtectedSites = src.UseIsolatedProfileForProtectedSites,
            RouteOnlyGuardedLinks = src.RouteOnlyGuardedLinks,
            BlockProtectedSitesInYandexBrowser = src.BlockProtectedSitesInYandexBrowser,
            CleanBrowserSourceApps = [.. src.CleanBrowserSourceApps],
            LastVpnCountryCode = src.LastVpnCountryCode,
            LastVpnCountryName = src.LastVpnCountryName,
            LastVpnIanaTimezone = src.LastVpnIanaTimezone,
            OriginalWindowsTimezoneId = src.OriginalWindowsTimezoneId,
            OriginalWindowsGeoId = src.OriginalWindowsGeoId,
            OwnedDnsSmhnrPolicy = src.OwnedDnsSmhnrPolicy,
            KillRunningOnIpMismatch = src.KillRunningOnIpMismatch,
            StartWithWindows = src.StartWithWindows,
            GuardedApps = src.GuardedApps.Select(CloneApp).ToList(),
            VpnClients = src.VpnClients.Select(CloneVpnClient).ToList(),
            VpsBridgeEnabled = src.VpsBridgeEnabled,
            BridgeApplyToAllApps = src.BridgeApplyToAllApps,
            BridgeWholeDeviceMode = src.BridgeWholeDeviceMode,
            BridgeStealthTunMode = src.BridgeStealthTunMode,
            BridgeTunBypassExes = [.. src.BridgeTunBypassExes],
            OwnedManualSystemProxy = src.OwnedManualSystemProxy,
            PreviousManualProxyEnabled = src.PreviousManualProxyEnabled,
            PreviousManualProxyServer = src.PreviousManualProxyServer,
            PreviousManualProxyOverride = src.PreviousManualProxyOverride,
            ActiveVpsBridgeProfileId = src.ActiveVpsBridgeProfileId,
            VpsBridgeProfiles = src.VpsBridgeProfiles.Select(CloneVpsBridgeProfile).ToList(),
            BridgeAutoConnectOnStart = src.BridgeAutoConnectOnStart,
            StartMinimizedToTray = src.StartMinimizedToTray,
            AutoCheckUpdates = src.AutoCheckUpdates,
            EnableFileLogging = src.EnableFileLogging,
            BridgeSoftKillSwitch = src.BridgeSoftKillSwitch,
            BridgeDisconnectDelaySeconds = Math.Clamp(src.BridgeDisconnectDelaySeconds, 0, 15),
            BridgePrimaryDns = src.BridgePrimaryDns,
            BridgeSecondaryDns = src.BridgeSecondaryDns,
            BridgeDnsBypassIps = [.. src.BridgeDnsBypassIps]
        };
        cloned.SyncFlatGuardedDomainsFromFolders();
        return cloned;
    }

    private bool IsWholeDeviceTunActiveLocked() =>
        _config.VpsBridgeEnabled &&
        _config.BridgeWholeDeviceMode &&
        _bridgeManager.IsRunning &&
        _bridgeManager.IsTunActive;

    private IReadOnlyList<string> GetEffectiveTunBypassExesLocked()
    {
        HashSet<string> guardedExes = _config.GuardedApps
            .Where(a => a.Enabled && !string.IsNullOrWhiteSpace(a.ExeName))
            .Select(a => Path.GetFileName(a.ExeName.Trim()))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        return VpsConfigParser.SanitizeBypassProcessNames(_config.BridgeTunBypassExes)
            .Where(exe => !guardedExes.Contains(exe))
            .ToList();
    }

    public async Task<(bool Ok, string Message)> ReloadWholeDeviceTunIfActiveAsync(CancellationToken ct = default)
    {
        if (!_bridgeManager.IsRunning || !_bridgeManager.IsTunActive)
        {
            return (true, "Настройки TUN сохранены и применятся при следующем подключении.");
        }

        IReadOnlyList<string> bypassExes;
        bool stealthTun;
        string primaryDns;
        string secondaryDns;
        IReadOnlyList<string> dnsBypassIps;
        lock (_stateLock)
        {
            bypassExes = GetEffectiveTunBypassExesLocked();
            stealthTun = _config.BridgeStealthTunMode;
            primaryDns = _config.BridgePrimaryDns;
            secondaryDns = _config.BridgeSecondaryDns;
            dnsBypassIps = [.. _config.BridgeDnsBypassIps];
        }

        _ignoreNetworkTransitionUntilUtc = _utcNow().AddSeconds(5);
        _switchingWholeDeviceMode = true;
        try
        {
            bool delayForReload = false;
            lock (_stateLock)
            {
                if (_config.ProtectionEnabled)
                {
                    SyncHostsSiteBlockerLocked(forceFailClosed: true);
                    _siteGuardProxy?.CloseAllActiveTunnels();
                    foreach (GuardedApp app in _config.GuardedApps.Where(a => a.Enabled))
                    {
                        if (_config.BlockBackgroundTraffic)
                        {
                            TryBlockApp(app);
                        }

                        TryApplyBridgeOnlyFirewall(app);
                        delayForReload = true;
                    }
                }
            }

            if (delayForReload)
            {
                await Task.Delay(100, ct).ConfigureAwait(false);
            }

            (bool ok, string msg) = await _bridgeManager.SetWholeDeviceTunAsync(
                true,
                bypassExes,
                stealthTun,
                restartIfActive: true,
                primaryDns: primaryDns,
                secondaryDns: secondaryDns,
                dnsBypassIps: dnsBypassIps,
                ct: ct).ConfigureAwait(false);
            lock (_stateLock)
            {
                _wasWholeDeviceTunActive = _bridgeManager.IsTunActive;
                SyncRulesLocked(includeAutostartSweep: false);
            }

            StateChanged?.Invoke();
            return (ok, msg);
        }
        finally
        {
            _switchingWholeDeviceMode = false;
        }
    }

    public async Task<(bool Ok, string? ExitIp, bool TunActive, string Message)> StartBridgeWithModeAsync(
        VpsBridgeProfile profile,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(profile);

        bool wholeDevice;
        IReadOnlyList<string> bypassExes;
        bool stealthTun;
        string primaryDns;
        string secondaryDns;
        IReadOnlyList<string> dnsBypassIps;
        lock (_stateLock)
        {
            wholeDevice = _config.BridgeWholeDeviceMode;
            bypassExes = GetEffectiveTunBypassExesLocked();
            stealthTun = _config.BridgeStealthTunMode;
            primaryDns = _config.BridgePrimaryDns;
            secondaryDns = _config.BridgeSecondaryDns;
            dnsBypassIps = [.. _config.BridgeDnsBypassIps];
        }
        _ignoreNetworkTransitionUntilUtc = _utcNow().AddSeconds(5);
        _switchingWholeDeviceMode = true;
        try
        {
            (bool ok, string? exitIp, string msg) = await _bridgeManager.StartAsync(profile, ct).ConfigureAwait(false);
            if (!ok)
            {
                lock (_stateLock)
                {
                    _wasWholeDeviceTunActive = false;
                    SyncRulesLocked(includeAutostartSweep: false);
                }

                StateChanged?.Invoke();
                return (false, null, false, msg);
            }

            bool tunActive = false;
            if (wholeDevice)
            {
                _ignoreNetworkTransitionUntilUtc = _utcNow().AddSeconds(5);
                (bool tunOk, string tunMsg) = await _bridgeManager.SetWholeDeviceTunAsync(
                    true,
                    bypassExes,
                    stealthTun,
                    restartIfActive: false,
                    primaryDns: primaryDns,
                    secondaryDns: secondaryDns,
                    dnsBypassIps: dnsBypassIps,
                    ct: ct).ConfigureAwait(false);
                tunActive = tunOk && _bridgeManager.IsTunActive;
                msg = tunActive
                    ? $"{msg} • TUN для всего ПК ({_bridgeManager.ActiveTunInterfaceName})"
                    : $"{msg} • Прокси всего ПК ({tunMsg})";
            }

            lock (_stateLock)
            {
                if (!_config.VpsBridgeEnabled)
                {
                    _config.VpsBridgeEnabled = true;
                    _configStore.Save(_config);
                }

                _wasWholeDeviceTunActive = _bridgeManager.IsTunActive;
                SyncRulesLocked(includeAutostartSweep: false);
            }

            if (tunActive)
            {
                _ = Task.Run(() => RefreshIpNowAsync(CancellationToken.None));
            }

            StateChanged?.Invoke();
            return (true, exitIp, tunActive, msg);
        }
        finally
        {
            _switchingWholeDeviceMode = false;
        }
    }

    public async Task<(bool Ok, bool TunActive, string Message)> SetBridgeWholeDeviceModeAsync(
        bool enable,
        CancellationToken ct = default,
        TimeSpan? safeWaitOverride = null,
        Action<int>? onCountdownTick = null)
    {
        _switchingWholeDeviceMode = true;
        try
        {
            if (!enable)
            {
                bool hadTunOrProxy;
                bool protectionOn;
                int configuredDelay;
                lock (_stateLock)
                {
                    hadTunOrProxy = _bridgeManager.IsTunActive || _config.OwnedManualSystemProxy;
                    protectionOn = _config.ProtectionEnabled;
                    configuredDelay = _config.BridgeDisconnectDelaySeconds;
                }

                TimeSpan safeWait = protectionOn && hadTunOrProxy
                    ? (safeWaitOverride ?? TimeSpan.FromSeconds(Math.Clamp(configuredDelay, 0, 15)))
                    : TimeSpan.FromMilliseconds(150);

                _ignoreNetworkTransitionUntilUtc = _utcNow().Add(safeWait).AddSeconds(4);

                bool shouldDelayTeardown = false;
                lock (_stateLock)
                {
                    if (hadTunOrProxy && _config.ProtectionEnabled)
                    {
                        SyncHostsSiteBlockerLocked(forceFailClosed: true);
                        _siteGuardProxy?.CloseAllActiveTunnels();
                        if (EnforceBridgeStopKillSwitchLocked(ignoreVpsBridgeEnabledFlag: true))
                        {
                            shouldDelayTeardown = true;
                        }

                        if (_config.BridgeSoftKillSwitch)
                        {
                            foreach (GuardedApp app in _config.GuardedApps.Where(a => a.Enabled))
                            {
                                if (_config.IsAppRoutedThroughBridge(app) || _config.BridgeApplyToAllApps)
                                {
                                    TryApplyBridgeOnlyFirewall(app);
                                }
                            }
                        }

                        shouldDelayTeardown = true;
                    }

                    _ = SyncBridgeSystemProxyLocked(forceOff: true);
                }

                if (shouldDelayTeardown)
                {
                    if (safeWait >= TimeSpan.FromSeconds(1))
                    {
                        Log(ActivityLevel.Info, $"Закрываю защищённые программы и жду {(int)Math.Ceiling(safeWait.TotalSeconds)} с перед отключением режима «Весь трафик устройства»...");
                    }

                    await WaitForGuardedAppsShutdownAsync(safeWait, ct, onCountdownTick).ConfigureAwait(false);
                }

                await _bridgeManager.SetWholeDeviceTunAsync(false, ct: ct).ConfigureAwait(false);

                lock (_stateLock)
                {
                    _wasWholeDeviceTunActive = false;
                    _config.BridgeWholeDeviceMode = false;
                    _configStore.Save(_config);
                    SyncRulesLocked(includeAutostartSweep: false);
                }

                _ = Task.Run(() => RefreshIpNowAsync(CancellationToken.None));
                StateChanged?.Invoke();
                return (true, false, "Режим «Весь трафик устройства» выключен (защищённые приложения под замком без утечек).");
            }

            bool isRunning;
            IReadOnlyList<string> bypassExes;
            bool stealthTun;
            string primaryDns;
            string secondaryDns;
            IReadOnlyList<string> dnsBypassIps;
            lock (_stateLock)
            {
                _config.BridgeWholeDeviceMode = true;
                _config.VpsBridgeEnabled = true;
                _configStore.Save(_config);
                isRunning = _bridgeManager.IsRunning;
                bypassExes = GetEffectiveTunBypassExesLocked();
                stealthTun = _config.BridgeStealthTunMode;
                primaryDns = _config.BridgePrimaryDns;
                secondaryDns = _config.BridgeSecondaryDns;
                dnsBypassIps = [.. _config.BridgeDnsBypassIps];
            }

            if (!isRunning)
            {
                lock (_stateLock)
                {
                    _wasWholeDeviceTunActive = false;
                    SyncRulesLocked(includeAutostartSweep: false);
                }

                StateChanged?.Invoke();
                return (true, false, "Режим «Весь трафик устройства» включён — запустите мост VPS.");
            }

            _ignoreNetworkTransitionUntilUtc = _utcNow().AddSeconds(5);
            (bool tunOk, string tunMsg) = await _bridgeManager.SetWholeDeviceTunAsync(
                true,
                bypassExes,
                stealthTun,
                restartIfActive: false,
                primaryDns: primaryDns,
                secondaryDns: secondaryDns,
                dnsBypassIps: dnsBypassIps,
                ct: ct).ConfigureAwait(false);

            lock (_stateLock)
            {
                _wasWholeDeviceTunActive = _bridgeManager.IsTunActive;
                SyncRulesLocked(includeAutostartSweep: false);
            }

            _ = Task.Run(() => RefreshIpNowAsync(CancellationToken.None));
            StateChanged?.Invoke();

            bool tunActiveNow = tunOk && _bridgeManager.IsTunActive;
            if (tunActiveNow)
            {
                return (true, true, tunMsg);
            }

            return (false, false, $"{tunMsg} (активен системный прокси 127.0.0.1:{_bridgeManager.ListenPort}).");
        }
        finally
        {
            _switchingWholeDeviceMode = false;
        }
    }

    public async Task StopBridgeSafelyAsync(
        CancellationToken ct = default,
        TimeSpan? safeWaitOverride = null,
        Action<int>? onCountdownTick = null)
    {
        TimeSpan safeWait;
        lock (_stateLock)
        {
            bool needSafeWait = _config.ProtectionEnabled && (_bridgeManager.IsRunning || _bridgeManager.IsTunActive);
            safeWait = needSafeWait
                ? (safeWaitOverride ?? TimeSpan.FromSeconds(Math.Clamp(_config.BridgeDisconnectDelaySeconds, 0, 15)))
                : TimeSpan.FromMilliseconds(150);
        }

        _ignoreNetworkTransitionUntilUtc = _utcNow().Add(safeWait).AddSeconds(4);
        _switchingWholeDeviceMode = true;
        try
        {
            lock (_stateLock)
            {
                _ = EnforceBridgeStopKillSwitchLocked(ignoreVpsBridgeEnabledFlag: true);
                SyncHostsSiteBlockerLocked(forceFailClosed: true);
                _siteGuardProxy?.CloseAllActiveTunnels();
                _ = SyncBridgeSystemProxyLocked(forceOff: true);
            }

            if (safeWait >= TimeSpan.FromSeconds(1))
            {
                Log(ActivityLevel.Info, $"Закрываю защищённые программы и жду {(int)Math.Ceiling(safeWait.TotalSeconds)} с перед отключением моста VPS...");
            }

            await WaitForGuardedAppsShutdownAsync(safeWait, ct, onCountdownTick).ConfigureAwait(false);
            await _bridgeManager.StopAsync(ct).ConfigureAwait(false);

            lock (_stateLock)
            {
                _wasWholeDeviceTunActive = false;
                SyncRulesLocked(includeAutostartSweep: false);
            }

            _ = Task.Run(() => RefreshIpNowAsync(CancellationToken.None));
            StateChanged?.Invoke();
        }
        finally
        {
            _switchingWholeDeviceMode = false;
        }
    }

    private void OnBridgeManagerStateChanged()
    {
        if (_disposed)
        {
            return;
        }

        _ = Task.Run(() =>
        {
            try
            {
                bool changed = false;
                lock (_stateLock)
                {
                    bool tunNow = _bridgeManager.IsTunActive;
                    bool tunDroppedUnexpectedly = _wasWholeDeviceTunActive && !tunNow && !_switchingWholeDeviceMode;
                    _wasWholeDeviceTunActive = tunNow;

                    if (!_bridgeManager.IsRunning)
                    {
                        _lastSiteIpVerifiedByDomainUtc.Clear();
                        _siteGuardProxy?.CloseAllActiveTunnels();
                        if (EnforceBridgeStopKillSwitchLocked())
                        {
                            changed = true;
                        }
                    }
                    else if (tunDroppedUnexpectedly && _config.VpsBridgeEnabled && _config.BridgeWholeDeviceMode)
                    {
                        // TUN dropped unexpectedly while bridge engine stayed alive -> fail-closed guard before fallback.
                        _lastSiteIpVerifiedByDomainUtc.Clear();
                        _siteGuardProxy?.CloseAllActiveTunnels();
                        if (EnforceBridgeStopKillSwitchLocked())
                        {
                            changed = true;
                        }
                    }

                    if (SyncBridgeSystemProxyLocked())
                    {
                        changed = true;
                    }

                    SyncRulesLocked(includeAutostartSweep: false);
                    SyncHostsSiteBlockerLocked();
                    _ = EnsureIcuTimezoneDirIfMasked(
                        ResolveTargetTimezone(_config, GetEffectiveVpnGeoLocked()),
                        _config.MaskAppGeoAndWebRtc);
                }

                if (changed)
                {
                    StateChanged?.Invoke();
                }
            }
            catch
            {
                // Ignore shutdown race in background bridge sync.
            }
        });
    }

    private bool SyncBridgeSystemProxyLocked(bool forceOff = false)
    {
        if (!forceOff && _switchingWholeDeviceMode)
        {
            return false;
        }

        bool shouldApplyManualSystemProxy = !forceOff &&
                                            !_disposed &&
                                            _config.VpsBridgeEnabled &&
                                            _config.BridgeWholeDeviceMode &&
                                            _bridgeManager.IsRunning &&
                                            _bridgeManager.ListenPort > 0 &&
                                            !_bridgeManager.IsTunActive;

        if (!shouldApplyManualSystemProxy && !_config.OwnedManualSystemProxy)
        {
            if (IsWholeDeviceTunActiveLocked())
            {
                _siteGuardProxy?.SetFailClosedUpstream(false);
            }

            return false;
        }

        if (!shouldApplyManualSystemProxy)
        {
            // Zero-leak order: close active browser sockets and engage hosts sinkhole BEFORE lifting Windows proxy.
            if (!IsWholeDeviceTunActiveLocked())
            {
                SyncHostsSiteBlockerLocked(forceFailClosed: true);
                _siteGuardProxy?.CloseAllActiveTunnels();
            }

            _siteGuardProxy?.SetFailClosedUpstream(false);

            bool owned = _config.OwnedManualSystemProxy;
            bool prevEnabled = _config.PreviousManualProxyEnabled;
            string? prevServer = _config.PreviousManualProxyServer;
            string? prevOverride = _config.PreviousManualProxyOverride;
            bool cleaned = SiteGuardProxy.CleanupOwnedSystemProxy(ref owned, ref prevEnabled, ref prevServer, ref prevOverride);
            if (owned != _config.OwnedManualSystemProxy ||
                prevEnabled != _config.PreviousManualProxyEnabled ||
                !string.Equals(prevServer, _config.PreviousManualProxyServer, StringComparison.Ordinal) ||
                !string.Equals(prevOverride, _config.PreviousManualProxyOverride, StringComparison.Ordinal))
            {
                _config.OwnedManualSystemProxy = owned;
                _config.PreviousManualProxyEnabled = prevEnabled;
                _config.PreviousManualProxyServer = prevServer;
                _config.PreviousManualProxyOverride = prevOverride;
                _configStore.Save(_config);
                Log(ActivityLevel.Info, "Системный прокси Windows (режим всего ПК) восстановлен.");
            }

            return cleaned;
        }

        _siteGuardProxy?.SetFailClosedUpstream(true);
        string hostPort = $"127.0.0.1:{_bridgeManager.ListenPort}";
        bool ownedApply = _config.OwnedManualSystemProxy;
        bool prevApplyEnabled = _config.PreviousManualProxyEnabled;
        string? prevApplyServer = _config.PreviousManualProxyServer;
        string? prevApplyOverride = _config.PreviousManualProxyOverride;
        bool ok = SiteGuardProxy.ApplyOwnedBridgeSystemProxy(true, hostPort, ref ownedApply, ref prevApplyEnabled, ref prevApplyServer, ref prevApplyOverride);
        if (ownedApply != _config.OwnedManualSystemProxy ||
            prevApplyEnabled != _config.PreviousManualProxyEnabled ||
            !string.Equals(prevApplyServer, _config.PreviousManualProxyServer, StringComparison.Ordinal) ||
            !string.Equals(prevApplyOverride, _config.PreviousManualProxyOverride, StringComparison.Ordinal))
        {
            _config.OwnedManualSystemProxy = ownedApply;
            _config.PreviousManualProxyEnabled = prevApplyEnabled;
            _config.PreviousManualProxyServer = prevApplyServer;
            _config.PreviousManualProxyOverride = prevApplyOverride;
            _configStore.Save(_config);
            Log(ActivityLevel.Allow, $"Весь трафик устройства направлен через локальный мост {hostPort} (fail-closed).");
        }

        SyncHostsSiteBlockerLocked();
        return ok;
    }

    private async Task WaitForGuardedAppsShutdownAsync(
        TimeSpan waitDuration,
        CancellationToken ct,
        Action<int>? onCountdownTick = null)
    {
        if (waitDuration <= TimeSpan.Zero)
        {
            return;
        }

        DateTime deadlineUtc = _utcNow().Add(waitDuration);
        int lastReportedSec = -1;
        while (true)
        {
            SweepAndKillTargetedBridgeAppsLocked();

            TimeSpan remaining = deadlineUtc - _utcNow();
            if (remaining <= TimeSpan.Zero)
            {
                break;
            }

            int secLeft = (int)Math.Ceiling(remaining.TotalSeconds);
            if (secLeft > 0 && secLeft != lastReportedSec)
            {
                lastReportedSec = secLeft;
                try { onCountdownTick?.Invoke(secLeft); } catch { }
            }

            TimeSpan step = remaining > TimeSpan.FromMilliseconds(200)
                ? TimeSpan.FromMilliseconds(200)
                : remaining;
            await Task.Delay(step, ct).ConfigureAwait(false);
        }

        SweepAndKillTargetedBridgeAppsLocked();
    }

    private void SweepAndKillTargetedBridgeAppsLocked()
    {
        lock (_stateLock)
        {
            if (!_config.ProtectionEnabled || !_config.BridgeSoftKillSwitch)
            {
                return;
            }

            bool tunOrWholeDevice = _config.BridgeWholeDeviceMode || _bridgeManager.IsTunActive;
            foreach (GuardedApp app in _config.GuardedApps)
            {
                if (!app.Enabled)
                {
                    continue;
                }

                bool targeted = _config.IsAppRoutedThroughBridge(app) || tunOrWholeDevice;
                if (!targeted)
                {
                    continue;
                }

                if (_config.BlockBackgroundTraffic)
                {
                    TryBlockApp(app);
                }

                if (_config.KillRunningOnIpMismatch && _processInspector.IsProcessRunning(app.ExeName))
                {
                    _ = _processInspector.TerminateProcesses(app.ExeName);
                    MarkRecentlyTerminatedLocked(app.Id);
                }
            }
        }
    }

    private bool EnforceBridgeStopKillSwitchLocked(bool ignoreVpsBridgeEnabledFlag = false)
    {
        if (!_config.ProtectionEnabled || (!ignoreVpsBridgeEnabledFlag && !_config.VpsBridgeEnabled))
        {
            return false;
        }

        if (!_config.BridgeSoftKillSwitch)
        {
            return false;
        }

        bool tunOrWholeDevice = _config.BridgeWholeDeviceMode || _bridgeManager.IsTunActive;
        bool changed = false;
        foreach (GuardedApp app in _config.GuardedApps)
        {
            bool targeted = app.Enabled && (_config.IsAppRoutedThroughBridge(app) || tunOrWholeDevice);
            if (!targeted)
            {
                continue;
            }

            bool wasActiveSession = _activeSessions.Remove(app.Id);
            bool runningNow = _processInspector.IsProcessRunning(app.ExeName);
            if (!wasActiveSession && !runningNow)
            {
                continue;
            }

            if (_config.KillRunningOnIpMismatch && runningNow)
            {
                _ = _processInspector.TerminateProcesses(app.ExeName);
                MarkRecentlyTerminatedLocked(app.Id);
            }

            TryArmApp(app);
            if (_config.BlockBackgroundTraffic)
            {
                TryBlockApp(app);
            }

            Log(ActivityLevel.Warn, $"Мост VPS остановлен — сработал Kill Switch для {app.DisplayName}.");
            changed = true;
        }

        return changed;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
        SystemEvents.PowerModeChanged -= OnPowerModeChanged;
        _pollTimer?.Dispose();
        _bridgeManager.StateChanged -= OnBridgeManagerStateChanged;
        _bridgeManager.DiagnosticLogged -= OnBridgeDiagnosticLogged;
        lock (_stateLock)
        {
            _ = SyncBridgeSystemProxyLocked(forceOff: true);
        }
        _bridgeManager.Dispose();
        _cts.Cancel();
        _cts.Dispose();
        _checkLock.Dispose();
    }
}
