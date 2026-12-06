using System.Runtime.InteropServices;
using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class GeoAndSecurityTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "IpGuard_GeoSec_" + Guid.NewGuid().ToString("N"));

    private sealed class FakeGeoBackend : ISystemGeoBackend
    {
        public int? DnsPolicyValue { get; set; }
        public string WindowsTimezone { get; set; } = "Russian Standard Time";
        public string? GeoNation { get; set; } = "203";

        public int? ReadDisableSmartNameResolution() => DnsPolicyValue;

        public bool WriteDisableSmartNameResolution(int? value)
        {
            DnsPolicyValue = value;
            return true;
        }

        public string GetCurrentWindowsTimezoneId() => WindowsTimezone;

        public bool SetWindowsTimezone(string windowsTzId)
        {
            WindowsTimezone = windowsTzId;
            return true;
        }

        public string? GetCurrentGeoNation() => GeoNation;

        public bool SetGeoNation(string nationId)
        {
            GeoNation = nationId;
            return true;
        }
    }

    private sealed class FakeIfeoRegistry : IIfeoRegistry
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? GetDebugger(string exeName) => Values.TryGetValue(exeName, out string? v) ? v : null;
        public void SetDebugger(string exeName, string debuggerCommand) => Values[exeName] = debuggerCommand;
        public void DeleteDebugger(string exeName) => Values.Remove(exeName);
    }

    private sealed class FakeIpChecker : IIpChecker
    {
        public IpCheckResult NextResult { get; set; } = IpCheckResult.Ok("203.0.113.10", "mock", 5);
        public Task<IpCheckResult> CheckAsync(CancellationToken ct = default) => Task.FromResult(NextResult);
    }

    private sealed class FakeProcessInspector : IProcessInspector
    {
        public HashSet<string> Running { get; } = new(StringComparer.OrdinalIgnoreCase);
        public int KillCalls { get; private set; }
        public bool IsProcessRunning(string exeName) => Running.Contains(exeName);
        public int TerminateProcesses(string exeName)
        {
            if (Running.Remove(exeName))
            {
                KillCalls++;
                return 1;
            }
            return 0;
        }
    }

    private sealed class FakeFirewallManager : IFirewallManager
    {
        public HashSet<string> BlockedAppIds { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> IsolatedAppIds { get; } = new(StringComparer.OrdinalIgnoreCase);
        public void BlockApp(GuardedApp app) => BlockedAppIds.Add(app.Id);
        public void UnblockApp(string appId) => BlockedAppIds.Remove(appId);
        public void ApplyIsolationRules(GuardedApp app, bool blockIpv6 = true) => IsolatedAppIds.Add(app.Id);
        public void RemoveIsolationRules(string appId) => IsolatedAppIds.Remove(appId);
        public void UnblockAllOwned() { BlockedAppIds.Clear(); IsolatedAppIds.Clear(); }
        public bool IsBlocked(string appId) => BlockedAppIds.Contains(appId);
        public bool HasActiveIsolationRules(string appId) => IsolatedAppIds.Contains(appId);
    }

    private sealed class FakeWindowInspector : IWindowInspector
    {
        public bool HasTaskbarWindow(string exeName) => false;
        public bool HasVisibleWindow(string exeName) => false;
        public IReadOnlyList<nint> GetVisibleWindows(string exeName) => [];
        public void HideWindow(nint hwnd) { }
        public void MinimizeWindow(nint hwnd) { }
        public void RestoreAndFocusWindow(nint hwnd) { }
    }

    [Fact]
    public void GeoIpLookup_MapsNetherlandsAndIanaTimezoneToWindows()
    {
        Assert.Equal("176", GeoIpLookup.MapCountryCodeToGeoId("NL"));
        Assert.Equal("94", GeoIpLookup.MapCountryCodeToGeoId("de"));
        Assert.Equal("W. Europe Standard Time", GeoIpLookup.MapIanaToWindowsTimezone("Europe/Amsterdam"));
    }

    [Fact]
    public void SystemGeoShield_AppliesAndRevertsOwnedDnsAndOsGeoSafely()
    {
        FakeGeoBackend backend = new();
        SystemGeoShield shield = new(backend);

        bool ownedDns = false;
        Assert.True(shield.ApplyDnsLeakProtection(true, ref ownedDns));
        Assert.True(ownedDns);
        Assert.Equal(1, backend.DnsPolicyValue);
        Assert.True(shield.IsDnsLeakProtectionActive());

        VpnGeoProfile nl = new("203.0.113.10", "NL", "Netherlands", "Europe/Amsterdam", "W. Europe Standard Time", "176");
        string? origTz = null;
        string? origGeo = null;
        Assert.True(shield.ApplyOsGeoSync(true, nl, ref origTz, ref origGeo));
        Assert.Equal("Russian Standard Time", origTz);
        Assert.Equal("203", origGeo);
        Assert.Equal("W. Europe Standard Time", backend.WindowsTimezone);
        Assert.Equal("176", backend.GeoNation);
        Assert.True(shield.IsOsGeoSynced(nl));

        // Disabling reverts cleanly back to saved original TZ/Geo and removes IpGuard-owned SMHNR
        Assert.True(shield.ApplyDnsLeakProtection(false, ref ownedDns));
        Assert.False(ownedDns);
        Assert.Null(backend.DnsPolicyValue);

        Assert.True(shield.ApplyOsGeoSync(false, null, ref origTz, ref origGeo));
        Assert.Null(origTz);
        Assert.Null(origGeo);
        Assert.Equal("Russian Standard Time", backend.WindowsTimezone);
        Assert.Equal("203", backend.GeoNation);
    }

    [Fact]
    public void VpnClickGuard_SmallTrayPopupIsFullyInterceptable_AndInputSizeMatchesWin32()
    {
        Assert.Equal(Environment.Is64BitProcess ? 40 : 28, Marshal.SizeOf<VpnClickGuard.INPUT>());

        VpnClickGuard.RECT smallTrayMenu = new() { Left = 1400, Top = 820, Right = 1600, Bottom = 990 };
        Assert.False(VpnClickGuard.IsFramelessDragHeaderStrip(
            new VpnClickGuard.POINT { X = 1450, Y = 830 },
            smallTrayMenu,
            new nint(1)));
    }

    [Fact]
    public async Task GuardDaemon_RateLimitsFailedPins_InterceptsDirectLaunch_AndGatesOpenUrl()
    {
        DateTime now = new(2026, 12, 3, 2, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("4321");
        GuardedApp claude = new()
        {
            Id = "cl1",
            DisplayName = "Claude",
            ExeName = "Claude.exe",
            Aumid = "Claude_pzs8sxrjxfjjc!Claude",
            Enabled = true
        };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            BlockDnsLeaks = true,
            LastVpnCountryCode = "NL",
            LastVpnIanaTimezone = "Europe/Amsterdam",
            GuardedApps = [claude]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeGeoBackend geoBackend = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("9.9.9.9", "mock", 5) };
        FakeProcessInspector procs = new();

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8),
            fw, new FakeWindowInspector(), systemGeoShield: new SystemGeoShield(geoBackend),
            geoLookup: (_, _) => Task.FromResult<VpnGeoProfile?>(new VpnGeoProfile("203.0.113.10", "NL", "Netherlands", "Europe/Amsterdam", "W. Europe Standard Time", "176")),
            hasActiveVpnTunnel: () => false);
        daemon.SyncIfeoRules();

        // Both Claude.exe and claude-desktop.exe alias must be armed
        Assert.True(reg.Values.ContainsKey("Claude.exe"));
        Assert.True(reg.Values.ContainsKey("claude-desktop.exe"));
        Assert.True(daemon.IsUnexpectedLaunchCandidate("Claude.exe"));
        Assert.False(daemon.IsVpnCurrentlyConnected());

        // Direct launch without disarmed session -> killed immediately + deduplicated
        procs.Running.Add("Claude.exe");
        var hit1 = daemon.TryInterceptUnexpectedLaunch("Claude.exe", 555, "\"C:\\...\\Claude.exe\" \"claude://open/chat\"");
        Assert.NotNull(hit1);
        Assert.Equal("\"claude://open/chat\"", hit1.Value.ExtraArgs);
        Assert.DoesNotContain("Claude.exe", procs.Running);
        Assert.Null(daemon.TryInterceptUnexpectedLaunch("Claude.exe", 556, null));

        // Wrong IP blocks link opening; allowed IP + geo cache succeeds & marks VPN connected
        IpcResponse blockedUrl = await daemon.HandleOpenUrlRequestAsync("https://claude.ai", null, false);
        Assert.False(blockedUrl.Allowed);
        Assert.False(daemon.IsVpnCurrentlyConnected());

        ip.NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5);
        IpcResponse allowedUrl = await daemon.HandleOpenUrlRequestAsync("https://claude.ai", null, false);
        Assert.True(allowedUrl.Allowed);
        Assert.Equal("Europe/Amsterdam", allowedUrl.VpnTimezone);
        Assert.True(daemon.IsVpnCurrentlyConnected());

        // Disarm Claude via normal launch check -> IsUnexpectedLaunchCandidate becomes false and running name appears for VPN confirmation
        IpcResponse claudeLaunch = await daemon.HandleLaunchRequestAsync("cl1", null, false);
        Assert.True(claudeLaunch.Allowed);
        Assert.False(daemon.IsUnexpectedLaunchCandidate("Claude.exe"));
        procs.Running.Add("Claude.exe");
        Assert.Contains("Claude", daemon.GetRunningNonBypassedGuardedAppNames());

        Assert.True(daemon.VerifyPinWithError("4321", out _));

        // 5 wrong PIN attempts trigger 15s lockout
        for (int i = 0; i < 5; i++)
        {
            Assert.False(daemon.VerifyPinWithError("0000", out _));
        }

        Assert.False(daemon.DisableProtectionWithPin("4321", out string? lockoutErr));
        Assert.Contains("Подождите", lockoutErr);

        now = now.AddSeconds(16);
        Assert.True(daemon.DisableProtectionWithPin("4321", out _));
        Assert.Null(geoBackend.DnsPolicyValue);
        Assert.False(reg.Values.ContainsKey("claude-desktop.exe"));
    }

    [Fact]
    public async Task GuardDaemon_SuppressesElectronHelperAndPostCloseTeardownRespawns()
    {
        DateTime now = new(2026, 12, 3, 2, 10, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        GuardedApp claude = new()
        {
            Id = "cl1",
            DisplayName = "Claude",
            ExeName = "Claude.exe",
            Aumid = "Claude_pzs8sxrjxfjjc!Claude",
            Enabled = true
        };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            CloseProcessOnTrayHide = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [claude]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8),
            fw, new FakeWindowInspector(), hasActiveVpnTunnel: () => true);

        // User launches Claude and closes it to tray -> daemon kills Claude and enters teardown cooldown.
        Assert.True((await daemon.HandleLaunchRequestAsync("cl1", null, false)).Allowed);
        procs.Running.Add("Claude.exe");
        daemon.OnGuardedWindowShown("Claude.exe");
        now = now.AddSeconds(5);
        daemon.OnGuardedWindowHidden("Claude.exe");
        now = now.AddMilliseconds(250);
        daemon.OnGuardedWindowHidden("Claude.exe");
        Assert.DoesNotContain("Claude.exe", procs.Running);
        Assert.Null(daemon.ShouldInterceptWindow("Claude.exe"));

        // Electron crashpad/utility or self-parented child respawns right after close -> silently killed, NEVER relaunched!
        procs.Running.Add("Claude.exe");
        Assert.Null(daemon.TryInterceptUnexpectedLaunch("Claude.exe", 901, "\"Claude.exe\" --type=crashpad-handler --crash-dumps-dir=C:\\tmp", "explorer.exe"));
        Assert.DoesNotContain("Claude.exe", procs.Running);

        procs.Running.Add("Claude.exe");
        Assert.Null(daemon.TryInterceptUnexpectedLaunch("Claude.exe", 902, "\"Claude.exe\"", "Claude.exe"));
        Assert.DoesNotContain("Claude.exe", procs.Running);

        procs.Running.Add("Claude.exe");
        Assert.Null(daemon.TryInterceptUnexpectedLaunch("Claude.exe", 903, null, null));
        Assert.DoesNotContain("Claude.exe", procs.Running);

        // After cooldown expires, genuine user launch from Explorer IS intercepted normally.
        now = now.AddSeconds(4);
        procs.Running.Add("Claude.exe");
        var genuine = daemon.TryInterceptUnexpectedLaunch("Claude.exe", 904, "\"C:\\Program Files\\WindowsApps\\Claude\\Claude.exe\"", "explorer.exe");
        Assert.NotNull(genuine);
        Assert.Equal("Claude", genuine.Value.App.DisplayName);
    }

    [Fact]
    public void AppCatalog_DiscoversYandexBrowserInProgramFiles()
    {
        string fakePf = Path.Combine(_tempDir, "PF");
        string yandexExe = Path.Combine(fakePf, @"Yandex\YandexBrowser\Application\browser.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(yandexExe)!);
        File.WriteAllText(yandexExe, string.Empty);

        List<InstalledBrowserInfo> browsers = AppCatalog.DiscoverInstalledBrowsers(
            programFiles: fakePf,
            programFilesX86: Path.Combine(_tempDir, "PF86"),
            localAppData: Path.Combine(_tempDir, "Local"));

        Assert.Contains(browsers, b =>
            b.DisplayName == "Яндекс Браузер" &&
            string.Equals(b.ExePath, yandexExe, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task GuardDaemon_VerifySiteAccess_AllowsTemporaryPinBypass_AndSeversTunnelsOnIpDrop()
    {
        DateTime now = new(2026, 12, 3, 2, 15, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("4321");
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            SiteGuardEnabled = true,
            GuardedDomains = ["claude.ai"],
            GuardedApps = []
        });

        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("9.9.9.9", "mock", 5) };
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(new FakeIfeoRegistry()), new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8),
            new FakeFirewallManager(), new FakeWindowInspector(), hasActiveVpnTunnel: () => false);

        SiteAccessDecision blocked = await daemon.VerifySiteAccessAsync("api.claude.ai");
        Assert.False(blocked.Allowed);
        Assert.Equal("claude.ai", blocked.MatchedDomain);

        Assert.False(daemon.AllowSiteTemporarilyWithPin("claude.ai", "0000", TimeSpan.FromMinutes(10), out _));
        Assert.True(daemon.AllowSiteTemporarilyWithPin("claude.ai", "4321", TimeSpan.FromMinutes(10), out _));

        SiteAccessDecision bypassed = await daemon.VerifySiteAccessAsync("api.claude.ai");
        Assert.True(bypassed.Allowed);
        Assert.NotNull(daemon.GetSiteTempBypassUntilUtc("claude.ai"));

        // After bypass expires, wrong IP blocks again, and allowed IP permits after retry-storm window or transition.
        now = now.AddMinutes(11);
        Assert.False((await daemon.VerifySiteAccessAsync("claude.ai")).Allowed);

        now = now.AddSeconds(4);
        ip.NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5);
        SiteAccessDecision allowed = await daemon.VerifySiteAccessAsync("claude.ai");
        Assert.True(allowed.Allowed);
        Assert.Equal("203.0.113.10", allowed.DetectedIp);
    }

    [Fact]
    public void GuardDaemon_NeverChangesSystemClock_AndRestoresPreviouslySavedOsTimezone()
    {
        ConfigStore store = new(_tempDir);
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            BlockDnsLeaks = true,
            MaskAppGeoAndWebRtc = true,
            SyncWindowsTimezoneToVpn = false,
            OriginalWindowsTimezoneId = "Russian Standard Time",
            OriginalWindowsGeoId = "203",
            LastVpnCountryCode = "NL",
            LastVpnIanaTimezone = "Europe/Amsterdam",
            GuardedApps = [tg]
        });

        FakeGeoBackend geoBackend = new()
        {
            WindowsTimezone = "W. Europe Standard Time",
            GeoNation = "176"
        };

        using GuardDaemon daemon = new(
            store, new FakeIpChecker(), new IfeoManager(new FakeIfeoRegistry()), new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe", () => DateTime.UtcNow, TimeSpan.FromSeconds(8),
            new FakeFirewallManager(), new FakeWindowInspector(), systemGeoShield: new SystemGeoShield(geoBackend),
            hasActiveVpnTunnel: () => false);

        daemon.SyncIfeoRules();

        Assert.Equal("Russian Standard Time", geoBackend.WindowsTimezone);
        Assert.Equal("203", geoBackend.GeoNation);
        Assert.False(daemon.ConfigSnapshot.SyncWindowsTimezoneToVpn);
        Assert.Null(daemon.ConfigSnapshot.OriginalWindowsTimezoneId);
        Assert.Null(daemon.ConfigSnapshot.OriginalWindowsGeoId);
        Assert.Equal(1, geoBackend.DnsPolicyValue);
    }

    [Fact]
    public async Task GuardDaemon_OptInOsTimezoneSync_AppliesOnAllowedIp_AndRestoresOnMismatchOrDisable()
    {
        ConfigStore store = new(_tempDir);
        GuardedApp claude = new() { Id = "c1", DisplayName = "Claude", ExeName = "Claude.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            MaskAppGeoAndWebRtc = true,
            SyncWindowsTimezoneToVpn = true,
            GuardedApps = [claude]
        });

        FakeGeoBackend geoBackend = new()
        {
            WindowsTimezone = "Russian Standard Time",
            GeoNation = "203"
        };
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(new FakeIfeoRegistry()), new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe", () => DateTime.UtcNow, TimeSpan.FromSeconds(8),
            new FakeFirewallManager(), new FakeWindowInspector(),
            systemGeoShield: new SystemGeoShield(geoBackend),
            geoLookup: (_, _) => Task.FromResult<VpnGeoProfile?>(new VpnGeoProfile(
                "203.0.113.10", "NL", "Netherlands", "Europe/Amsterdam", "W. Europe Standard Time", "176")),
            hasActiveVpnTunnel: () => true);

        await daemon.RefreshIpNowAsync();
        Assert.Equal("W. Europe Standard Time", geoBackend.WindowsTimezone);
        Assert.Equal("176", geoBackend.GeoNation);
        Assert.Equal("Russian Standard Time", daemon.ConfigSnapshot.OriginalWindowsTimezoneId);
        Assert.Equal("203", daemon.ConfigSnapshot.OriginalWindowsGeoId);

        // IP mismatch automatically restores original Windows timezone and geo.
        ip.NextResult = IpCheckResult.Ok("198.51.100.42", "mock", 5);
        await daemon.RefreshIpNowAsync();
        Assert.Equal("Russian Standard Time", geoBackend.WindowsTimezone);
        Assert.Equal("203", geoBackend.GeoNation);
        Assert.Null(daemon.ConfigSnapshot.OriginalWindowsTimezoneId);
        Assert.Null(daemon.ConfigSnapshot.OriginalWindowsGeoId);

        // Reconnect allowed IP -> reapplies, then turning protection OFF restores again.
        ip.NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5);
        await daemon.RefreshIpNowAsync();
        Assert.Equal("W. Europe Standard Time", geoBackend.WindowsTimezone);

        Assert.True(daemon.DisableProtectionWithPin(string.Empty, out _));
        Assert.Equal("Russian Standard Time", geoBackend.WindowsTimezone);
        Assert.Equal("203", geoBackend.GeoNation);
        Assert.Null(daemon.ConfigSnapshot.OriginalWindowsTimezoneId);
    }

    private sealed class FakeProcessEnvironmentInspector : IProcessEnvironmentInspector
    {
        public Dictionary<string, LiveTimezoneMaskState> StatesByAppId { get; } = new(StringComparer.OrdinalIgnoreCase);

        public AppLiveTimezoneStatus InspectProcessTimezone(GuardedApp app, string? expectedIanaTz, string? expectedIcuDir)
        {
            LiveTimezoneMaskState state = StatesByAppId.TryGetValue(app.Id, out LiveTimezoneMaskState configured)
                ? configured
                : LiveTimezoneMaskState.NotRunning;
            string? actualTz = state switch
            {
                LiveTimezoneMaskState.Verified => expectedIanaTz,
                LiveTimezoneMaskState.StaleTimezone => "Europe/Moscow",
                _ => null
            };
            return new AppLiveTimezoneStatus(
                app.Id,
                app.DisplayName,
                app.ExeName,
                state,
                actualTz,
                expectedIanaTz,
                state == LiveTimezoneMaskState.Verified,
                state == LiveTimezoneMaskState.NotRunning ? 0 : 1);
        }
    }

    [Fact]
    public void ParseUnicodeEnvironmentBlock_ExtractsWantedKeysCaseInsensitively_AndStopsAtDoubleNul()
    {
        string raw = "PATH=C:\\Windows\0tz=Europe/Amsterdam\0Icu_Timezone_Files_Dir=C:\\ProgramData\\IpGuardTz\\Europe_Amsterdam\0\0IGNORED_AFTER=foo\0TZ=Wrong/Zone\0\0";
        HashSet<string> wanted = new(StringComparer.OrdinalIgnoreCase) { "TZ", "ICU_TIMEZONE_FILES_DIR" };

        Dictionary<string, string> parsed = WindowsProcessEnvironmentInspector.ParseUnicodeEnvironmentBlock(raw.AsSpan(), wanted);

        Assert.Equal(2, parsed.Count);
        Assert.Equal("Europe/Amsterdam", parsed["TZ"]);
        Assert.Equal(@"C:\ProgramData\IpGuardTz\Europe_Amsterdam", parsed["ICU_TIMEZONE_FILES_DIR"]);
        Assert.False(parsed.ContainsKey("PATH"));
    }

    [Fact]
    public void WindowsProcessEnvironmentInspector_ReadsRealPebTimezoneFromSpawnedProcess()
    {
        if (!OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
        {
            return;
        }

        System.Diagnostics.ProcessStartInfo psi = new()
        {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "PING.EXE"),
            Arguments = "-n 6 127.0.0.1",
            UseShellExecute = false,
            CreateNoWindow = true
        };
        psi.Environment["TZ"] = "Europe/Amsterdam";
        psi.Environment["ICU_TIMEZONE_FILES_DIR"] = @"C:\x\Europe_Amsterdam";

        using System.Diagnostics.Process? proc = System.Diagnostics.Process.Start(psi);
        Assert.NotNull(proc);
        try
        {
            HashSet<string> wanted = new(StringComparer.OrdinalIgnoreCase) { "TZ", "ICU_TIMEZONE_FILES_DIR" };
            Dictionary<string, string>? env = WindowsProcessEnvironmentInspector.TryReadProcessEnvVars(proc!.Id, wanted);

            Assert.NotNull(env);
            Assert.Equal("Europe/Amsterdam", env!["TZ"]);
            Assert.Equal(@"C:\x\Europe_Amsterdam", env["ICU_TIMEZONE_FILES_DIR"]);
        }
        finally
        {
            try
            {
                if (!proc!.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Ignore cleanup races.
            }
        }
    }

    [Fact]
    public void ProcessLauncher_ResolveWorkingDirectory_UsesUserProfileForWindowsApps()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string aliasPath = Path.Combine(localAppData, "Microsoft", "WindowsApps", "claude-desktop.exe");
        string expectedProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        if (Directory.Exists(expectedProfile))
        {
            Assert.Equal(expectedProfile, ProcessLauncher.ResolveWorkingDirectory(aliasPath));
        }

        Assert.Equal(@"C:\Program Files\Foo", ProcessLauncher.ResolveWorkingDirectory(@"C:\Program Files\Foo\foo.exe"));
    }

    [Fact]
    public void GuardDaemon_ResolveTargetTimezone_PrefersValidPinnedOverGeoAndFallback()
    {
        VpnGeoProfile geo = new("203.0.113.10", "DE", "Germany", "Europe/Berlin", "W. Europe Standard Time", "94");
        GuardConfig cfg = new()
        {
            PinnedAppTimezone = "Europe/Amsterdam",
            LastVpnIanaTimezone = "Europe/London"
        };

        Assert.Equal("Europe/Amsterdam", GuardDaemon.ResolveTargetTimezone(cfg, geo));

        cfg.PinnedAppTimezone = "../x";
        Assert.Equal("Europe/Berlin", GuardDaemon.ResolveTargetTimezone(cfg, geo));

        Assert.Equal("Europe/London", GuardDaemon.ResolveTargetTimezone(cfg, geo: null));
    }

    [Fact]
    public async Task GuardDaemon_LiveTimezoneInspector_ReportsLeaksAndPassesWhenVerified()
    {
        Directory.CreateDirectory(_tempDir);
        ConfigStore store = new(_tempDir);
        GuardedApp claude = new() { Id = "c1", DisplayName = "Claude", ExeName = "Claude.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            SiteGuardEnabled = true,
            MaskAppGeoAndWebRtc = true,
            PinnedAppTimezone = "Europe/Amsterdam",
            GuardedApps = [claude]
        });

        FakeProcessEnvironmentInspector envInspector = new();
        envInspector.StatesByAppId["c1"] = LiveTimezoneMaskState.UnmaskedLeak;
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(new FakeIfeoRegistry()), new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe", () => DateTime.UtcNow, TimeSpan.FromSeconds(3),
            new FakeFirewallManager(), new FakeWindowInspector(),
            geoLookup: (_, _) => Task.FromResult<VpnGeoProfile?>(new VpnGeoProfile(
                "203.0.113.10", "NL", "Netherlands", "Europe/Amsterdam", "W. Europe Standard Time", "176")),
            hasActiveVpnTunnel: () => true,
            processEnvInspector: envInspector);

        IReadOnlyList<AppLiveTimezoneStatus> leakLive = daemon.InspectGuardedAppsTimezoneLive();
        Assert.Single(leakLive);
        Assert.Equal(LiveTimezoneMaskState.UnmaskedLeak, leakLive[0].State);

        var leakAudit = await daemon.RunFullSecurityAuditAsync();
        Assert.Equal(9, leakAudit.TotalCount);
        Assert.Contains("утечка пояса", leakAudit.Summary);
        Assert.DoesNotContain("[OK] 9.", leakAudit.Summary);

        envInspector.StatesByAppId["c1"] = LiveTimezoneMaskState.Verified;
        var okAudit = await daemon.RunFullSecurityAuditAsync();
        Assert.Equal(9, okAudit.TotalCount);
        Assert.Contains("[OK] 9.", okAudit.Summary);
        Assert.True(okAudit.PassedCount > leakAudit.PassedCount);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
