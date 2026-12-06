using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class GuardDaemonTests : IDisposable
{
    private sealed class FakeIfeoRegistry : IIfeoRegistry
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);

        public string? GetDebugger(string exeName) =>
            Values.TryGetValue(exeName, out string? v) ? v : null;

        public void SetDebugger(string exeName, string debuggerCommand) =>
            Values[exeName] = debuggerCommand;

        public void DeleteDebugger(string exeName) =>
            Values.Remove(exeName);
    }

    private sealed class FakeIpChecker : IIpChecker
    {
        public IpCheckResult NextResult { get; set; } = IpCheckResult.Ok("203.0.113.10", "mock", 5);
        public int CallCount { get; private set; }

        public Task<IpCheckResult> CheckAsync(CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult(NextResult);
        }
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

        public void UnblockAllOwned()
        {
            BlockedAppIds.Clear();
            IsolatedAppIds.Clear();
        }

        public bool IsBlocked(string appId) => BlockedAppIds.Contains(appId);
    }

    private sealed class FakeWindowInspector : IWindowInspector
    {
        public Dictionary<string, List<nint>> VisibleWindows { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, List<nint>> TaskbarMinimizedWindows { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<nint> MinimizedWindows { get; } = [];
        public List<nint> HiddenWindows { get; } = [];

        public bool HasTaskbarWindow(string exeName) =>
            HasVisibleWindow(exeName) ||
            (TaskbarMinimizedWindows.TryGetValue(exeName, out List<nint>? m) && m.Count > 0);

        public bool HasVisibleWindow(string exeName) =>
            VisibleWindows.TryGetValue(exeName, out List<nint>? list) && list.Count > 0;

        public IReadOnlyList<nint> GetVisibleWindows(string exeName) =>
            VisibleWindows.TryGetValue(exeName, out List<nint>? list) ? list.ToList() : [];

        public void HideWindow(nint hwnd)
        {
            HiddenWindows.Add(hwnd);
            foreach (List<nint> list in VisibleWindows.Values)
            {
                list.Remove(hwnd);
            }
            foreach (List<nint> list in TaskbarMinimizedWindows.Values)
            {
                list.Remove(hwnd);
            }
        }

        public void MinimizeWindow(nint hwnd)
        {
            MinimizedWindows.Add(hwnd);
            foreach (KeyValuePair<string, List<nint>> kvp in VisibleWindows)
            {
                if (kvp.Value.Remove(hwnd))
                {
                    if (!TaskbarMinimizedWindows.TryGetValue(kvp.Key, out List<nint>? m))
                    {
                        m = [];
                        TaskbarMinimizedWindows[kvp.Key] = m;
                    }
                    if (!m.Contains(hwnd))
                    {
                        m.Add(hwnd);
                    }
                }
            }
        }

        public void RestoreAndFocusWindow(nint hwnd)
        {
        }
    }

    private readonly string _tempDir;

    public GuardDaemonTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ipguard_daemon_test_{Guid.NewGuid():N}");
    }

    [Fact]
    public async Task LaunchBlocked_WhenWrongIpOrKillSwitch_AndKeepsIfeoAndFirewallArmed()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("95.10.20.30", "mock", 10) };
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe", () => now, firewallManager: fw, windowInspector: win);
        daemon.SyncIfeoRules();

        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.True(fw.IsBlocked("tg1"));

        IpcResponse wrongIpResp = await daemon.HandleLaunchRequestAsync("tg1", null, false);
        Assert.False(wrongIpResp.Allowed);
        Assert.Equal("95.10.20.30", wrongIpResp.DetectedIp);
        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.True(fw.IsBlocked("tg1"));

        ip.NextResult = IpCheckResult.Fail("Kill Switch active");
        IpcResponse noNetResp = await daemon.HandleLaunchRequestAsync("tg1", null, false);
        Assert.False(noNetResp.Allowed);
        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.True(fw.IsBlocked("tg1"));
    }

    [Fact]
    public async Task AllowedLaunch_DisarmsAndKillsOnIpSwitch()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            KillRunningOnIpMismatch = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        win.VisibleWindows["Telegram.exe"] = [new nint(1001)];
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);
        daemon.SyncIfeoRules();

        IpcResponse allowResp = await daemon.HandleLaunchRequestAsync("tg1", null, false);
        Assert.True(allowResp.Allowed);
        Assert.False(reg.Values.ContainsKey("Telegram.exe"));
        Assert.False(fw.IsBlocked("tg1"));

        procs.Running.Add("Telegram.exe");

        now = now.AddSeconds(3);
        await daemon.OnNetworkOrTimerTickAsync();
        Assert.False(reg.Values.ContainsKey("Telegram.exe"));

        ip.NextResult = IpCheckResult.Ok("88.77.66.55", "mock", 5);
        await daemon.OnNetworkOrTimerTickAsync(forceIpCheck: true);

        Assert.Equal(1, procs.KillCalls);
        Assert.DoesNotContain("Telegram.exe", procs.Running);
        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.True(fw.IsBlocked("tg1"));
    }

    [Fact]
    public async Task MinimizedToTray_BlocksBackgroundTraffic_AndRequiresRecheckOnRestore()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            CloseProcessOnTrayHide = false,
            KillRunningOnIpMismatch = false,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);
        daemon.SyncIfeoRules();

        // Launch allowed
        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, false)).Allowed);
        procs.Running.Add("Telegram.exe");
        win.VisibleWindows["Telegram.exe"] = [new nint(2002)];
        await daemon.OnNetworkOrTimerTickAsync(); // Observes visible window

        // User closes window to tray (past launch grace, no taskbar windows) -> debounce locks after 250ms
        now = now.AddSeconds(5);
        win.VisibleWindows["Telegram.exe"].Clear();
        await daemon.OnNetworkOrTimerTickAsync();
        Assert.False(fw.IsBlocked("tg1")); // Debounce starts

        now = now.AddMilliseconds(300);
        await daemon.OnNetworkOrTimerTickAsync();
        Assert.True(fw.IsBlocked("tg1")); // Background traffic is now cut!
        var intercept = daemon.ShouldInterceptWindow("Telegram.exe");
        Assert.NotNull(intercept);
        Assert.True(intercept.Value.UseHideInsteadOfMinimize);

        // User switches to wrong VPS and tries to open Telegram from tray -> denied, firewall stays blocked
        ip.NextResult = IpCheckResult.Ok("5.5.5.5", "mock", 5);
        IpcResponse deniedRestore = await daemon.HandleWindowRestoreCheckAsync("tg1", null, false);
        Assert.False(deniedRestore.Allowed);
        Assert.True(fw.IsBlocked("tg1"));

        // User switches back to allowed VPS and retries -> unblocked & restore allowed!
        ip.NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5);
        IpcResponse allowedRestore = await daemon.HandleWindowRestoreCheckAsync("tg1", null, false);
        Assert.True(allowedRestore.Allowed);
        Assert.False(fw.IsBlocked("tg1"));
        Assert.Null(daemon.ShouldInterceptWindow("Telegram.exe"));
    }

    [Fact]
    public async Task NetworkTransition_LocksFailClosedAtZeroMs_AndMinimizesOnMismatchWhenKillDisabled()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            CloseProcessOnTrayHide = false,
            KillRunningOnIpMismatch = false,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        nint tgHwnd = new(555);
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);

        await daemon.HandleLaunchRequestAsync("tg1", null, false);
        procs.Running.Add("Telegram.exe");
        win.VisibleWindows["Telegram.exe"] = [tgHwnd];
        Assert.False(fw.IsBlocked("tg1"));

        // Immediate fail-closed lock on network transition BEFORE checking new IP
        daemon.LockAllForNetworkTransition();
        Assert.True(fw.IsBlocked("tg1"));

        // IP turns out to be wrong: app stays alive (KillRunningOnIpMismatch=false), firewall stays blocked, window minimized
        ip.NextResult = IpCheckResult.Ok("9.9.9.9", "mock", 5);
        await daemon.OnNetworkOrTimerTickAsync(forceIpCheck: true);
        Assert.Contains("Telegram.exe", procs.Running);
        Assert.True(fw.IsBlocked("tg1"));
        Assert.Contains(tgHwnd, win.MinimizedWindows);

        // SessionEnding re-arms IFEO + Firewall before reboot
        daemon.OnSystemSessionEnding();
        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.True(fw.IsBlocked("tg1"));
    }

    [Fact]
    public async Task AllowedLaunch_ReArmsAutomaticallyAfterProcessExits()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);

        await daemon.HandleLaunchRequestAsync("tg1", null, false);
        Assert.False(reg.Values.ContainsKey("Telegram.exe"));
        Assert.False(fw.IsBlocked("tg1"));

        now = now.AddSeconds(10);
        await daemon.OnNetworkOrTimerTickAsync();
        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.True(fw.IsBlocked("tg1"));
    }

    [Fact]
    public async Task PinBypassOnce_DoesNotGetKilledOrBlocked_AndPinDisablesProtection()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("4321");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            KillRunningOnIpMismatch = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("1.1.1.1", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, firewallManager: fw, windowInspector: win);
        daemon.SyncIfeoRules();

        IpcResponse badPin = await daemon.HandleLaunchRequestAsync("tg1", "0000", bypassOnce: true);
        Assert.False(badPin.Allowed);
        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.True(fw.IsBlocked("tg1"));

        IpcResponse goodPin = await daemon.HandleLaunchRequestAsync("tg1", "4321", bypassOnce: true);
        Assert.True(goodPin.Allowed);
        Assert.False(reg.Values.ContainsKey("Telegram.exe"));
        Assert.False(fw.IsBlocked("tg1"));

        procs.Running.Add("Telegram.exe");
        await daemon.OnNetworkOrTimerTickAsync(forceIpCheck: true);
        Assert.Equal(0, procs.KillCalls);
        Assert.Contains("Telegram.exe", procs.Running);
        Assert.False(fw.IsBlocked("tg1"));

        Assert.False(daemon.DisableProtectionWithPin("wrong", out _));
        Assert.True(daemon.DisableProtectionWithPin("4321", out _));
        Assert.False(daemon.ConfigSnapshot.ProtectionEnabled);
        Assert.False(reg.Values.ContainsKey("Telegram.exe"));
        Assert.False(fw.IsBlocked("tg1"));
    }

    [Fact]
    public async Task ImmediateCloseAndReopen_WithinOneSecondOfLaunch_ReArmsIfeoImmediately()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);

        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, false)).Allowed);

        // Process starts at t=0.3s
        now = now.AddMilliseconds(300);
        procs.Running.Add("Telegram.exe");
        await daemon.OnNetworkOrTimerTickAsync();
        Assert.False(reg.Values.ContainsKey("Telegram.exe"));

        // User quits Telegram completely at t=1.0s (well within old 8s grace!)
        now = now.AddMilliseconds(700);
        procs.Running.Remove("Telegram.exe");
        await daemon.OnNetworkOrTimerTickAsync();

        // Must re-arm IFEO & Firewall immediately without waiting 8 seconds
        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.True(fw.IsBlocked("tg1"));
    }

    [Fact]
    public async Task ImmediateCloseToTrayAndReopen_ZeroMsDelay_LocksFirewallAndTriggersRecheck()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            CloseProcessOnTrayHide = false,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);

        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, false)).Allowed);
        procs.Running.Add("Telegram.exe");

        // Window appears at t=5s (past 4s startup grace)
        now = now.AddSeconds(5);
        win.VisibleWindows["Telegram.exe"] = [new nint(7001)];
        daemon.OnGuardedWindowShown("Telegram.exe");

        // User clicks X (closes to tray) -> 250ms debounce passes -> locked via HideWindow!
        win.VisibleWindows["Telegram.exe"].Clear();
        daemon.OnGuardedWindowHidden("Telegram.exe");
        now = now.AddMilliseconds(260);
        daemon.OnGuardedWindowHidden("Telegram.exe");

        Assert.True(fw.IsBlocked("tg1"));
        var intercept = daemon.ShouldInterceptWindow("Telegram.exe");
        Assert.NotNull(intercept);
        Assert.True(intercept.Value.UseHideInsteadOfMinimize);
    }

    [Fact]
    public async Task CloseProcessOnTrayHide_TerminatesHiddenTrayProcessAndReArmsIfeo()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp claude = new()
        {
            Id = "claude1",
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
            CloseProcessOnTrayHide = true,
            GuardedApps = [claude]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);

        Assert.True((await daemon.HandleLaunchRequestAsync("claude1", null, false)).Allowed);
        procs.Running.Add("Claude.exe");

        now = now.AddSeconds(5);
        win.VisibleWindows["Claude.exe"] = [new nint(9001)];
        daemon.OnGuardedWindowShown("Claude.exe");

        // User closes Claude to tray -> after 250ms debounce, background tray process is killed & IFEO re-armed!
        win.VisibleWindows["Claude.exe"].Clear();
        daemon.OnGuardedWindowHidden("Claude.exe");
        now = now.AddMilliseconds(260);
        daemon.OnGuardedWindowHidden("Claude.exe");

        Assert.Equal(1, procs.KillCalls);
        Assert.DoesNotContain("Claude.exe", procs.Running);
        Assert.True(reg.Values.ContainsKey("Claude.exe"));
        Assert.True(fw.IsBlocked("claude1"));
    }

    [Fact]
    public async Task ApplyConfig_TerminatesAlreadyHiddenTrayApp_WhenCloseProcessOnTrayHideEnabled()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            CloseProcessOnTrayHide = true,
            GuardedApps = []
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        procs.Running.Add("Claude.exe"); // Claude was already lurking hidden in tray!

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);

        GuardConfig updated = daemon.ConfigSnapshot;
        updated.GuardedApps.Add(new GuardedApp
        {
            Id = "claude1",
            DisplayName = "Claude",
            ExeName = "Claude.exe",
            Enabled = true
        });
        await daemon.ApplyConfigAsync(updated);

        Assert.Equal(1, procs.KillCalls);
        Assert.DoesNotContain("Claude.exe", procs.Running);
        Assert.True(reg.Values.ContainsKey("Claude.exe"));
        Assert.True(fw.IsBlocked("claude1"));
    }

    [Fact]
    public async Task MinimizeToTaskbar_DoesNotLockOrBounce()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);

        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, false)).Allowed);
        procs.Running.Add("Telegram.exe");
        nint tgHwnd = new(8001);
        win.VisibleWindows["Telegram.exe"] = [tgHwnd];

        // User minimizes Telegram to taskbar (icon remains on taskbar: HasTaskbarWindow == true)
        now = now.AddSeconds(5);
        win.MinimizeWindow(tgHwnd);
        await daemon.OnNetworkOrTimerTickAsync();
        now = now.AddSeconds(3);
        await daemon.OnNetworkOrTimerTickAsync();

        // Must NOT block firewall and must NOT trigger restore bounce!
        Assert.False(fw.IsBlocked("tg1"));
        Assert.Null(daemon.ShouldInterceptWindow("Telegram.exe"));
    }

    [Fact]
    public async Task StartupSplashSwap_WithinLaunchGrace_DoesNotFalseLock()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);

        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, false)).Allowed);
        procs.Running.Add("Telegram.exe");

        // Splash appears and hides within 4s launch grace
        now = now.AddSeconds(1);
        win.VisibleWindows["Telegram.exe"] = [new nint(8101)];
        daemon.OnGuardedWindowShown("Telegram.exe");

        now = now.AddMilliseconds(500);
        win.VisibleWindows["Telegram.exe"].Clear();
        daemon.OnGuardedWindowHidden("Telegram.exe");
        now = now.AddMilliseconds(500);
        await daemon.OnNetworkOrTimerTickAsync();

        Assert.False(fw.IsBlocked("tg1"));
        Assert.Null(daemon.ShouldInterceptWindow("Telegram.exe"));
    }

    [Fact]
    public async Task NetworkNoiseWithSameAllowedIp_DoesNotBounceOpenWindow()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);

        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, false)).Allowed);
        procs.Running.Add("Telegram.exe");
        win.VisibleWindows["Telegram.exe"] = [new nint(8201)];
        now = now.AddSeconds(5);

        // Transient adapter change -> firewall locks fail-closed at 0ms, WITHOUT bouncing open window!
        daemon.LockAllForNetworkTransition();
        Assert.True(fw.IsBlocked("tg1"));
        Assert.Null(daemon.ShouldInterceptWindow("Telegram.exe"));

        // IP check confirms same allowed IP -> firewall silently unblocks, still zero bounce!
        await daemon.OnNetworkOrTimerTickAsync(forceIpCheck: true);
        Assert.False(fw.IsBlocked("tg1"));
        Assert.Null(daemon.ShouldInterceptWindow("Telegram.exe"));
    }

    [Fact]
    public async Task NetworkSwitchToWrongVps_BlocksAndLocksEvenIfMinimizedOnTaskbar()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            CloseProcessOnTrayHide = false,
            KillRunningOnIpMismatch = false,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);

        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, false)).Allowed);
        procs.Running.Add("Telegram.exe");
        nint tgHwnd = new(8301);
        win.VisibleWindows["Telegram.exe"] = [tgHwnd];
        now = now.AddSeconds(5);
        win.MinimizeWindow(tgHwnd);

        // Switch VPS to wrong IP -> firewall blocked & recheck forced!
        ip.NextResult = IpCheckResult.Ok("9.9.9.9", "mock", 5);
        await daemon.OnNetworkOrTimerTickAsync(forceIpCheck: true);

        Assert.True(fw.IsBlocked("tg1"));
        var intercept = daemon.ShouldInterceptWindow("Telegram.exe");
        Assert.NotNull(intercept);
        Assert.False(intercept.Value.UseHideInsteadOfMinimize);
    }

    [Fact]
    public async Task TooltipHideWhileMainWindowVisible_DoesNotLock()
    {
        DateTime now = new(2026, 12, 2, 18, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("1234");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8), fw, win);

        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, false)).Allowed);
        procs.Running.Add("Telegram.exe");
        win.VisibleWindows["Telegram.exe"] = [new nint(7002)];
        daemon.OnGuardedWindowShown("Telegram.exe");

        // Popup/tooltip closes while main window is still visible
        now = now.AddSeconds(2);
        daemon.OnGuardedWindowHidden("Telegram.exe");

        Assert.False(fw.IsBlocked("tg1"));
        Assert.Null(daemon.ShouldInterceptWindow("Telegram.exe"));
    }

    [Fact]
    public async Task CloseToTrayAfterOnePointFourSeconds_EjectsProcessAndSweepsTrayIcons()
    {
        DateTime now = new(2026, 12, 3, 1, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        GuardedApp claude = new()
        {
            Id = "claude1",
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
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        int sweepCount = 0;

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8),
            fw, win, trayGhostSweeper: () => sweepCount++);

        Assert.True((await daemon.HandleLaunchRequestAsync("claude1", null, false)).Allowed);

        procs.Running.Add("Claude.exe");
        win.VisibleWindows["Claude.exe"] = [new nint(9001)];
        daemon.OnGuardedWindowShown("Claude.exe");

        // User closes Claude to tray ~1.3s after first becoming visible (well before old 4s grace!)
        now = now.AddMilliseconds(1300);
        win.VisibleWindows["Claude.exe"].Clear();
        daemon.OnGuardedWindowHidden("Claude.exe");
        now = now.AddMilliseconds(160);
        daemon.OnGuardedWindowHidden("Claude.exe");

        Assert.DoesNotContain("Claude.exe", procs.Running);
        Assert.Equal(1, procs.KillCalls);
        Assert.Equal(1, sweepCount);
        Assert.True(reg.Values.ContainsKey("Claude.exe"));
        Assert.True(fw.IsBlocked("claude1"));
    }

    [Fact]
    public async Task PrepareForVpnActionAsync_KillsRunningGuardedAppsBlocksFirewallRearmsIfeoAndSweepsTray()
    {
        DateTime now = new(2026, 12, 3, 1, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("9999");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        GuardedApp claude = new() { Id = "c1", DisplayName = "Claude", ExeName = "Claude.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            VpnGuardEnabled = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg, claude]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        int sweepCount = 0;

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8),
            fw, win, trayGhostSweeper: () => sweepCount++);

        // Launch Telegram normally (no PIN bypass), launch Claude with PIN bypass
        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, bypassOnce: false)).Allowed);
        Assert.True((await daemon.HandleLaunchRequestAsync("c1", "9999", bypassOnce: true)).Allowed);

        procs.Running.Add("Telegram.exe");
        procs.Running.Add("Claude.exe");

        await daemon.OnNetworkOrTimerTickAsync();
        Assert.True(daemon.HasAnyRunningNonBypassedGuardedApp());

        await daemon.PrepareForVpnActionAsync("AmneziaVPN");

        // Normal guarded app must be killed, blocked, re-armed; PIN-bypassed app stays open
        Assert.DoesNotContain("Telegram.exe", procs.Running);
        Assert.Contains("Claude.exe", procs.Running);
        Assert.True(fw.IsBlocked("tg1"));
        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.False(fw.IsBlocked("c1"));
        Assert.Equal(1, sweepCount);
        Assert.False(daemon.HasAnyRunningNonBypassedGuardedApp());
    }

    [Fact]
    public async Task GuardDaemon_VerifySiteAccess_DoesNotUseBackgroundPollCache_AndRechecksAfterBurst()
    {
        DateTime now = new(2026, 12, 3, 4, 20, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            SiteGuardEnabled = true,
            GuardedDomains = ["claude.ai", "chatgpt.com"]
        });

        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(new FakeIfeoRegistry()), new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(3),
            new FakeFirewallManager(), new FakeWindowInspector(), hasActiveVpnTunnel: () => true);

        Assert.True((await daemon.VerifySiteAccessAsync("claude.ai")).Allowed);
        Assert.Equal(1, ip.CallCount);

        // Background poll runs after 600ms -> must NOT populate site burst cache!
        now = now.AddMilliseconds(600);
        await daemon.RefreshIpNowAsync();
        Assert.Equal(2, ip.CallCount);

        // Site verification runs live CheckAsync again right after background poll.
        Assert.True((await daemon.VerifySiteAccessAsync("claude.ai")).Allowed);
        Assert.Equal(3, ip.CallCount);

        // Different domain triggers its own live check even 100ms later.
        now = now.AddMilliseconds(100);
        Assert.True((await daemon.VerifySiteAccessAsync("chatgpt.com")).Allowed);
        Assert.Equal(4, ip.CallCount);

        // Same domain within 500ms burst window reuses burst verification without double-checking subresources.
        Assert.True((await daemon.VerifySiteAccessAsync("chatgpt.com")).Allowed);
        Assert.Equal(4, ip.CallCount);
    }

    [Fact]
    public void GuardDaemon_LogSiteAllowed_GroupsByPack_SkipsDesktopToasts_AndCooldownsSpam()
    {
        DateTime now = new(2026, 12, 3, 4, 25, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            SiteGuardEnabled = true
        });

        using GuardDaemon daemon = new(
            store, new FakeIpChecker(), new IfeoManager(new FakeIfeoRegistry()), new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe", () => now);

        List<(string Domain, string Ip)> toasts = [];
        daemon.SiteAllowedVerified += (domain, ip) => toasts.Add((domain, ip));

        // Background desktop apps log cleanly but never spam SiteCheckToast banners.
        daemon.LogSiteAllowed(new SiteAllowEvent("claude.ai", "claude.ai", "203.0.113.10", 101, "Claude.exe", IsReusedTunnel: false, TriggerBytes: 0));
        Assert.Empty(toasts);

        // First browser visit in the claude pack emits 1 toast.
        daemon.LogSiteAllowed(new SiteAllowEvent("claude.ai", "claude.ai", "203.0.113.10", 202, "browser.exe", IsReusedTunnel: false, TriggerBytes: 0));
        Assert.Single(toasts);

        // Sub-domains in the same brand pack (anthropic.com, claudeusercontent.com) within 30s must NOT spam extra toasts!
        now = now.AddSeconds(2);
        daemon.LogSiteAllowed(new SiteAllowEvent("api.anthropic.com", "anthropic.com", "203.0.113.10", 202, "browser.exe", IsReusedTunnel: false, TriggerBytes: 0));
        daemon.LogSiteAllowed(new SiteAllowEvent("cdn.claudeusercontent.com", "claudeusercontent.com", "203.0.113.10", 202, "browser.exe", IsReusedTunnel: false, TriggerBytes: 0));
        Assert.Single(toasts);

        // Opening another site within 5s global toast cooldown is suppressed; after 6s a different pack emits cleanly.
        daemon.LogSiteAllowed(new SiteAllowEvent("chatgpt.com", "chatgpt.com", "203.0.113.10", 202, "browser.exe", IsReusedTunnel: false, TriggerBytes: 0));
        Assert.Single(toasts);

        now = now.AddSeconds(6);
        daemon.LogSiteAllowed(new SiteAllowEvent("chatgpt.com", "chatgpt.com", "203.0.113.10", 202, "browser.exe", IsReusedTunnel: false, TriggerBytes: 0));
        Assert.Equal(2, toasts.Count);

        // After 31s from the first claude toast, a meaningful browser request (>= 256B) can toast again.
        now = now.AddSeconds(25);
        daemon.LogSiteAllowed(new SiteAllowEvent("claude.ai", "claude.ai", "203.0.113.10", 202, "browser.exe", IsReusedTunnel: true, TriggerBytes: 300));
        Assert.Equal(3, toasts.Count);
    }

    [Fact]
    public async Task GuardDaemon_PinBypassOnce_LocksAndRearmsAfterWindowClosedToTray()
    {
        DateTime now = new(2026, 12, 3, 4, 30, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("4321");
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            CloseProcessOnTrayHide = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("1.1.1.1", "mock", 5) };
        FakeProcessInspector procs = new();

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(3), fw, win);

        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", "4321", bypassOnce: true)).Allowed);
        procs.Running.Add("Telegram.exe");
        win.VisibleWindows["Telegram.exe"] = [new nint(7010)];
        daemon.OnGuardedWindowShown("Telegram.exe");

        // While open past settle time, bypass keeps it running.
        now = now.AddSeconds(2);
        await daemon.OnNetworkOrTimerTickAsync(forceIpCheck: true);
        Assert.Contains("Telegram.exe", procs.Running);

        // Once closed to tray, 1-time bypass ends immediately and process is locked/re-armed.
        win.VisibleWindows["Telegram.exe"].Clear();
        daemon.OnGuardedWindowHidden("Telegram.exe");
        Assert.NotNull(daemon.ShouldInterceptWindow("Telegram.exe"));

        now = now.AddMilliseconds(100);
        daemon.OnGuardedWindowHidden("Telegram.exe");

        Assert.DoesNotContain("Telegram.exe", procs.Running);
        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.True(fw.IsBlocked("tg1"));
    }

    [Fact]
    public async Task GuardDaemon_NeverVisibleTrayProcess_IsLockedAfterLaunchGrace()
    {
        DateTime now = new(2026, 12, 3, 4, 35, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            CloseProcessOnTrayHide = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(3), fw, win);

        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, bypassOnce: false)).Allowed);
        procs.Running.Add("Telegram.exe");

        // Never shown a visible window; once LaunchGraceUntilUtc passes, daemon detects tray-only state and locks it.
        now = now.AddSeconds(5);
        await daemon.OnNetworkOrTimerTickAsync();
        now = now.AddMilliseconds(100);
        await daemon.OnNetworkOrTimerTickAsync();

        Assert.DoesNotContain("Telegram.exe", procs.Running);
        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.True(fw.IsBlocked("tg1"));
    }

    [Fact]
    public async Task GuardDaemon_ProcessExitOnHidden_RearmsIfeoImmediately()
    {
        DateTime now = new(2026, 12, 3, 4, 40, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        FakeWindowInspector win = new();
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(3), fw, win);

        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, bypassOnce: false)).Allowed);
        procs.Running.Add("Telegram.exe");
        win.VisibleWindows["Telegram.exe"] = [new nint(7099)];
        daemon.OnGuardedWindowShown("Telegram.exe");

        // User closes window only 200ms after launch and process exits immediately -> 0ms re-arm!
        now = now.AddMilliseconds(200);
        procs.Running.Remove("Telegram.exe");
        win.VisibleWindows["Telegram.exe"].Clear();
        daemon.OnGuardedWindowHidden("Telegram.exe");

        Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        Assert.True(fw.IsBlocked("tg1"));
        Assert.Empty(daemon.ActiveSessions);
        Assert.NotNull(daemon.ShouldInterceptWindow("Telegram.exe"));
    }

    [Fact]
    public async Task GuardDaemon_VerifySiteAccess_CachesBlockedResultDuringRetryStorm_AndBypassesOnForceFresh()
    {
        DateTime now = new(2026, 12, 3, 5, 10, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            SiteGuardEnabled = true,
            GuardedDomains = ["chatgpt.com", "gemini.google.com"]
        });

        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("198.51.100.42", "mock", 5) };
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(new FakeIfeoRegistry()), new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(3),
            new FakeFirewallManager(), new FakeWindowInspector(), hasActiveVpnTunnel: () => false);

        // Retry storm across 5 calls in 2 seconds -> executes only 1 live HTTP IP check!
        for (int i = 0; i < 5; i++)
        {
            Assert.False((await daemon.VerifySiteAccessAsync(i % 2 == 0 ? "chatgpt.com" : "gemini.google.com")).Allowed);
            now = now.AddMilliseconds(250);
        }

        Assert.Equal(1, ip.CallCount);

        // Explicit "Проверить IP снова" (forceFresh: true) bypasses the 3s retry-storm cache immediately.
        ip.NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5);
        SiteAccessDecision fresh = await daemon.VerifySiteAccessAsync("chatgpt.com", forceFresh: true);
        Assert.True(fresh.Allowed);
        Assert.Equal(2, ip.CallCount);

        // Network transition invalidates blocked cache immediately too.
        now = now.AddSeconds(1);
        ip.NextResult = IpCheckResult.Ok("198.51.100.42", "mock", 5);
        Assert.False((await daemon.VerifySiteAccessAsync("chatgpt.com")).Allowed);
        Assert.Equal(3, ip.CallCount);

        daemon.LockAllForNetworkTransition();
        ip.NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5);
        Assert.True((await daemon.VerifySiteAccessAsync("chatgpt.com")).Allowed);
        Assert.Equal(4, ip.CallCount);
    }

    private sealed class TestHostsBackend : IHostsFileBackend
    {
        public string Content { get; set; } = string.Empty;
        public int WriteCount { get; private set; }
        public string ReadAllText() => Content;
        public bool WriteAllText(string content)
        {
            Content = content;
            WriteCount++;
            return true;
        }
        public void FlushDnsCache() { }
    }

    [Fact]
    public async Task GuardDaemon_SyncHostsOnNullInitialIp_DefersOnlyWhenVpnTunnelActive_OtherwiseFailsClosedImmediately()
    {
        ConfigStore store = new(_tempDir);
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            SiteGuardEnabled = true,
            GuardedDomains = ["claude.ai"]
        });

        // Case A: Active VPN tunnel at startup -> defer hosts write until RefreshIpNowAsync resolves external IP.
        TestHostsBackend vpnUpHosts = new();
        using (GuardDaemon daemonWithTunnel = new(
            store,
            new FakeIpChecker { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) },
            new IfeoManager(new FakeIfeoRegistry()),
            new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe",
            () => DateTime.UtcNow,
            TimeSpan.FromSeconds(3),
            new FakeFirewallManager(),
            new FakeWindowInspector(),
            hasActiveVpnTunnel: () => true,
            hostsSiteBlocker: new HostsSiteBlocker(vpnUpHosts)))
        {
            daemonWithTunnel.SyncIfeoRules();
            Assert.Equal(0, vpnUpHosts.WriteCount);
            Assert.Equal(string.Empty, vpnUpHosts.Content);

            await daemonWithTunnel.RefreshIpNowAsync();
            Assert.False(daemonWithTunnel.IsHostsSiteBlockerActive);
        }

        // Case B: No VPN tunnel at startup -> fail closed immediately even before first HTTP IP check finishes!
        TestHostsBackend noVpnHosts = new();
        using GuardDaemon daemonNoTunnel = new(
            store,
            new FakeIpChecker { NextResult = IpCheckResult.Ok("9.9.9.9", "mock", 5) },
            new IfeoManager(new FakeIfeoRegistry()),
            new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe",
            () => DateTime.UtcNow,
            TimeSpan.FromSeconds(3),
            new FakeFirewallManager(),
            new FakeWindowInspector(),
            hasActiveVpnTunnel: () => false,
            hostsSiteBlocker: new HostsSiteBlocker(noVpnHosts));

        daemonNoTunnel.SyncIfeoRules();
        Assert.True(daemonNoTunnel.IsHostsSiteBlockerActive);
        Assert.Contains("0.0.0.0 claude.ai", noVpnHosts.Content);
    }

    private sealed class RecordingConsentBackend : IPrivacyConsentBackend
    {
        public Dictionary<(string Cap, string Key), string> Packaged { get; } = new();
        public Dictionary<(string Cap, string Key), string> NonPackaged { get; } = new();
        public void SetPackagedConsent(string capability, string packageFamilyName, string value) => Packaged[(capability, packageFamilyName)] = value;
        public void DeletePackagedConsent(string capability, string packageFamilyName) => Packaged.Remove((capability, packageFamilyName));
        public void SetNonPackagedConsent(string capability, string encodedExePath, string value) => NonPackaged[(capability, encodedExePath)] = value;
        public void DeleteNonPackagedConsent(string capability, string encodedExePath) => NonPackaged.Remove((capability, encodedExePath));
    }

    [Fact]
    public async Task GuardDaemon_RemovingAppViaApplyConfig_CleansIsolationFirewallAndConsentStore()
    {
        ConfigStore store = new(_tempDir);
        GuardedApp app = new()
        {
            Id = "claude1",
            DisplayName = "Claude",
            ExeName = "Claude.exe",
            ExecutablePath = @"C:\Apps\Claude.exe",
            Aumid = "Claude_pzs8sxrjxfjjc!Claude",
            Enabled = true
        };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            IsolateGuardedApps = true,
            GuardedApps = [app]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        RecordingConsentBackend consent = new();
        PrivacyIsolationManager isolation = new(consent);

        using GuardDaemon daemon = new(
            store, new FakeIpChecker(), new IfeoManager(reg), new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe", () => DateTime.UtcNow, TimeSpan.FromSeconds(3),
            fw, new FakeWindowInspector(), privacyIsolationManager: isolation, hasActiveVpnTunnel: () => false);

        daemon.SyncIfeoRules();
        Assert.Contains("claude1", fw.IsolatedAppIds);
        Assert.NotEmpty(consent.Packaged);

        GuardConfig updated = daemon.ConfigSnapshot;
        updated.GuardedApps.Clear();
        await daemon.ApplyConfigAsync(updated);

        Assert.DoesNotContain("claude1", fw.IsolatedAppIds);
        Assert.Empty(consent.Packaged);
        Assert.Empty(consent.NonPackaged);
    }

    [Fact]
    public async Task GuardDaemon_EvaluateAccessAsync_AppliesIsolationBeforeUnblockingAndUsesLiveGeoTimezone()
    {
        ConfigStore store = new(_tempDir);
        GuardedApp app = new()
        {
            Id = "cg1",
            DisplayName = "ChatGPT",
            ExeName = "ChatGPT.exe",
            ExecutablePath = @"C:\Apps\ChatGPT.exe",
            Aumid = "OpenAI.Codex_2p2nqsd0c76g0!App",
            Enabled = true
        };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            IsolateGuardedApps = true,
            MaskAppGeoAndWebRtc = true,
            GuardedApps = [app]
        });

        FakeIfeoRegistry reg = new();
        FakeFirewallManager fw = new();
        RecordingConsentBackend consent = new();
        PrivacyIsolationManager isolation = new(consent);

        using GuardDaemon daemon = new(
            store,
            new FakeIpChecker { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) },
            new IfeoManager(reg),
            new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe",
            () => DateTime.UtcNow,
            TimeSpan.FromSeconds(3),
            fw,
            new FakeWindowInspector(),
            privacyIsolationManager: isolation,
            geoLookup: (_, _) => Task.FromResult<VpnGeoProfile?>(new VpnGeoProfile(
                "203.0.113.10", "NL", "Netherlands", "Europe/Amsterdam", "W. Europe Standard Time", "176")),
            hasActiveVpnTunnel: () => true);

        // Deliberately do NOT call SyncIfeoRules beforehand -> HandleLaunchRequestAsync must still isolate before unblocking.
        IpcResponse resp = await daemon.HandleLaunchRequestAsync("cg1", null, bypassOnce: false);
        Assert.True(resp.Allowed);
        Assert.Contains("cg1", fw.IsolatedAppIds);
        Assert.Equal("Deny", consent.Packaged[("location", "OpenAI.Codex_2p2nqsd0c76g0")]);
        Assert.Equal("Europe/Amsterdam", resp.VpnTimezone);
        Assert.False(string.IsNullOrWhiteSpace(resp.IcuTimezoneDir));
    }

    [Fact]
    public async Task GuardDaemon_IpMismatchMultipleApps_CoalescesKillNotificationToSingleCall()
    {
        DateTime now = new(2026, 12, 3, 6, 0, 0, DateTimeKind.Utc);
        ConfigStore store = new(_tempDir);
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        GuardedApp cg = new() { Id = "cg1", DisplayName = "ChatGPT", ExeName = "ChatGPT.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            KillRunningOnIpMismatch = true,
            GuardedApps = [tg, cg]
        });

        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        FakeProcessInspector procs = new();
        FakeWindowInspector win = new();

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(new FakeIfeoRegistry()), procs,
            @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(3),
            new FakeFirewallManager(), win);

        Assert.True((await daemon.HandleLaunchRequestAsync("tg1", null, false)).Allowed);
        Assert.True((await daemon.HandleLaunchRequestAsync("cg1", null, false)).Allowed);
        procs.Running.Add("Telegram.exe");
        procs.Running.Add("ChatGPT.exe");
        win.VisibleWindows["Telegram.exe"] = [new nint(1)];
        win.VisibleWindows["ChatGPT.exe"] = [new nint(2)];

        List<(string Names, string Ip)> notifications = [];
        daemon.AppKilledOnIpChange += (names, label) => notifications.Add((names, label));

        now = now.AddSeconds(15);
        ip.NextResult = IpCheckResult.Ok("5.5.5.5", "mock", 5);
        await daemon.OnNetworkOrTimerTickAsync(forceIpCheck: true);

        Assert.Single(notifications);
        Assert.Contains("Telegram", notifications[0].Names);
        Assert.Contains("ChatGPT", notifications[0].Names);
    }

    [Fact]
    public void GuardDaemon_TryInterceptUnexpectedLaunch_SuppressesBackgroundBootAndUpdaterParentsSilently()
    {
        ConfigStore store = new(_tempDir);
        GuardedApp tg = new() { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true };
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            BlockBackgroundTraffic = true,
            GuardedApps = [tg]
        });

        FakeProcessInspector procs = new();
        FakeFirewallManager fw = new();
        FakeIfeoRegistry reg = new();

        using GuardDaemon daemon = new(
            store, new FakeIpChecker(), new IfeoManager(reg), procs,
            @"C:\IpGuard\IpGuard.exe", () => DateTime.UtcNow, TimeSpan.FromSeconds(3), fw, new FakeWindowInspector());

        foreach (string parent in new[] { "svchost.exe", "Update.exe" })
        {
            procs.Running.Add("Telegram.exe");
            var res = daemon.TryInterceptUnexpectedLaunch("Telegram.exe", 5555, "\"Telegram.exe\"", parent);
            Assert.Null(res);
            Assert.DoesNotContain("Telegram.exe", procs.Running);
            Assert.True(fw.IsBlocked("tg1"));
            Assert.True(reg.Values.ContainsKey("Telegram.exe"));
        }
    }

    [Fact]
    public async Task SmartLinkRouting_SendsRegularLinksToYandexAndProtectedSitesToCleanIsolatedBrowser()
    {
        Directory.CreateDirectory(_tempDir);
        string yandexExe = Path.Combine(_tempDir, "browser.exe");
        string chromeExe = Path.Combine(_tempDir, "chrome.exe");
        await File.WriteAllBytesAsync(yandexExe, []);
        await File.WriteAllBytesAsync(chromeExe, []);

        ConfigStore store = new(_tempDir);
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            SiteGuardEnabled = true,
            GuardedDomains = ["claude.ai", "anthropic.com"],
            PreferredLinkBrowserPath = yandexExe,
            ProtectedSitesBrowserPath = chromeExe,
            UseIsolatedProfileForProtectedSites = true,
            RouteOnlyGuardedLinks = true,
            BlockProtectedSitesInYandexBrowser = true,
            LastVpnIanaTimezone = "Europe/Amsterdam"
        });

        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("198.51.100.42", "mock", 5) };
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(new FakeIfeoRegistry()), new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe", () => DateTime.UtcNow, TimeSpan.FromSeconds(3), new FakeFirewallManager(), new FakeWindowInspector());

        Assert.True(GuardDaemon.IsGuardedUrl("https://claude.ai/chat/123", ["claude.ai"]));
        Assert.False(GuardDaemon.IsGuardedUrl("https://youtube.com/watch?v=1", ["claude.ai"]));

        // Regular link opens immediately in Yandex Browser even when IP mismatches
        IpcResponse regularResp = await daemon.HandleOpenUrlRequestAsync("https://youtube.com/watch?v=1", null, false);
        Assert.True(regularResp.Allowed);
        Assert.False(regularResp.IsGuardedUrl);
        Assert.False(regularResp.UseIsolatedBrowserProfile);
        Assert.Equal(yandexExe, regularResp.TargetBrowserPath);

        // Protected link is blocked on mismatch IP
        IpcResponse blockedClaude = await daemon.HandleOpenUrlRequestAsync("https://claude.ai/new", null, false);
        Assert.False(blockedClaude.Allowed);
        Assert.True(blockedClaude.IsGuardedUrl);

        // With valid VPN IP, protected link routes to isolated Chrome; Yandex browser.exe is still blocked on site proxy
        ip.NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5);
        IpcResponse allowedClaude = await daemon.HandleOpenUrlRequestAsync("https://claude.ai/new", null, false);
        Assert.True(allowedClaude.Allowed);
        Assert.True(allowedClaude.IsGuardedUrl);
        Assert.True(allowedClaude.UseIsolatedBrowserProfile);
        Assert.True(allowedClaude.ForceEnglishBrowserUi);
        Assert.Equal(chromeExe, allowedClaude.TargetBrowserPath);

        SiteAccessDecision yandexDecision = await daemon.VerifySiteAccessAsync("claude.ai", forceFresh: false, clientProcessName: "browser.exe");
        Assert.False(yandexDecision.Allowed);

        SiteAccessDecision chromeDecision = await daemon.VerifySiteAccessAsync("claude.ai", forceFresh: false, clientProcessName: "chrome.exe");
        Assert.True(chromeDecision.Allowed);
    }

    [Fact]
    public async Task HandleOpenUrlRequestAsync_ForceCleanBrowserUsesLiveGeoTimezoneAndCreatesIcuBundle()
    {
        Directory.CreateDirectory(_tempDir);
        string chromeExe = Path.Combine(_tempDir, "chrome.exe");
        await File.WriteAllBytesAsync(chromeExe, []);

        ConfigStore store = new(_tempDir);
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            SiteGuardEnabled = true,
            MaskAppGeoAndWebRtc = true,
            GuardedDomains = ["claude.ai"],
            ProtectedSitesBrowserPath = chromeExe,
            UseIsolatedProfileForProtectedSites = true,
            LastVpnIanaTimezone = null
        });

        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        using GuardDaemon daemon = new(
            store,
            ip,
            new IfeoManager(new FakeIfeoRegistry()),
            new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe",
            () => DateTime.UtcNow,
            TimeSpan.FromSeconds(3),
            new FakeFirewallManager(),
            new FakeWindowInspector(),
            geoLookup: (_, _) => Task.FromResult<VpnGeoProfile?>(new VpnGeoProfile(
                "203.0.113.10", "NL", "Netherlands", "Europe/Amsterdam", "W. Europe Standard Time", "176")),
            hasActiveVpnTunnel: () => true);

        IpcResponse resp = await daemon.HandleOpenUrlRequestAsync(
            "https://claude.ai/new",
            pinCode: null,
            bypassOnce: false,
            forceCleanAiBrowser: true);

        Assert.True(resp.Allowed);
        Assert.Equal("Europe/Amsterdam", resp.VpnTimezone);
        Assert.True(resp.MaskAppGeoAndWebRtc);
        Assert.True(resp.UseIsolatedBrowserProfile);
        Assert.False(string.IsNullOrWhiteSpace(resp.IcuTimezoneDir));
        Assert.True(File.Exists(Path.Combine(resp.IcuTimezoneDir!, IcuTimezoneOverride.WindowsZonesFileName)));
    }

    [Fact]
    public async Task SmartLinkRouting_RoutesNonGuardedLinksFromChosenSourceAppsToCleanBrowser_AndBlocksOnlyMarkedYandexFolders()
    {
        Directory.CreateDirectory(_tempDir);
        string yandexExe = Path.Combine(_tempDir, "browser.exe");
        string chromeExe = Path.Combine(_tempDir, "chrome.exe");
        await File.WriteAllBytesAsync(yandexExe, []);
        await File.WriteAllBytesAsync(chromeExe, []);

        ConfigStore store = new(_tempDir);
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            SiteGuardEnabled = true,
            PreferredLinkBrowserPath = yandexExe,
            ProtectedSitesBrowserPath = chromeExe,
            UseIsolatedProfileForProtectedSites = true,
            RouteOnlyGuardedLinks = true,
            BlockProtectedSitesInYandexBrowser = true,
            CleanBrowserSourceApps = ["Claude.exe", "ChatGPT.exe"],
            SiteFolders =
            [
                new SiteFolder
                {
                    Name = "Claude",
                    BuiltInPackId = "claude",
                    Enabled = true,
                    BlockInYandexBrowser = true,
                    Domains = ["claude.ai", "anthropic.com"]
                },
                new SiteFolder
                {
                    Name = "Google Gemini",
                    BuiltInPackId = "gemini",
                    Enabled = true,
                    BlockInYandexBrowser = false,
                    Domains = ["gemini.google.com", "aistudio.google.com"]
                }
            ]
        });

        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };
        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(new FakeIfeoRegistry()), new FakeProcessInspector(),
            @"C:\IpGuard\IpGuard.exe", () => DateTime.UtcNow, TimeSpan.FromSeconds(3), new FakeFirewallManager(), new FakeWindowInspector());

        // Non-guarded link clicked from Claude or ChatGPT must go to isolated Clean Chrome!
        IpcResponse fromClaude = await daemon.HandleOpenUrlRequestAsync("https://youtu.be/abc", null, false, false, "Claude.exe");
        Assert.True(fromClaude.Allowed);
        Assert.Equal(chromeExe, fromClaude.TargetBrowserPath);
        Assert.True(fromClaude.UseIsolatedBrowserProfile);

        IpcResponse fromChatGptAlias = await daemon.HandleOpenUrlRequestAsync("https://example.org", null, false, false, "chatgpt-desktop.exe");
        Assert.True(fromChatGptAlias.Allowed);
        Assert.Equal(chromeExe, fromChatGptAlias.TargetBrowserPath);
        Assert.True(fromChatGptAlias.UseIsolatedBrowserProfile);

        // Same non-guarded link clicked from another app (e.g. Telegram/Discord) still goes to Yandex!
        IpcResponse fromOtherApp = await daemon.HandleOpenUrlRequestAsync("https://youtu.be/abc", null, false, false, "Telegram.exe");
        Assert.True(fromOtherApp.Allowed);
        Assert.Equal(yandexExe, fromOtherApp.TargetBrowserPath);
        Assert.False(fromOtherApp.UseIsolatedBrowserProfile);

        // Per-folder Yandex blocking: Claude is blocked in Yandex (with policy block flag), AI Studio is allowed in Yandex!
        SiteAccessDecision claudeYandex = await daemon.VerifySiteAccessAsync("claude.ai", forceFresh: false, clientProcessName: "browser.exe");
        Assert.False(claudeYandex.Allowed);
        Assert.True(claudeYandex.IsBrowserPolicyBlock);

        SiteAccessDecision aiStudioYandex = await daemon.VerifySiteAccessAsync("aistudio.google.com", forceFresh: false, clientProcessName: "browser.exe");
        Assert.True(aiStudioYandex.Allowed);
        Assert.False(aiStudioYandex.IsBrowserPolicyBlock);
    }

    [Fact]
    public void WindowsProcessInspector_GetRunningProcessNamesFast_IncludesCurrentProcess()
    {
        HashSet<string> names = WindowsProcessInspector.GetRunningProcessNamesFast();
        Assert.NotEmpty(names);

        string? currentPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(currentPath))
        {
            string exeName = Path.GetFileName(currentPath);
            Assert.Contains(exeName, names);
        }
    }

    [Fact]
    public async Task RunFullSecurityAuditAsync_FlagsUnguardedRunningAiApp_AndPreservesQuietNotifications()
    {
        Directory.CreateDirectory(_tempDir);
        ConfigStore store = new(_tempDir);
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            ProtectionEnabled = true,
            SiteGuardEnabled = true,
            MaskAppGeoAndWebRtc = true,
            QuietNotifications = true,
            GuardedApps =
            [
                new GuardedApp { Id = "c1", DisplayName = "Claude", ExeName = "Claude.exe", Enabled = true }
            ]
        });

        ConfigStore reloadedStore = new(_tempDir);
        Assert.True(reloadedStore.LoadOrCreateDefault().QuietNotifications);

        FakeProcessInspector procs = new();
        procs.Running.Add("ChatGPT.exe");
        FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5) };

        using GuardDaemon daemon = new(
            store, ip, new IfeoManager(new FakeIfeoRegistry()), procs,
            @"C:\IpGuard\IpGuard.exe", () => DateTime.UtcNow, TimeSpan.FromSeconds(3),
            new FakeFirewallManager(), new FakeWindowInspector(),
            geoLookup: (_, _) => Task.FromResult<VpnGeoProfile?>(new VpnGeoProfile(
                "203.0.113.10", "NL", "Netherlands", "Europe/Amsterdam", "W. Europe Standard Time", "176")),
            hasActiveVpnTunnel: () => true);

        Assert.True(daemon.ConfigSnapshot.QuietNotifications);

        var auditWithUnguarded = await daemon.RunFullSecurityAuditAsync();
        Assert.Equal(9, auditWithUnguarded.TotalCount);
        Assert.Contains("ChatGPT.exe", auditWithUnguarded.Summary);
        Assert.Contains("добавьте в список и перезапустите", auditWithUnguarded.Summary);

        procs.Running.Remove("ChatGPT.exe");
        var auditClean = await daemon.RunFullSecurityAuditAsync();
        Assert.Contains("не обнаружены", auditClean.Summary);
        Assert.True(auditClean.PassedCount >= auditWithUnguarded.PassedCount);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
