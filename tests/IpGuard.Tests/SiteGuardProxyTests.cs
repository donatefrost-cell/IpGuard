using System.Net;
using System.Net.Sockets;
using System.Text;
using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class SiteGuardProxyTests
{
    private sealed class FakeSystemProxyBackend : ISystemProxyBackend
    {
        public string? AutoConfigUrl { get; set; }
        public int SetCalls { get; private set; }
        public bool ManualEnabled { get; set; }
        public string? ManualServer { get; set; }

        public string? GetAutoConfigUrl() => AutoConfigUrl;

        public bool SetAutoConfigUrl(string? url)
        {
            SetCalls++;
            AutoConfigUrl = string.IsNullOrWhiteSpace(url) ? null : url;
            return true;
        }

        public (bool Enabled, string? ProxyServer) GetManualProxySettings() => (ManualEnabled, ManualServer);
    }

    [Fact]
    public void NormalizeDomain_StripsSchemesPathsWww_AndRejectsPacInjectionAndExcludedHosts()
    {
        Assert.Equal("claude.ai", SiteGuardProxy.NormalizeDomain("https://www.claude.ai/chats/123?foo=bar"));
        Assert.Equal("openai.com", SiteGuardProxy.NormalizeDomain("*.OpenAI.com:443"));
        Assert.Equal("web.telegram.org", SiteGuardProxy.NormalizeDomain("  web.telegram.org/k/  "));

        Assert.Null(SiteGuardProxy.NormalizeDomain("claude.ai\");return \"DIRECT\";//"));
        Assert.Null(SiteGuardProxy.NormalizeDomain("api.ipify.org"));
        Assert.Null(SiteGuardProxy.NormalizeDomain("localhost"));
        Assert.Null(SiteGuardProxy.NormalizeDomain("127.0.0.1"));
        Assert.Null(SiteGuardProxy.NormalizeDomain("192.168.1.1"));
        Assert.Null(SiteGuardProxy.NormalizeDomain("printer.local"));
    }

    [Fact]
    public void BuildPacScript_RoutesOnlyGuardedDomainsToProxy_AndPreservesUpstreamProxy()
    {
        string pacDirect = SiteGuardProxy.BuildPacScript(["claude.ai", "chatgpt.com"], 47821);
        Assert.Contains("\"claude.ai\"", pacDirect);
        Assert.Contains("dnsDomainIs(h, \".claude.ai\")", pacDirect);
        Assert.Contains("api4.ipify.org", pacDirect);
        Assert.Contains("ipv4.icanhazip.com", pacDirect);
        Assert.Contains("ip-api.com", pacDirect);
        Assert.Contains("return \"PROXY 127.0.0.1:47821\"", pacDirect);
        Assert.Contains("return \"DIRECT\"", pacDirect);
        Assert.Contains(".replace(/\\.+$/, \"\")", pacDirect);
        Assert.DoesNotContain("dnsResolve", pacDirect);

        Assert.Contains("api4.ipify.org", SiteGuardProxy.ExcludedHosts);
        Assert.Contains("ipv4.icanhazip.com", SiteGuardProxy.ExcludedHosts);
        Assert.Contains("ip-api.com", SiteGuardProxy.ExcludedHosts);
        Assert.Null(SiteGuardProxy.NormalizeDomain("api4.ipify.org"));
        Assert.Null(SiteGuardProxy.NormalizeDomain("ip-api.com"));

        string pacWithUpstream = SiteGuardProxy.BuildPacScript(["claude.ai"], 47821, "127.0.0.1:10809");
        Assert.Contains("return \"PROXY 127.0.0.1:10809; DIRECT\"", pacWithUpstream);
    }

    [Fact]
    public void SiteGuardProxy_ApplyAndRevertSystemPac_PreservesAndRestoresUserAutoConfigUrl()
    {
        FakeSystemProxyBackend backend = new() { AutoConfigUrl = "https://corp.example/wpad.dat" };
        using SiteGuardProxy proxy = new((_, _) => Task.FromResult(new SiteAccessDecision(true, null, null, [], null)), backend, preferredPort: 0);

        bool owned = false;
        string? previous = null;

        proxy.ApplyConfiguration(true, ["claude.ai", "anthropic.com"], ref owned, ref previous);
        Assert.True(owned);
        Assert.Equal("https://corp.example/wpad.dat", previous);
        Assert.True(SiteGuardProxy.IsOwnedPacUrl(backend.AutoConfigUrl));

        // Disabling restores the user's pre-existing AutoConfigURL cleanly.
        proxy.ApplyConfiguration(false, [], ref owned, ref previous);
        Assert.False(owned);
        Assert.Null(previous);
        Assert.Equal("https://corp.example/wpad.dat", backend.AutoConfigUrl);

        // If user had no AutoConfigURL before, CleanupOwnedSystemPac deletes owned entry cleanly.
        backend.AutoConfigUrl = null;
        proxy.ApplyConfiguration(true, ["claude.ai"], ref owned, ref previous);
        Assert.True(owned);
        Assert.True(SiteGuardProxy.CleanupOwnedSystemPac(ref owned, ref previous, backend));
        Assert.False(owned);
        Assert.Null(backend.AutoConfigUrl);
    }

    [Fact]
    public async Task SiteGuardProxy_LiveLoopback_ServesPac_BlocksNonGuardedAndWrongIp_TunnelsWhenAllowed_AndSeversOnDisconnect()
    {
        TcpListener echoListener = new(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;
        using CancellationTokenSource echoCts = new();
        Task echoTask = Task.Run(async () =>
        {
            while (!echoCts.IsCancellationRequested)
            {
                try
                {
                    TcpClient serverClient = await echoListener.AcceptTcpClientAsync(echoCts.Token);
                    _ = Task.Run(async () =>
                    {
                        using (serverClient)
                        using (NetworkStream ns = serverClient.GetStream())
                        {
                            byte[] buf = new byte[1024];
                            int n;
                            while ((n = await ns.ReadAsync(buf, echoCts.Token)) > 0)
                            {
                                await ns.WriteAsync(buf.AsMemory(0, n), echoCts.Token);
                            }
                        }
                    });
                }
                catch
                {
                    break;
                }
            }
        });

        try
        {
            bool allowTraffic = false;
            List<SiteBlockEvent> blockedEvents = [];
            FakeSystemProxyBackend backend = new();
            using SiteGuardProxy proxy = new(
                (host, _) => Task.FromResult(allowTraffic
                    ? new SiteAccessDecision(true, "claude.ai", "203.0.113.10", ["203.0.113.10"], null)
                    : new SiteAccessDecision(false, "claude.ai", "5.5.5.5", ["203.0.113.10"], "Чужой IP")),
                backend,
                preferredPort: 0,
                outboundStreamFactory: async (_, _, ct) =>
                {
                    TcpClient c = new();
                    await c.ConnectAsync(IPAddress.Loopback, echoPort, ct);
                    return c.GetStream();
                });

            proxy.SiteBlocked += blockedEvents.Add;
            bool owned = false;
            string? previous = null;
            proxy.ApplyConfiguration(true, ["claude.ai"], ref owned, ref previous);

            // 1. PAC file served over HTTP with no-store cache header & version bump on SetFailClosedUpstream
            using (HttpClient http = new())
            {
                HttpResponseMessage pacResp = await http.GetAsync($"http://127.0.0.1:{proxy.ListenPort}/proxy.pac");
                string cacheControl = string.Join(", ", pacResp.Headers.CacheControl?.ToString() ?? string.Empty);
                Assert.Contains("no-store", cacheControl, StringComparison.OrdinalIgnoreCase);

                string pac = await pacResp.Content.ReadAsStringAsync();
                Assert.Contains("claude.ai", pac);
                Assert.Contains($"PROXY 127.0.0.1:{proxy.ListenPort}", pac);

                string? beforePacUrl = backend.AutoConfigUrl;
                proxy.SetFailClosedUpstream(true);
                Assert.NotEqual(beforePacUrl, backend.AutoConfigUrl);
                Assert.Contains("?v=", backend.AutoConfigUrl, StringComparison.Ordinal);
            }

            // 2. Non-guarded host -> rejected 403 immediately (never an open proxy)
            string nonGuardedResp = await SendConnectAsync(proxy.ListenPort, "example.com", 443);
            Assert.StartsWith("HTTP/1.1 403 Forbidden", nonGuardedResp);

            // 3. Guarded host when IP disallowed -> rejected 403 + SiteBlocked event emitted
            string blockedResp = await SendConnectAsync(proxy.ListenPort, "api.claude.ai", 443);
            Assert.StartsWith("HTTP/1.1 403 Forbidden", blockedResp);
            Assert.Single(blockedEvents);
            Assert.Equal("api.claude.ai", blockedEvents[0].Host);

            // 4. Guarded host when IP allowed -> 200 Connection Established + bidirectional echo + sever on CloseAllActiveTunnels
            allowTraffic = true;
            using TcpClient tunnelClient = new();
            await tunnelClient.ConnectAsync(IPAddress.Loopback, proxy.ListenPort);
            using NetworkStream stream = tunnelClient.GetStream();
            await stream.WriteAsync(Encoding.ASCII.GetBytes("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"));

            byte[] headerBuf = new byte[512];
            int headerLen = await stream.ReadAsync(headerBuf);
            string connectResp = Encoding.ASCII.GetString(headerBuf, 0, headerLen);
            Assert.StartsWith("HTTP/1.1 200 Connection Established", connectResp);

            await stream.WriteAsync(Encoding.ASCII.GetBytes("ping-ipguard"));
            byte[] echoBuf = new byte[64];
            int echoRead = await stream.ReadAsync(echoBuf);
            Assert.Equal("ping-ipguard", Encoding.ASCII.GetString(echoBuf, 0, echoRead));

            proxy.CloseAllActiveTunnels();
            await Task.Delay(120);
            Assert.Equal(0, proxy.ActiveTunnelCount);
        }
        finally
        {
            echoCts.Cancel();
            echoListener.Stop();
            await echoTask;
        }
    }

    private sealed class FakeHostsFileBackend : IHostsFileBackend
    {
        public string Content { get; set; } = string.Empty;
        public int ReadCount { get; private set; }
        public int WriteCount { get; private set; }
        public int FlushCount { get; private set; }

        public string ReadAllText()
        {
            ReadCount++;
            return Content;
        }

        public bool WriteAllText(string content)
        {
            Content = content;
            WriteCount++;
            return true;
        }

        public void FlushDnsCache() => FlushCount++;
    }

    private sealed class FakeIpChecker : IIpChecker
    {
        public IpCheckResult NextResult { get; set; } = IpCheckResult.Ok("9.9.9.9", "mock", 5);
        public Task<IpCheckResult> CheckAsync(CancellationToken ct = default) => Task.FromResult(NextResult);
    }

    private sealed class FakeIfeoRegistry : IIfeoRegistry
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? GetDebugger(string exeName) => Values.TryGetValue(exeName, out string? v) ? v : null;
        public void SetDebugger(string exeName, string debuggerCommand) => Values[exeName] = debuggerCommand;
        public void DeleteDebugger(string exeName) => Values.Remove(exeName);
    }

    private sealed class FakeProcessInspector : IProcessInspector
    {
        public bool IsProcessRunning(string exeName) => false;
        public int TerminateProcesses(string exeName) => 0;
    }

    private sealed class FakeFirewallManager : IFirewallManager
    {
        public void BlockApp(GuardedApp app) { }
        public void UnblockApp(string appId) { }
        public void ApplyIsolationRules(GuardedApp app, bool blockIpv6 = true) { }
        public void RemoveIsolationRules(string appId) { }
        public void UnblockAllOwned() { }
        public bool IsBlocked(string appId) => false;
        public bool HasActiveIsolationRules(string appId) => false;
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
    public void HostsSiteBlocker_AppliesUpdatesAndClearsOnlyManagedSection_PreservingUserEntries()
    {
        FakeHostsFileBackend backend = new() { Content = "127.0.0.1 my.local\r\n" };
        HostsSiteBlocker blocker = new(backend);

        Assert.True(blocker.ApplyBlockedDomains(["claude.ai", "chatgpt.com"]));
        Assert.True(blocker.IsBlockingActive);
        Assert.Equal(1, backend.WriteCount);
        Assert.Equal(1, backend.FlushCount);

        Assert.Contains("127.0.0.1 my.local", backend.Content);
        Assert.Contains(HostsSiteBlocker.StartMarker, backend.Content);
        Assert.Contains("0.0.0.0 claude.ai", backend.Content);
        Assert.Contains(":: claude.ai", backend.Content);
        Assert.Contains("0.0.0.0 www.claude.ai", backend.Content);
        Assert.Contains("0.0.0.0 api.claude.ai", backend.Content);
        Assert.Contains("0.0.0.0 chatgpt.com", backend.Content);
        Assert.Contains(HostsSiteBlocker.EndMarker, backend.Content);

        // Idempotent second call does not rewrite hosts file again.
        Assert.True(blocker.ApplyBlockedDomains(["claude.ai", "chatgpt.com"]));
        Assert.Equal(1, backend.WriteCount);

        // Clearing removes only the managed section and preserves existing user lines verbatim.
        Assert.True(blocker.ClearBlockedDomains());
        Assert.False(blocker.IsBlockingActive);
        Assert.Equal(2, backend.WriteCount);
        Assert.Equal(2, backend.FlushCount);
        Assert.Equal("127.0.0.1 my.local\r\n", backend.Content);
    }

    [Fact]
    public void SiteGuardProxy_BuiltInPacks_AllDomainsNormalizeCleanly_AndIncludeClaudeAndChatGpt()
    {
        SiteDomainPack? claudePack = SiteGuardProxy.BuiltInPacks.FirstOrDefault(p => p.Id == "claude");
        SiteDomainPack? chatGptPack = SiteGuardProxy.BuiltInPacks.FirstOrDefault(p => p.Id == "chatgpt");
        Assert.NotNull(claudePack);
        Assert.NotNull(chatGptPack);

        Assert.Contains("claude.ai", claudePack!.Domains);
        Assert.Contains("anthropic.com", claudePack.Domains);
        Assert.Contains("claudeusercontent.com", claudePack.Domains);

        Assert.Contains("chatgpt.com", chatGptPack!.Domains);
        Assert.Contains("openai.com", chatGptPack.Domains);
        Assert.Contains("oaistatic.com", chatGptPack.Domains);
        Assert.Contains("oaiusercontent.com", chatGptPack.Domains);

        foreach (SiteDomainPack pack in SiteGuardProxy.BuiltInPacks)
        {
            Assert.NotEmpty(pack.Domains);
            foreach (string domain in pack.Domains)
            {
                Assert.Equal(domain, SiteGuardProxy.NormalizeDomain(domain));
            }
        }
    }

    [Fact]
    public async Task SiteGuardProxy_ServesPacForAbsoluteUrlAndHeadRequest_WithExactMimeType()
    {
        FakeSystemProxyBackend backend = new();
        using SiteGuardProxy proxy = new(
            (_, _) => Task.FromResult(new SiteAccessDecision(true, null, null, [], null)),
            backend,
            preferredPort: 0);

        bool owned = false;
        string? prev = null;
        proxy.ApplyConfiguration(true, ["claude.ai"], ref owned, ref prev);

        using TcpClient c1 = new();
        await c1.ConnectAsync(IPAddress.Loopback, proxy.ListenPort);
        using (NetworkStream ns1 = c1.GetStream())
        {
            await ns1.WriteAsync(Encoding.ASCII.GetBytes("HEAD /proxy.pac?v=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
            byte[] buf = new byte[1024];
            int n = await ns1.ReadAsync(buf);
            string headResp = Encoding.ASCII.GetString(buf, 0, n);
            Assert.Contains("200 OK", headResp);
            Assert.Contains("Content-Type: application/x-ns-proxy-autoconfig\r\n", headResp);
            Assert.DoesNotContain("FindProxyForURL", headResp);
        }

        using TcpClient c2 = new();
        await c2.ConnectAsync(IPAddress.Loopback, proxy.ListenPort);
        using (NetworkStream ns2 = c2.GetStream())
        {
            string req = $"GET http://127.0.0.1:{proxy.ListenPort}/proxy.pac?v=1 HTTP/1.1\r\nHost: 127.0.0.1:{proxy.ListenPort}\r\n\r\n";
            await ns2.WriteAsync(Encoding.ASCII.GetBytes(req));
            using MemoryStream ms = new();
            await ns2.CopyToAsync(ms);
            string getResp = Encoding.ASCII.GetString(ms.ToArray());
            Assert.Contains("200 OK", getResp);
            Assert.Contains("FindProxyForURL", getResp);
            Assert.Contains("claude.ai", getResp);
        }
    }

    [Fact]
    public async Task GuardDaemon_HostsBlockerSyncsFailClosedOnWrongIp_AndClearsOnAllowedIpAndShutdown()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuard_HostsDaemon_" + Guid.NewGuid().ToString("N"));
        try
        {
            DateTime now = new(2026, 12, 3, 2, 50, 0, DateTimeKind.Utc);
            ConfigStore store = new(tempDir);
            (string hash, string salt) = PinHasher.CreateHash("4321");
            store.Save(new GuardConfig
            {
                AllowedIps = ["203.0.113.10"],
                PinHash = hash,
                PinSalt = salt,
                ProtectionEnabled = true,
                SiteGuardEnabled = true,
                GuardedDomains = ["claude.ai", "chatgpt.com"]
            });

            FakeHostsFileBackend hostsBackend = new();
            HostsSiteBlocker blocker = new(hostsBackend);
            FakeIpChecker ip = new() { NextResult = IpCheckResult.Ok("9.9.9.9", "mock", 5) };

            using GuardDaemon daemon = new(
                store, ip, new IfeoManager(new FakeIfeoRegistry()), new FakeProcessInspector(),
                @"C:\IpGuard\IpGuard.exe", () => now, TimeSpan.FromSeconds(8),
                new FakeFirewallManager(), new FakeWindowInspector(), hasActiveVpnTunnel: () => false,
                hostsSiteBlocker: blocker);

            await daemon.RefreshIpNowAsync();
            Assert.True(daemon.IsHostsSiteBlockerActive);
            Assert.Contains("0.0.0.0 claude.ai", hostsBackend.Content);
            Assert.Contains("0.0.0.0 chatgpt.com", hostsBackend.Content);

            // Temporary PIN bypass excludes claude.ai immediately while keeping chatgpt.com blocked.
            Assert.True(daemon.AllowSiteTemporarilyWithPin("claude.ai", "4321", TimeSpan.FromMinutes(10), out _));
            Assert.DoesNotContain("claude.ai", hostsBackend.Content);
            Assert.Contains("0.0.0.0 chatgpt.com", hostsBackend.Content);

            // Allowed VPN IP clears hosts block completely.
            ip.NextResult = IpCheckResult.Ok("203.0.113.10", "mock", 5);
            await daemon.RefreshIpNowAsync();
            Assert.False(daemon.IsHostsSiteBlockerActive);
            Assert.Equal(string.Empty, hostsBackend.Content);

            // Dropping back to wrong IP restores fail-closed hosts block, and ShutdownSiteGuard clears it.
            ip.NextResult = IpCheckResult.Fail("Kill Switch");
            now = now.AddMinutes(11);
            await daemon.RefreshIpNowAsync();
            Assert.True(daemon.IsHostsSiteBlockerActive);
            Assert.Contains("0.0.0.0 claude.ai", hostsBackend.Content);

            daemon.ShutdownSiteGuard();
            Assert.False(daemon.IsHostsSiteBlockerActive);
            Assert.Equal(string.Empty, hostsBackend.Content);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void ConfigStore_MigrateDomainsToFolders_GroupsBuiltInPacksAndCustomDomains()
    {
        List<SiteFolder> folders = ConfigStore.MigrateDomainsToFolders(
            ["claude.ai", "anthropic.com", "chatgpt.com", "mybank.example"]);

        Assert.Equal(3, folders.Count);
        SiteFolder? claudeFolder = folders.FirstOrDefault(f => f.BuiltInPackId == "claude");
        SiteFolder? chatGptFolder = folders.FirstOrDefault(f => f.BuiltInPackId == "chatgpt");
        SiteFolder? customFolder = folders.FirstOrDefault(f => f.BuiltInPackId is null);

        Assert.NotNull(claudeFolder);
        Assert.NotNull(chatGptFolder);
        Assert.NotNull(customFolder);
        Assert.Equal("Свои сайты", customFolder!.Name);
        Assert.Equal(["claude.ai", "anthropic.com"], claudeFolder!.Domains);
        Assert.Equal(["chatgpt.com"], chatGptFolder!.Domains);
        Assert.Equal(["mybank.example"], customFolder.Domains);

        GuardConfig cfg = new() { SiteFolders = folders };
        Assert.Equal(4, cfg.GetEffectiveGuardedDomains().Count);

        // Disabling a folder excludes only its domains while keeping others active.
        claudeFolder.Enabled = false;
        List<string> active = cfg.GetEffectiveGuardedDomains();
        Assert.DoesNotContain("claude.ai", active);
        Assert.Contains("chatgpt.com", active);
        Assert.Contains("mybank.example", active);
    }

    [Fact]
    public async Task GuardDaemon_DisableProtectionForExit_SetsRestoreFlag_AndClearsOnExplicitDisable()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuard_ExitRestore_" + Guid.NewGuid().ToString("N"));
        try
        {
            ConfigStore store = new(tempDir);
            (string hash, string salt) = PinHasher.CreateHash("4321");
            store.Save(new GuardConfig
            {
                AllowedIps = ["203.0.113.10"],
                PinHash = hash,
                PinSalt = salt,
                ProtectionEnabled = true
            });

            using GuardDaemon daemon = new(
                store, new FakeIpChecker(), new IfeoManager(new FakeIfeoRegistry()), new FakeProcessInspector(),
                @"C:\IpGuard\IpGuard.exe", () => DateTime.UtcNow, TimeSpan.FromSeconds(8),
                new FakeFirewallManager(), new FakeWindowInspector(), hasActiveVpnTunnel: () => false);

            Assert.True(daemon.DisableProtectionForExitWithPin("4321", out _));
            Assert.False(daemon.ConfigSnapshot.ProtectionEnabled);
            Assert.True(daemon.ConfigSnapshot.RestoreProtectionOnNextStart);

            // Re-enable and explicitly turn protection OFF -> RestoreProtectionOnNextStart must be false.
            GuardConfig cfg = daemon.ConfigSnapshot;
            cfg.ProtectionEnabled = true;
            await daemon.ApplyConfigAsync(cfg);

            Assert.True(daemon.DisableProtectionWithPin("4321", out _));
            Assert.False(daemon.ConfigSnapshot.ProtectionEnabled);
            Assert.False(daemon.ConfigSnapshot.RestoreProtectionOnNextStart);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void GuardConfig_VpnActionDelaySeconds_DefaultsToFour_AndClampsSafely()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuard_DelayCfg_" + Guid.NewGuid().ToString("N"));
        try
        {
            GuardConfig fresh = new();
            Assert.Equal(4, fresh.VpnActionDelaySeconds);
            Assert.False(fresh.ShowSiteCheckBanner);

            ConfigStore store = new(tempDir);
            fresh.VpnActionDelaySeconds = 99;
            store.Save(fresh);

            GuardConfig reloaded = store.LoadOrCreateDefault();
            Assert.Equal(15, reloaded.VpnActionDelaySeconds);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task SiteGuardProxy_ReverifiesIpOnReusedTunnelAfterIdleGap_BlocksBeforeForwardingBytes()
    {
        using TcpListener backend = new(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;

        long totalBackendBytes = 0;
        using CancellationTokenSource serverCts = new();
        Task acceptLoop = Task.Run(async () =>
        {
            while (!serverCts.IsCancellationRequested)
            {
                try
                {
                    using TcpClient srv = await backend.AcceptTcpClientAsync(serverCts.Token);
                    using NetworkStream s = srv.GetStream();
                    byte[] buf = new byte[4096];
                    while (true)
                    {
                        int n = await s.ReadAsync(buf, serverCts.Token);
                        if (n <= 0)
                        {
                            break;
                        }

                        Interlocked.Add(ref totalBackendBytes, n);
                        await s.WriteAsync(buf.AsMemory(0, n), serverCts.Token);
                    }
                }
                catch
                {
                    break;
                }
            }
        });

        DateTime now = new(2026, 12, 3, 4, 0, 0, DateTimeKind.Utc);
        bool allowNow = true;
        int verifyCalls = 0;
        List<SiteBlockEvent> blockedEvents = [];

        FakeSystemProxyBackend proxyBackend = new();
        using SiteGuardProxy proxy = new(
            (host, _) =>
            {
                verifyCalls++;
                return Task.FromResult(allowNow
                    ? new SiteAccessDecision(true, "claude.ai", "203.0.113.10", ["203.0.113.10"], null)
                    : new SiteAccessDecision(false, "claude.ai", "1.2.3.4", ["203.0.113.10"], "IP changed"));
            },
            proxyBackend,
            preferredPort: 0,
            outboundStreamFactory: async (_, _, ct) =>
            {
                TcpClient c = new();
                await c.ConnectAsync(IPAddress.Loopback, backendPort, ct);
                return c.GetStream();
            },
            idleTunnelTimeout: TimeSpan.FromMinutes(1),
            reverifyIdleThreshold: TimeSpan.FromSeconds(2.5),
            clientProcessResolver: _ => (1234, "browser.exe"),
            utcNow: () => now);

        proxy.SiteBlocked += evt => blockedEvents.Add(evt);
        bool owned = false;
        string? prev = null;
        proxy.ApplyConfiguration(true, ["claude.ai"], ref owned, ref prev);

        using TcpClient client = new();
        await client.ConnectAsync(IPAddress.Loopback, proxy.ListenPort);
        using NetworkStream ns = client.GetStream();

        byte[] connectReq = Encoding.ASCII.GetBytes("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n");
        await ns.WriteAsync(connectReq);

        byte[] respBuf = new byte[1024];
        int respLen = await ns.ReadAsync(respBuf);
        Assert.Contains("200 Connection Established", Encoding.ASCII.GetString(respBuf, 0, respLen));
        Assert.Equal(1, verifyCalls);

        // Request 1 succeeds and receives server echo reply.
        byte[] payload1 = Encoding.ASCII.GetBytes(new string('A', 96));
        await ns.WriteAsync(payload1);
        byte[] echo1 = new byte[96];
        int got1 = await ns.ReadAsync(echo1);
        Assert.Equal(96, got1);
        Assert.Equal(96, Interlocked.Read(ref totalBackendBytes));

        // Advance past reverify threshold and drop VPN -> reused tunnel MUST check IP and block BEFORE forwarding!
        now = now.AddSeconds(3);
        allowNow = false;

        byte[] payload2 = Encoding.ASCII.GetBytes(new string('B', 96));
        await ns.WriteAsync(payload2);

        DateTime waitDeadline = DateTime.UtcNow.AddSeconds(3);
        while (blockedEvents.Count == 0 && DateTime.UtcNow < waitDeadline)
        {
            await Task.Delay(25);
        }

        Assert.Equal(2, verifyCalls);
        Assert.Single(blockedEvents);
        Assert.Equal(96, Interlocked.Read(ref totalBackendBytes));

        serverCts.Cancel();
        backend.Stop();
        await acceptLoop;
    }

    [Fact]
    public async Task SiteGuardProxy_IdleReaper_ClosesIdleTunnelAfterServerReply_PreservesSlowThinkingRequest()
    {
        using TcpListener backend = new(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;

        TaskCompletionSource<NetworkStream> serverStreamTcs = new();
        using CancellationTokenSource serverCts = new();
        Task acceptLoop = Task.Run(async () =>
        {
            try
            {
                using TcpClient srv = await backend.AcceptTcpClientAsync(serverCts.Token);
                NetworkStream s = srv.GetStream();
                serverStreamTcs.TrySetResult(s);
                byte[] buf = new byte[1024];
                while (!serverCts.IsCancellationRequested)
                {
                    int n = await s.ReadAsync(buf, serverCts.Token);
                    if (n <= 0)
                    {
                        break;
                    }
                }
            }
            catch
            {
                // Shutdown.
            }
        });

        DateTime now = new(2026, 12, 3, 4, 10, 0, DateTimeKind.Utc);
        FakeSystemProxyBackend proxyBackend = new();
        using SiteGuardProxy proxy = new(
            (_, _) => Task.FromResult(new SiteAccessDecision(true, "claude.ai", "203.0.113.10", ["203.0.113.10"], null)),
            proxyBackend,
            preferredPort: 0,
            outboundStreamFactory: async (_, _, ct) =>
            {
                TcpClient c = new();
                await c.ConnectAsync(IPAddress.Loopback, backendPort, ct);
                return c.GetStream();
            },
            idleTunnelTimeout: TimeSpan.FromMilliseconds(200),
            reverifyIdleThreshold: TimeSpan.FromSeconds(2.5),
            clientProcessResolver: _ => (1234, "browser.exe"),
            utcNow: () => now);

        bool owned = false;
        string? prev = null;
        proxy.ApplyConfiguration(true, ["claude.ai"], ref owned, ref prev);

        using TcpClient client = new();
        await client.ConnectAsync(IPAddress.Loopback, proxy.ListenPort);
        using NetworkStream ns = client.GetStream();
        await ns.WriteAsync(Encoding.ASCII.GetBytes("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"));
        byte[] respBuf = new byte[1024];
        int respLen = await ns.ReadAsync(respBuf);
        Assert.Contains("200 Connection Established", Encoding.ASCII.GetString(respBuf, 0, respLen));

        NetworkStream serverSide = await serverStreamTcs.Task;

        // Client sends slow AI thinking request (>=64B); server stays silent while thinking.
        await ns.WriteAsync(Encoding.ASCII.GetBytes(new string('Q', 80)));
        await Task.Delay(50);
        now = now.AddSeconds(1);
        await Task.Delay(180);

        // Must NOT kill tunnel while waiting for server reply!
        Assert.Equal(1, proxy.ActiveTunnelCount);

        // Server finally sends reply bytes -> now tunnel is post-reply idle.
        await serverSide.WriteAsync(Encoding.ASCII.GetBytes("AI_REPLY_DONE"));
        byte[] clientRx = new byte[64];
        int rxLen = await ns.ReadAsync(clientRx);
        Assert.Equal("AI_REPLY_DONE", Encoding.ASCII.GetString(clientRx, 0, rxLen));

        // Advance past idleTunnelTimeout (200ms) -> reaper closes the idle tunnel cleanly.
        now = now.AddMilliseconds(350);
        DateTime deadline = DateTime.UtcNow.AddSeconds(3);
        while (proxy.ActiveTunnelCount > 0 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(30);
        }

        Assert.Equal(0, proxy.ActiveTunnelCount);

        serverCts.Cancel();
        backend.Stop();
        await acceptLoop;
    }

    [Fact]
    public void SiteGuardProxy_DoesWindowTitleMatchDomain_AndIsBlankOrNewTabTitle()
    {
        Assert.True(SiteGuardProxy.DoesWindowTitleMatchDomain("chatgpt.com — Яндекс Браузер", "chatgpt.com"));
        Assert.True(SiteGuardProxy.DoesWindowTitleMatchDomain("Claude — Google Chrome", "claude.ai"));
        Assert.True(SiteGuardProxy.DoesWindowTitleMatchDomain("Google Gemini — Яндекс Браузер", "gemini.google.com"));
        Assert.False(SiteGuardProxy.DoesWindowTitleMatchDomain("(104) Купил эти игры на ПК — YouTube — Яндекс Браузер", "chatgpt.com"));
        Assert.False(SiteGuardProxy.DoesWindowTitleMatchDomain("(104) Купил эти игры на ПК — YouTube — Яндекс Браузер", "gemini.google.com"));

        Assert.True(SiteGuardProxy.IsBlankOrNewTabTitle("Новая вкладка — Яндекс Браузер"));
        Assert.True(SiteGuardProxy.IsBlankOrNewTabTitle("New Tab - Google Chrome"));
        Assert.True(SiteGuardProxy.IsBlankOrNewTabTitle(""));
        Assert.False(SiteGuardProxy.IsBlankOrNewTabTitle("YouTube — Яндекс Браузер"));
    }

    [Fact]
    public async Task SiteGuardProxy_SiteBlockEvent_IncludesClientProcessInfo_AndGeminiPackExcludesApiDomain()
    {
        SiteDomainPack? geminiPack = SiteGuardProxy.BuiltInPacks.FirstOrDefault(p => p.Id == "gemini");
        Assert.NotNull(geminiPack);
        Assert.Contains("gemini.google.com", geminiPack!.Domains);
        Assert.DoesNotContain("generativelanguage.googleapis.com", geminiPack.Domains);

        FakeSystemProxyBackend backend = new();
        List<SiteBlockEvent> blockedEvents = [];
        using SiteGuardProxy proxy = new(
            (_, _) => Task.FromResult(new SiteAccessDecision(false, "chatgpt.com", "198.51.100.42", ["203.0.113.10"], "Mismatch")),
            backend,
            preferredPort: 0,
            clientProcessResolver: _ => (4242, "ChatGPT.exe"));

        proxy.SiteBlocked += evt => blockedEvents.Add(evt);
        bool owned = false;
        string? prev = null;
        proxy.ApplyConfiguration(true, ["chatgpt.com"], ref owned, ref prev);

        string resp = await SendConnectAsync(proxy.ListenPort, "chatgpt.com", 443);
        Assert.Contains("403 Forbidden", resp);
        Assert.Single(blockedEvents);
        Assert.Equal(4242, blockedEvents[0].ClientPid);
        Assert.Equal("ChatGPT.exe", blockedEvents[0].ClientProcessName);
        Assert.False(SiteGuardProxy.IsBrowserProcessName(blockedEvents[0].ClientProcessName));
    }

    [Fact]
    public void HostsSiteBlocker_SkipsRedundantDiskReadsWhenDomainsUnchanged()
    {
        FakeHostsFileBackend backend = new() { Content = "127.0.0.1 localhost\r\n" };
        HostsSiteBlocker blocker = new(backend);

        Assert.True(blocker.ApplyBlockedDomains(["claude.ai", "chatgpt.com"]));
        Assert.Equal(1, backend.ReadCount);
        Assert.Equal(1, backend.WriteCount);

        // Identical domain set must be a zero-disk-I/O no-op.
        Assert.True(blocker.ApplyBlockedDomains(["chatgpt.com", "claude.ai"]));
        Assert.Equal(1, backend.ReadCount);
        Assert.Equal(1, backend.WriteCount);
    }

    [Fact]
    public void CleanupGuardian_CleanupNetworkLocks_ClearsHostsAndRestoresPreviousPac()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuard_Cleanup_" + Guid.NewGuid().ToString("N"));
        try
        {
            ConfigStore store = new(tempDir);
            store.Save(new GuardConfig
            {
                AllowedIps = ["203.0.113.10"],
                ProtectionEnabled = true,
                SiteGuardEnabled = true,
                OwnedAutoConfigUrl = true,
                PreviousAutoConfigUrl = "http://corp.local/proxy.pac"
            });

            FakeHostsFileBackend hostsBackend = new();
            HostsSiteBlocker blocker = new(hostsBackend);
            Assert.True(blocker.ApplyBlockedDomains(["claude.ai"]));
            Assert.Contains("0.0.0.0 claude.ai", hostsBackend.Content);

            FakeSystemProxyBackend proxyBackend = new()
            {
                AutoConfigUrl = "http://127.0.0.1:47821/proxy.pac?v=1"
            };

            CleanupGuardian.CleanupNetworkLocks(store, hostsBackend, proxyBackend);

            Assert.Equal(string.Empty, hostsBackend.Content);
            Assert.True(hostsBackend.FlushCount >= 2);
            Assert.Equal("http://corp.local/proxy.pac", proxyBackend.AutoConfigUrl);

            GuardConfig reloaded = store.LoadOrCreateDefault();
            Assert.False(reloaded.OwnedAutoConfigUrl);
            Assert.Null(reloaded.PreviousAutoConfigUrl);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void ConfigStore_LoadOrCreateDefault_PrunesGeminiApiDomainFromBuiltInGeminiFolder()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuard_GeminiPrune_" + Guid.NewGuid().ToString("N"));
        try
        {
            ConfigStore store = new(tempDir);
            GuardConfig cfg = new()
            {
                AllowedIps = ["203.0.113.10"],
                SiteFolders =
                [
                    new SiteFolder
                    {
                        Name = "Google Gemini",
                        BuiltInPackId = "gemini",
                        Enabled = true,
                        Domains = ["gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com"]
                    }
                ]
            };
            cfg.SyncFlatGuardedDomainsFromFolders();
            store.Save(cfg);

            GuardConfig reloaded = store.LoadOrCreateDefault();
            SiteFolder? gemini = reloaded.SiteFolders.FirstOrDefault(f => f.BuiltInPackId == "gemini");
            Assert.NotNull(gemini);
            Assert.Contains("gemini.google.com", gemini!.Domains);
            Assert.Contains("aistudio.google.com", gemini.Domains);
            Assert.DoesNotContain("generativelanguage.googleapis.com", gemini.Domains);
            Assert.DoesNotContain("generativelanguage.googleapis.com", reloaded.GetEffectiveGuardedDomains());
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void ApplyConfiguration_IsIdempotent_AvoidsRedundantSystemPacBroadcasts()
    {
        FakeSystemProxyBackend backend = new();
        using SiteGuardProxy proxy = new(
            (_, _) => Task.FromResult(new SiteAccessDecision(true, null, null, [], null)),
            backend,
            preferredPort: 0);

        bool owned = false;
        string? prev = null;

        proxy.ApplyConfiguration(true, ["claude.ai", "chatgpt.com"], ref owned, ref prev);
        Assert.True(owned);
        Assert.Equal($"http://127.0.0.1:{proxy.ListenPort}/proxy.pac", backend.AutoConfigUrl);
        Assert.Equal(1, backend.SetCalls);

        // Calling again with identical domains must NOT rewrite registry or broadcast WM_SETTINGCHANGE.
        proxy.ApplyConfiguration(true, ["claude.ai", "chatgpt.com"], ref owned, ref prev);
        Assert.Equal(1, backend.SetCalls);
    }

    [Fact]
    public void HostsSiteBlocker_ExpandsAppAccountsLoginAndWsSubdomains()
    {
        IReadOnlyList<string> expanded = HostsSiteBlocker.ExpandHostnamesForDomain("openai.com");
        Assert.Contains("openai.com", expanded);
        Assert.Contains("www.openai.com", expanded);
        Assert.Contains("app.openai.com", expanded);
        Assert.Contains("accounts.openai.com", expanded);
        Assert.Contains("login.openai.com", expanded);
        Assert.Contains("ws.openai.com", expanded);
    }

    private sealed class FakeCleanupGeoBackend : ISystemGeoBackend
    {
        public string Tz { get; set; } = "W. Europe Standard Time";
        public string? Geo { get; set; } = "176";
        public int? ReadDisableSmartNameResolution() => null;
        public bool WriteDisableSmartNameResolution(int? value) => true;
        public string GetCurrentWindowsTimezoneId() => Tz;
        public bool SetWindowsTimezone(string windowsTzId) { Tz = windowsTzId; return true; }
        public string? GetCurrentGeoNation() => Geo;
        public bool SetGeoNation(string nationId) { Geo = nationId; return true; }
    }

    [Fact]
    public void CleanupGuardian_RestoresSavedOriginalOsTimezoneOnCrashRecovery()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuard_CleanTz_" + Guid.NewGuid().ToString("N"));
        try
        {
            ConfigStore store = new(tempDir);
            store.Save(new GuardConfig
            {
                AllowedIps = ["203.0.113.10"],
                SyncWindowsTimezoneToVpn = true,
                OriginalWindowsTimezoneId = "Russian Standard Time",
                OriginalWindowsGeoId = "203"
            });

            FakeCleanupGeoBackend geoBackend = new();
            CleanupGuardian.CleanupNetworkLocks(store, new FakeHostsFileBackend(), new FakeSystemProxyBackend(), geoBackend);

            Assert.Equal("Russian Standard Time", geoBackend.Tz);
            Assert.Equal("203", geoBackend.Geo);

            GuardConfig reloaded = store.LoadOrCreateDefault();
            Assert.Null(reloaded.OriginalWindowsTimezoneId);
            Assert.Null(reloaded.OriginalWindowsGeoId);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task SiteGuardProxy_CloseTunnelsExceptProcesses_PreservesBridgeBrowserAndClosesOthers()
    {
        TcpListener echoListener = new(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;
        using CancellationTokenSource echoCts = new();
        Task echoTask = Task.Run(async () =>
        {
            while (!echoCts.IsCancellationRequested)
            {
                try
                {
                    TcpClient serverClient = await echoListener.AcceptTcpClientAsync(echoCts.Token);
                    _ = Task.Run(async () =>
                    {
                        using (serverClient)
                        using (NetworkStream ns = serverClient.GetStream())
                        {
                            byte[] buf = new byte[1024];
                            int n;
                            while ((n = await ns.ReadAsync(buf, echoCts.Token)) > 0)
                            {
                                await ns.WriteAsync(buf.AsMemory(0, n), echoCts.Token);
                            }
                        }
                    });
                }
                catch
                {
                    break;
                }
            }
        });

        List<TcpClient> outboundClients = [];
        try
        {
            Dictionary<int, (int Pid, string? ProcessName)> procByPort = [];
            FakeSystemProxyBackend backend = new();
            using SiteGuardProxy proxy = new(
                (host, proc, _) => Task.FromResult(new SiteAccessDecision(true, "claude.ai", "203.0.113.10", ["203.0.113.10"], null)),
                backend,
                preferredPort: 0,
                outboundStreamFactory: async (_, _, ct) =>
                {
                    TcpClient c = new();
                    outboundClients.Add(c);
                    await c.ConnectAsync(IPAddress.Loopback, echoPort, ct);
                    return c.GetStream();
                },
                clientProcessResolver: port => procByPort.TryGetValue(port, out var info) ? info : (0, null));

            bool owned = false;
            string? previous = null;
            proxy.ApplyConfiguration(true, ["claude.ai"], ref owned, ref previous);

            using TcpClient chromeClient = new();
            chromeClient.Client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            int chromePort = ((IPEndPoint)chromeClient.Client.LocalEndPoint!).Port;
            procByPort[chromePort] = (101, "chrome.exe");
            await chromeClient.ConnectAsync(IPAddress.Loopback, proxy.ListenPort);

            using TcpClient yandexClient = new();
            yandexClient.Client.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            int yandexPort = ((IPEndPoint)yandexClient.Client.LocalEndPoint!).Port;
            procByPort[yandexPort] = (202, "browser.exe");
            await yandexClient.ConnectAsync(IPAddress.Loopback, proxy.ListenPort);

            using NetworkStream chromeStream = chromeClient.GetStream();
            using NetworkStream yandexStream = yandexClient.GetStream();

            await chromeStream.WriteAsync(Encoding.ASCII.GetBytes("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"));
            await yandexStream.WriteAsync(Encoding.ASCII.GetBytes("CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n"));

            byte[] buf = new byte[256];
            Assert.StartsWith("HTTP/1.1 200", Encoding.ASCII.GetString(buf, 0, await chromeStream.ReadAsync(buf)));
            Assert.StartsWith("HTTP/1.1 200", Encoding.ASCII.GetString(buf, 0, await yandexStream.ReadAsync(buf)));
            Assert.Equal(2, proxy.ActiveTunnelCount);

            proxy.CloseTunnelsExceptProcesses(new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "chrome.exe" });
            await Task.Delay(150);
            Assert.Equal(1, proxy.ActiveTunnelCount);

            // Chrome tunnel still relays data cleanly.
            await chromeStream.WriteAsync("still-alive"u8.ToArray());
            int n = await chromeStream.ReadAsync(buf);
            Assert.Equal("still-alive", Encoding.UTF8.GetString(buf, 0, n));
        }
        finally
        {
            foreach (TcpClient c in outboundClients)
            {
                c.Dispose();
            }

            echoCts.Cancel();
            echoListener.Stop();
            await echoTask;
        }
    }

    private static async Task<string> SendConnectAsync(int proxyPort, string host, int targetPort)
    {
        using TcpClient client = new();
        await client.ConnectAsync(IPAddress.Loopback, proxyPort);
        using NetworkStream ns = client.GetStream();
        byte[] req = Encoding.ASCII.GetBytes($"CONNECT {host}:{targetPort} HTTP/1.1\r\nHost: {host}:{targetPort}\r\n\r\n");
        await ns.WriteAsync(req);
        byte[] buf = new byte[1024];
        int n = await ns.ReadAsync(buf);
        return Encoding.ASCII.GetString(buf, 0, n);
    }
}
