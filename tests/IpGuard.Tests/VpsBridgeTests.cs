using System.Buffers.Binary;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class VpsBridgeTests
{
    private const string SampleAwgConf = """
        [Interface]
        PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        Address = 10.8.1.2/32
        DNS = 1.1.1.1
        Jc = 4
        Jmin = 40
        Jmax = 70
        S1 = 15
        S2 = 25
        H1 = 101
        H2 = 202
        H3 = 303
        H4 = 404

        [Peer]
        PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
        AllowedIPs = 0.0.0.0/0
        Endpoint = 203.0.113.10:51820
        """;

    private const string SampleWgConf = """
        [Interface]
        PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        Address = 10.0.0.2/32

        [Peer]
        PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
        AllowedIPs = 0.0.0.0/0
        Endpoint = 198.51.100.20:51820
        """;

    [Fact]
    public void VpsConfigParser_DpapiRoundTrip_ProtectsAndRestoresSecret()
    {
        const string secret = "vless://11111111-1111-1111-1111-111111111111@203.0.113.5:443?security=reality#NL";
        string protectedStr = VpsConfigParser.ProtectSecret(secret);

        Assert.NotEqual(secret, protectedStr);
        Assert.StartsWith(OperatingSystem.IsWindows() ? "DPAPI:" : "RAW:", protectedStr, StringComparison.Ordinal);
        Assert.Equal(secret, VpsConfigParser.UnprotectSecret(protectedStr));
    }

    [Fact]
    public void VpsConfigParser_ParsesAmneziaWgAndStandardWireGuardConfs()
    {
        bool awgOk = VpsConfigParser.TryParse(SampleAwgConf, out ParsedVpsConfig? awg, out string? awgErr);
        Assert.True(awgOk, awgErr);
        Assert.NotNull(awg);
        Assert.Equal(VpsBridgeKind.AmneziaWg, awg!.Kind);
        Assert.Equal("203.0.113.10:51820", awg.EndpointSummary);
        Assert.Contains("Jc = 4", awg.ExtractedWgConf, StringComparison.Ordinal);

        string wireproxyIni = VpsConfigParser.BuildAwgWireproxyConfig(@"C:\temp\wg.conf", 18080, 18081);
        Assert.Contains(@"WGConfig = C:\temp\wg.conf", wireproxyIni, StringComparison.Ordinal);
        Assert.Contains("BindAddress = 127.0.0.1:18080", wireproxyIni, StringComparison.Ordinal);
        Assert.Contains("BindAddress = 127.0.0.1:18081", wireproxyIni, StringComparison.Ordinal);

        bool wgOk = VpsConfigParser.TryParse(SampleWgConf, out ParsedVpsConfig? wg, out string? wgErr);
        Assert.True(wgOk, wgErr);
        Assert.NotNull(wg);
        Assert.Equal(VpsBridgeKind.WireGuard, wg!.Kind);
        Assert.Equal("198.51.100.20:51820", wg.EndpointSummary);
    }

    [Fact]
    public void VpsConfigParser_ParsesSyntheticAmneziaVpnUri()
    {
        string innerJson = JsonSerializer.Serialize(new
        {
            description = "Test Amsterdam AWG",
            containers = new[]
            {
                new
                {
                    container = "amnezia-awg",
                    awg = new
                    {
                        last_config = JsonSerializer.Serialize(new { config = SampleAwgConf })
                    }
                }
            }
        });

        byte[] rawJson = Encoding.UTF8.GetBytes(innerJson);
        using MemoryStream compressedStream = new();
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, rawJson.Length);
        compressedStream.Write(header);
        using (ZLibStream zlib = new(compressedStream, CompressionLevel.Optimal, leaveOpen: true))
        {
            zlib.Write(rawJson);
        }

        string b64Url = Convert.ToBase64String(compressedStream.ToArray())
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
        string uri = "vpn://" + b64Url;

        bool ok = VpsConfigParser.TryParse(uri, out ParsedVpsConfig? parsed, out string? err);
        Assert.True(ok, err);
        Assert.NotNull(parsed);
        Assert.Equal(VpsBridgeKind.AmneziaWg, parsed!.Kind);
        Assert.Equal("Test Amsterdam AWG", parsed.SuggestedName);
        Assert.Equal("203.0.113.10:51820", parsed.EndpointSummary);
    }

    [Theory]
    [InlineData("vless://11111111-1111-1111-1111-111111111111@203.0.113.20:443?type=tcp&security=reality&sni=example.com&pbk=abc123&fp=chrome#NL-Reality", VpsBridgeKind.SingBoxUri, "203.0.113.20:443")]
    [InlineData("hy2://secret@203.0.113.21:8443?sni=example.com#Hy2-DE", VpsBridgeKind.SingBoxUri, "203.0.113.21:8443")]
    [InlineData("trojan://pass123@203.0.113.22:443?sni=example.com#Trojan-FI", VpsBridgeKind.SingBoxUri, "203.0.113.22:443")]
    [InlineData("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@203.0.113.23:8388#SS-Node", VpsBridgeKind.SingBoxUri, "203.0.113.23:8388")]
    [InlineData("socks5://user:pass@203.0.113.24:1080#Socks-Node", VpsBridgeKind.Socks5Proxy, "203.0.113.24:1080")]
    [InlineData("http://user:pass@203.0.113.25:3128#Http-Node", VpsBridgeKind.HttpProxy, "203.0.113.25:3128")]
    [InlineData("ssh://ubuntu@203.0.113.26:2222", VpsBridgeKind.SshTunnel, "ubuntu@203.0.113.26:2222")]
    public void VpsConfigParser_ParsesAllSupportedShareUris(string uri, VpsBridgeKind expectedKind, string expectedEndpoint)
    {
        bool ok = VpsConfigParser.TryParse(uri, out ParsedVpsConfig? parsed, out string? err);
        Assert.True(ok, err);
        Assert.NotNull(parsed);
        Assert.Equal(expectedKind, parsed!.Kind);
        Assert.Equal(expectedEndpoint, parsed.EndpointSummary);

        if (expectedKind == VpsBridgeKind.SingBoxUri)
        {
            Assert.False(string.IsNullOrWhiteSpace(parsed.SingBoxOutboundJson));
            string sbRuntime = VpsConfigParser.BuildSingBoxRuntimeConfigJson(parsed.SingBoxOutboundJson!, 19090);
            Assert.Contains("\"listen_port\": 19090", sbRuntime, StringComparison.Ordinal);
            Assert.Contains("\"remote-dns\"", sbRuntime, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task LocalVpsBridgeManager_LoopbackForwarder_TunnelsConnectToUpstreamProxy()
    {
        // Start a minimal mock HTTP CONNECT proxy upstream on loopback
        using TcpListener mockUpstream = new(IPAddress.Loopback, 0);
        mockUpstream.Start();
        int upstreamPort = ((IPEndPoint)mockUpstream.LocalEndpoint).Port;

        using CancellationTokenSource serverCts = new(TimeSpan.FromSeconds(5));
        Task upstreamTask = Task.Run(async () =>
        {
            using TcpClient client = await mockUpstream.AcceptTcpClientAsync(serverCts.Token);
            using NetworkStream stream = client.GetStream();
            byte[] buf = new byte[1024];
            int read = await stream.ReadAsync(buf, serverCts.Token);
            string req = Encoding.ASCII.GetString(buf, 0, read);
            if (req.Contains("CONNECT example.com:443", StringComparison.OrdinalIgnoreCase))
            {
                byte[] okResp = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                await stream.WriteAsync(okResp, serverCts.Token);
                await stream.FlushAsync(serverCts.Token);

                int payloadRead = await stream.ReadAsync(buf, serverCts.Token);
                if (payloadRead > 0)
                {
                    await stream.WriteAsync(buf.AsMemory(0, payloadRead), serverCts.Token);
                    await stream.FlushAsync(serverCts.Token);
                }
            }
        }, serverCts.Token);

        using LocalVpsBridgeManager bridge = new();
        int bridgePort = await bridge.StartLoopbackForwarderForTestAsync(
            new Uri($"http://127.0.0.1:{upstreamPort}"),
            serverCts.Token);

        Assert.True(bridge.IsRunning);
        Assert.Equal(bridgePort, bridge.ListenPort);
        Assert.Equal($"http://127.0.0.1:{bridgePort}", bridge.LocalHttpProxyUrl);

        using TcpClient caller = new();
        await caller.ConnectAsync(IPAddress.Loopback, bridgePort, serverCts.Token);
        using NetworkStream callerStream = caller.GetStream();

        byte[] connectReq = Encoding.ASCII.GetBytes("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n");
        await callerStream.WriteAsync(connectReq, serverCts.Token);
        await callerStream.FlushAsync(serverCts.Token);

        byte[] respBuf = new byte[512];
        int respRead = await callerStream.ReadAsync(respBuf, serverCts.Token);
        string respText = Encoding.ASCII.GetString(respBuf, 0, respRead);
        Assert.Contains("200", respText, StringComparison.Ordinal);

        byte[] ping = Encoding.UTF8.GetBytes("PING_BRIDGE");
        await callerStream.WriteAsync(ping, serverCts.Token);
        await callerStream.FlushAsync(serverCts.Token);

        int echoRead = await callerStream.ReadAsync(respBuf, serverCts.Token);
        Assert.Equal("PING_BRIDGE", Encoding.UTF8.GetString(respBuf, 0, echoRead));

        await upstreamTask;

        bridge.Stop();
        Assert.False(bridge.IsRunning);
        Assert.Null(bridge.LocalHttpProxyUrl);
    }

    [Fact]
    public void ProcessLauncher_And_FirewallManager_SupportBridgeProxyAndLoopbackLock()
    {
        string args = ProcessLauncher.ApplyChromiumHardeningArgs(
            "chrome.exe",
            "--new-window",
            maskLocaleAndWebRtc: true,
            forceEnglishUi: true,
            userDataDir: null,
            proxyServerUrl: "http://127.0.0.1:18444");

        Assert.Contains("--proxy-server=\"http://127.0.0.1:18444\"", args, StringComparison.Ordinal);
        Assert.Contains("--proxy-bypass-list=\"localhost;127.0.0.1;[::1]\"", args, StringComparison.Ordinal);

        var startInfo = ProcessLauncher.BuildConfiguredStartInfo(
            @"C:\Program Files\Claude\Claude.exe",
            "Claude.exe",
            extraArgs: null,
            new LaunchEnvironmentOptions(
                IanaTimezone: "Europe/Amsterdam",
                MaskLocaleAndWebRtc: true,
                ForceEnglishBrowserUi: false,
                IcuTimezoneDir: null,
                UserDataDir: null,
                ProxyServerUrl: "http://127.0.0.1:18444"));

        Assert.Equal("http://127.0.0.1:18444", startInfo.Environment["HTTP_PROXY"]);
        Assert.Equal("http://127.0.0.1:18444", startInfo.Environment["HTTPS_PROXY"]);
        Assert.Equal("http://127.0.0.1:18444", startInfo.Environment["ALL_PROXY"]);
        Assert.Contains("127.0.0.1", startInfo.Environment["NO_PROXY"], StringComparison.Ordinal);
        Assert.Equal("http://127.0.0.1:18444", startInfo.Environment["http_proxy"]);
        Assert.Equal("http://127.0.0.1:18444", startInfo.Environment["https_proxy"]);
        Assert.Equal("http://127.0.0.1:18444", startInfo.Environment["all_proxy"]);
        Assert.Contains("127.0.0.1", startInfo.Environment["no_proxy"], StringComparison.Ordinal);
        Assert.Equal("Europe/Amsterdam", startInfo.Environment["TZ"]);

        Assert.True(WindowsFirewallManager.IsOwnedRuleName("IpGuard_BridgeOnly_Claude.exe_0"));
        Assert.True(WindowsFirewallManager.IsOwnedRuleName("IpGuard_BridgeOnlyV6_Claude.exe"));
    }

    [Fact]
    public void VpsConfigParser_SecurityHardening_RejectsSshInjections_ZlibBomb_InvalidPorts_AndStripsWgHooks()
    {
        // SSH option injection via username or key path
        Assert.False(VpsConfigParser.TryParse("ssh://-oProxyCommand=calc@203.0.113.1:22", out _, out _));
        Assert.False(VpsConfigParser.TryParse("ssh://root@203.0.113.1:22?key=C:/k\" -o ProxyCommand=calc", out _, out _));
        Assert.False(VpsConfigParser.TryParse("ssh://root@-oProxyCommand=calc:22", out _, out _));

        // Out-of-range ports rejected
        Assert.False(VpsConfigParser.TryParse("vless://11111111-1111-1111-1111-111111111111@203.0.113.20:70000#bad", out _, out _));

        // WireGuard PostUp/PreUp hooks stripped
        string dirtyConf = SampleAwgConf + "\nPostUp = calc.exe\nPreUp = cmd /c whoami\nPostDown = notepad.exe\n";
        Assert.True(VpsConfigParser.TryParse(dirtyConf, out ParsedVpsConfig? cleaned, out _));
        Assert.NotNull(cleaned?.ExtractedWgConf);
        Assert.DoesNotContain("PostUp", cleaned!.ExtractedWgConf!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("PreUp", cleaned.ExtractedWgConf!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("PostDown", cleaned.ExtractedWgConf!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("calc.exe", cleaned.ExtractedWgConf!, StringComparison.OrdinalIgnoreCase);

        // ZLib bomb declared length rejected cleanly
        byte[] bombBytes = new byte[16];
        BinaryPrimitives.WriteInt32BigEndian(bombBytes, 50_000_000);
        string bombUri = "vpn://" + Convert.ToBase64String(bombBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Assert.False(VpsConfigParser.TryParse(bombUri, out _, out string? bombErr));
        Assert.Contains("512 КБ", bombErr);
    }

    [Fact]
    public void LocalVpsBridgeManager_BuildSshArgumentList_EnforcesEndOfOptionsSeparator()
    {
        IReadOnlyList<string> args = LocalVpsBridgeManager.BuildSshArgumentList(
            new SshBridgeSpec("203.0.113.26", 2222, "ubuntu", @"C:\keys\my id_ed25519"),
            18111);

        int separatorIdx = args.ToList().IndexOf("--");
        Assert.True(separatorIdx > 0);
        Assert.Equal("ubuntu@203.0.113.26", args[separatorIdx + 1]);
        Assert.Contains("-i", args);
        Assert.Contains(@"C:\keys\my id_ed25519", args);

        Assert.Throws<InvalidOperationException>(() =>
            LocalVpsBridgeManager.BuildSshArgumentList(new SshBridgeSpec("203.0.113.26", 22, "-oProxyCommand=calc", null), 18111));
    }

    [Fact]
    public void LocalVpsBridgeManager_RewritesPlainHttpRequestOverSocks5_And_PinsEngineDigests()
    {
        string rawProxyReq =
            "GET http://example.com:8080/v1/test?a=1 HTTP/1.1\r\n" +
            "Host: example.com:8080\r\n" +
            "Proxy-Connection: keep-alive\r\n" +
            "Proxy-Authorization: Basic abc==\r\n" +
            "Accept: application/json";

        string rewritten = LocalVpsBridgeManager.RewriteHttpRequestForOriginServer(rawProxyReq);
        Assert.StartsWith("GET /v1/test?a=1 HTTP/1.1\r\n", rewritten, StringComparison.Ordinal);
        Assert.Contains("Host: example.com:8080", rewritten, StringComparison.Ordinal);
        Assert.DoesNotContain("Proxy-Connection", rewritten, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Proxy-Authorization", rewritten, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(64, BridgeEngineDownloader.AwgWireproxyExpectedSha256.Length);
        Assert.Equal(64, BridgeEngineDownloader.SingBoxExpectedSha256.Length);
    }

    [Fact]
    public void VpsConfigParser_SanitizesAmneziaDnsPlaceholders_AndDropsEmptyPresharedKey()
    {
        string rawWithPlaceholders = SampleAwgConf
            .Replace("DNS = 1.1.1.1", "DNS = $PRIMARY_DNS, $SECONDARY_DNS")
            + "\nPresharedKey =\nI1 =\n";

        Assert.True(VpsConfigParser.TryParse(rawWithPlaceholders, out ParsedVpsConfig? parsedRaw, out string? errRaw), errRaw);
        Assert.NotNull(parsedRaw?.ExtractedWgConf);
        Assert.DoesNotContain("$PRIMARY_DNS", parsedRaw!.ExtractedWgConf!, StringComparison.Ordinal);
        Assert.DoesNotContain("$SECONDARY_DNS", parsedRaw.ExtractedWgConf!, StringComparison.Ordinal);
        Assert.Contains("DNS = 1.1.1.1, 1.0.0.1", parsedRaw.ExtractedWgConf!, StringComparison.Ordinal);
        Assert.DoesNotContain("PresharedKey", parsedRaw.ExtractedWgConf!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("I1 =", parsedRaw.ExtractedWgConf!, StringComparison.OrdinalIgnoreCase);

        string innerJson = JsonSerializer.Serialize(new
        {
            description = "Amnezia DNS Substitution",
            dns1 = "9.9.9.9",
            dns2 = "149.112.112.112",
            containers = new[]
            {
                new
                {
                    container = "amnezia-awg",
                    awg = new
                    {
                        last_config = JsonSerializer.Serialize(new { config = rawWithPlaceholders })
                    }
                }
            }
        });

        byte[] rawJson = Encoding.UTF8.GetBytes(innerJson);
        using MemoryStream ms = new();
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, rawJson.Length);
        ms.Write(header);
        using (ZLibStream zlib = new(ms, CompressionLevel.Optimal, leaveOpen: true))
        {
            zlib.Write(rawJson);
        }

        string vpnUri = "vpn://" + Convert.ToBase64String(ms.ToArray()).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Assert.True(VpsConfigParser.TryParse(vpnUri, out ParsedVpsConfig? parsedUri, out string? errUri), errUri);
        Assert.Contains("DNS = 9.9.9.9, 149.112.112.112", parsedUri!.ExtractedWgConf!, StringComparison.Ordinal);
        Assert.DoesNotContain("PresharedKey", parsedUri.ExtractedWgConf!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void GuardConfig_IsAppRoutedThroughBridge_DefaultsToAllApps_AndSupportsSelectiveMode()
    {
        GuardedApp appA = new() { Id = "a", DisplayName = "Claude", ExeName = "Claude.exe", UseVpsBridge = false };
        GuardedApp appB = new() { Id = "b", DisplayName = "Chrome", ExeName = "chrome.exe", UseVpsBridge = true };

        GuardConfig cfg = new()
        {
            VpsBridgeEnabled = true,
            GuardedApps = [appA, appB]
        };

        // Default BridgeApplyToAllApps == true -> all apps routed through bridge
        Assert.True(cfg.BridgeApplyToAllApps);
        Assert.True(cfg.IsAppRoutedThroughBridge(appA));
        Assert.True(cfg.IsAppRoutedThroughBridge(appB));

        // Selective mode -> only explicitly opted-in apps routed
        cfg.BridgeApplyToAllApps = false;
        Assert.False(cfg.IsAppRoutedThroughBridge(appA));
        Assert.True(cfg.IsAppRoutedThroughBridge(appB));

        // Master switch off -> none routed
        cfg.VpsBridgeEnabled = false;
        cfg.BridgeApplyToAllApps = true;
        Assert.False(cfg.IsAppRoutedThroughBridge(appA));
        Assert.False(cfg.IsAppRoutedThroughBridge(appB));
    }

    [Fact]
    public void VpsConfigParser_NormalizesAwgV3BoolAndRangeKeys()
    {
        string awg31Conf = """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.8.1.2/32
            DNS = 1.1.1.1
            Jc = 4
            Jmin = 40
            Jmax = 70
            S1 = 15
            S2 = 25
            S3 = 30
            S4 = 40
            H1 = 100 - 200
            H2 = 300 - 400
            H3 = 500 - 600
            H4 = 700 - 800
            ContentPaddingAddition = 5 - 15
            RandomTrailers = on
            DisableCookies = off

            [Peer]
            PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
            AllowedIPs = 0.0.0.0/0
            Endpoint = 203.0.113.10:51820
            """;

        Assert.True(VpsConfigParser.TryParse(awg31Conf, out ParsedVpsConfig? parsed, out string? err), err);
        Assert.NotNull(parsed?.ExtractedWgConf);
        Assert.Equal(VpsBridgeKind.AmneziaWg, parsed!.Kind);
        Assert.Contains("RandomTrailers = true", parsed.ExtractedWgConf!, StringComparison.Ordinal);
        Assert.Contains("DisableCookies = false", parsed.ExtractedWgConf!, StringComparison.Ordinal);
        Assert.Contains("H1 = 100-200", parsed.ExtractedWgConf!, StringComparison.Ordinal);
        Assert.Contains("ContentPaddingAddition = 5-15", parsed.ExtractedWgConf!, StringComparison.Ordinal);
        Assert.DoesNotContain("= on", parsed.ExtractedWgConf!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("= off", parsed.ExtractedWgConf!, StringComparison.OrdinalIgnoreCase);
    }

    private sealed class FakeBridgeSystemProxyBackend : ISystemProxyBackend
    {
        public string? AutoConfigUrl { get; set; }
        public bool ManualEnabled { get; set; }
        public string? ManualServer { get; set; }
        public string? ManualOverride { get; set; }

        public string? GetAutoConfigUrl() => AutoConfigUrl;
        public bool SetAutoConfigUrl(string? url)
        {
            AutoConfigUrl = url;
            return true;
        }

        public (bool Enabled, string? ProxyServer) GetManualProxySettings() => (ManualEnabled, ManualServer);

        public (bool Enabled, string? ProxyServer, string? ProxyOverride) GetFullManualProxySettings() =>
            (ManualEnabled, ManualServer, ManualOverride);

        public bool SetManualProxySettings(bool enabled, string? proxyServer, string? proxyOverride)
        {
            ManualEnabled = enabled;
            ManualServer = proxyServer;
            ManualOverride = proxyOverride;
            return true;
        }
    }

    [Fact]
    public void SiteGuardProxy_BuildPacScript_FailClosedUpstream_OmitsDirectFallback()
    {
        string pacAllowDirect = SiteGuardProxy.BuildPacScript(["claude.ai"], 47821, "127.0.0.1:10808", failClosedUpstream: false);
        Assert.Contains("return \"PROXY 127.0.0.1:10808; DIRECT\";", pacAllowDirect, StringComparison.Ordinal);

        string pacFailClosed = SiteGuardProxy.BuildPacScript(["claude.ai"], 47821, "127.0.0.1:10808", failClosedUpstream: true);
        Assert.Contains("return \"PROXY 127.0.0.1:10808\";", pacFailClosed, StringComparison.Ordinal);
        Assert.DoesNotContain("PROXY 127.0.0.1:10808; DIRECT", pacFailClosed, StringComparison.Ordinal);
    }

    [Fact]
    public void SiteGuardProxy_ApplyAndCleanupOwnedBridgeSystemProxy_RestoresPreviousSettings()
    {
        FakeBridgeSystemProxyBackend backend = new()
        {
            ManualEnabled = true,
            ManualServer = "corp-proxy.local:3128",
            ManualOverride = "*.internal"
        };

        bool owned = false;
        bool prevEnabled = false;
        string? prevServer = null;
        string? prevOverride = null;

        bool applied = SiteGuardProxy.ApplyOwnedBridgeSystemProxy(
            true,
            "127.0.0.1:10808",
            ref owned,
            ref prevEnabled,
            ref prevServer,
            ref prevOverride,
            backend);

        Assert.True(applied);
        Assert.True(owned);
        Assert.True(backend.ManualEnabled);
        Assert.Equal("127.0.0.1:10808", backend.ManualServer);
        Assert.Equal(SiteGuardProxy.BridgeProxyOverride, backend.ManualOverride);

        bool cleaned = SiteGuardProxy.CleanupOwnedSystemProxy(
            ref owned,
            ref prevEnabled,
            ref prevServer,
            ref prevOverride,
            backend);

        Assert.True(cleaned);
        Assert.False(owned);
        Assert.True(backend.ManualEnabled);
        Assert.Equal("corp-proxy.local:3128", backend.ManualServer);
        Assert.Equal("*.internal", backend.ManualOverride);
    }

    [Fact]
    public void GuardConfig_BridgeWholeDeviceMode_DefaultsToFalse_AndPreferredPortsAreFixed()
    {
        GuardConfig cfg = new();
        Assert.False(cfg.BridgeWholeDeviceMode);
        Assert.Equal(10808, LocalVpsBridgeManager.PreferredHttpPort);
        Assert.Equal(10809, LocalVpsBridgeManager.PreferredSocksPort);
        Assert.Equal(64, BridgeEngineDownloader.WintunExpectedSha256.Length);
        Assert.EndsWith("wintun.dll", BridgeEngineDownloader.GetWintunDllPath(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void VpsConfigParser_BuildAwgWireproxyConfig_OmitsHttpSectionWhenHttpPortZero()
    {
        string socksOnly = VpsConfigParser.BuildAwgWireproxyConfig(@"C:\temp\wg.conf", 0, 18089);
        Assert.DoesNotContain("[http]", socksOnly, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("[Socks5]", socksOnly, StringComparison.Ordinal);
        Assert.Contains("BindAddress = 127.0.0.1:18089", socksOnly, StringComparison.Ordinal);
    }

    [Fact]
    public void VpsConfigParser_BuildSingBoxWholeDeviceTunConfigJson_ConfiguresTunDnsAndQuicReject()
    {
        string socksOutbound = JsonSerializer.Serialize(new
        {
            type = "socks",
            server = "127.0.0.1",
            server_port = 10809,
            version = "5"
        });

        string tcpOnlyJson = VpsConfigParser.BuildSingBoxWholeDeviceTunConfigJson(
            socksOutbound,
            mixedListenPort: null,
            bypassEndpointHost: "203.0.113.10",
            upstreamTcpOnly: true,
            bypassProcessNames: ["steam.exe", @"C:\Apps\browser.exe", "steam"],
            stealthAdapter: true);

        using JsonDocument doc = JsonDocument.Parse(tcpOnlyJson);
        JsonElement root = doc.RootElement;
        JsonElement tun = root.GetProperty("inbounds")[0];
        Assert.Equal("tun", tun.GetProperty("type").GetString());
        Assert.Equal("LocalNet", tun.GetProperty("interface_name").GetString());
        Assert.Equal(1500, tun.GetProperty("mtu").GetInt32());
        Assert.Equal("198.18.0.1/30", tun.GetProperty("address")[0].GetString());
        Assert.Equal("fdfe:dcba:9876::1/126", tun.GetProperty("address")[1].GetString());
        Assert.True(tun.GetProperty("auto_route").GetBoolean());
        Assert.True(tun.GetProperty("strict_route").GetBoolean());

        JsonElement remoteDns = root.GetProperty("dns").GetProperty("servers")[0];
        Assert.Equal("dns-remote", remoteDns.GetProperty("tag").GetString());
        Assert.Equal("https", remoteDns.GetProperty("type").GetString());
        Assert.Equal("1.1.1.1", remoteDns.GetProperty("server").GetString());
        Assert.Equal("proxy", remoteDns.GetProperty("detour").GetString());

        Assert.Contains("\"detour\": \"proxy\"", tcpOnlyJson, StringComparison.Ordinal);
        Assert.Contains("\"hijack-dns\"", tcpOnlyJson, StringComparison.Ordinal);
        Assert.Contains("\"203.0.113.10/32\"", tcpOnlyJson, StringComparison.Ordinal);
        Assert.Contains("\"2000::/3\"", tcpOnlyJson, StringComparison.Ordinal);
        Assert.Contains("\"awg-wireproxy.exe\"", tcpOnlyJson, StringComparison.Ordinal);
        Assert.Contains("\"steam.exe\"", tcpOnlyJson, StringComparison.Ordinal);
        Assert.Contains("\"browser.exe\"", tcpOnlyJson, StringComparison.Ordinal);
        Assert.DoesNotContain("IpGuard.exe", tcpOnlyJson, StringComparison.Ordinal);
        Assert.Contains("\"action\": \"reject\"", tcpOnlyJson, StringComparison.Ordinal);

        JsonElement rules = root.GetProperty("route").GetProperty("rules");
        int dnsProtoIdx = -1;
        int dnsPortIdx = -1;
        int privateIdx = -1;
        int procBypassIdx = -1;
        int endpointBypassIdx = -1;
        int ipv6RejectIdx = -1;
        int udpRejectIdx = -1;
        bool udpRejectHasPort = false;

        for (int i = 0; i < rules.GetArrayLength(); i++)
        {
            JsonElement r = rules[i];
            if (r.TryGetProperty("protocol", out JsonElement proto) && proto.GetString() == "dns")
            {
                dnsProtoIdx = i;
            }
            if (r.TryGetProperty("port", out JsonElement portEl) && portEl.ValueKind == JsonValueKind.Number && portEl.GetInt32() == 53 &&
                r.TryGetProperty("action", out JsonElement actDns) && actDns.GetString() == "hijack-dns")
            {
                dnsPortIdx = i;
            }
            if (r.TryGetProperty("ip_is_private", out _))
            {
                privateIdx = i;
            }
            if (r.TryGetProperty("process_name", out _))
            {
                procBypassIdx = i;
            }
            if (r.TryGetProperty("ip_cidr", out JsonElement cidrEl) && cidrEl.ValueKind == JsonValueKind.Array && cidrEl.GetArrayLength() > 0)
            {
                string? cidr = cidrEl[0].GetString();
                if (cidr == "203.0.113.10/32")
                {
                    endpointBypassIdx = i;
                }
                else if (cidr == "2000::/3" &&
                         r.TryGetProperty("action", out JsonElement actV6) &&
                         actV6.GetString() == "reject")
                {
                    ipv6RejectIdx = i;
                }
            }
            if (r.TryGetProperty("network", out JsonElement netEl) && netEl.GetString() == "udp" &&
                r.TryGetProperty("action", out JsonElement actRej) && actRej.GetString() == "reject")
            {
                udpRejectIdx = i;
                udpRejectHasPort = r.TryGetProperty("port", out _);
            }
        }

        Assert.True(dnsProtoIdx >= 0);
        Assert.True(dnsPortIdx > dnsProtoIdx);
        Assert.True(privateIdx > dnsPortIdx);
        Assert.True(procBypassIdx > privateIdx);
        Assert.True(endpointBypassIdx > procBypassIdx);
        Assert.True(ipv6RejectIdx > endpointBypassIdx);
        Assert.True(udpRejectIdx > ipv6RejectIdx);
        Assert.False(udpRejectHasPort);

        IReadOnlyList<string> sanitizedBypass = VpsConfigParser.SanitizeBypassProcessNames(["steam", @"C:\foo\game.exe", "STEAM.exe", "", @"..\bad\app"]);
        Assert.Equal(["steam.exe", "game.exe", "app.exe"], sanitizedBypass);

        string udpCapableJson = VpsConfigParser.BuildSingBoxWholeDeviceTunConfigJson(
            socksOutbound,
            mixedListenPort: 10808,
            bypassEndpointHost: null,
            upstreamTcpOnly: false,
            bypassProcessNames: null,
            stealthAdapter: false);
        Assert.Contains("\"interface_name\": \"IpGuardTun\"", udpCapableJson, StringComparison.Ordinal);
        Assert.Contains("\"2000::/3\"", udpCapableJson, StringComparison.Ordinal);
        Assert.DoesNotContain("\"network\": \"udp\"", udpCapableJson, StringComparison.Ordinal);
        Assert.Contains("\"listen_port\": 10808", udpCapableJson, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LocalVpsBridgeManager_LoopbackAdapter_HandlesHttpPostAndIpv4AtypOverSocks5()
    {
        using TcpListener mockSocks = new(IPAddress.Loopback, 0);
        mockSocks.Start();
        int socksPort = ((IPEndPoint)mockSocks.LocalEndpoint).Port;

        byte[]? capturedSocksConnect = null;
        string? capturedOriginRequest = null;
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(5));

        Task socksTask = Task.Run(async () =>
        {
            using TcpClient client = await mockSocks.AcceptTcpClientAsync(cts.Token);
            using NetworkStream stream = client.GetStream();

            byte[] greeting = new byte[3];
            await stream.ReadExactlyAsync(greeting, cts.Token);
            await stream.WriteAsync(new byte[] { 0x05, 0x00 }, cts.Token);

            byte[] reqHead = new byte[10];
            await stream.ReadExactlyAsync(reqHead, cts.Token);
            capturedSocksConnect = reqHead;

            await stream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80 }, cts.Token);

            StringBuilder reqSb = new();
            byte[] reqBuf = new byte[2048];
            while (!reqSb.ToString().EndsWith("PING", StringComparison.Ordinal))
            {
                int n = await stream.ReadAsync(reqBuf, cts.Token);
                if (n <= 0) break;
                reqSb.Append(Encoding.ASCII.GetString(reqBuf, 0, n));
            }
            capturedOriginRequest = reqSb.ToString();

            byte[] httpOk = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPONG");
            await stream.WriteAsync(httpOk, cts.Token);
            await stream.FlushAsync(cts.Token);
            client.Client.Shutdown(SocketShutdown.Send);
            while (await stream.ReadAsync(reqBuf, cts.Token) > 0) { }
        }, cts.Token);

        using LocalVpsBridgeManager bridge = new();
        int httpPort = await bridge.StartLoopbackForwarderForTestAsync(
            new Uri($"socks5://127.0.0.1:{socksPort}"),
            cts.Token);

        using TcpClient caller = new();
        await caller.ConnectAsync(IPAddress.Loopback, httpPort, cts.Token);
        using NetworkStream callerStream = caller.GetStream();

        string postReq =
            "POST http://149.154.167.51/api HTTP/1.1\r\n" +
            "Host: 149.154.167.51\r\n" +
            "Proxy-Connection: keep-alive\r\n" +
            "Content-Length: 4\r\n\r\n" +
            "PING";
        await callerStream.WriteAsync(Encoding.ASCII.GetBytes(postReq), cts.Token);
        await callerStream.FlushAsync(cts.Token);
        caller.Client.Shutdown(SocketShutdown.Send);

        byte[] respBuf = new byte[512];
        int total = 0;
        while (total < respBuf.Length)
        {
            int read = await callerStream.ReadAsync(respBuf.AsMemory(total), cts.Token);
            if (read <= 0) break;
            total += read;
        }

        await socksTask;
        string respText = Encoding.ASCII.GetString(respBuf, 0, total);
        Assert.Contains("PONG", respText, StringComparison.Ordinal);
        Assert.NotNull(capturedSocksConnect);
        Assert.Equal(0x01, capturedSocksConnect![3]); // ATYP = IPv4
        Assert.Equal([149, 154, 167, 51], capturedSocksConnect[4..8]);
        Assert.NotNull(capturedOriginRequest);
        Assert.StartsWith("POST /api HTTP/1.1\r\n", capturedOriginRequest!, StringComparison.Ordinal);
        Assert.Contains("Connection: close", capturedOriginRequest!, StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith("PING", capturedOriginRequest!, StringComparison.Ordinal);
    }

    private sealed class MockProcessInspector : IProcessInspector
    {
        public HashSet<string> Running { get; } = new(StringComparer.OrdinalIgnoreCase);
        public bool IsProcessRunning(string exeName) => Running.Contains(exeName);
        public int TerminateProcesses(string exeName) => Running.Remove(exeName) ? 1 : 0;
    }

    private sealed class MockWindowInspector : IWindowInspector
    {
        public HashSet<string> TaskbarVisible { get; } = new(StringComparer.OrdinalIgnoreCase);
        public bool HasTaskbarWindow(string exeName) => TaskbarVisible.Contains(exeName);
        public bool HasVisibleWindow(string exeName) => TaskbarVisible.Contains(exeName);
        public IReadOnlyList<nint> GetVisibleWindows(string exeName) => [];
        public void HideWindow(nint hwnd) { }
        public void MinimizeWindow(nint hwnd) { }
        public void RestoreAndFocusWindow(nint hwnd) { }
    }

    private sealed class MockFirewallManager : IFirewallManager
    {
        public HashSet<string> BlockedApps { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> BridgeOnlyApps { get; } = new(StringComparer.OrdinalIgnoreCase);
        public void BlockApp(GuardedApp app) => BlockedApps.Add(app.Id);
        public void UnblockApp(string appId) => BlockedApps.Remove(appId);
        public void ApplyIsolationRules(GuardedApp app, bool blockIpv6 = true) { }
        public void RemoveIsolationRules(string appId) { }
        public void ApplyBridgeOnlyRules(GuardedApp app) => BridgeOnlyApps.Add(app.Id);
        public void RemoveBridgeOnlyRules(string appId) => BridgeOnlyApps.Remove(appId);
        public void UnblockAllOwned() { BlockedApps.Clear(); BridgeOnlyApps.Clear(); }
        public bool IsBlocked(string appId) => BlockedApps.Contains(appId);
    }

    private sealed class StaticIpChecker : IIpChecker
    {
        public Task<IpCheckResult> CheckAsync(CancellationToken ct = default) =>
            Task.FromResult(IpCheckResult.Ok("192.0.2.50", "mock", 5));
    }

    private sealed class NullIfeoRegistry : IIfeoRegistry
    {
        public string? GetDebugger(string exeName) => null;
        public void SetDebugger(string exeName, string debuggerCommand) { }
        public void DeleteDebugger(string exeName) { }
    }

    [Fact]
    public async Task GuardDaemon_RunningBridgeAppWithTaskbar_IsUnblockedAndBridgeIsolated()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuardBridgeTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using TcpListener mockUpstream = new(IPAddress.Loopback, 0);
            mockUpstream.Start();
            int upstreamPort = ((IPEndPoint)mockUpstream.LocalEndpoint).Port;

            using LocalVpsBridgeManager bridge = new();
            await bridge.StartLoopbackForwarderForTestAsync(new Uri($"http://127.0.0.1:{upstreamPort}"));

            GuardedApp tg = new()
            {
                Id = "tg-1",
                DisplayName = "Telegram Desktop",
                ExeName = "Telegram.exe",
                ExecutablePath = @"C:\Telegram\Telegram.exe",
                Enabled = true
            };

            ConfigStore store = new(Path.Combine(tempDir, "config.json"));
            store.Save(new GuardConfig
            {
                ProtectionEnabled = true,
                VpsBridgeEnabled = true,
                BridgeApplyToAllApps = true,
                BlockBackgroundTraffic = true,
                GuardedApps = [tg],
                AllowedIps = ["203.0.113.1"]
            });

            MockProcessInspector proc = new();
            proc.Running.Add("Telegram.exe");
            MockWindowInspector win = new();
            win.TaskbarVisible.Add("Telegram.exe");
            MockFirewallManager fw = new();
            fw.BlockedApps.Add("tg-1");

            using GuardDaemon daemon = new(
                store,
                new StaticIpChecker(),
                new IfeoManager(new NullIfeoRegistry()),
                proc,
                ipGuardExePath: @"C:\IpGuard\IpGuard.exe",
                firewallManager: fw,
                windowInspector: win,
                bridgeManager: bridge);

            await daemon.StartAsync();

            Assert.False(fw.IsBlocked("tg-1"));
            Assert.Contains("tg-1", fw.BridgeOnlyApps);

            // Network transition while selective bridge isolates Telegram must keep Telegram unblocked.
            daemon.LockAllForNetworkTransition();
            Assert.False(fw.IsBlocked("tg-1"));

            // Stopping bridge safely MUST engage fail-closed block / kill-switch.
            await daemon.StopBridgeSafelyAsync(safeWaitOverride: TimeSpan.FromMilliseconds(150));
            Assert.False(bridge.IsRunning);
            Assert.True(fw.IsBlocked("tg-1"));
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task GuardDaemon_VerifySiteAccessAsync_BlocksGuardedDomainsFromTunBypassedProcess()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuardBypassTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using TcpListener mockUpstream = new(IPAddress.Loopback, 0);
            mockUpstream.Start();
            int upstreamPort = ((IPEndPoint)mockUpstream.LocalEndpoint).Port;

            using LocalVpsBridgeManager bridge = new();
            await bridge.StartLoopbackForwarderForTestAsync(new Uri($"http://127.0.0.1:{upstreamPort}"));

            ConfigStore store = new(Path.Combine(tempDir, "config.json"));
            store.Save(new GuardConfig
            {
                ProtectionEnabled = true,
                SiteGuardEnabled = true,
                VpsBridgeEnabled = true,
                BridgeWholeDeviceMode = true,
                BridgeTunBypassExes = ["game.exe"],
                GuardedDomains = ["claude.ai"],
                AllowedIps = ["203.0.113.1"]
            });

            using GuardDaemon daemon = new(
                store,
                new StaticIpChecker(),
                new IfeoManager(new NullIfeoRegistry()),
                new MockProcessInspector(),
                ipGuardExePath: @"C:\IpGuard\IpGuard.exe",
                firewallManager: new MockFirewallManager(),
                windowInspector: new MockWindowInspector(),
                bridgeManager: bridge);

            SiteAccessDecision bypassedDecision = await daemon.VerifySiteAccessAsync("claude.ai", clientProcessName: "game.exe");
            Assert.False(bypassedDecision.Allowed);
            Assert.True(bypassedDecision.IsBrowserPolicyBlock);
            Assert.Contains("Без VPN", bypassedDecision.Reason, StringComparison.Ordinal);
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task LocalVpsBridgeManager_StopAsync_StopsPromptlyWithoutDeadlock()
    {
        using TcpListener mockUpstream = new(IPAddress.Loopback, 0);
        mockUpstream.Start();
        int upstreamPort = ((IPEndPoint)mockUpstream.LocalEndpoint).Port;

        using LocalVpsBridgeManager bridge = new();
        await bridge.StartLoopbackForwarderForTestAsync(new Uri($"http://127.0.0.1:{upstreamPort}"));
        Assert.True(bridge.IsRunning);

        using CancellationTokenSource timeoutCts = new(TimeSpan.FromSeconds(3));
        await bridge.StopAsync(timeoutCts.Token);
        Assert.False(bridge.IsRunning);
        Assert.Equal(0, bridge.ListenPort);
    }

    [Fact]
    public void GuardDaemon_ResolveTargetTimezone_UsesBridgeGeoAndRespectsPinnedTimezone()
    {
        VpnGeoProfile bridgeGeo = new("198.51.100.77", "NL", "Netherlands", "Europe/Amsterdam", null, null);
        GuardConfig unpinned = new();
        Assert.Equal("Europe/Amsterdam", GuardDaemon.ResolveTargetTimezone(unpinned, bridgeGeo));

        GuardConfig pinned = new() { PinnedAppTimezone = "America/New_York" };
        Assert.Equal("America/New_York", GuardDaemon.ResolveTargetTimezone(pinned, bridgeGeo));
    }

    [Fact]
    public async Task GuardDaemon_StopBridgeSafelyAsync_WaitsAndKillsLingeringAppsBeforeStoppingBridge()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuardSafeStopTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            using TcpListener mockUpstream = new(IPAddress.Loopback, 0);
            mockUpstream.Start();
            int upstreamPort = ((IPEndPoint)mockUpstream.LocalEndpoint).Port;

            using LocalVpsBridgeManager bridge = new();
            await bridge.StartLoopbackForwarderForTestAsync(new Uri($"http://127.0.0.1:{upstreamPort}"));

            GuardedApp app = new()
            {
                Id = "app-1",
                DisplayName = "Test Browser",
                ExeName = "chrome.exe",
                ExecutablePath = @"C:\Chrome\chrome.exe",
                Enabled = true
            };

            ConfigStore store = new(Path.Combine(tempDir, "config.json"));
            store.Save(new GuardConfig
            {
                ProtectionEnabled = true,
                VpsBridgeEnabled = true,
                BridgeApplyToAllApps = true,
                BlockBackgroundTraffic = true,
                KillRunningOnIpMismatch = true,
                GuardedApps = [app],
                AllowedIps = ["203.0.113.1"]
            });

            MockProcessInspector proc = new();
            proc.Running.Add("chrome.exe");
            MockWindowInspector win = new();
            win.TaskbarVisible.Add("chrome.exe");
            MockFirewallManager fw = new();

            using GuardDaemon daemon = new(
                store,
                new StaticIpChecker(),
                new IfeoManager(new NullIfeoRegistry()),
                proc,
                ipGuardExePath: @"C:\IpGuard\IpGuard.exe",
                firewallManager: fw,
                windowInspector: win,
                bridgeManager: bridge);

            await daemon.StartAsync();

            System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
            await daemon.StopBridgeSafelyAsync(safeWaitOverride: TimeSpan.FromMilliseconds(450));
            sw.Stop();

            Assert.True(sw.ElapsedMilliseconds >= 350, $"Expected safe wait >= 350ms, actual {sw.ElapsedMilliseconds}ms");
            Assert.False(bridge.IsRunning);
            Assert.False(proc.IsProcessRunning("chrome.exe"));
            Assert.True(fw.IsBlocked("app-1"));
        }
        finally
        {
            try { Directory.Delete(tempDir, true); } catch { }
        }
    }

    [Fact]
    public async Task LocalVpsBridgeManager_BlocksLoopbackSsrfAndStripsDuplicateProxyAuth()
    {
        Assert.True(LocalVpsBridgeManager.IsLoopbackOrUnspecifiedTarget("localhost"));
        Assert.True(LocalVpsBridgeManager.IsLoopbackOrUnspecifiedTarget("sub.localhost"));
        Assert.True(LocalVpsBridgeManager.IsLoopbackOrUnspecifiedTarget("127.0.0.1"));
        Assert.True(LocalVpsBridgeManager.IsLoopbackOrUnspecifiedTarget("127.0.10.5"));
        Assert.True(LocalVpsBridgeManager.IsLoopbackOrUnspecifiedTarget("0.0.0.0"));
        Assert.True(LocalVpsBridgeManager.IsLoopbackOrUnspecifiedTarget("::1"));
        Assert.True(LocalVpsBridgeManager.IsLoopbackOrUnspecifiedTarget("::"));
        Assert.False(LocalVpsBridgeManager.IsLoopbackOrUnspecifiedTarget("example.com"));
        Assert.False(LocalVpsBridgeManager.IsLoopbackOrUnspecifiedTarget("203.0.113.10"));

        string injected = LocalVpsBridgeManager.InjectUpstreamProxyAuthHeader(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic evil\r\nUser-Agent: test",
            new Uri("http://alice:s3cret@203.0.113.10:3128"));
        Assert.DoesNotContain("Basic evil", injected, StringComparison.Ordinal);
        Assert.Equal(1, injected.Split("Proxy-Authorization:", StringSplitOptions.None).Length - 1);

        using TcpListener mockUpstream = new(IPAddress.Loopback, 0);
        mockUpstream.Start();
        int upstreamPort = ((IPEndPoint)mockUpstream.LocalEndpoint).Port;

        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(5));
        using LocalVpsBridgeManager bridge = new();
        int bridgePort = await bridge.StartLoopbackForwarderForTestAsync(
            new Uri($"http://127.0.0.1:{upstreamPort}"),
            cts.Token);

        using TcpClient caller = new();
        await caller.ConnectAsync(IPAddress.Loopback, bridgePort, cts.Token);
        using NetworkStream stream = caller.GetStream();

        byte[] ssrfReq = Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n");
        await stream.WriteAsync(ssrfReq, cts.Token);
        await stream.FlushAsync(cts.Token);

        byte[] respBuf = new byte[512];
        int read = await stream.ReadAsync(respBuf, cts.Token);
        string resp = Encoding.ASCII.GetString(respBuf, 0, read);
        Assert.Contains("403 Forbidden", resp, StringComparison.Ordinal);
    }
}
