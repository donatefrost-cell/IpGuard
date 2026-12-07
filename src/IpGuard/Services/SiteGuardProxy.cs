using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace IpGuard.Services;

public sealed record SiteDomainPack(string Id, string Label, IReadOnlyList<string> Domains);

public sealed record SiteAccessDecision(
    bool Allowed,
    string? MatchedDomain,
    string? DetectedIp,
    IReadOnlyList<string> ExpectedIps,
    string? Reason,
    bool IsBrowserPolicyBlock = false);

public sealed record SiteBlockEvent(
    string Host,
    string? MatchedDomain,
    string? DetectedIp,
    IReadOnlyList<string> ExpectedIps,
    string Reason,
    int ClientPid = 0,
    string? ClientProcessName = null,
    bool IsBrowserPolicyBlock = false);

public sealed record SiteAllowEvent(
    string Host,
    string MatchedDomain,
    string DetectedIp,
    int ClientPid,
    string? ClientProcessName,
    bool IsReusedTunnel,
    int TriggerBytes);

public interface ISystemProxyBackend
{
    string? GetAutoConfigUrl();
    bool SetAutoConfigUrl(string? url);
    (bool Enabled, string? ProxyServer) GetManualProxySettings();

    (bool Enabled, string? ProxyServer, string? ProxyOverride) GetFullManualProxySettings()
    {
        (bool enabled, string? server) = GetManualProxySettings();
        return (enabled, server, null);
    }

    bool SetManualProxySettings(bool enabled, string? proxyServer, string? proxyOverride) => false;
}

public sealed class WindowsSystemProxyBackend : ISystemProxyBackend
{
    private const string InternetSettingsPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionRefresh = 37;
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionPerConnectionOption = 75;
    private const int InternetPerConnFlagsUi = 10;
    private const int InternetPerConnProxyServer = 2;
    private const int InternetPerConnProxyBypass = 3;
    private const int InternetPerConnAutoconfigUrl = 4;
    private const uint ProxyTypeDirect = 1;
    private const uint ProxyTypeProxy = 2;
    private const uint ProxyTypeAutoProxyUrl = 4;
    private const uint WmSettingChange = 0x001A;
    private static readonly nint HwndBroadcast = new(0xFFFF);

    public string? GetAutoConfigUrl()
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(InternetSettingsPath, writable: false);
            return key?.GetValue("AutoConfigURL") as string;
        }
        catch
        {
            return null;
        }
    }

    public bool SetAutoConfigUrl(string? url)
    {
        try
        {
            (bool manualEnabled, string? manualServer, string? manualOverride) = GetFullManualProxySettings();
            string? cleanUrl = string.IsNullOrWhiteSpace(url) ? null : url.Trim();

            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(InternetSettingsPath, writable: true)
                                    ?? Registry.CurrentUser.CreateSubKey(InternetSettingsPath, writable: true);
            if (key is null)
            {
                return false;
            }

            if (cleanUrl is null)
            {
                if (key.GetValue("AutoConfigURL") is not null)
                {
                    key.DeleteValue("AutoConfigURL", throwOnMissingValue: false);
                }
            }
            else
            {
                key.SetValue("AutoConfigURL", cleanUrl, RegistryValueKind.String);
            }

            uint flags = ProxyTypeDirect
                | (manualEnabled ? ProxyTypeProxy : 0u)
                | (cleanUrl is not null ? ProxyTypeAutoProxyUrl : 0u);
            ApplyPerConnectionOptions(flags, manualServer, manualOverride, cleanUrl);

            _ = InternetSetOptionW(nint.Zero, InternetOptionSettingsChanged, nint.Zero, 0);
            _ = InternetSetOptionW(nint.Zero, InternetOptionRefresh, nint.Zero, 0);
            _ = SendNotifyMessageW(HwndBroadcast, WmSettingChange, nint.Zero, "InternetSettings");
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void ApplyPerConnectionOptions(uint flags, string? proxyServer, string? proxyBypass, string? autoConfigUrl)
    {
        int optSize = Marshal.SizeOf<INTERNET_PER_CONN_OPTIONW>();
        int listSize = Marshal.SizeOf<INTERNET_PER_CONN_OPTION_LISTW>();
        nint optionsPtr = Marshal.AllocCoTaskMem(optSize * 4);
        nint listPtr = Marshal.AllocCoTaskMem(listSize);
        nint serverPtr = Marshal.StringToCoTaskMemUni(proxyServer ?? string.Empty);
        nint bypassPtr = Marshal.StringToCoTaskMemUni(proxyBypass ?? string.Empty);
        nint urlPtr = Marshal.StringToCoTaskMemUni(autoConfigUrl ?? string.Empty);

        try
        {
            INTERNET_PER_CONN_OPTIONW optFlags = new()
            {
                dwOption = InternetPerConnFlagsUi,
                Value = new INTERNET_PER_CONN_OPTION_VALUE { dwValue = flags }
            };
            INTERNET_PER_CONN_OPTIONW optServer = new()
            {
                dwOption = InternetPerConnProxyServer,
                Value = new INTERNET_PER_CONN_OPTION_VALUE { pszValue = serverPtr }
            };
            INTERNET_PER_CONN_OPTIONW optBypass = new()
            {
                dwOption = InternetPerConnProxyBypass,
                Value = new INTERNET_PER_CONN_OPTION_VALUE { pszValue = bypassPtr }
            };
            INTERNET_PER_CONN_OPTIONW optUrl = new()
            {
                dwOption = InternetPerConnAutoconfigUrl,
                Value = new INTERNET_PER_CONN_OPTION_VALUE { pszValue = urlPtr }
            };

            Marshal.StructureToPtr(optFlags, optionsPtr, false);
            Marshal.StructureToPtr(optServer, optionsPtr + optSize, false);
            Marshal.StructureToPtr(optBypass, optionsPtr + (optSize * 2), false);
            Marshal.StructureToPtr(optUrl, optionsPtr + (optSize * 3), false);

            INTERNET_PER_CONN_OPTION_LISTW list = new()
            {
                dwSize = (uint)listSize,
                pszConnection = nint.Zero,
                dwOptionCount = 4,
                dwOptionError = 0,
                pOptions = optionsPtr
            };
            Marshal.StructureToPtr(list, listPtr, false);

            _ = InternetSetOptionW(nint.Zero, InternetOptionPerConnectionOption, listPtr, listSize);
        }
        finally
        {
            Marshal.FreeCoTaskMem(serverPtr);
            Marshal.FreeCoTaskMem(bypassPtr);
            Marshal.FreeCoTaskMem(urlPtr);
            Marshal.FreeCoTaskMem(optionsPtr);
            Marshal.FreeCoTaskMem(listPtr);
        }
    }

    public (bool Enabled, string? ProxyServer, string? ProxyOverride) GetFullManualProxySettings()
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(InternetSettingsPath, writable: false);
            if (key is null)
            {
                return (false, null, null);
            }

            int enabled = key.GetValue("ProxyEnable") is int v ? v : 0;
            string? server = key.GetValue("ProxyServer") as string;
            string? over = key.GetValue("ProxyOverride") as string;
            return (enabled != 0 && !string.IsNullOrWhiteSpace(server), server, over);
        }
        catch
        {
            return (false, null, null);
        }
    }

    public bool SetManualProxySettings(bool enabled, string? proxyServer, string? proxyOverride)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(InternetSettingsPath, writable: true)
                                    ?? Registry.CurrentUser.CreateSubKey(InternetSettingsPath, writable: true);
            if (key is null)
            {
                return false;
            }

            string? cleanServer = string.IsNullOrWhiteSpace(proxyServer) ? null : proxyServer.Trim();
            string? cleanOverride = string.IsNullOrWhiteSpace(proxyOverride) ? null : proxyOverride.Trim();
            bool finalEnabled = enabled && !string.IsNullOrWhiteSpace(cleanServer);

            key.SetValue("ProxyEnable", finalEnabled ? 1 : 0, RegistryValueKind.DWord);
            if (cleanServer is null)
            {
                key.DeleteValue("ProxyServer", throwOnMissingValue: false);
            }
            else
            {
                key.SetValue("ProxyServer", cleanServer, RegistryValueKind.String);
            }

            if (cleanOverride is null)
            {
                key.DeleteValue("ProxyOverride", throwOnMissingValue: false);
            }
            else
            {
                key.SetValue("ProxyOverride", cleanOverride, RegistryValueKind.String);
            }

            string? autoConfigUrl = key.GetValue("AutoConfigURL") as string;
            string? cleanAutoUrl = string.IsNullOrWhiteSpace(autoConfigUrl) ? null : autoConfigUrl.Trim();
            uint flags = ProxyTypeDirect
                | (finalEnabled ? ProxyTypeProxy : 0u)
                | (cleanAutoUrl is not null ? ProxyTypeAutoProxyUrl : 0u);
            ApplyPerConnectionOptions(flags, cleanServer, cleanOverride, cleanAutoUrl);

            _ = InternetSetOptionW(nint.Zero, InternetOptionSettingsChanged, nint.Zero, 0);
            _ = InternetSetOptionW(nint.Zero, InternetOptionRefresh, nint.Zero, 0);
            _ = SendNotifyMessageW(HwndBroadcast, WmSettingChange, nint.Zero, "InternetSettings");
            return true;
        }
        catch
        {
            return false;
        }
    }

    public (bool Enabled, string? ProxyServer) GetManualProxySettings()
    {
        (bool enabled, string? server, _) = GetFullManualProxySettings();
        return (enabled, server);
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct INTERNET_PER_CONN_OPTION_VALUE
    {
        [FieldOffset(0)] public uint dwValue;
        [FieldOffset(0)] public nint pszValue;
        [FieldOffset(0)] public long ftValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct INTERNET_PER_CONN_OPTIONW
    {
        public uint dwOption;
        public INTERNET_PER_CONN_OPTION_VALUE Value;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct INTERNET_PER_CONN_OPTION_LISTW
    {
        public uint dwSize;
        public nint pszConnection;
        public uint dwOptionCount;
        public uint dwOptionError;
        public nint pOptions;
    }

    [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetSetOptionW(nint hInternet, int dwOption, nint lpBuffer, int dwBufferLength);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SendNotifyMessageW(nint hWnd, uint msg, nint wParam, string lParam);
}

public sealed partial class SiteGuardProxy : IDisposable
{
    public const int DefaultPreferredPort = 47821;
    public const string BridgeProxyOverride = "localhost;127.0.0.1;[::1];<local>";
    private const int MaxHeaderBytes = 16 * 1024;
    private const int MaxConcurrentConnections = 512;
    private static readonly TimeSpan IoTimeout = TimeSpan.FromSeconds(10);
    private volatile bool _failClosedUpstream;

    public void SetFailClosedUpstream(bool failClosed)
    {
        int? bumpedVer = null;
        int port;
        lock (_configLock)
        {
            if (_failClosedUpstream == failClosed)
            {
                return;
            }

            _failClosedUpstream = failClosed;
            if (IsRunning && ListenPort > 0)
            {
                _pacVersion++;
                bumpedVer = _pacVersion;
            }

            port = ListenPort;
        }

        if (bumpedVer.HasValue && port > 0)
        {
            string? current = _backend.GetAutoConfigUrl();
            if (IsOwnedPacUrl(current))
            {
                _ = _backend.SetAutoConfigUrl($"http://127.0.0.1:{port}/proxy.pac?v={bumpedVer.Value}");
            }
        }
    }

    public static readonly IReadOnlyList<SiteDomainPack> BuiltInPacks =
    [
        new("claude", "Claude (Anthropic)", ["claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com", "anthropic.dev"]),
        new("chatgpt", "ChatGPT / OpenAI", ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "sora.com"]),
        new("gemini", "Google Gemini", ["gemini.google.com", "aistudio.google.com", "labs.google", "notebooklm.google.com"]),
        new("telegram", "Telegram Web", ["telegram.org", "t.me", "telegram.me", "tdesktop.com"]),
        new("x", "X / Twitter", ["x.com", "twitter.com", "twimg.com", "t.co"]),
        new("discord", "Discord", ["discord.com", "discord.gg", "discordapp.com", "discordapp.net"]),
        new("meta", "Instagram / Meta", ["instagram.com", "cdninstagram.com", "threads.net", "facebook.com", "fbcdn.net"]),
        new("ai_other", "Grok / Perplexity / Cursor", ["grok.com", "x.ai", "perplexity.ai", "cursor.com", "cursor.sh"])
    ];

    public static readonly IReadOnlySet<string> ExcludedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "localhost",
        "api.ipify.org",
        "api4.ipify.org",
        "icanhazip.com",
        "ipv4.icanhazip.com",
        "ifconfig.me",
        "checkip.amazonaws.com",
        "ipwho.is",
        "ip-api.com"
    };

    [GeneratedRegex(@"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")]
    private static partial Regex ValidDomainRegex();

    private sealed class ActiveTunnelState
    {
        public required CancellationTokenSource Cts { get; init; }
        public required string Host { get; init; }
        public required string MatchedDomain { get; init; }
        public int ClientPid { get; init; }
        public string? ClientProcessName { get; init; }
        public bool IsLongLived { get; init; }
        public long LastClientWriteTicks;
        public long LastServerWriteTicks;
        public long LastActivityTicks;
        public long LastVerifiedTicks;
        public int AwaitingServerReply;
    }

    private static readonly HashSet<string> BrowserProcessStems = new(StringComparer.OrdinalIgnoreCase)
    {
        "browser",
        "chrome",
        "msedge",
        "firefox",
        "brave",
        "opera",
        "vivaldi",
        "arc",
        "waterfox",
        "librewolf",
        "zen",
        "yandex"
    };

    private static readonly TimeSpan SlowRequestThinkingTimeout = TimeSpan.FromSeconds(180);

    private readonly Func<string, string?, CancellationToken, Task<SiteAccessDecision>> _verifyAccessWithProcessAsync;
    private readonly ISystemProxyBackend _backend;
    private readonly int _preferredPort;
    private readonly Func<string, int, CancellationToken, Task<Stream>>? _outboundStreamFactory;
    private readonly TimeSpan _idleTunnelTimeout;
    private readonly TimeSpan _webSocketIdleTimeout;
    private readonly TimeSpan _reverifyIdleThreshold;
    private readonly Func<int, (int Pid, string? ProcessName)>? _clientProcessResolver;
    private readonly Func<DateTime> _utcNow;

    private readonly object _configLock = new();
    private readonly object _tunnelNotifyLock = new();
    private readonly SemaphoreSlim _connectionSlots = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly ConcurrentDictionary<long, ActiveTunnelState> _activeTunnels = new();

    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptTask;
    private Timer? _idleReaperTimer;
    private List<string> _guardedDomains = [];
    private int _pacVersion;
    private long _nextTunnelId;
    private bool _disposed;

    public int ListenPort { get; private set; }
    public bool IsRunning => _listener is not null && !_disposed;
    public int ActiveTunnelCount => _activeTunnels.Count;

    public event Action<SiteBlockEvent>? SiteBlocked;
    public event Action<string, string, string>? SiteAllowed;
    public event Action<SiteAllowEvent>? SiteAllowedDetailed;
    public event Action<int>? ActiveTunnelCountChanged;

    private static readonly ConcurrentDictionary<int, (string? Name, long ExpireTicks)> PidNameCache = new();
    private static readonly object TcpTableCacheLock = new();
    private static Dictionary<(int LocalPort, int RemotePort), int> _cachedTcpMap = new();
    private static long _cachedTcpMapTicks;

    public SiteGuardProxy(
        Func<string, CancellationToken, Task<SiteAccessDecision>> verifyAccessAsync,
        ISystemProxyBackend? backend = null,
        int preferredPort = DefaultPreferredPort,
        Func<string, int, CancellationToken, Task<Stream>>? outboundStreamFactory = null,
        TimeSpan? idleTunnelTimeout = null,
        TimeSpan? webSocketIdleTimeout = null,
        TimeSpan? reverifyIdleThreshold = null,
        Func<int, (int Pid, string? ProcessName)>? clientProcessResolver = null,
        Func<DateTime>? utcNow = null)
        : this(
            (host, _, ct) => verifyAccessAsync(host, ct),
            backend,
            preferredPort,
            outboundStreamFactory,
            idleTunnelTimeout,
            webSocketIdleTimeout,
            reverifyIdleThreshold,
            clientProcessResolver,
            utcNow)
    {
    }

    public SiteGuardProxy(
        Func<string, string?, CancellationToken, Task<SiteAccessDecision>> verifyAccessWithProcessAsync,
        ISystemProxyBackend? backend = null,
        int preferredPort = DefaultPreferredPort,
        Func<string, int, CancellationToken, Task<Stream>>? outboundStreamFactory = null,
        TimeSpan? idleTunnelTimeout = null,
        TimeSpan? webSocketIdleTimeout = null,
        TimeSpan? reverifyIdleThreshold = null,
        Func<int, (int Pid, string? ProcessName)>? clientProcessResolver = null,
        Func<DateTime>? utcNow = null)
    {
        _verifyAccessWithProcessAsync = verifyAccessWithProcessAsync ?? throw new ArgumentNullException(nameof(verifyAccessWithProcessAsync));
        _backend = backend ?? new WindowsSystemProxyBackend();
        _preferredPort = preferredPort;
        _outboundStreamFactory = outboundStreamFactory;
        _idleTunnelTimeout = idleTunnelTimeout ?? TimeSpan.FromSeconds(30);
        _webSocketIdleTimeout = webSocketIdleTimeout ?? TimeSpan.FromSeconds(300);
        _reverifyIdleThreshold = reverifyIdleThreshold ?? TimeSpan.FromSeconds(5);
        _clientProcessResolver = clientProcessResolver;
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
    }

    public static bool IsBlankOrNewTabTitle(string? title)
    {
        if (string.IsNullOrWhiteSpace(title))
        {
            return true;
        }

        string lower = title.Trim().ToLowerInvariant();
        return lower.Contains("новая вкладка", StringComparison.Ordinal) ||
               lower.Contains("new tab", StringComparison.Ordinal) ||
               lower.Contains("быстрый доступ", StringComparison.Ordinal) ||
               lower.Contains("start page", StringComparison.Ordinal) ||
               lower.Contains("about:blank", StringComparison.Ordinal) ||
               lower.Contains("безымянная", StringComparison.Ordinal) ||
               lower.Contains("untitled", StringComparison.Ordinal);
    }

    public static bool DoesWindowTitleMatchDomain(string? windowTitle, string? domain)
    {
        if (string.IsNullOrWhiteSpace(windowTitle) || string.IsNullOrWhiteSpace(domain))
        {
            return false;
        }

        string norm = NormalizeDomain(domain) ?? domain.Trim().ToLowerInvariant();
        if (windowTitle.Contains(norm, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string[] keywords = norm switch
        {
            "claude.ai" or "anthropic.com" or "claude.com" or "claudeusercontent.com" or "anthropic.dev"
                => ["claude", "anthropic"],
            "chatgpt.com" or "openai.com" or "oaistatic.com" or "oaiusercontent.com"
                => ["chatgpt", "openai"],
            "sora.com" => ["sora", "openai"],
            "gemini.google.com" => ["gemini"],
            "aistudio.google.com" => ["ai studio", "aistudio"],
            "notebooklm.google.com" => ["notebooklm"],
            "labs.google" => ["labs.google", "google labs"],
            "telegram.org" or "t.me" or "telegram.me" or "tdesktop.com"
                => ["telegram"],
            "x.com" or "twitter.com" or "twimg.com" or "t.co"
                => [" / x", "twitter", "x.com"],
            "discord.com" or "discord.gg" or "discordapp.com" or "discordapp.net"
                => ["discord"],
            "instagram.com" or "cdninstagram.com" => ["instagram"],
            "threads.net" => ["threads"],
            "facebook.com" or "fbcdn.net" => ["facebook"],
            "grok.com" or "x.ai" => ["grok", "x.ai"],
            "perplexity.ai" => ["perplexity"],
            "cursor.com" or "cursor.sh" => ["cursor"],
            _ => []
        };

        foreach (string kw in keywords)
        {
            if (windowTitle.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        string[] labels = norm.Split('.', StringSplitOptions.RemoveEmptyEntries);
        string? primary = labels.Length >= 3 ? labels[0] : (labels.Length >= 2 ? labels[^2] : null);
        if (primary is { Length: >= 4 } &&
            primary is not ("google" or "co" or "com" or "org" or "net" or "cdn" or "api"))
        {
            return windowTitle.Contains(primary, StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    public static bool IsBrowserProcessName(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName))
        {
            return true;
        }

        string stem = Path.GetFileNameWithoutExtension(processName.Trim());
        return BrowserProcessStems.Contains(stem);
    }

    public static bool IsLongLivedSocketHost(string host, string? matchedDomain)
    {
        string? normHost = NormalizeHostOnly(host);
        if (normHost is null)
        {
            return false;
        }

        if (matchedDomain is "discord.com" or "discord.gg" or "discordapp.com" or "discordapp.net" or
            "telegram.org" or "t.me" or "telegram.me")
        {
            return true;
        }

        return normHost.StartsWith("ws.", StringComparison.Ordinal) ||
               normHost.StartsWith("wss.", StringComparison.Ordinal) ||
               normHost.StartsWith("gateway.", StringComparison.Ordinal) ||
               normHost.StartsWith("realtime.", StringComparison.Ordinal) ||
               normHost.StartsWith("socket.", StringComparison.Ordinal) ||
               normHost.StartsWith("stream.", StringComparison.Ordinal) ||
               normHost.StartsWith("events.", StringComparison.Ordinal);
    }

    public static string? NormalizeDomain(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string candidate = raw.Trim().ToLowerInvariant();

        int schemeIdx = candidate.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx >= 0)
        {
            candidate = candidate[(schemeIdx + 3)..];
        }

        int slashIdx = candidate.IndexOfAny(['/', '?', '#']);
        if (slashIdx >= 0)
        {
            candidate = candidate[..slashIdx];
        }

        int atIdx = candidate.IndexOf('@');
        if (atIdx >= 0)
        {
            candidate = candidate[(atIdx + 1)..];
        }

        if (candidate.StartsWith("*.", StringComparison.Ordinal))
        {
            candidate = candidate[2..];
        }

        if (candidate.StartsWith("www.", StringComparison.Ordinal) && candidate.Length > 4)
        {
            candidate = candidate[4..];
        }

        int colonIdx = candidate.IndexOf(':');
        if (colonIdx > 0)
        {
            candidate = candidate[..colonIdx];
        }

        candidate = candidate.Trim('.');
        if (candidate.Length is < 3 or > 253)
        {
            return null;
        }

        if (IPAddress.TryParse(candidate, out _) ||
            ExcludedHosts.Contains(candidate) ||
            candidate.EndsWith(".local", StringComparison.Ordinal))
        {
            return null;
        }

        return ValidDomainRegex().IsMatch(candidate) ? candidate : null;
    }

    public static string? MatchGuardedDomain(string? host, IEnumerable<string> guardedDomains)
    {
        string? normalizedHost = NormalizeHostOnly(host);
        if (normalizedHost is null ||
            ExcludedHosts.Contains(normalizedHost) ||
            IPAddress.TryParse(normalizedHost, out _))
        {
            return null;
        }

        foreach (string rawDomain in guardedDomains)
        {
            string? domain = NormalizeDomain(rawDomain);
            if (domain is null)
            {
                continue;
            }

            if (string.Equals(normalizedHost, domain, StringComparison.Ordinal) ||
                normalizedHost.EndsWith("." + domain, StringComparison.Ordinal))
            {
                return domain;
            }
        }

        return null;
    }

    public static bool IsOwnedPacUrl(string? url) =>
        !string.IsNullOrWhiteSpace(url) &&
        url.StartsWith("http://127.0.0.1:", StringComparison.OrdinalIgnoreCase) &&
        url.Contains("/proxy.pac", StringComparison.OrdinalIgnoreCase);

    public static bool TryParseUpstreamHttpProxy(
        string? proxyServer,
        int ownPort,
        out string upstreamHost,
        out int upstreamPort)
    {
        upstreamHost = string.Empty;
        upstreamPort = 0;

        if (string.IsNullOrWhiteSpace(proxyServer))
        {
            return false;
        }

        string trimmed = proxyServer.Trim();
        string? selected = null;
        if (trimmed.Contains('='))
        {
            foreach (string part in trimmed.Split(';', StringSplitOptions.RemoveEmptyEntries))
            {
                string kv = part.Trim();
                if (kv.StartsWith("https=", StringComparison.OrdinalIgnoreCase))
                {
                    selected = kv[6..].Trim();
                    break;
                }

                if (kv.StartsWith("http=", StringComparison.OrdinalIgnoreCase))
                {
                    selected = kv[5..].Trim();
                }
            }
        }
        else if (!trimmed.StartsWith("socks=", StringComparison.OrdinalIgnoreCase))
        {
            selected = trimmed;
        }

        if (string.IsNullOrWhiteSpace(selected) || !TrySplitHostPort(selected, 8080, out string host, out int port))
        {
            return false;
        }

        if (port == ownPort &&
            (string.Equals(host, "127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        upstreamHost = host;
        upstreamPort = port;
        return true;
    }

    public static string BuildPacScript(
        IEnumerable<string> domains,
        int port,
        string? upstreamProxyHostPort = null,
        bool failClosedUpstream = false)
    {
        List<string> normalized = domains
            .Select(NormalizeDomain)
            .Where(d => d is not null)
            .Select(d => d!)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        StringBuilder sb = new();
        sb.AppendLine("function FindProxyForURL(url, host) {");
        sb.AppendLine("  var h = (host || \"\").toLowerCase().replace(/\\.+$/, \"\");");
        sb.AppendLine("  if (h === \"127.0.0.1\" || h === \"::1\" || h === \"localhost\" ||");
        sb.AppendLine("      h === \"api.ipify.org\" || h === \"api4.ipify.org\" ||");
        sb.AppendLine("      h === \"icanhazip.com\" || h === \"ipv4.icanhazip.com\" ||");
        sb.AppendLine("      h === \"ifconfig.me\" || h === \"checkip.amazonaws.com\" ||");
        sb.AppendLine("      h === \"ipwho.is\" || h === \"ip-api.com\") {");
        sb.AppendLine("    return \"DIRECT\";");
        sb.AppendLine("  }");

        foreach (string domain in normalized)
        {
            sb.Append("  if (h === \"").Append(domain).Append("\" || dnsDomainIs(h, \".").Append(domain).Append("\")) { return \"PROXY 127.0.0.1:")
              .Append(port).AppendLine("\"; }");
        }

        if (!string.IsNullOrWhiteSpace(upstreamProxyHostPort))
        {
            string safeUpstream = upstreamProxyHostPort.Replace("\"", string.Empty, StringComparison.Ordinal)
                                                       .Replace("\r", string.Empty, StringComparison.Ordinal)
                                                       .Replace("\n", string.Empty, StringComparison.Ordinal);
            sb.Append("  return \"PROXY ").Append(safeUpstream)
              .AppendLine(failClosedUpstream ? "\";" : "; DIRECT\";");
        }
        else
        {
            sb.AppendLine("  return \"DIRECT\";");
        }

        sb.AppendLine("}");
        return sb.ToString();
    }

    public static bool IsOwnedBridgeProxyServer(string? server) =>
        !string.IsNullOrWhiteSpace(server) &&
        server.Trim().StartsWith("127.0.0.1:", StringComparison.OrdinalIgnoreCase);

    public static bool ApplyOwnedBridgeSystemProxy(
        bool enable,
        string? bridgeHostPort,
        ref bool ownedManualProxy,
        ref bool previousEnabled,
        ref string? previousServer,
        ref string? previousOverride,
        ISystemProxyBackend? backend = null)
    {
        if (!enable || string.IsNullOrWhiteSpace(bridgeHostPort))
        {
            return CleanupOwnedSystemProxy(ref ownedManualProxy, ref previousEnabled, ref previousServer, ref previousOverride, backend);
        }

        ISystemProxyBackend proxyBackend = backend ?? new WindowsSystemProxyBackend();
        (bool curEnabled, string? curServer, string? curOverride) = proxyBackend.GetFullManualProxySettings();

        if (!ownedManualProxy && !IsOwnedBridgeProxyServer(curServer))
        {
            previousEnabled = curEnabled;
            previousServer = curServer;
            previousOverride = curOverride;
        }

        string target = bridgeHostPort.Trim();
        if (curEnabled &&
            string.Equals(curServer, target, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(curOverride, BridgeProxyOverride, StringComparison.OrdinalIgnoreCase))
        {
            ownedManualProxy = true;
            return true;
        }

        bool ok = proxyBackend.SetManualProxySettings(true, target, BridgeProxyOverride);
        if (ok)
        {
            ownedManualProxy = true;
        }

        return ok;
    }

    public static bool CleanupOwnedSystemProxy(
        ref bool ownedManualProxy,
        ref bool previousEnabled,
        ref string? previousServer,
        ref string? previousOverride,
        ISystemProxyBackend? backend = null)
    {
        ISystemProxyBackend proxyBackend = backend ?? new WindowsSystemProxyBackend();
        (bool curEnabled, string? curServer, string? curOverride) = proxyBackend.GetFullManualProxySettings();

        bool looksOwnedOrCrashLeftover = ownedManualProxy ||
            string.Equals(curServer?.Trim(), $"127.0.0.1:{LocalVpsBridgeManager.PreferredHttpPort}", StringComparison.OrdinalIgnoreCase);
        if (!looksOwnedOrCrashLeftover)
        {
            return false;
        }

        bool restoreEnabled = ownedManualProxy && previousEnabled && !IsOwnedBridgeProxyServer(previousServer);
        string? restoreServer = ownedManualProxy && !IsOwnedBridgeProxyServer(previousServer) ? previousServer : null;
        string? restoreOverride = ownedManualProxy && !IsOwnedBridgeProxyServer(previousServer) ? previousOverride : null;

        bool alreadyClean = curEnabled == restoreEnabled &&
                            string.Equals(curServer, restoreServer, StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(curOverride, restoreOverride, StringComparison.OrdinalIgnoreCase);
        if (alreadyClean)
        {
            ownedManualProxy = false;
            previousEnabled = false;
            previousServer = null;
            previousOverride = null;
            return true;
        }

        bool ok = proxyBackend.SetManualProxySettings(restoreEnabled, restoreServer, restoreOverride);
        if (ok)
        {
            ownedManualProxy = false;
            previousEnabled = false;
            previousServer = null;
            previousOverride = null;
        }

        return ok;
    }

    public static bool CleanupOwnedSystemPac(
        ref bool ownedAutoConfigUrl,
        ref string? previousAutoConfigUrl,
        ISystemProxyBackend? backend = null)
    {
        ISystemProxyBackend proxyBackend = backend ?? new WindowsSystemProxyBackend();
        string? current = proxyBackend.GetAutoConfigUrl();
        if (!ownedAutoConfigUrl && !IsOwnedPacUrl(current))
        {
            return false;
        }

        string? restoreUrl = !string.IsNullOrWhiteSpace(previousAutoConfigUrl) && !IsOwnedPacUrl(previousAutoConfigUrl)
            ? previousAutoConfigUrl
            : null;

        if (string.Equals(current, restoreUrl, StringComparison.OrdinalIgnoreCase))
        {
            ownedAutoConfigUrl = false;
            previousAutoConfigUrl = null;
            return true;
        }

        bool ok = proxyBackend.SetAutoConfigUrl(restoreUrl);
        if (ok)
        {
            ownedAutoConfigUrl = false;
            previousAutoConfigUrl = null;
        }

        return ok;
    }

    public void Start()
    {
        if (_disposed || _listener is not null)
        {
            return;
        }

        TcpListener listener;
        try
        {
            listener = new TcpListener(IPAddress.Loopback, _preferredPort);
            listener.Start();
        }
        catch (SocketException)
        {
            listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
        }

        ListenPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        _listener = listener;
        _cts = new CancellationTokenSource();
        _acceptTask = Task.Run(() => AcceptLoopAsync(listener, _cts.Token));

        int reaperPeriodMs = Math.Clamp((int)(_idleTunnelTimeout.TotalMilliseconds / 3), 50, 2000);
        _idleReaperTimer = new Timer(_ => ReapIdleTunnels(), null, reaperPeriodMs, reaperPeriodMs);
    }

    public void ApplyConfiguration(
        bool active,
        IEnumerable<string> domains,
        ref bool ownedAutoConfigUrl,
        ref string? previousAutoConfigUrl)
    {
        List<string> nextDomains = domains
            .Select(NormalizeDomain)
            .Where(d => d is not null)
            .Select(d => d!)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        bool domainsChanged;
        int ver;
        lock (_configLock)
        {
            domainsChanged = !_guardedDomains.SequenceEqual(nextDomains, StringComparer.Ordinal);
            if (domainsChanged)
            {
                _guardedDomains = nextDomains;
                _pacVersion++;
            }

            ver = Math.Max(1, _pacVersion);
        }

        if (!active || nextDomains.Count == 0)
        {
            CloseAllActiveTunnels();
            CleanupOwnedSystemPac(ref ownedAutoConfigUrl, ref previousAutoConfigUrl, _backend);
            return;
        }

        if (!_disposed && _listener is null)
        {
            Start();
        }

        string? existingPac = _backend.GetAutoConfigUrl();
        if (!IsOwnedPacUrl(existingPac))
        {
            previousAutoConfigUrl = existingPac;
        }

        string targetPacUrl = ver <= 1
            ? $"http://127.0.0.1:{ListenPort}/proxy.pac"
            : $"http://127.0.0.1:{ListenPort}/proxy.pac?v={ver}";
        bool alreadyPointsToOurListener = string.Equals(existingPac, targetPacUrl, StringComparison.OrdinalIgnoreCase);
        if (!alreadyPointsToOurListener || domainsChanged)
        {
            if (_backend.SetAutoConfigUrl(targetPacUrl))
            {
                ownedAutoConfigUrl = true;
            }
        }
        else if (!ownedAutoConfigUrl)
        {
            ownedAutoConfigUrl = true;
        }
    }

    public void CloseAllActiveTunnels()
    {
        foreach (KeyValuePair<long, ActiveTunnelState> entry in _activeTunnels)
        {
            try
            {
                entry.Value.Cts.Cancel();
            }
            catch
            {
                // Ignore cancellation race during tunnel teardown.
            }
        }
    }

    public void CloseTunnelsExceptProcesses(IReadOnlySet<string> keepProcessNames)
    {
        ArgumentNullException.ThrowIfNull(keepProcessNames);
        foreach (KeyValuePair<long, ActiveTunnelState> entry in _activeTunnels)
        {
            string? procName = entry.Value.ClientProcessName;
            if (!string.IsNullOrWhiteSpace(procName) && keepProcessNames.Contains(procName))
            {
                continue;
            }

            try
            {
                entry.Value.Cts.Cancel();
            }
            catch
            {
                // Ignore cancellation race during tunnel teardown.
            }
        }
    }

    private void ReapIdleTunnels()
    {
        if (_disposed || _activeTunnels.IsEmpty)
        {
            return;
        }

        long nowTicks = _utcNow().Ticks;
        long thinkingLimitTicks = SlowRequestThinkingTimeout.Ticks;

        foreach (KeyValuePair<long, ActiveTunnelState> entry in _activeTunnels)
        {
            ActiveTunnelState tunnel = entry.Value;
            long lastClient = Interlocked.Read(ref tunnel.LastClientWriteTicks);

            if (Volatile.Read(ref tunnel.AwaitingServerReply) == 1)
            {
                // Client is waiting for a server reply (e.g., slow AI thinking/TTFB): never reap prematurely.
                if (nowTicks - lastClient >= thinkingLimitTicks)
                {
                    try
                    {
                        tunnel.Cts.Cancel();
                    }
                    catch
                    {
                        // Ignore race during shutdown.
                    }
                }

                continue;
            }

            long lastActivity = Interlocked.Read(ref tunnel.LastActivityTicks);
            long idleLimitTicks = tunnel.IsLongLived ? _webSocketIdleTimeout.Ticks : _idleTunnelTimeout.Ticks;
            if (nowTicks - lastActivity >= idleLimitTicks)
            {
                try
                {
                    tunnel.Cts.Cancel();
                }
                catch
                {
                    // Ignore race during shutdown.
                }
            }
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
                continue;
            }

            if (!await _connectionSlots.WaitAsync(0, ct).ConfigureAwait(false))
            {
                client.Dispose();
                continue;
            }

            _ = Task.Run(async () =>
            {
                try
                {
                    await HandleClientAsync(client, ct).ConfigureAwait(false);
                }
                catch
                {
                    // Keep listener resilient on abrupt client disconnects.
                }
                finally
                {
                    client.Dispose();
                    _connectionSlots.Release();
                }
            }, CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        ConfigureRelaySocket(client.Client);
        int clientLocalPort = (client.Client.RemoteEndPoint as IPEndPoint)?.Port ?? 0;
        using NetworkStream clientStream = client.GetStream();

        (string? headerText, byte[] leftover) = await ReadHttpHeaderAsync(clientStream, ct).ConfigureAwait(false);
        if (string.IsNullOrEmpty(headerText))
        {
            return;
        }

        string[] lines = headerText.Split("\r\n", StringSplitOptions.None);
        string[] parts = lines[0].Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            await SendSimpleResponseAsync(clientStream, "400 Bad Request", "Bad request.", ct).ConfigureAwait(false);
            return;
        }

        string method = parts[0].ToUpperInvariant();
        string target = parts[1];

        if ((method == "GET" || method == "HEAD") && IsPacRequestTarget(target))
        {
            await ServePacResponseAsync(clientStream, includeBody: method == "GET", ct).ConfigureAwait(false);
            return;
        }

        if (method == "CONNECT")
        {
            await HandleConnectAsync(clientStream, target, clientLocalPort, ct).ConfigureAwait(false);
            return;
        }

        await HandlePlainHttpAsync(clientStream, method, target, lines, leftover, clientLocalPort, ct).ConfigureAwait(false);
    }

    private static bool IsPacRequestTarget(string target)
    {
        if (target.StartsWith("/proxy.pac", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (Uri.TryCreate(target, UriKind.Absolute, out Uri? uri) &&
            (string.Equals(uri.Host, "127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
             string.Equals(uri.Host, "localhost", StringComparison.OrdinalIgnoreCase)) &&
            uri.AbsolutePath.Equals("/proxy.pac", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private async Task ServePacResponseAsync(Stream clientStream, bool includeBody, CancellationToken ct)
    {
        List<string> domainsSnapshot;
        lock (_configLock)
        {
            domainsSnapshot = [.. _guardedDomains];
        }

        (bool manualEnabled, string? manualServer) = _backend.GetManualProxySettings();
        string? upstream = manualEnabled && TryParseUpstreamHttpProxy(manualServer, ListenPort, out string upHost, out int upPort)
            ? $"{upHost}:{upPort}"
            : null;

        string pacBody = BuildPacScript(domainsSnapshot, ListenPort, upstream, _failClosedUpstream);
        byte[] bodyBytes = Encoding.ASCII.GetBytes(pacBody);
        string header =
            "HTTP/1.1 200 OK\r\n" +
            "Content-Type: application/x-ns-proxy-autoconfig\r\n" +
            $"Content-Length: {bodyBytes.Length}\r\n" +
            "Cache-Control: no-store, no-cache, must-revalidate\r\n" +
            "Pragma: no-cache\r\n" +
            "Connection: close\r\n\r\n";

        await clientStream.WriteAsync(Encoding.ASCII.GetBytes(header), ct).ConfigureAwait(false);
        if (includeBody)
        {
            await clientStream.WriteAsync(bodyBytes, ct).ConfigureAwait(false);
        }

        await clientStream.FlushAsync(ct).ConfigureAwait(false);
    }

    private async Task HandleConnectAsync(Stream clientStream, string target, int clientLocalPort, CancellationToken ct)
    {
        if (!TrySplitHostPort(target, 443, out string host, out int port))
        {
            await SendSimpleResponseAsync(clientStream, "400 Bad Request", "Invalid CONNECT host.", ct).ConfigureAwait(false);
            return;
        }

        string? matchedDomain = MatchDomainSnapshot(host);
        if (matchedDomain is null)
        {
            await SendSimpleResponseAsync(clientStream, "403 Forbidden", "Host is not in IpGuard guarded domain list.", ct).ConfigureAwait(false);
            return;
        }

        (int clientPid, string? clientProcessName) = ResolveClientProcess(clientLocalPort);

        SiteAccessDecision decision = await _verifyAccessWithProcessAsync(host, clientProcessName, ct).ConfigureAwait(false);
        if (!decision.Allowed)
        {
            RaiseSiteBlocked(host, decision, clientPid, clientProcessName);
            await SendSimpleResponseAsync(clientStream, "403 Forbidden", "IpGuard blocked access: IP verification failed.", ct).ConfigureAwait(false);
            return;
        }

        string resolvedDomain = decision.MatchedDomain ?? matchedDomain;
        string detectedIp = decision.DetectedIp ?? "?";
        RaiseSiteAllowed(host, resolvedDomain, detectedIp, clientPid, clientProcessName, isReusedTunnel: false, triggerBytes: 0);

        using Stream? remoteStream = await OpenOutboundStreamAsync(host, port, ct).ConfigureAwait(false);
        if (remoteStream is null)
        {
            await SendSimpleResponseAsync(clientStream, "502 Bad Gateway", "Unable to reach target server.", ct).ConfigureAwait(false);
            return;
        }

        bool isBrowserClient = IsBrowserProcessName(clientProcessName);
        long tunnelId = Interlocked.Increment(ref _nextTunnelId);
        using CancellationTokenSource tunnelCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        long nowTicks = _utcNow().Ticks;
        ActiveTunnelState tunnelState = new()
        {
            Cts = tunnelCts,
            Host = host,
            MatchedDomain = resolvedDomain,
            ClientPid = clientPid,
            ClientProcessName = clientProcessName,
            IsLongLived = !isBrowserClient || IsLongLivedSocketHost(host, resolvedDomain),
            LastClientWriteTicks = nowTicks,
            LastServerWriteTicks = nowTicks,
            LastActivityTicks = nowTicks,
            LastVerifiedTicks = nowTicks
        };
        TrackTunnelStart(tunnelId, tunnelState);

        try
        {
            byte[] established = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\nProxy-Agent: IpGuard\r\n\r\n");
            await clientStream.WriteAsync(established, tunnelCts.Token).ConfigureAwait(false);
            await clientStream.FlushAsync(tunnelCts.Token).ConfigureAwait(false);

            Task up = RelayAsync(clientStream, remoteStream, tunnelCts, cancelPeerOnEof: true, tunnelState, isClientToServer: true, allowReverify: isBrowserClient);
            Task down = RelayAsync(remoteStream, clientStream, tunnelCts, cancelPeerOnEof: true, tunnelState, isClientToServer: false, allowReverify: false);
            await Task.WhenAll(up, down).ConfigureAwait(false);
        }
        finally
        {
            TrackTunnelEnd(tunnelId);
        }
    }

    private async Task HandlePlainHttpAsync(
        Stream clientStream,
        string method,
        string target,
        string[] headerLines,
        byte[] leftover,
        int clientLocalPort,
        CancellationToken ct)
    {
        if (!Uri.TryCreate(target, UriKind.Absolute, out Uri? uri) ||
            string.IsNullOrWhiteSpace(uri.Host))
        {
            await SendSimpleResponseAsync(clientStream, "400 Bad Request", "Expected absolute HTTP URL.", ct).ConfigureAwait(false);
            return;
        }

        string? matchedDomain = MatchDomainSnapshot(uri.Host);
        if (matchedDomain is null)
        {
            await SendSimpleResponseAsync(clientStream, "403 Forbidden", "Host is not in IpGuard guarded domain list.", ct).ConfigureAwait(false);
            return;
        }

        (int clientPid, string? clientProcessName) = ResolveClientProcess(clientLocalPort);

        SiteAccessDecision decision = await _verifyAccessWithProcessAsync(uri.Host, clientProcessName, ct).ConfigureAwait(false);
        if (!decision.Allowed)
        {
            RaiseSiteBlocked(uri.Host, decision, clientPid, clientProcessName);
            await SendBlockedHtmlResponseAsync(clientStream, uri.Host, decision, ct).ConfigureAwait(false);
            return;
        }

        string resolvedDomain = decision.MatchedDomain ?? matchedDomain;
        string detectedIp = decision.DetectedIp ?? "?";
        RaiseSiteAllowed(uri.Host, resolvedDomain, detectedIp, clientPid, clientProcessName, isReusedTunnel: false, triggerBytes: 0);

        (bool manualEnabled, string? manualServer) = _backend.GetManualProxySettings();
        string upHost = string.Empty;
        int upPort = 0;
        bool useUpstream = manualEnabled &&
                           _outboundStreamFactory is null &&
                           TryParseUpstreamHttpProxy(manualServer, ListenPort, out upHost, out upPort);
        string dialHost = useUpstream ? upHost : uri.Host;
        int dialPort = useUpstream ? upPort : (uri.Port > 0 ? uri.Port : 80);

        using Stream? remoteStream = _outboundStreamFactory is not null
            ? await _outboundStreamFactory(uri.Host, uri.Port > 0 ? uri.Port : 80, ct).ConfigureAwait(false)
            : await ConnectTcpWithTimeoutAsync(dialHost, dialPort, ct).ConfigureAwait(false);

        if (remoteStream is null)
        {
            await SendSimpleResponseAsync(clientStream, "502 Bad Gateway", "Unable to reach target server.", ct).ConfigureAwait(false);
            return;
        }

        StringBuilder rebuilt = new();
        string requestTarget = useUpstream ? uri.AbsoluteUri : uri.PathAndQuery;
        rebuilt.Append(method).Append(' ').Append(requestTarget).Append(" HTTP/1.1\r\n");
        for (int i = 1; i < headerLines.Length; i++)
        {
            string line = headerLines[i];
            if (string.IsNullOrWhiteSpace(line) ||
                line.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            rebuilt.Append(line).Append("\r\n");
        }

        rebuilt.Append("Connection: close\r\n\r\n");
        byte[] outHeader = Encoding.Latin1.GetBytes(rebuilt.ToString());
        await remoteStream.WriteAsync(outHeader, ct).ConfigureAwait(false);
        if (leftover.Length > 0)
        {
            await remoteStream.WriteAsync(leftover, ct).ConfigureAwait(false);
        }

        await remoteStream.FlushAsync(ct).ConfigureAwait(false);

        long tunnelId = Interlocked.Increment(ref _nextTunnelId);
        using CancellationTokenSource tunnelCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        long nowTicks = _utcNow().Ticks;
        ActiveTunnelState tunnelState = new()
        {
            Cts = tunnelCts,
            Host = uri.Host,
            MatchedDomain = resolvedDomain,
            ClientPid = clientPid,
            ClientProcessName = clientProcessName,
            IsLongLived = false,
            LastClientWriteTicks = nowTicks,
            LastServerWriteTicks = nowTicks,
            LastActivityTicks = nowTicks,
            LastVerifiedTicks = nowTicks
        };
        TrackTunnelStart(tunnelId, tunnelState);

        try
        {
            Task reqBody = RelayAsync(clientStream, remoteStream, tunnelCts, cancelPeerOnEof: false, tunnelState, isClientToServer: true, allowReverify: false);
            Task resp = RelayAsync(remoteStream, clientStream, tunnelCts, cancelPeerOnEof: true, tunnelState, isClientToServer: false, allowReverify: false);
            await Task.WhenAny(reqBody, resp).ConfigureAwait(false);
            await resp.ConfigureAwait(false);
        }
        finally
        {
            TrackTunnelEnd(tunnelId);
        }
    }

    private void TrackTunnelStart(long tunnelId, ActiveTunnelState state)
    {
        bool notify = false;
        lock (_tunnelNotifyLock)
        {
            bool wasEmpty = _activeTunnels.IsEmpty;
            _activeTunnels[tunnelId] = state;
            if (wasEmpty && !_activeTunnels.IsEmpty)
            {
                notify = true;
            }
        }

        if (notify)
        {
            ActiveTunnelCountChanged?.Invoke(1);
        }
    }

    private void TrackTunnelEnd(long tunnelId)
    {
        bool notify = false;
        lock (_tunnelNotifyLock)
        {
            if (_activeTunnels.TryRemove(tunnelId, out _) && _activeTunnels.IsEmpty)
            {
                notify = true;
            }
        }

        if (notify)
        {
            ActiveTunnelCountChanged?.Invoke(0);
        }
    }

    private async Task<Stream?> OpenOutboundStreamAsync(string host, int port, CancellationToken ct)
    {
        if (_outboundStreamFactory is not null)
        {
            return await _outboundStreamFactory(host, port, ct).ConfigureAwait(false);
        }

        (bool manualEnabled, string? manualServer) = _backend.GetManualProxySettings();
        if (manualEnabled && TryParseUpstreamHttpProxy(manualServer, ListenPort, out string upHost, out int upPort))
        {
            Stream? upstream = await ConnectTcpWithTimeoutAsync(upHost, upPort, ct).ConfigureAwait(false);
            if (upstream is null)
            {
                return null;
            }

            string connectReq = $"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n";
            await upstream.WriteAsync(Encoding.ASCII.GetBytes(connectReq), ct).ConfigureAwait(false);
            await upstream.FlushAsync(ct).ConfigureAwait(false);

            (string? respHeader, _) = await ReadHttpHeaderAsync(upstream, ct).ConfigureAwait(false);
            if (string.IsNullOrEmpty(respHeader) ||
                !respHeader.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase) ||
                !respHeader.Contains(" 200", StringComparison.Ordinal))
            {
                upstream.Dispose();
                return null;
            }

            return upstream;
        }

        return await ConnectTcpWithTimeoutAsync(host, port, ct).ConfigureAwait(false);
    }

    private static void ConfigureRelaySocket(Socket socket)
    {
        try
        {
            socket.NoDelay = true;
            socket.ReceiveBufferSize = 65536;
            socket.SendBufferSize = 65536;
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
        }
        catch
        {
            // Ignore socket option failures on closed handles.
        }
    }

    private static async Task<Stream?> ConnectTcpWithTimeoutAsync(string host, int port, CancellationToken ct)
    {
        Socket socket = new(SocketType.Stream, ProtocolType.Tcp);
        ConfigureRelaySocket(socket);
        try
        {
            using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(IoTimeout);
            await socket.ConnectAsync(host, port, timeoutCts.Token).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            return null;
        }
    }

    private async Task RelayAsync(
        Stream source,
        Stream destination,
        CancellationTokenSource tunnelCts,
        bool cancelPeerOnEof = true,
        ActiveTunnelState? tunnelState = null,
        bool isClientToServer = false,
        bool allowReverify = false)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            while (!tunnelCts.IsCancellationRequested)
            {
                int read = await source.ReadAsync(buffer, tunnelCts.Token).ConfigureAwait(false);
                if (read <= 0)
                {
                    break;
                }

                if (tunnelState is not null)
                {
                    long nowTicks = _utcNow().Ticks;
                    if (isClientToServer)
                    {
                        if (read >= 64)
                        {
                            long lastVerified = Interlocked.Read(ref tunnelState.LastVerifiedTicks);
                            bool awaitingServerReply = Volatile.Read(ref tunnelState.AwaitingServerReply) == 1;

                            if (allowReverify && !awaitingServerReply && (nowTicks - lastVerified) >= _reverifyIdleThreshold.Ticks)
                            {
                                SiteAccessDecision recheck = await _verifyAccessWithProcessAsync(
                                    tunnelState.Host,
                                    tunnelState.ClientProcessName,
                                    tunnelCts.Token).ConfigureAwait(false);
                                if (!recheck.Allowed)
                                {
                                    RaiseSiteBlocked(tunnelState.Host, recheck, tunnelState.ClientPid, tunnelState.ClientProcessName);
                                    tunnelCts.Cancel();
                                    CloseAllActiveTunnels();
                                    return;
                                }

                                long verifiedNowTicks = _utcNow().Ticks;
                                Interlocked.Exchange(ref tunnelState.LastVerifiedTicks, verifiedNowTicks);
                                RaiseSiteAllowed(
                                    tunnelState.Host,
                                    recheck.MatchedDomain ?? tunnelState.MatchedDomain,
                                    recheck.DetectedIp ?? "?",
                                    tunnelState.ClientPid,
                                    tunnelState.ClientProcessName,
                                    isReusedTunnel: true,
                                    triggerBytes: read);
                            }

                            Interlocked.Exchange(ref tunnelState.LastClientWriteTicks, _utcNow().Ticks);
                            Interlocked.Exchange(ref tunnelState.AwaitingServerReply, 1);
                        }

                        Interlocked.Exchange(ref tunnelState.LastActivityTicks, _utcNow().Ticks);
                    }
                    else
                    {
                        Interlocked.Exchange(ref tunnelState.LastServerWriteTicks, nowTicks);
                        Interlocked.Exchange(ref tunnelState.LastActivityTicks, nowTicks);
                        Interlocked.Exchange(ref tunnelState.AwaitingServerReply, 0);
                    }
                }

                await destination.WriteAsync(buffer.AsMemory(0, read), tunnelCts.Token).ConfigureAwait(false);
            }
        }
        catch
        {
            // Normal EOF or cancellation when one side closes.
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            if (cancelPeerOnEof)
            {
                try
                {
                    tunnelCts.Cancel();
                }
                catch
                {
                    // Ignore already-disposed token source.
                }
            }
        }
    }

    private static async Task<(string? HeaderText, byte[] Leftover)> ReadHttpHeaderAsync(Stream stream, CancellationToken ct)
    {
        byte[] buffer = new byte[MaxHeaderBytes];
        int totalRead = 0;

        using CancellationTokenSource readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readCts.CancelAfter(IoTimeout);

        while (totalRead < MaxHeaderBytes)
        {
            int n;
            try
            {
                n = await stream.ReadAsync(buffer.AsMemory(totalRead, MaxHeaderBytes - totalRead), readCts.Token).ConfigureAwait(false);
            }
            catch
            {
                return (null, []);
            }

            if (n <= 0)
            {
                return (null, []);
            }

            totalRead += n;
            int headerEnd = FindHeaderEnd(buffer.AsSpan(0, totalRead));
            if (headerEnd >= 0)
            {
                string header = Encoding.Latin1.GetString(buffer, 0, headerEnd);
                int leftoverStart = headerEnd + 4;
                int leftoverLen = totalRead - leftoverStart;
                byte[] leftover = leftoverLen > 0 ? buffer.AsSpan(leftoverStart, leftoverLen).ToArray() : [];
                return (header, leftover);
            }
        }

        return (null, []);
    }

    private static int FindHeaderEnd(ReadOnlySpan<byte> span)
    {
        for (int i = 0; i <= span.Length - 4; i++)
        {
            if (span[i] == (byte)'\r' &&
                span[i + 1] == (byte)'\n' &&
                span[i + 2] == (byte)'\r' &&
                span[i + 3] == (byte)'\n')
            {
                return i;
            }
        }

        return -1;
    }

    private string? MatchDomainSnapshot(string host)
    {
        lock (_configLock)
        {
            return MatchGuardedDomain(host, _guardedDomains);
        }
    }

    private void RaiseSiteBlocked(string host, SiteAccessDecision decision, int clientPid = 0, string? clientProcessName = null)
    {
        SiteBlocked?.Invoke(new SiteBlockEvent(
            host,
            decision.MatchedDomain,
            decision.DetectedIp,
            decision.ExpectedIps,
            decision.Reason ?? "Текущий IP не совпадает с разрешённым.",
            clientPid,
            clientProcessName,
            decision.IsBrowserPolicyBlock));
    }

    private void RaiseSiteAllowed(
        string host,
        string matchedDomain,
        string detectedIp,
        int clientPid,
        string? clientProcessName,
        bool isReusedTunnel,
        int triggerBytes)
    {
        SiteAllowedDetailed?.Invoke(new SiteAllowEvent(
            host,
            matchedDomain,
            detectedIp,
            clientPid,
            clientProcessName,
            isReusedTunnel,
            triggerBytes));
        SiteAllowed?.Invoke(host, matchedDomain, detectedIp);
    }

    private (int Pid, string? ProcessName) ResolveClientProcess(int clientLocalPort)
    {
        if (clientLocalPort <= 0)
        {
            return (0, null);
        }

        if (_clientProcessResolver is not null)
        {
            try
            {
                return _clientProcessResolver(clientLocalPort);
            }
            catch
            {
                return (0, null);
            }
        }

        return TryResolveLocalTcpClientProcess(clientLocalPort, ListenPort);
    }

    private static (int Pid, string? ProcessName) TryResolveLocalTcpClientProcess(int clientLocalPort, int proxyListenPort)
    {
        if (clientLocalPort <= 0 || proxyListenPort <= 0)
        {
            return (0, null);
        }

        try
        {
            long nowTicks = DateTime.UtcNow.Ticks;
            int foundPid = 0;

            lock (TcpTableCacheLock)
            {
                bool hasCachedHit = _cachedTcpMap.TryGetValue((clientLocalPort, proxyListenPort), out foundPid);
                bool fresh = (nowTicks - _cachedTcpMapTicks) <= TimeSpan.FromMilliseconds(50).Ticks;
                if (!hasCachedHit || !fresh)
                {
                    _cachedTcpMap = CaptureLoopbackTcpMap();
                    _cachedTcpMapTicks = nowTicks;
                    _cachedTcpMap.TryGetValue((clientLocalPort, proxyListenPort), out foundPid);
                }
            }

            if (foundPid <= 0)
            {
                Thread.Sleep(5);
                long retryTicks = DateTime.UtcNow.Ticks;
                lock (TcpTableCacheLock)
                {
                    _cachedTcpMap = CaptureLoopbackTcpMap();
                    _cachedTcpMapTicks = retryTicks;
                    _cachedTcpMap.TryGetValue((clientLocalPort, proxyListenPort), out foundPid);
                }
                nowTicks = retryTicks;
            }

            if (foundPid <= 0)
            {
                return (0, null);
            }

            return (foundPid, ResolvePidProcessNameCached(foundPid, nowTicks));
        }
        catch
        {
            return (0, null);
        }
    }

    private static Dictionary<(int LocalPort, int RemotePort), int> CaptureLoopbackTcpMap()
    {
        Dictionary<(int LocalPort, int RemotePort), int> map = new();
        CaptureLoopbackTcp4Map(map);
        CaptureLoopbackTcp6Map(map);
        return map;
    }

    private static void CaptureLoopbackTcp4Map(Dictionary<(int LocalPort, int RemotePort), int> map)
    {
        int size = 0;
        _ = GetExtendedTcpTable(nint.Zero, ref size, false, AfInet, TcpTableOwnerPidConnections, 0);
        if (size <= 0)
        {
            return;
        }

        nint buffer = Marshal.AllocHGlobal(size);
        try
        {
            uint res = GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidConnections, 0);
            if (res == ErrorInsufficientBuffer && size > 0)
            {
                Marshal.FreeHGlobal(buffer);
                buffer = Marshal.AllocHGlobal(size);
                res = GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidConnections, 0);
            }

            if (res != 0)
            {
                return;
            }

            int numEntries = Marshal.ReadInt32(buffer);
            int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
            nint rowPtr = buffer + sizeof(int);
            uint loopbackAddr = BitConverter.ToUInt32(IPAddress.Loopback.GetAddressBytes(), 0);

            for (int i = 0; i < numEntries; i++)
            {
                MibTcpRowOwnerPid row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                rowPtr += rowSize;

                if (row.dwLocalAddr == loopbackAddr && row.dwRemoteAddr == loopbackAddr && row.dwOwningPid > 0)
                {
                    int localPort = (ushort)IPAddress.NetworkToHostOrder((short)(ushort)row.dwLocalPort);
                    int remotePort = (ushort)IPAddress.NetworkToHostOrder((short)(ushort)row.dwRemotePort);
                    map[(localPort, remotePort)] = (int)row.dwOwningPid;
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static void CaptureLoopbackTcp6Map(Dictionary<(int LocalPort, int RemotePort), int> map)
    {
        int size = 0;
        _ = GetExtendedTcpTable(nint.Zero, ref size, false, AfInet6, TcpTableOwnerPidConnections, 0);
        if (size <= 0)
        {
            return;
        }

        nint buffer = Marshal.AllocHGlobal(size);
        try
        {
            uint res = GetExtendedTcpTable(buffer, ref size, false, AfInet6, TcpTableOwnerPidConnections, 0);
            if (res == ErrorInsufficientBuffer && size > 0)
            {
                Marshal.FreeHGlobal(buffer);
                buffer = Marshal.AllocHGlobal(size);
                res = GetExtendedTcpTable(buffer, ref size, false, AfInet6, TcpTableOwnerPidConnections, 0);
            }

            if (res != 0)
            {
                return;
            }

            int numEntries = Marshal.ReadInt32(buffer);
            int rowSize = Marshal.SizeOf<MibTcp6RowOwnerPid>();
            nint rowPtr = buffer + sizeof(int);
            uint loopbackW3 = BitConverter.ToUInt32(IPAddress.IPv6Loopback.GetAddressBytes(), 12);

            for (int i = 0; i < numEntries; i++)
            {
                MibTcp6RowOwnerPid row = Marshal.PtrToStructure<MibTcp6RowOwnerPid>(rowPtr);
                rowPtr += rowSize;

                bool localLoopback = row.LocalAddr0 == 0 && row.LocalAddr1 == 0 && row.LocalAddr2 == 0 && row.LocalAddr3 == loopbackW3;
                bool remoteLoopback = row.RemoteAddr0 == 0 && row.RemoteAddr1 == 0 && row.RemoteAddr2 == 0 && row.RemoteAddr3 == loopbackW3;
                if (localLoopback && remoteLoopback && row.dwOwningPid > 0)
                {
                    int localPort = (ushort)IPAddress.NetworkToHostOrder((short)(ushort)row.dwLocalPort);
                    int remotePort = (ushort)IPAddress.NetworkToHostOrder((short)(ushort)row.dwRemotePort);
                    map[(localPort, remotePort)] = (int)row.dwOwningPid;
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static string? ResolvePidProcessNameCached(int pid, long nowTicks)
    {
        if (PidNameCache.TryGetValue(pid, out (string? Name, long ExpireTicks) entry) &&
            nowTicks < entry.ExpireTicks)
        {
            return entry.Name;
        }

        string? resolved = null;
        try
        {
            using Process p = Process.GetProcessById(pid);
            if (!string.IsNullOrWhiteSpace(p.ProcessName))
            {
                resolved = $"{p.ProcessName}.exe";
            }
        }
        catch
        {
            resolved = null;
        }

        if (PidNameCache.Count > 512)
        {
            PidNameCache.Clear();
        }

        PidNameCache[pid] = (resolved, nowTicks + TimeSpan.FromSeconds(30).Ticks);
        return resolved;
    }

    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidConnections = 4;
    private const uint ErrorInsufficientBuffer = 122;

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcp6RowOwnerPid
    {
        public uint LocalAddr0;
        public uint LocalAddr1;
        public uint LocalAddr2;
        public uint LocalAddr3;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        public uint RemoteAddr0;
        public uint RemoteAddr1;
        public uint RemoteAddr2;
        public uint RemoteAddr3;
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public uint dwOwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        nint pTcpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    private static async Task SendSimpleResponseAsync(Stream stream, string status, string message, CancellationToken ct)
    {
        byte[] body = Encoding.UTF8.GetBytes(message);
        string resp =
            $"HTTP/1.1 {status}\r\n" +
            "Content-Type: text/plain; charset=utf-8\r\n" +
            $"Content-Length: {body.Length}\r\n" +
            "Connection: close\r\n\r\n";

        try
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), ct).ConfigureAwait(false);
            await stream.WriteAsync(body, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            // Ignore write errors if browser already aborted socket.
        }
    }

    private static async Task SendBlockedHtmlResponseAsync(
        Stream stream,
        string host,
        SiteAccessDecision decision,
        CancellationToken ct)
    {
        string safeHost = WebUtility.HtmlEncode(host);
        string safeReason = WebUtility.HtmlEncode(decision.Reason ?? "Текущий IP не совпадает с разрешённым.");
        string html =
            "<!doctype html><html lang=\"ru\"><head><meta charset=\"utf-8\"><title>IpGuard</title>" +
            "<style>body{background:#0B0E14;color:#F1F5F9;font-family:Segoe UI,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}" +
            ".card{background:#121722;border:1px solid #69222D;border-radius:14px;padding:28px;max-width:460px}" +
            "h1{font-size:18px;margin:0 0 8px;color:#FCA5A5}p{color:#CBD5E1;font-size:14px;line-height:1.5}</style></head>" +
            $"<body><div class=\"card\"><h1>Доступ к {safeHost} заблокирован IpGuard</h1>" +
            $"<p>{safeReason}</p><p>Включите нужный VPN и обновите страницу.</p></div></body></html>";

        byte[] body = Encoding.UTF8.GetBytes(html);
        string header =
            "HTTP/1.1 403 Forbidden\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n" +
            $"Content-Length: {body.Length}\r\n" +
            "Connection: close\r\n\r\n";

        try
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(header), ct).ConfigureAwait(false);
            await stream.WriteAsync(body, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            // Ignore socket abort.
        }
    }

    private static string? NormalizeHostOnly(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return null;
        }

        string trimmed = host.Trim().ToLowerInvariant();
        if (trimmed.StartsWith('['))
        {
            int closeBracket = trimmed.IndexOf(']');
            return closeBracket > 1 ? trimmed[1..closeBracket] : null;
        }

        int colon = trimmed.IndexOf(':');
        if (colon > 0)
        {
            trimmed = trimmed[..colon];
        }

        trimmed = trimmed.Trim('.');
        return trimmed.Length > 0 ? trimmed : null;
    }

    private static bool TrySplitHostPort(string input, int defaultPort, out string host, out int port)
    {
        host = string.Empty;
        port = defaultPort;

        string trimmed = input.Trim();
        if (trimmed.StartsWith('['))
        {
            int endBracket = trimmed.IndexOf(']');
            if (endBracket <= 1)
            {
                return false;
            }

            host = trimmed[1..endBracket];
            string rest = trimmed[(endBracket + 1)..];
            if (rest.StartsWith(':') && int.TryParse(rest[1..], out int bracketPort))
            {
                port = bracketPort;
            }

            return port is >= 1 and <= 65535;
        }

        int colonIdx = trimmed.LastIndexOf(':');
        if (colonIdx > 0 && int.TryParse(trimmed[(colonIdx + 1)..], out int parsedPort))
        {
            host = trimmed[..colonIdx].Trim().ToLowerInvariant();
            port = parsedPort;
        }
        else
        {
            host = trimmed.ToLowerInvariant();
        }

        return !string.IsNullOrWhiteSpace(host) && port is >= 1 and <= 65535;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _idleReaperTimer?.Dispose();
        _idleReaperTimer = null;
        CloseAllActiveTunnels();
        try
        {
            _cts?.Cancel();
        }
        catch
        {
            // Ignore.
        }

        try
        {
            _listener?.Stop();
        }
        catch
        {
            // Ignore.
        }

        _cts?.Dispose();
        _connectionSlots.Dispose();
    }
}
