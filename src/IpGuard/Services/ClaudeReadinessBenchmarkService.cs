using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using IpGuard.Models;

namespace IpGuard.Services;

public enum BenchmarkCheckStatus
{
    Pass = 0,
    Warn = 1,
    Fail = 2
}

public sealed record BenchmarkCheckItem(
    string Category,
    string Title,
    BenchmarkCheckStatus Status,
    string Value,
    string Details,
    string? FixHint = null);

public sealed record ClaudeReadinessInput(
    string? ExternalIp,
    string? CountryCode,
    string? IspOrg,
    bool IsHostingIp,
    int DnsblHitsCount,
    bool HasGeoSplit,
    bool Ipv6Blocked,
    string? DnsResolverIp,
    string? DnsResolverCountry,
    bool DnsSmhnrActive,
    bool ProtectionEnabled,
    bool KillSwitchReady,
    int BridgeDisconnectDelaySeconds,
    bool SiteGuardActive,
    bool IsolateGuardedApps,
    bool BridgeRunning,
    bool TunActive,
    bool StealthTunMode,
    bool MaskAppGeoAndWebRtc,
    bool IcuTimezoneReady,
    string? TargetTimezone,
    bool ForceEnglishBrowserUi,
    bool ClaudeCodeStealthApplied,
    int LocalTracesCount,
    double? DownloadMbps,
    double? UploadMbps,
    int? AvgPingMs,
    int? JitterMs,
    int PacketLossPercent);

public sealed record ClaudeReadinessReport(
    int Score,
    string Grade,
    string Verdict,
    string? ExternalIp,
    string? CountryCode,
    string? IspOrg,
    bool IsHostingIp,
    double? DownloadMbps,
    double? UploadMbps,
    int? AvgPingMs,
    int? JitterMs,
    int PacketLossPercent,
    string? DnsResolverIp,
    bool Ipv6Blocked,
    IReadOnlyList<BenchmarkCheckItem> Checks,
    DateTime GeneratedAtLocal);

/// <summary>
/// Safely benchmarks VPN/bridge throughput, latency, DNS/IPv6/GeoIP leaks, and IpGuard protection
/// posture, producing a 0–100 Claude-readiness score without ever touching claude.ai or Anthropic APIs.
/// </summary>
public static partial class ClaudeReadinessBenchmarkService
{
    private static readonly HashSet<string> HighRiskCountries = new(StringComparer.OrdinalIgnoreCase)
    {
        "RU", "BY", "CN", "IR", "KP"
    };

    private static readonly HashSet<string> RiskyLocalTimezones = new(StringComparer.OrdinalIgnoreCase)
    {
        "Europe/Moscow", "Europe/Kaliningrad", "Europe/Samara", "Europe/Volgograd",
        "Asia/Yekaterinburg", "Asia/Omsk", "Asia/Novosibirsk", "Asia/Krasnoyarsk",
        "Asia/Irkutsk", "Asia/Yakutsk", "Asia/Vladivostok", "Asia/Magadan", "Asia/Kamchatka",
        "Europe/Minsk"
    };

    [GeneratedRegex(@"\b(\d{1,3}(?:\.\d{1,3}){3})\b")]
    private static partial Regex Ipv4Regex();

    public static async Task<ClaudeReadinessReport> RunAsync(
        GuardDaemon daemon,
        Action<string>? onProgress = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(daemon);

        GuardConfig cfg = daemon.ConfigSnapshot;
        bool bridgeRunning = daemon.BridgeManager.IsRunning;
        bool tunActive = daemon.BridgeManager.IsTunActive;
        string? proxyUrl = bridgeRunning && !tunActive ? daemon.BridgeManager.LocalHttpProxyUrl : null;

        using HttpClient http = CreateHttpClient(proxyUrl, TimeSpan.FromSeconds(7));

        onProgress?.Invoke("1/5 Проверка внешнего IPv4 и узла Cloudflare...");
        string? externalIp = null;
        string? traceLoc = null;
        string? traceColo = null;
        try
        {
            string rawIp = (await http.GetStringAsync("https://api4.ipify.org", ct).ConfigureAwait(false)).Trim();
            if (IPAddress.TryParse(rawIp, out IPAddress? parsedIp) && parsedIp.AddressFamily == AddressFamily.InterNetwork)
            {
                externalIp = parsedIp.ToString();
            }
        }
        catch (Exception ex)
        {
            AppDiagnosticsLog.LogWarn("Bridge", $"Бенчмарк api4.ipify.org: {ex.Message}");
        }

        try
        {
            string trace = await http.GetStringAsync("https://1.1.1.1/cdn-cgi/trace", ct).ConfigureAwait(false);
            foreach (string line in trace.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                string trimmed = line.Trim();
                if (trimmed.StartsWith("ip=", StringComparison.Ordinal) && string.IsNullOrWhiteSpace(externalIp))
                {
                    string candidate = trimmed[3..];
                    if (IPAddress.TryParse(candidate, out IPAddress? parsedTraceIp) && parsedTraceIp.AddressFamily == AddressFamily.InterNetwork)
                    {
                        externalIp = parsedTraceIp.ToString();
                    }
                }
                else if (trimmed.StartsWith("loc=", StringComparison.Ordinal))
                {
                    traceLoc = trimmed[4..];
                }
                else if (trimmed.StartsWith("colo=", StringComparison.Ordinal))
                {
                    traceColo = trimmed[5..];
                }
            }
        }
        catch (Exception ex)
        {
            AppDiagnosticsLog.LogWarn("Bridge", $"Бенчмарк Cloudflare trace: {ex.Message}");
        }

        onProgress?.Invoke("2/5 Проверка репутации IP, ISP и GeoIP...");
        string? ispOrg = null;
        bool isHostingIp = false;
        string? countryCode = traceLoc;

        if (!string.IsNullOrWhiteSpace(externalIp))
        {
            try
            {
                string ipApiJson = await http.GetStringAsync(
                    $"http://ip-api.com/json/{externalIp}?fields=status,countryCode,isp,org,hosting",
                    ct).ConfigureAwait(false);
                using JsonDocument doc = JsonDocument.Parse(ipApiJson);
                JsonElement root = doc.RootElement;
                if (root.TryGetProperty("status", out JsonElement st) && st.GetString() == "success")
                {
                    if (root.TryGetProperty("countryCode", out JsonElement ccEl) && !string.IsNullOrWhiteSpace(ccEl.GetString()))
                    {
                        countryCode = ccEl.GetString();
                    }

                    string? isp = root.TryGetProperty("isp", out JsonElement ispEl) ? ispEl.GetString() : null;
                    string? org = root.TryGetProperty("org", out JsonElement orgEl) ? orgEl.GetString() : null;
                    ispOrg = !string.IsNullOrWhiteSpace(isp) ? isp : org;
                    if (root.TryGetProperty("hosting", out JsonElement hostEl) && hostEl.ValueKind == JsonValueKind.True)
                    {
                        isHostingIp = true;
                    }
                }
            }
            catch
            {
                // Non-fatal if ip-api rate-limits.
            }
        }

        IpReputationReport? rep = null;
        if (!string.IsNullOrWhiteSpace(externalIp))
        {
            try
            {
                IpReputationChecker checker = new();
                rep = await checker.CheckAsync(externalIp, ct).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(countryCode))
                {
                    countryCode = rep.GeoReadings.FirstOrDefault(g => !string.IsNullOrWhiteSpace(g.CountryCode))?.CountryCode;
                }
            }
            catch (Exception ex)
            {
                AppDiagnosticsLog.LogWarn("Bridge", $"Бенчмарк DNSBL/GeoIP: {ex.Message}");
            }
        }

        onProgress?.Invoke("3/5 Проверка утечек IPv6 и DNS...");
        bool ipv6ExposedOnline = false;
        try
        {
            using HttpClient v6Client = CreateHttpClient(proxyUrl, TimeSpan.FromSeconds(3.5));
            string v6 = (await v6Client.GetStringAsync("https://api6.ipify.org", ct).ConfigureAwait(false)).Trim();
            if (IPAddress.TryParse(v6, out IPAddress? parsedV6) && parsedV6.AddressFamily == AddressFamily.InterNetworkV6)
            {
                ipv6ExposedOnline = true;
            }
        }
        catch
        {
            ipv6ExposedOnline = false;
        }

        bool hasNonVpnV6 = WindowsFirewallManager.HasNonVpnRoutableIpv6Now();
        bool ipv6Blocked = !ipv6ExposedOnline && (!hasNonVpnV6 || tunActive);

        string? dnsResolverIp = await ProbeExternalDnsResolverAsync(ct).ConfigureAwait(false);
        string? dnsResolverCountry = null;
        if (!string.IsNullOrWhiteSpace(dnsResolverIp))
        {
            try
            {
                string dnsGeoJson = await http.GetStringAsync(
                    $"http://ip-api.com/json/{dnsResolverIp}?fields=status,countryCode",
                    ct).ConfigureAwait(false);
                using JsonDocument dDoc = JsonDocument.Parse(dnsGeoJson);
                if (dDoc.RootElement.TryGetProperty("status", out JsonElement dSt) &&
                    dSt.GetString() == "success" &&
                    dDoc.RootElement.TryGetProperty("countryCode", out JsonElement dCc))
                {
                    dnsResolverCountry = dCc.GetString();
                }
            }
            catch
            {
                // Ignore DNS resolver Geo lookup error.
            }
        }

        onProgress?.Invoke("4/5 Замер пинга и скорости (Download / Upload)...");
        List<int> rtts = [];
        int lost = 0;
        const int probeCount = 5;
        for (int i = 0; i < probeCount; i++)
        {
            ct.ThrowIfCancellationRequested();
            Stopwatch rttSw = Stopwatch.StartNew();
            try
            {
                using HttpRequestMessage req = new(HttpMethod.Get, "https://1.1.1.1/cdn-cgi/trace");
                using HttpResponseMessage resp = await http.SendAsync(req, ct).ConfigureAwait(false);
                resp.EnsureSuccessStatusCode();
                rttSw.Stop();
                rtts.Add((int)rttSw.ElapsedMilliseconds);
            }
            catch
            {
                lost++;
            }
        }

        int? avgPing = rtts.Count > 0 ? (int)Math.Round(rtts.Average()) : null;
        int? jitter = null;
        if (rtts.Count >= 2)
        {
            double avg = rtts.Average();
            double meanDev = rtts.Select(r => Math.Abs(r - avg)).Average();
            jitter = (int)Math.Round(meanDev);
        }
        int packetLossPct = (int)Math.Round(lost * 100.0 / probeCount);

        double? downloadMbps = null;
        try
        {
            using HttpClient speedClient = CreateHttpClient(proxyUrl, TimeSpan.FromSeconds(18));
            Stopwatch dlSw = Stopwatch.StartNew();
            byte[] data = await speedClient.GetByteArrayAsync("https://speed.cloudflare.com/__down?bytes=5000000", ct).ConfigureAwait(false);
            dlSw.Stop();
            if (data.Length > 0 && dlSw.Elapsed.TotalSeconds > 0.05)
            {
                downloadMbps = Math.Round((data.Length * 8.0) / (dlSw.Elapsed.TotalSeconds * 1_000_000.0), 2);
            }
        }
        catch (Exception ex)
        {
            AppDiagnosticsLog.LogWarn("Bridge", $"Тест скорости загрузки: {ex.Message}");
        }

        double? uploadMbps = null;
        try
        {
            using HttpClient upClient = CreateHttpClient(proxyUrl, TimeSpan.FromSeconds(18));
            byte[] payload = new byte[1_000_000];
            Random.Shared.NextBytes(payload);
            using ByteArrayContent content = new(payload);
            Stopwatch upSw = Stopwatch.StartNew();
            using HttpResponseMessage resp = await upClient.PostAsync("https://speed.cloudflare.com/__up", content, ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            upSw.Stop();
            if (upSw.Elapsed.TotalSeconds > 0.05)
            {
                uploadMbps = Math.Round((payload.Length * 8.0) / (upSw.Elapsed.TotalSeconds * 1_000_000.0), 2);
            }
        }
        catch (Exception ex)
        {
            AppDiagnosticsLog.LogWarn("Bridge", $"Тест скорости отдачи: {ex.Message}");
        }

        onProgress?.Invoke("5/5 Аудит защиты IpGuard и расчёт оценки для Claude...");
        string? targetTz = daemon.GetEffectiveTargetTimezone();
        bool icuReady = !string.IsNullOrWhiteSpace(targetTz) &&
                        File.Exists(Path.Combine(IcuTimezoneOverride.EnsureOverrideDirectory(targetTz) ?? string.Empty, IcuTimezoneOverride.WindowsZonesFileName));
        ClaudeCodeStealthStatus ccStatus = ClaudeCodeStealthService.InspectStatus();
        TraceScanReport traceReport = LocalTraceScanner.ScanLocalClaudeMemory();

        string effectiveIsp = !string.IsNullOrWhiteSpace(traceColo) && !string.IsNullOrWhiteSpace(ispOrg)
            ? $"{ispOrg} (CF {traceColo})"
            : (ispOrg ?? (!string.IsNullOrWhiteSpace(traceColo) ? $"CF edge: {traceColo}" : "Не определён"));

        ClaudeReadinessInput input = new(
            ExternalIp: externalIp,
            CountryCode: countryCode,
            IspOrg: effectiveIsp,
            IsHostingIp: isHostingIp,
            DnsblHitsCount: rep?.BlacklistHits.Count ?? 0,
            HasGeoSplit: rep?.HasGeoSplit ?? false,
            Ipv6Blocked: ipv6Blocked,
            DnsResolverIp: dnsResolverIp,
            DnsResolverCountry: dnsResolverCountry,
            DnsSmhnrActive: cfg.ProtectionEnabled && daemon.IsDnsLeakProtectionActive(),
            ProtectionEnabled: cfg.ProtectionEnabled,
            KillSwitchReady: cfg.ProtectionEnabled && cfg.BridgeSoftKillSwitch && cfg.KillRunningOnIpMismatch,
            BridgeDisconnectDelaySeconds: cfg.BridgeDisconnectDelaySeconds,
            SiteGuardActive: cfg.ProtectionEnabled && cfg.SiteGuardEnabled && daemon.IsSiteGuardActiveNow(),
            IsolateGuardedApps: cfg.ProtectionEnabled && cfg.IsolateGuardedApps,
            BridgeRunning: bridgeRunning,
            TunActive: tunActive,
            StealthTunMode: cfg.BridgeStealthTunMode,
            MaskAppGeoAndWebRtc: cfg.ProtectionEnabled && cfg.MaskAppGeoAndWebRtc,
            IcuTimezoneReady: icuReady,
            TargetTimezone: targetTz,
            ForceEnglishBrowserUi: cfg.ForceEnglishBrowserUi,
            ClaudeCodeStealthApplied: ccStatus.IsApplied,
            LocalTracesCount: traceReport.Findings.Count,
            DownloadMbps: downloadMbps,
            UploadMbps: uploadMbps,
            AvgPingMs: avgPing,
            JitterMs: jitter,
            PacketLossPercent: packetLossPct);

        (int score, string grade, string verdict, IReadOnlyList<BenchmarkCheckItem> checks) = EvaluateScore(input);

        return new ClaudeReadinessReport(
            Score: score,
            Grade: grade,
            Verdict: verdict,
            ExternalIp: externalIp,
            CountryCode: countryCode,
            IspOrg: effectiveIsp,
            IsHostingIp: isHostingIp,
            DownloadMbps: downloadMbps,
            UploadMbps: uploadMbps,
            AvgPingMs: avgPing,
            JitterMs: jitter,
            PacketLossPercent: packetLossPct,
            DnsResolverIp: dnsResolverIp,
            Ipv6Blocked: ipv6Blocked,
            Checks: checks,
            GeneratedAtLocal: DateTime.Now);
    }

    public static (int Score, string Grade, string Verdict, IReadOnlyList<BenchmarkCheckItem> Checks) EvaluateScore(ClaudeReadinessInput input)
    {
        int score = 100;
        int? maxScoreCap = null;
        List<BenchmarkCheckItem> checks = [];

        bool ipValid = !string.IsNullOrWhiteSpace(input.ExternalIp);
        bool highRiskCountry = !string.IsNullOrWhiteSpace(input.CountryCode) && HighRiskCountries.Contains(input.CountryCode.Trim());

        if (!ipValid)
        {
            score -= 60;
            maxScoreCap = 10;
            checks.Add(new BenchmarkCheckItem(
                "Сеть",
                "Внешний IPv4 и страна",
                BenchmarkCheckStatus.Fail,
                "Не определён",
                "Не удалось определить внешний IPv4-адрес.",
                "Проверьте подключение к интернету или локальному мосту VPS."));
        }
        else if (highRiskCountry)
        {
            score -= 80;
            maxScoreCap = 15;
            checks.Add(new BenchmarkCheckItem(
                "Сеть",
                "Внешний IPv4 и страна",
                BenchmarkCheckStatus.Fail,
                $"{input.ExternalIp} ({input.CountryCode})",
                "IP относится к неподдерживаемому региону — высокий риск немедленной блокировки Claude!",
                "Включите мост VPS или системный VPN в поддерживаемую страну (например, NL / DE / US)."));
        }
        else if (string.IsNullOrWhiteSpace(input.CountryCode))
        {
            score -= 10;
            checks.Add(new BenchmarkCheckItem(
                "Сеть",
                "Внешний IPv4 и страна",
                BenchmarkCheckStatus.Warn,
                input.ExternalIp!,
                "Страну не удалось однозначно определить по ответам GeoIP.",
                "Нажмите «Проверить IP» во вкладке моста или повторите тест."));
        }
        else
        {
            checks.Add(new BenchmarkCheckItem(
                "Сеть",
                "Внешний IPv4 и страна",
                BenchmarkCheckStatus.Pass,
                $"{input.ExternalIp} ({input.CountryCode})",
                $"Выход подтверждён в разрешённом регионе{(string.IsNullOrWhiteSpace(input.IspOrg) ? "" : $": {input.IspOrg}")}."));
        }

        if (input.DnsblHitsCount > 0)
        {
            score -= 25;
            checks.Add(new BenchmarkCheckItem(
                "Репутация IP",
                "Чёрные списки DNSBL и GeoIP",
                BenchmarkCheckStatus.Fail,
                $"Попаданий: {input.DnsblHitsCount}",
                "IP найден в антиспам/блок-базах — выше вероятность капчи или блокировки.",
                "Смените IP сервера или используйте чистый личный VPS."));
        }
        else if (input.HasGeoSplit)
        {
            score -= 10;
            checks.Add(new BenchmarkCheckItem(
                "Репутация IP",
                "Чёрные списки DNSBL и GeoIP",
                BenchmarkCheckStatus.Warn,
                "Расхождение GeoIP",
                "Независимые базы GeoIP указывают разные страны для этого IP.",
                "Закрепите нужный часовой пояс вручную в «VPN-щит и изоляция» -> «Пояс для программ»."));
        }
        else
        {
            string repText = input.IsHostingIp ? "Чисто (VPS/хостинг)" : "Чисто (0 DNSBL)";
            checks.Add(new BenchmarkCheckItem(
                "Репутация IP",
                "Чёрные списки DNSBL и GeoIP",
                BenchmarkCheckStatus.Pass,
                repText,
                input.IsHostingIp
                    ? "0 совпадений в DNSBL, единая страна GeoIP. Выделенный личный VPS безопаснее публичных VPN."
                    : "0 совпадений в DNSBL и единая страна во всех базах GeoIP."));
        }

        if (!input.Ipv6Blocked)
        {
            score -= 20;
            checks.Add(new BenchmarkCheckItem(
                "Утечки",
                "Защита от утечки IPv6",
                BenchmarkCheckStatus.Fail,
                "Есть риск утечки IPv6",
                "Обнаружен маршрутизируемый IPv6 вне VPN или доступ к api6.ipify.org.",
                "Обновите IpGuard до v1.2.9+ и включите «Весь трафик устройства (TUN)» + «Защита активна»."));
        }
        else
        {
            checks.Add(new BenchmarkCheckItem(
                "Утечки",
                "Защита от утечки IPv6",
                BenchmarkCheckStatus.Pass,
                "Заблокирован",
                "Внешний IPv6 недоступен — реальный IPv6 провайдера не утечёт."));
        }

        bool dnsRiskyCountry = !string.IsNullOrWhiteSpace(input.DnsResolverCountry) &&
                               HighRiskCountries.Contains(input.DnsResolverCountry.Trim());
        if (dnsRiskyCountry)
        {
            score -= 20;
            checks.Add(new BenchmarkCheckItem(
                "Утечки",
                "DNS-резолвер и SMHNR",
                BenchmarkCheckStatus.Fail,
                $"{input.DnsResolverIp} ({input.DnsResolverCountry})",
                "Внешние DNS-запросы идут через резолвер в РФ/неподдерживаемом регионе!",
                "Включите TUN-режим «Весь трафик устройства» и проверьте DNS 1.1.1.1 / 1.0.0.1 в настройках VPN."));
        }
        else if (string.IsNullOrWhiteSpace(input.DnsResolverIp) || !input.DnsSmhnrActive)
        {
            score -= 6;
            string dnsVal = string.IsNullOrWhiteSpace(input.DnsResolverIp)
                ? "Не определён"
                : $"{input.DnsResolverIp}{(string.IsNullOrWhiteSpace(input.DnsResolverCountry) ? "" : $" ({input.DnsResolverCountry})")}";
            checks.Add(new BenchmarkCheckItem(
                "Утечки",
                "DNS-резолвер и SMHNR",
                BenchmarkCheckStatus.Warn,
                dnsVal,
                input.DnsSmhnrActive
                    ? "SMHNR-щит активен, но внешний DNS-зонд не ответил."
                    : "DNS-резолвер в порядке, но системный щит SMHNR (Windows) выключен.",
                "Включите «Защита активна» и «Блокировать DNS-утечки Windows (SMHNR)»."));
        }
        else
        {
            checks.Add(new BenchmarkCheckItem(
                "Утечки",
                "DNS-резолвер и SMHNR",
                BenchmarkCheckStatus.Pass,
                $"{input.DnsResolverIp} ({input.DnsResolverCountry ?? "OK"})",
                "DNS идёт через DoH/удалённый резолвер, системный SMHNR-щит Windows включён."));
        }

        if (input.BridgeRunning)
        {
            if (input.TunActive && input.StealthTunMode)
            {
                checks.Add(new BenchmarkCheckItem(
                    "Мост и TUN",
                    "Стелс-адаптер и весь ПК",
                    BenchmarkCheckStatus.Pass,
                    "TUN LocalNet (MTU 1500)",
                    "Весь трафик (включая Telegram, Antigravity и CLI) идёт через L3 TUN без имени VPN в адаптере."));
            }
            else if (input.TunActive)
            {
                score -= 5;
                checks.Add(new BenchmarkCheckItem(
                    "Мост и TUN",
                    "Стелс-адаптер и весь ПК",
                    BenchmarkCheckStatus.Warn,
                    "TUN IpGuardTun",
                    "TUN работает, но имя адаптера IpGuardTun выдаёт туннель локальным программам.",
                    "Включите «Стелс-адаптер TUN (LocalNet + MTU 1500)» во вкладке «Доп. функции»."));
            }
            else
            {
                score -= 10;
                checks.Add(new BenchmarkCheckItem(
                    "Мост и TUN",
                    "Стелс-адаптер и весь ПК",
                    BenchmarkCheckStatus.Warn,
                    "Только HTTP/SOCKS прокси",
                    "Включён локальный прокси-мост без TUN — приложения, игнорирующие системный прокси, могут обойти мост.",
                    "Включите «Весь трафик устройства (TUN VPN)» для полного охвата."));
            }
        }
        else
        {
            checks.Add(new BenchmarkCheckItem(
                "Мост и TUN",
                "Системный VPN",
                BenchmarkCheckStatus.Pass,
                "Локальный мост выкл",
                "Используется внешний/системный VPN-клиент."));
        }

        if (!input.ProtectionEnabled)
        {
            score -= 25;
            checks.Add(new BenchmarkCheckItem(
                "Защита",
                "Главная защита и Kill Switch",
                BenchmarkCheckStatus.Fail,
                "ВЫКЛЮЧЕНА",
                "Перехват запуска, IFEO-замок, Firewall Kill Switch и автоподмена пояса не активны.",
                "Нажмите «Включить защиту» на первой вкладке перед открытием Claude."));
        }
        else if (!input.KillSwitchReady)
        {
            score -= 10;
            checks.Add(new BenchmarkCheckItem(
                "Защита",
                "Главная защита и Kill Switch",
                BenchmarkCheckStatus.Warn,
                "Частично",
                "Защита включена, но Soft KillSwitch или автозакрытие процессов при разрыве VPN выключены.",
                "Включите Soft KillSwitch в «Настройки VPN...» и закрытие при смене IP во вкладке «VPN-щит и изоляция»."));
        }
        else
        {
            checks.Add(new BenchmarkCheckItem(
                "Защита",
                "Главная защита и Kill Switch",
                BenchmarkCheckStatus.Pass,
                $"Активна • пауза {Math.Clamp(input.BridgeDisconnectDelaySeconds, 0, 15)} с",
                "IFEO-замок, Firewall Kill Switch и безопасная задержка при отключении моста готовы."));
        }

        if (!input.SiteGuardActive || !input.IsolateGuardedApps)
        {
            score -= 8;
            checks.Add(new BenchmarkCheckItem(
                "Браузеры",
                "Защита сайтов и LAN-изоляция",
                BenchmarkCheckStatus.Warn,
                input.SiteGuardActive ? "Без LAN-изоляции" : "Защита сайтов не активна",
                "Желательно держать одновременно PAC-фильтр сайтов и блокировку LAN/mDNS для приложений.",
                "Включите «Защита сайтов в браузере» и «Изолировать от геолокации, LAN и IPv6»."));
        }
        else
        {
            checks.Add(new BenchmarkCheckItem(
                "Браузеры",
                "Защита сайтов и LAN-изоляция",
                BenchmarkCheckStatus.Pass,
                "PAC + Hosts + LAN Deny",
                "Домены фильтруются локальным прокси и hosts, локальная сеть и сенсоры геолокации закрыты."));
        }

        bool riskyTz = string.IsNullOrWhiteSpace(input.TargetTimezone) ||
                       RiskyLocalTimezones.Contains(input.TargetTimezone.Trim());
        if (!input.MaskAppGeoAndWebRtc || !input.IcuTimezoneReady)
        {
            score -= 15;
            checks.Add(new BenchmarkCheckItem(
                "Маскировка",
                "Часовой пояс (ICU + TZ) и WebRTC",
                BenchmarkCheckStatus.Fail,
                input.MaskAppGeoAndWebRtc ? "Нет ICU-файла пояса" : "Выключено",
                "Приложения и браузеры могут отдавать системный часовой пояс Windows (МСК/UTC+3) и локальный WebRTC.",
                "Включите «Пояс (ICU + TZ) и WebRTC в программах» и выберите пояс во вкладке «VPN-щит и изоляция»."));
        }
        else if (riskyTz)
        {
            score -= 10;
            checks.Add(new BenchmarkCheckItem(
                "Маскировка",
                "Часовой пояс (ICU + TZ) и WebRTC",
                BenchmarkCheckStatus.Warn,
                input.TargetTimezone ?? "Не задан",
                "Выбран российский/белорусский пояс или пояс не совпадает с иностранным IP.",
                "Поставьте «Авто по VPN» или выберите Europe/Amsterdam."));
        }
        else if (!input.ForceEnglishBrowserUi)
        {
            score -= 4;
            checks.Add(new BenchmarkCheckItem(
                "Маскировка",
                "Часовой пояс и язык браузера",
                BenchmarkCheckStatus.Warn,
                $"{input.TargetTimezone} (язык системный)",
                "Пояс и WebRTC подменяются, но язык браузера остался системным (ru-RU).",
                "Рекомендуется включить «Английский интерфейс браузеров (--lang=en-US)» во вкладке «VPN-щит и изоляция»."));
        }
        else
        {
            checks.Add(new BenchmarkCheckItem(
                "Маскировка",
                "Часовой пояс и язык браузера",
                BenchmarkCheckStatus.Pass,
                $"{input.TargetTimezone} • en-US • WebRTC",
                "Пояс ICU/TZ, английская локаль и защита от WebRTC настроены полностью."));
        }

        if (!input.ClaudeCodeStealthApplied || input.LocalTracesCount > 0)
        {
            int penalty = (input.ClaudeCodeStealthApplied ? 0 : 3) + (input.LocalTracesCount > 0 ? 7 : 0);
            score -= penalty;
            checks.Add(new BenchmarkCheckItem(
                "Claude Code",
                "Стелс CLI и локальные следы",
                BenchmarkCheckStatus.Warn,
                $"Стелс: {(input.ClaudeCodeStealthApplied ? "Да" : "Нет")} • Следов: {input.LocalTracesCount}",
                input.LocalTracesCount > 0
                    ? $"Найдено {input.LocalTracesCount} упоминаний РФ/часового пояса или ключей в локальной памяти Claude Code."
                    : "Стелс-переменные в ~/.claude/settings.json не применены (важно, если запускаете CLI Claude Code).",
                "Откройте «Доп. функции» -> «Применить стелс» и «Проверить память Claude Code»."));
        }
        else
        {
            checks.Add(new BenchmarkCheckItem(
                "Claude Code",
                "Стелс CLI и локальные следы",
                BenchmarkCheckStatus.Pass,
                "Стелс активен • 0 следов",
                "В ~/.claude/settings.json прописан целевой TZ и выключена телеметрия, в CLAUDE.md нет следов РФ."));
        }

        string speedValue = $"{(input.DownloadMbps.HasValue ? $"{input.DownloadMbps:F1}" : "—")}↓ / {(input.UploadMbps.HasValue ? $"{input.UploadMbps:F1}" : "—")}↑ Mbps" +
                            (input.AvgPingMs.HasValue ? $" • {input.AvgPingMs} мс" : string.Empty);
        if (input.PacketLossPercent > 0)
        {
            score -= 10;
            checks.Add(new BenchmarkCheckItem(
                "Скорость",
                "Пропускная способность и потери",
                BenchmarkCheckStatus.Warn,
                $"{speedValue} • потери {input.PacketLossPercent}%",
                $"Потери пакетов при тесте составили {input.PacketLossPercent}% (джиттер {input.JitterMs?.ToString() ?? "—"} мс).",
                "Проверьте стабильность Wi-Fi/провайдера или попробуйте другой сервер."));
        }
        else if (input.DownloadMbps is < 5.0 || input.AvgPingMs is > 350)
        {
            score -= 5;
            checks.Add(new BenchmarkCheckItem(
                "Скорость",
                "Пропускная способность и стабильность",
                BenchmarkCheckStatus.Warn,
                speedValue,
                "Скорость невысокая или высокий пинг, но критичных потерь нет."));
        }
        else if (!input.DownloadMbps.HasValue && !input.AvgPingMs.HasValue)
        {
            score -= 10;
            checks.Add(new BenchmarkCheckItem(
                "Скорость",
                "Пропускная способность и стабильность",
                BenchmarkCheckStatus.Warn,
                "Нет ответа",
                "Узел Cloudflare Speedtest не ответил.",
                "Проверьте соединение с интернетом и повторите тест."));
        }
        else
        {
            checks.Add(new BenchmarkCheckItem(
                "Скорость",
                "Пропускная способность и стабильность",
                BenchmarkCheckStatus.Pass,
                speedValue,
                $"0% потерь пакетов, джиттер {input.JitterMs ?? 0} мс — стабильный канал."));
        }

        if (maxScoreCap.HasValue)
        {
            score = Math.Min(score, maxScoreCap.Value);
        }

        score = Math.Clamp(score, 0, 100);
        string grade = score switch
        {
            >= 90 => "A+",
            >= 80 => "A",
            >= 65 => "B",
            >= 45 => "C",
            _ => "D"
        };

        string verdict = score switch
        {
            >= 88 => "Отлично: безопасно для работы, утечек не выявлено",
            >= 70 => "Хорошо: рабочий канал, но есть пара рекомендаций ниже",
            >= 45 => "Средне: закройте предупреждения перед входом в важные сервисы",
            _ => "ОПАСНО: высокий риск блокировки, исправьте ошибки ниже!"
        };

        return (score, grade, verdict, checks);
    }

    public static string FormatTextReport(ClaudeReadinessReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        StringBuilder sb = new();
        sb.AppendLine($"IpGuard — Бенчмарк и оценка готовности для Claude ({report.GeneratedAtLocal:yyyy-MM-dd HH:mm:ss})");
        sb.AppendLine($"Итог: {report.Score}/100 [{report.Grade}] — {report.Verdict}");
        sb.AppendLine($"IPv4: {report.ExternalIp ?? "—"} ({report.CountryCode ?? "?"}) | Провайдер: {report.IspOrg ?? "—"}");
        sb.AppendLine($"DNS: {report.DnsResolverIp ?? "—"} | IPv6 заблокирован: {(report.Ipv6Blocked ? "Да" : "НЕТ")}");
        sb.AppendLine($"Скорость: {report.DownloadMbps?.ToString("F2", CultureInfo.InvariantCulture) ?? "—"} Mbps down / {report.UploadMbps?.ToString("F2", CultureInfo.InvariantCulture) ?? "—"} Mbps up | Пинг: {report.AvgPingMs?.ToString() ?? "—"} мс (джиттер {report.JitterMs?.ToString() ?? "—"} мс, потери {report.PacketLossPercent}%)");
        sb.AppendLine();
        foreach (BenchmarkCheckItem c in report.Checks)
        {
            string icon = c.Status switch
            {
                BenchmarkCheckStatus.Pass => "[OK]",
                BenchmarkCheckStatus.Warn => "[ВНИМ]",
                _ => "[РИСК]"
            };
            sb.AppendLine($"{icon} {c.Category} — {c.Title}: {c.Value}");
            sb.AppendLine($"      {c.Details}");
            if (!string.IsNullOrWhiteSpace(c.FixHint))
            {
                sb.AppendLine($"      Совет: {c.FixHint}");
            }
        }

        return sb.ToString();
    }

    private static HttpClient CreateHttpClient(string? proxyUrl, TimeSpan timeout)
    {
        bool hasProxy = !string.IsNullOrWhiteSpace(proxyUrl) && Uri.TryCreate(proxyUrl.Trim(), UriKind.Absolute, out _);
        SocketsHttpHandler handler = new()
        {
            ConnectTimeout = TimeSpan.FromSeconds(6),
            PooledConnectionLifetime = TimeSpan.FromMinutes(1),
            UseProxy = hasProxy,
            Proxy = hasProxy ? new WebProxy(proxyUrl!.Trim()) : null
        };
        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = timeout
        };
    }

    private static async Task<string?> ProbeExternalDnsResolverAsync(CancellationToken ct)
    {
        try
        {
            using Process proc = new()
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "nslookup",
                    Arguments = "-type=txt o-o.myaddr.l.google.com",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                }
            };
            proc.Start();
            using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(4));

            string output = await proc.StandardOutput.ReadToEndAsync(timeoutCts.Token).ConfigureAwait(false);
            await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);

            foreach (string line in output.Split('\n'))
            {
                if (!line.Contains('"', StringComparison.Ordinal))
                {
                    continue;
                }

                Match m = Ipv4Regex().Match(line);
                if (m.Success && IPAddress.TryParse(m.Groups[1].Value, out IPAddress? ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                {
                    return ip.ToString();
                }
            }
        }
        catch
        {
            // Ignore nslookup timeout or unavailability.
        }

        return null;
    }
}
