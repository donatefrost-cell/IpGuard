using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace IpGuard.Services;

public sealed record GeoProviderReading(string Provider, string? CountryCode, string? IanaTimezone, string? Error);

public sealed record DnsblCheckHit(string Zone, string QueryHost, string? ReturnCode);

public sealed record IpReputationReport(
    string Ip,
    bool IsClean,
    IReadOnlyList<DnsblCheckHit> BlacklistHits,
    int CheckedZonesCount,
    IReadOnlyList<GeoProviderReading> GeoReadings,
    bool HasGeoSplit,
    bool HasNonVpnIpv6Leak,
    string Summary);

/// <summary>
/// Checks an external IPv4 address against public DNSBL blacklists, compares GeoIP readings
/// across multiple independent providers for split-country classification, and checks for
/// non-VPN routable IPv6 exposure.
/// </summary>
public sealed class IpReputationChecker
{
    public static readonly string[] DefaultDnsblZones =
    [
        "zen.spamhaus.org",
        "b.barracudacentral.org",
        "bl.spamcop.net",
        "dnsbl.sorbs.net",
        "dnsbl-1.uceprotect.net"
    ];

    // Spamhaus returns 127.255.255.252/.254/.255 when queried via an open/blocked resolver;
    // those codes indicate a resolver policy block, NOT that the tested IP is blacklisted.
    private static readonly HashSet<string> ResolverPolicyErrorCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        "127.255.255.252",
        "127.255.255.254",
        "127.255.255.255"
    };

    private static readonly HttpClient SharedHttpClient = new()
    {
        Timeout = TimeSpan.FromSeconds(3.5)
    };

    private readonly Func<string, CancellationToken, Task<IPAddress[]>> _dnsResolver;
    private readonly Func<string, CancellationToken, Task<string?>> _httpGetAsync;
    private readonly Func<bool> _ipv6LeakCheck;

    public IpReputationChecker(
        Func<string, CancellationToken, Task<IPAddress[]>>? dnsResolver = null,
        Func<string, CancellationToken, Task<string?>>? httpGetAsync = null,
        Func<bool>? ipv6LeakCheck = null)
    {
        _dnsResolver = dnsResolver ?? ResolveHostAddressesAsync;
        _httpGetAsync = httpGetAsync ?? DefaultHttpGetAsync;
        _ipv6LeakCheck = ipv6LeakCheck ?? WindowsFirewallManager.HasNonVpnRoutableIpv6Now;
    }

    public static string? ReverseIpv4(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip) ||
            !IPAddress.TryParse(ip.Trim(), out IPAddress? parsed) ||
            parsed.AddressFamily != AddressFamily.InterNetwork)
        {
            return null;
        }

        byte[] bytes = parsed.GetAddressBytes();
        return $"{bytes[3]}.{bytes[2]}.{bytes[1]}.{bytes[0]}";
    }

    public async Task<IpReputationReport> CheckAsync(string? ip, CancellationToken ct = default)
    {
        string? reversed = ReverseIpv4(ip);
        if (reversed is null)
        {
            return new IpReputationReport(
                ip?.Trim() ?? string.Empty,
                IsClean: false,
                BlacklistHits: [],
                CheckedZonesCount: 0,
                GeoReadings: [],
                HasGeoSplit: false,
                HasNonVpnIpv6Leak: false,
                Summary: "Некорректный IPv4-адрес для проверки репутации.");
        }

        string normalizedIp = IPAddress.Parse(ip!.Trim()).ToString();

        Task<DnsblCheckHit?[]> dnsblTasks = Task.WhenAll(DefaultDnsblZones.Select(z => QueryDnsblZoneAsync(reversed, z, ct)));
        Task<GeoProviderReading[]> geoTasks = Task.WhenAll(
            QueryIpWhoIsAsync(normalizedIp, ct),
            QueryIpApiCoAsync(normalizedIp, ct),
            QueryIpApiComAsync(normalizedIp, ct));

        bool ipv6Leak = false;
        try
        {
            ipv6Leak = _ipv6LeakCheck();
        }
        catch
        {
            ipv6Leak = false;
        }

        await Task.WhenAll(dnsblTasks, geoTasks).ConfigureAwait(false);

        List<DnsblCheckHit> hits = (await dnsblTasks.ConfigureAwait(false))
            .Where(h => h is not null)
            .Select(h => h!)
            .ToList();

        GeoProviderReading[] geoReadings = await geoTasks.ConfigureAwait(false);
        HashSet<string> distinctCountries = geoReadings
            .Select(g => g.CountryCode?.Trim())
            .Where(cc => !string.IsNullOrWhiteSpace(cc))
            .Select(cc => cc!)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        bool hasGeoSplit = distinctCountries.Count >= 2;
        bool isClean = hits.Count == 0 && !hasGeoSplit && !ipv6Leak;

        string summary = BuildSummary(normalizedIp, isClean, hits, DefaultDnsblZones.Length, geoReadings, hasGeoSplit, ipv6Leak);
        return new IpReputationReport(
            normalizedIp,
            isClean,
            hits,
            DefaultDnsblZones.Length,
            geoReadings,
            hasGeoSplit,
            ipv6Leak,
            summary);
    }

    private async Task<DnsblCheckHit?> QueryDnsblZoneAsync(string reversedIpv4, string zone, CancellationToken ct)
    {
        string queryHost = $"{reversedIpv4}.{zone}";
        try
        {
            IPAddress[] answers = await _dnsResolver(queryHost, ct).ConfigureAwait(false);
            foreach (IPAddress addr in answers)
            {
                if (addr.AddressFamily != AddressFamily.InterNetwork)
                {
                    continue;
                }

                string code = addr.ToString();
                if (!code.StartsWith("127.", StringComparison.Ordinal))
                {
                    continue;
                }

                if (ResolverPolicyErrorCodes.Contains(code))
                {
                    continue;
                }

                return new DnsblCheckHit(zone, queryHost, code);
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    private async Task<GeoProviderReading> QueryIpWhoIsAsync(string ip, CancellationToken ct)
    {
        try
        {
            string? json = await _httpGetAsync($"https://ipwho.is/{ip}", ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json))
            {
                return new GeoProviderReading("ipwho.is", null, null, "пустой ответ");
            }

            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            if (root.TryGetProperty("success", out JsonElement okEl) && !okEl.GetBoolean())
            {
                return new GeoProviderReading("ipwho.is", null, null, "отказ сервиса");
            }

            string? cc = root.TryGetProperty("country_code", out JsonElement ccEl) ? ccEl.GetString() : null;
            string? tz = null;
            if (root.TryGetProperty("timezone", out JsonElement tzObj) &&
                tzObj.ValueKind == JsonValueKind.Object &&
                tzObj.TryGetProperty("id", out JsonElement idEl))
            {
                tz = idEl.GetString();
            }

            return new GeoProviderReading("ipwho.is", cc, tz, null);
        }
        catch (Exception ex)
        {
            return new GeoProviderReading("ipwho.is", null, null, ex.Message);
        }
    }

    private async Task<GeoProviderReading> QueryIpApiCoAsync(string ip, CancellationToken ct)
    {
        try
        {
            string? json = await _httpGetAsync($"https://ipapi.co/{ip}/json/", ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json))
            {
                return new GeoProviderReading("ipapi.co", null, null, "пустой ответ");
            }

            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            if (root.TryGetProperty("error", out JsonElement errEl) && errEl.ValueKind == JsonValueKind.True)
            {
                return new GeoProviderReading("ipapi.co", null, null, "лимит или ошибка");
            }

            string? cc = root.TryGetProperty("country_code", out JsonElement ccEl) ? ccEl.GetString() : null;
            string? tz = root.TryGetProperty("timezone", out JsonElement tzEl) ? tzEl.GetString() : null;
            return new GeoProviderReading("ipapi.co", cc, tz, null);
        }
        catch (Exception ex)
        {
            return new GeoProviderReading("ipapi.co", null, null, ex.Message);
        }
    }

    private async Task<GeoProviderReading> QueryIpApiComAsync(string ip, CancellationToken ct)
    {
        try
        {
            string? json = await _httpGetAsync($"http://ip-api.com/json/{ip}?fields=status,countryCode,timezone", ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json))
            {
                return new GeoProviderReading("ip-api.com", null, null, "пустой ответ");
            }

            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            string? status = root.TryGetProperty("status", out JsonElement stEl) ? stEl.GetString() : null;
            if (!string.Equals(status, "success", StringComparison.OrdinalIgnoreCase))
            {
                return new GeoProviderReading("ip-api.com", null, null, "ошибка запроса");
            }

            string? cc = root.TryGetProperty("countryCode", out JsonElement ccEl) ? ccEl.GetString() : null;
            string? tz = root.TryGetProperty("timezone", out JsonElement tzEl) ? tzEl.GetString() : null;
            return new GeoProviderReading("ip-api.com", cc, tz, null);
        }
        catch (Exception ex)
        {
            return new GeoProviderReading("ip-api.com", null, null, ex.Message);
        }
    }

    private static string BuildSummary(
        string ip,
        bool isClean,
        IReadOnlyList<DnsblCheckHit> hits,
        int zonesCount,
        IReadOnlyList<GeoProviderReading> geoReadings,
        bool hasGeoSplit,
        bool hasIpv6Leak)
    {
        StringBuilder sb = new();
        sb.Append($"IP: {ip} — ");
        sb.AppendLine(isClean ? "чистый, без замечаний." : "есть предупреждения!");

        sb.AppendLine(hits.Count == 0
            ? $"• Чёрные списки DNSBL ({zonesCount} баз): чисто (0 попаданий)."
            : $"• Чёрные списки DNSBL: найден в {hits.Count} из {zonesCount} баз ({string.Join(", ", hits.Select(h => $"{h.Zone} [{h.ReturnCode}]"))}).");

        IEnumerable<string> geoParts = geoReadings.Select(g =>
            !string.IsNullOrWhiteSpace(g.CountryCode)
                ? $"{g.Provider}: {g.CountryCode}{(string.IsNullOrWhiteSpace(g.IanaTimezone) ? string.Empty : $"/{g.IanaTimezone}")}"
                : $"{g.Provider}: н/д");
        sb.AppendLine(hasGeoSplit
            ? $"• GeoIP (раздвоение страны!): {string.Join(" | ", geoParts)}"
            : $"• GeoIP-базы: согласованы ({string.Join(" | ", geoParts)})");

        sb.Append(hasIpv6Leak
            ? "• IPv6: обнаружен внешний IPv6 вне VPN (рекомендуется изоляция IPv6 в Firewall)."
            : "• IPv6: утечек вне VPN не обнаружено.");

        return sb.ToString();
    }

    private static Task<IPAddress[]> ResolveHostAddressesAsync(string host, CancellationToken ct) =>
        Dns.GetHostAddressesAsync(host, ct);

    private static async Task<string?> DefaultHttpGetAsync(string url, CancellationToken ct)
    {
        using HttpRequestMessage req = new(HttpMethod.Get, url);
        req.Headers.UserAgent.ParseAdd("IpGuard/1.1");
        using HttpResponseMessage resp = await SharedHttpClient.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            return null;
        }

        return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
    }
}
