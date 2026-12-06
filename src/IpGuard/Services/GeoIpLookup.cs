using System.Net;
using System.Net.Http;
using System.Text.Json;

namespace IpGuard.Services;

public sealed record VpnGeoProfile(
    string Ip,
    string CountryCode,
    string CountryName,
    string IanaTimezone,
    string? WindowsTimezoneId,
    string? WindowsGeoId);

public static class GeoIpLookup
{
    private static readonly Dictionary<string, string> CountryCodeToGeoId = new(StringComparer.OrdinalIgnoreCase)
    {
        ["AT"] = "14",
        ["AU"] = "12",
        ["BG"] = "35",
        ["CA"] = "39",
        ["CH"] = "223",
        ["CZ"] = "75",
        ["DE"] = "94",
        ["EE"] = "70",
        ["ES"] = "217",
        ["FI"] = "77",
        ["FR"] = "84",
        ["GB"] = "242",
        ["UK"] = "242",
        ["HK"] = "104",
        ["IE"] = "68",
        ["IT"] = "118",
        ["JP"] = "122",
        ["KZ"] = "137",
        ["LT"] = "141",
        ["LV"] = "140",
        ["NL"] = "176",
        ["NO"] = "177",
        ["PL"] = "191",
        ["RO"] = "200",
        ["RU"] = "203",
        ["SE"] = "221",
        ["SG"] = "215",
        ["TR"] = "235",
        ["US"] = "244"
    };

    private static readonly Dictionary<string, string> FallbackIanaToWinTz = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Europe/Amsterdam"] = "W. Europe Standard Time",
        ["Europe/Berlin"] = "W. Europe Standard Time",
        ["Europe/Zurich"] = "W. Europe Standard Time",
        ["Europe/Vienna"] = "W. Europe Standard Time",
        ["Europe/Stockholm"] = "W. Europe Standard Time",
        ["Europe/Oslo"] = "W. Europe Standard Time",
        ["Europe/Rome"] = "W. Europe Standard Time",
        ["Europe/Paris"] = "Romance Standard Time",
        ["Europe/Madrid"] = "Romance Standard Time",
        ["Europe/Warsaw"] = "Central European Standard Time",
        ["Europe/Prague"] = "Central Europe Standard Time",
        ["Europe/Helsinki"] = "FLE Standard Time",
        ["Europe/Riga"] = "FLE Standard Time",
        ["Europe/Vilnius"] = "FLE Standard Time",
        ["Europe/Tallinn"] = "FLE Standard Time",
        ["Europe/Bucharest"] = "GTB Standard Time",
        ["Europe/Sofia"] = "FLE Standard Time",
        ["Europe/London"] = "GMT Standard Time",
        ["Europe/Dublin"] = "GMT Standard Time",
        ["Europe/Istanbul"] = "Turkey Standard Time",
        ["Europe/Moscow"] = "Russian Standard Time",
        ["America/New_York"] = "Eastern Standard Time",
        ["America/Chicago"] = "Central Standard Time",
        ["America/Los_Angeles"] = "Pacific Standard Time",
        ["America/Toronto"] = "Eastern Standard Time",
        ["Asia/Singapore"] = "Singapore Standard Time",
        ["Asia/Tokyo"] = "Tokyo Standard Time",
        ["Asia/Hong_Kong"] = "China Standard Time",
        ["Asia/Almaty"] = "West Asia Standard Time"
    };

    private static readonly HttpClient Client = new()
    {
        Timeout = TimeSpan.FromSeconds(3)
    };

    public static string? MapCountryCodeToGeoId(string? countryCode)
    {
        if (string.IsNullOrWhiteSpace(countryCode))
        {
            return null;
        }

        return CountryCodeToGeoId.TryGetValue(countryCode.Trim(), out string? geoId) ? geoId : null;
    }

    public static string? MapIanaToWindowsTimezone(string? ianaTimezone)
    {
        if (string.IsNullOrWhiteSpace(ianaTimezone))
        {
            return null;
        }

        string trimmed = ianaTimezone.Trim();
        if (TimeZoneInfo.TryConvertIanaIdToWindowsId(trimmed, out string? winId) &&
            !string.IsNullOrWhiteSpace(winId))
        {
            return winId;
        }

        return FallbackIanaToWinTz.TryGetValue(trimmed, out string? fallback) ? fallback : null;
    }

    public static Task<VpnGeoProfile?> LookupAsync(string ip, CancellationToken ct = default) =>
        LookupAsync(ip, ct, proxyUrl: null);

    public static async Task<VpnGeoProfile?> LookupAsync(string ip, CancellationToken ct, string? proxyUrl)
    {
        if (string.IsNullOrWhiteSpace(ip))
        {
            return null;
        }

        HttpClient? proxyClient = null;
        HttpClientHandler? proxyHandler = null;
        try
        {
            HttpClient httpClient = Client;
            if (!string.IsNullOrWhiteSpace(proxyUrl))
            {
                proxyHandler = new HttpClientHandler
                {
                    Proxy = new WebProxy(proxyUrl),
                    UseProxy = true
                };
                proxyClient = new HttpClient(proxyHandler)
                {
                    Timeout = TimeSpan.FromSeconds(4)
                };
                httpClient = proxyClient;
            }

            string cleanIp = Uri.EscapeDataString(ip.Trim());
            VpnGeoProfile? primary = await TryQueryIpWhoIsAsync(httpClient, ip.Trim(), cleanIp, ct).ConfigureAwait(false);
            if (primary is not null)
            {
                return primary;
            }

            return await TryQueryIpApiAsync(httpClient, ip.Trim(), cleanIp, ct).ConfigureAwait(false);
        }
        finally
        {
            proxyClient?.Dispose();
            proxyHandler?.Dispose();
        }
    }

    private static async Task<VpnGeoProfile?> TryQueryIpWhoIsAsync(HttpClient httpClient, string ip, string escapedIp, CancellationToken ct)
    {
        try
        {
            using HttpResponseMessage resp = await httpClient.GetAsync($"https://ipwho.is/{escapedIp}", ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return null;
            }

            string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            if (root.TryGetProperty("success", out JsonElement okProp) && okProp.ValueKind == JsonValueKind.False)
            {
                return null;
            }

            string? code = root.TryGetProperty("country_code", out JsonElement cc) ? cc.GetString() : null;
            string? name = root.TryGetProperty("country", out JsonElement cn) ? cn.GetString() : null;
            string? tz = null;
            if (root.TryGetProperty("timezone", out JsonElement tzObj) &&
                tzObj.ValueKind == JsonValueKind.Object &&
                tzObj.TryGetProperty("id", out JsonElement tzId))
            {
                tz = tzId.GetString();
            }

            if (string.IsNullOrWhiteSpace(code) || string.IsNullOrWhiteSpace(tz))
            {
                return null;
            }

            return BuildProfile(ip, code, name ?? code, tz);
        }
        catch
        {
            return null;
        }
    }

    private static async Task<VpnGeoProfile?> TryQueryIpApiAsync(HttpClient httpClient, string ip, string escapedIp, CancellationToken ct)
    {
        try
        {
            using HttpResponseMessage resp = await httpClient
                .GetAsync($"http://ip-api.com/json/{escapedIp}?fields=status,country,countryCode,timezone", ct)
                .ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return null;
            }

            string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            string? status = root.TryGetProperty("status", out JsonElement st) ? st.GetString() : null;
            if (!string.Equals(status, "success", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            string? code = root.TryGetProperty("countryCode", out JsonElement cc) ? cc.GetString() : null;
            string? name = root.TryGetProperty("country", out JsonElement cn) ? cn.GetString() : null;
            string? tz = root.TryGetProperty("timezone", out JsonElement tzEl) ? tzEl.GetString() : null;
            if (string.IsNullOrWhiteSpace(code) || string.IsNullOrWhiteSpace(tz))
            {
                return null;
            }

            return BuildProfile(ip, code, name ?? code, tz);
        }
        catch
        {
            return null;
        }
    }

    private static VpnGeoProfile BuildProfile(string ip, string countryCode, string countryName, string ianaTz)
    {
        return new VpnGeoProfile(
            ip,
            countryCode.Trim().ToUpperInvariant(),
            countryName.Trim(),
            ianaTz.Trim(),
            MapIanaToWindowsTimezone(ianaTz),
            MapCountryCodeToGeoId(countryCode));
    }
}
