using System.Buffers.Binary;
using System.Collections.Specialized;
using System.IO.Compression;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Web;
using IpGuard.Models;

namespace IpGuard.Services;

public sealed record SshBridgeSpec(string Host, int Port, string Username, string? PrivateKeyPath);

public sealed record ParsedVpsConfig(
    VpsBridgeKind Kind,
    string SuggestedName,
    string EndpointSummary,
    string NormalizedRawPayload,
    string? ExtractedWgConf,
    string? SingBoxOutboundJson,
    Uri? ProxyUri,
    SshBridgeSpec? SshSpec);

/// <summary>
/// Parses AmneziaWG/WireGuard .conf files, Amnezia vpn:// links, vless/vmess/trojan/hy2/ss/tuic
/// share URIs, SSH specs, and SOCKS5/HTTP proxy URIs, with Windows DPAPI encryption for storage.
/// </summary>
public static class VpsConfigParser
{
    private const int MaxAmneziaVpnUncompressedBytes = 512 * 1024;

    private static readonly string[] AmneziaWgObfuscationKeys =
    [
        "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5",
        "HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout",
        "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"
    ];

    private static readonly HashSet<string> AwgBoolKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "RandomTrailers",
        "DisableCookies"
    };

    private static readonly HashSet<string> AwgRangeKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "H1", "H2", "H3", "H4",
        "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout",
        "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts"
    };

    public static string ProtectSecret(string plaintext)
    {
        if (string.IsNullOrEmpty(plaintext))
        {
            return string.Empty;
        }

        byte[] raw = Encoding.UTF8.GetBytes(plaintext);
        if (!OperatingSystem.IsWindows())
        {
            return "RAW:" + Convert.ToBase64String(raw);
        }

        byte[] encrypted = ProtectWithDpapi(raw);
        return "DPAPI:" + Convert.ToBase64String(encrypted);
    }

    public static string UnprotectSecret(string? encoded)
    {
        if (string.IsNullOrWhiteSpace(encoded))
        {
            return string.Empty;
        }

        string trimmed = encoded.Trim();
        if (trimmed.StartsWith("RAW:", StringComparison.Ordinal))
        {
            return Encoding.UTF8.GetString(Convert.FromBase64String(trimmed["RAW:".Length..]));
        }

        if (trimmed.StartsWith("DPAPI:", StringComparison.Ordinal))
        {
            byte[] cipher = Convert.FromBase64String(trimmed["DPAPI:".Length..]);
            byte[] plain = UnprotectWithDpapi(cipher);
            return Encoding.UTF8.GetString(plain);
        }

        // Legacy fallback if plain base64 without prefix
        byte[] raw = Convert.FromBase64String(trimmed);
        try
        {
            return OperatingSystem.IsWindows()
                ? Encoding.UTF8.GetString(UnprotectWithDpapi(raw))
                : Encoding.UTF8.GetString(raw);
        }
        catch
        {
            return Encoding.UTF8.GetString(raw);
        }
    }

    public static bool TryParse(string? rawInput, out ParsedVpsConfig? parsed, out string? errorMessage)
    {
        parsed = null;
        errorMessage = null;
        if (string.IsNullOrWhiteSpace(rawInput))
        {
            errorMessage = "Вставьте ключ, ссылку (vpn://, vless://, socks5://, ssh://) или содержимое .conf файла.";
            return false;
        }

        string input = rawInput.Trim();

        // 1. Amnezia vpn://...
        if (input.StartsWith("vpn://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseAmneziaVpnUri(input, out parsed, out errorMessage);
        }

        // 2. WireGuard / AmneziaWG INI .conf
        if (input.Contains("[Interface]", StringComparison.OrdinalIgnoreCase) &&
            input.Contains("[Peer]", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseWireGuardConf(input, input, null, out parsed, out errorMessage);
        }

        // 3. Standard SOCKS5 / HTTP proxy URI
        if (input.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase) ||
            input.StartsWith("socks5h://", StringComparison.OrdinalIgnoreCase) ||
            input.StartsWith("socks://", StringComparison.OrdinalIgnoreCase) ||
            input.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            input.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseProxyUri(input, out parsed, out errorMessage);
        }

        // 4. SSH tunnel URI (ssh://user@host:port?key=...)
        if (input.StartsWith("ssh://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseSshUri(input, out parsed, out errorMessage);
        }

        // 5. sing-box protocols
        if (input.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseVlessUri(input, out parsed, out errorMessage);
        }

        if (input.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseTrojanUri(input, out parsed, out errorMessage);
        }

        if (input.StartsWith("hy2://", StringComparison.OrdinalIgnoreCase) ||
            input.StartsWith("hysteria2://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseHysteria2Uri(input, out parsed, out errorMessage);
        }

        if (input.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseShadowsocksUri(input, out parsed, out errorMessage);
        }

        if (input.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseVmessUri(input, out parsed, out errorMessage);
        }

        if (input.StartsWith("tuic://", StringComparison.OrdinalIgnoreCase))
        {
            return TryParseTuicUri(input, out parsed, out errorMessage);
        }

        errorMessage = "Неизвестный формат. Поддерживаются: AmneziaWG / WireGuard .conf, vpn://, vless://, vmess://, trojan://, hy2://, ss://, tuic://, ssh://, socks5://, http://.";
        return false;
    }

    public static string BuildAwgWireproxyConfig(string wgConfFilePath, int httpPort, int socksPort)
    {
        StringBuilder sb = new();
        sb.Append("WGConfig = ").Append(wgConfFilePath).Append("\r\n\r\n");
        if (httpPort > 0)
        {
            sb.Append("[http]\r\nBindAddress = 127.0.0.1:").Append(httpPort).Append("\r\n\r\n");
        }

        sb.Append("[Socks5]\r\nBindAddress = 127.0.0.1:").Append(socksPort).Append("\r\n");
        return sb.ToString();
    }

    public static string BuildSingBoxRuntimeConfigJson(string outboundJson, int listenPort)
    {
        JsonNode outboundNode = JsonNode.Parse(outboundJson)
            ?? throw new InvalidOperationException("Некорректный JSON outbound для sing-box.");
        outboundNode["tag"] = "proxy";

        JsonObject root = new()
        {
            ["log"] = new JsonObject
            {
                ["level"] = "warn"
            },
            ["dns"] = new JsonObject
            {
                ["servers"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["tag"] = "remote-dns",
                        ["type"] = "https",
                        ["server"] = "1.1.1.1",
                        ["detour"] = "proxy"
                    }
                }
            },
            ["inbounds"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = "mixed",
                    ["tag"] = "mixed-in",
                    ["listen"] = "127.0.0.1",
                    ["listen_port"] = listenPort
                }
            },
            ["outbounds"] = new JsonArray
            {
                outboundNode,
                new JsonObject
                {
                    ["type"] = "direct",
                    ["tag"] = "direct"
                }
            },
            ["route"] = new JsonObject
            {
                ["final"] = "proxy"
            }
        };

        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    public static IReadOnlyList<string> SanitizeBypassProcessNames(IEnumerable<string>? rawNames)
    {
        if (rawNames is null)
        {
            return [];
        }

        List<string> result = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string? raw in rawNames)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string trimmed = raw.Trim().Trim('"');
            if (trimmed.Any(char.IsControl))
            {
                continue;
            }

            string fileName = Path.GetFileName(trimmed);
            if (string.IsNullOrWhiteSpace(fileName) || fileName is "." or "..")
            {
                continue;
            }

            if (!fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            {
                fileName += ".exe";
            }

            if (seen.Add(fileName))
            {
                result.Add(fileName);
            }
        }

        return result;
    }

    private static readonly HashSet<string> KnownDohDnsIps = new(StringComparer.OrdinalIgnoreCase)
    {
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112"
    };

    public static string NormalizeIpv4Dns(string? raw, string fallback)
    {
        if (!string.IsNullOrWhiteSpace(raw) &&
            IPAddress.TryParse(raw.Trim(), out IPAddress? ip) &&
            ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
            !ip.Equals(IPAddress.Any) &&
            !IPAddress.IsLoopback(ip))
        {
            return ip.ToString();
        }

        return fallback;
    }

    public static IReadOnlyList<string> SanitizeIpv4List(IEnumerable<string>? rawList)
    {
        if (rawList is null)
        {
            return [];
        }

        List<string> result = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string? raw in rawList)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            foreach (string token in raw.Split([',', ';', ' ', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                if (IPAddress.TryParse(token.Trim(), out IPAddress? ip) &&
                    ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    string clean = ip.ToString();
                    if (seen.Add(clean))
                    {
                        result.Add(clean);
                    }
                }
            }
        }

        return result;
    }

    private static JsonObject BuildTunRemoteDnsServer(string tag, string ipv4)
    {
        if (KnownDohDnsIps.Contains(ipv4))
        {
            return new JsonObject
            {
                ["tag"] = tag,
                ["type"] = "https",
                ["server"] = ipv4,
                ["detour"] = "proxy"
            };
        }

        return new JsonObject
        {
            ["tag"] = tag,
            ["type"] = "tcp",
            ["server"] = ipv4,
            ["server_port"] = 53,
            ["detour"] = "proxy"
        };
    }

    public static string BuildSingBoxWholeDeviceTunConfigJson(
        string upstreamOutboundJson,
        int? mixedListenPort,
        string? bypassEndpointHost,
        bool upstreamTcpOnly,
        IEnumerable<string>? bypassProcessNames = null,
        bool stealthAdapter = true,
        string? primaryDns = null,
        string? secondaryDns = null,
        IEnumerable<string>? dnsBypassIps = null)
    {
        JsonNode outboundNode = JsonNode.Parse(upstreamOutboundJson)
            ?? throw new InvalidOperationException("Некорректный JSON outbound для sing-box.");
        outboundNode["tag"] = "proxy";

        JsonArray inbounds = new();
        if (mixedListenPort is > 0)
        {
            inbounds.Add(new JsonObject
            {
                ["type"] = "mixed",
                ["tag"] = "mixed-in",
                ["listen"] = "127.0.0.1",
                ["listen_port"] = mixedListenPort.Value
            });
        }

        JsonObject tunInbound = new()
        {
            ["type"] = "tun",
            ["tag"] = "tun-in",
            ["interface_name"] = stealthAdapter ? "LocalNet" : "IpGuardTun",
            ["address"] = new JsonArray("198.18.0.1/30", "fdfe:dcba:9876::1/126"),
            ["auto_route"] = true,
            ["strict_route"] = true,
            ["stack"] = "mixed"
        };
        tunInbound["mtu"] = stealthAdapter ? 1500 : 1360;

        inbounds.Add(tunInbound);

        JsonArray directProcessesRoute = new() { "awg-wireproxy.exe", "ssh.exe" };
        JsonArray directProcessesDns = new() { "awg-wireproxy.exe", "ssh.exe" };
        foreach (string proc in SanitizeBypassProcessNames(bypassProcessNames))
        {
            if (string.Equals(proc, "awg-wireproxy.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(proc, "ssh.exe", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            directProcessesRoute.Add(proc);
            directProcessesDns.Add(proc);
        }

        JsonArray routeRules = new()
        {
            new JsonObject { ["action"] = "sniff" },
            new JsonObject { ["protocol"] = "dns", ["action"] = "hijack-dns" },
            new JsonObject { ["port"] = 53, ["action"] = "hijack-dns" },
            new JsonObject { ["ip_is_private"] = true, ["outbound"] = "direct" },
            new JsonObject
            {
                ["process_name"] = directProcessesRoute,
                ["outbound"] = "direct"
            }
        };

        string? bypassEndpointIpv4 = null;
        if (!string.IsNullOrWhiteSpace(bypassEndpointHost) &&
            IPAddress.TryParse(bypassEndpointHost.Trim(), out IPAddress? parsedBypassIp) &&
            parsedBypassIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            bypassEndpointIpv4 = parsedBypassIp.ToString();
            routeRules.Add(new JsonObject
            {
                ["ip_cidr"] = new JsonArray($"{bypassEndpointIpv4}/32"),
                ["outbound"] = "direct"
            });
        }

        foreach (string dnsBypassIp in SanitizeIpv4List(dnsBypassIps))
        {
            if (string.Equals(dnsBypassIp, bypassEndpointIpv4, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            routeRules.Add(new JsonObject
            {
                ["ip_cidr"] = new JsonArray($"{dnsBypassIp}/32"),
                ["outbound"] = "direct"
            });
        }

        // Reject public IPv6 traffic before default routing to prevent ISP IPv6 leaks in IPv4-only bridges.
        routeRules.Add(new JsonObject
        {
            ["ip_cidr"] = new JsonArray("2000::/3"),
            ["action"] = "reject"
        });

        if (upstreamTcpOnly)
        {
            // Force QUIC/HTTP3 and other non-local UDP to fail immediately so Chromium/Electron/Telegram
            // fall back cleanly to HTTPS/TCP over TCP-only SOCKS5/HTTP upstreams instead of stalling.
            routeRules.Add(new JsonObject
            {
                ["network"] = "udp",
                ["action"] = "reject"
            });
        }

        string resolvedPrimaryDns = NormalizeIpv4Dns(primaryDns, "1.1.1.1");
        string? resolvedSecondaryDns = !string.IsNullOrWhiteSpace(secondaryDns) &&
                                       IPAddress.TryParse(secondaryDns.Trim(), out IPAddress? secIp) &&
                                       secIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                                       !secIp.Equals(IPAddress.Any) &&
                                       !IPAddress.IsLoopback(secIp) &&
                                       !string.Equals(secIp.ToString(), resolvedPrimaryDns, StringComparison.Ordinal)
            ? secIp.ToString()
            : null;

        JsonArray dnsServers = new()
        {
            BuildTunRemoteDnsServer("dns-remote", resolvedPrimaryDns)
        };
        if (!string.IsNullOrWhiteSpace(resolvedSecondaryDns))
        {
            dnsServers.Add(BuildTunRemoteDnsServer("dns-fallback", resolvedSecondaryDns));
        }
        dnsServers.Add(new JsonObject
        {
            ["tag"] = "dns-local",
            ["type"] = "local"
        });

        JsonObject root = new()
        {
            ["log"] = new JsonObject
            {
                ["level"] = "warn"
            },
            ["dns"] = new JsonObject
            {
                ["servers"] = dnsServers,
                ["rules"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["process_name"] = directProcessesDns,
                        ["server"] = "dns-local"
                    }
                },
                ["final"] = "dns-remote",
                ["strategy"] = "ipv4_only"
            },
            ["inbounds"] = inbounds,
            ["outbounds"] = new JsonArray
            {
                outboundNode,
                new JsonObject
                {
                    ["type"] = "direct",
                    ["tag"] = "direct"
                }
            },
            ["route"] = new JsonObject
            {
                ["auto_detect_interface"] = true,
                ["default_domain_resolver"] = "dns-local",
                ["rules"] = routeRules,
                ["final"] = "proxy"
            }
        };

        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
    }

    public static string GetKindBadgeLabel(VpsBridgeKind kind) => kind switch
    {
        VpsBridgeKind.AmneziaWg => "AmneziaWG",
        VpsBridgeKind.WireGuard => "WireGuard",
        VpsBridgeKind.SingBoxUri => "VLESS / Xray",
        VpsBridgeKind.AmneziaVpnUri => "Amnezia",
        VpsBridgeKind.Socks5Proxy => "SOCKS5",
        VpsBridgeKind.HttpProxy => "HTTP Proxy",
        VpsBridgeKind.SshTunnel => "SSH",
        _ => "VPS"
    };

    private static bool TryParseWireGuardConf(
        string normalizedRaw,
        string confText,
        string? suggestedNameOverride,
        out ParsedVpsConfig? parsed,
        out string? errorMessage,
        string? primaryDns = null,
        string? secondaryDns = null)
    {
        parsed = null;
        errorMessage = null;

        bool hasPrivateKey = false;
        bool hasPublicKey = false;
        string? endpoint = null;
        bool isAwg = false;
        List<string> sanitizedLines = [];

        foreach (string rawLine in confText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            if (line.StartsWith('#') || line.StartsWith(';') || line.StartsWith('['))
            {
                sanitizedLines.Add(line);
                continue;
            }

            int eq = line.IndexOf('=');
            if (eq <= 0)
            {
                sanitizedLines.Add(line);
                continue;
            }

            string key = line[..eq].Trim();
            string val = line[(eq + 1)..].Trim();

            if (string.Equals(key, "PreUp", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(key, "PostUp", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(key, "PreDown", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(key, "PostDown", StringComparison.OrdinalIgnoreCase))
            {
                // Strip shell hook commands from imported configs for defense-in-depth.
                continue;
            }

            if (string.IsNullOrEmpty(val))
            {
                // AmneziaVPN often exports empty PresharedKey = or I1 = which breaks wireproxy.
                continue;
            }

            if (string.Equals(key, "DNS", StringComparison.OrdinalIgnoreCase))
            {
                string resolvedDns1 = !string.IsNullOrWhiteSpace(primaryDns) ? primaryDns.Trim() : "1.1.1.1";
                string resolvedDns2 = !string.IsNullOrWhiteSpace(secondaryDns) ? secondaryDns.Trim() : "1.0.0.1";
                string replaced = val
                    .Replace("$PRIMARY_DNS", resolvedDns1, StringComparison.OrdinalIgnoreCase)
                    .Replace("$SECONDARY_DNS", resolvedDns2, StringComparison.OrdinalIgnoreCase);

                List<string> dnsItems = replaced
                    .Split(',', StringSplitOptions.RemoveEmptyEntries)
                    .Select(s => s.Trim())
                    .Where(s => !string.IsNullOrWhiteSpace(s) && !s.StartsWith('$'))
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                if (dnsItems.Count == 0)
                {
                    continue;
                }

                sanitizedLines.Add($"DNS = {string.Join(", ", dnsItems)}");
                continue;
            }

            if (AwgBoolKeys.Contains(key))
            {
                string? normalizedBool = NormalizeAwgBool(val);
                if (normalizedBool is null)
                {
                    continue;
                }

                sanitizedLines.Add($"{key} = {normalizedBool}");
                isAwg = true;
                continue;
            }

            if (AwgRangeKeys.Contains(key))
            {
                string normalizedRange = NormalizeAwgRange(val);
                sanitizedLines.Add($"{key} = {normalizedRange}");
                isAwg = true;
                continue;
            }

            sanitizedLines.Add(line);

            if (string.Equals(key, "PrivateKey", StringComparison.OrdinalIgnoreCase))
            {
                hasPrivateKey = true;
            }
            else if (string.Equals(key, "PublicKey", StringComparison.OrdinalIgnoreCase))
            {
                hasPublicKey = true;
            }
            else if (string.Equals(key, "Endpoint", StringComparison.OrdinalIgnoreCase))
            {
                endpoint = val;
            }
            else if (AmneziaWgObfuscationKeys.Contains(key, StringComparer.OrdinalIgnoreCase))
            {
                isAwg = true;
            }
        }

        if (!hasPrivateKey || !hasPublicKey || string.IsNullOrWhiteSpace(endpoint))
        {
            errorMessage = "В конфиге WireGuard/AmneziaWG должны быть PrivateKey, PublicKey и Endpoint.";
            return false;
        }

        VpsBridgeKind kind = isAwg ? VpsBridgeKind.AmneziaWg : VpsBridgeKind.WireGuard;
        string hostOnly = ExtractHostFromEndpoint(endpoint);
        string defaultName = isAwg ? $"AmneziaWG ({hostOnly})" : $"WireGuard ({hostOnly})";

        parsed = new ParsedVpsConfig(
            kind,
            string.IsNullOrWhiteSpace(suggestedNameOverride) ? defaultName : suggestedNameOverride.Trim(),
            endpoint,
            normalizedRaw,
            ExtractedWgConf: string.Join("\r\n", sanitizedLines) + "\r\n",
            SingBoxOutboundJson: null,
            ProxyUri: null,
            SshSpec: null);
        return true;
    }

    private static bool TryParseAmneziaVpnUri(string uriText, out ParsedVpsConfig? parsed, out string? errorMessage)
    {
        parsed = null;
        errorMessage = null;

        try
        {
            string payloadB64 = uriText["vpn://".Length..].Trim();
            byte[] compressedWithHeader = DecodeBase64Url(payloadB64);
            if (compressedWithHeader.Length <= 4)
            {
                errorMessage = "Некорректный формат ссылки Amnezia vpn:// (слишком короткая).";
                return false;
            }

            // Qt qCompress puts a 4-byte big-endian uncompressed length header before zlib data.
            int declaredLength = BinaryPrimitives.ReadInt32BigEndian(compressedWithHeader.AsSpan(0, 4));
            if (declaredLength < 2 || declaredLength > MaxAmneziaVpnUncompressedBytes)
            {
                errorMessage = "Слишком большой или некорректный размер конфига vpn:// (лимит 512 КБ).";
                return false;
            }

            using MemoryStream ms = new(compressedWithHeader, 4, compressedWithHeader.Length - 4);
            using ZLibStream zlib = new(ms, CompressionMode.Decompress);
            using MemoryStream outMs = new();
            byte[] chunk = new byte[8192];
            int totalBytes = 0;
            while (true)
            {
                int read = zlib.Read(chunk, 0, chunk.Length);
                if (read <= 0)
                {
                    break;
                }

                totalBytes += read;
                if (totalBytes > MaxAmneziaVpnUncompressedBytes)
                {
                    errorMessage = "Слишком большой размер распакованного конфига vpn:// (лимит 512 КБ).";
                    return false;
                }

                outMs.Write(chunk, 0, read);
            }

            string jsonText = Encoding.UTF8.GetString(outMs.ToArray());

            using JsonDocument doc = JsonDocument.Parse(jsonText);
            JsonElement root = doc.RootElement;
            string? description = root.TryGetProperty("description", out JsonElement descEl) ? descEl.GetString() : null;
            string? hostName = root.TryGetProperty("hostName", out JsonElement hostEl) ? hostEl.GetString() : null;
            string? dns1 = root.TryGetProperty("dns1", out JsonElement dns1El) ? dns1El.GetString() : null;
            string? dns2 = root.TryGetProperty("dns2", out JsonElement dns2El) ? dns2El.GetString() : null;

            if (!root.TryGetProperty("containers", out JsonElement containers) || containers.ValueKind != JsonValueKind.Array)
            {
                errorMessage = "В ссылке vpn:// не найден раздел containers.";
                return false;
            }

            foreach (JsonElement container in containers.EnumerateArray())
            {
                string? cName = container.TryGetProperty("container", out JsonElement cnEl) ? cnEl.GetString() : null;
                if (cName is not null && cName.Contains("awg", StringComparison.OrdinalIgnoreCase) &&
                    container.TryGetProperty("awg", out JsonElement awgObj) &&
                    TryExtractConfigFromAmneziaContainer(awgObj, out string? awgConf) &&
                    awgConf is not null)
                {
                    return TryParseWireGuardConf(uriText, awgConf, description ?? hostName, out parsed, out errorMessage, dns1, dns2);
                }

                if (cName is not null && cName.Contains("wireguard", StringComparison.OrdinalIgnoreCase) &&
                    container.TryGetProperty("wireguard", out JsonElement wgObj) &&
                    TryExtractConfigFromAmneziaContainer(wgObj, out string? wgConf) &&
                    wgConf is not null)
                {
                    return TryParseWireGuardConf(uriText, wgConf, description ?? hostName, out parsed, out errorMessage, dns1, dns2);
                }

                if (cName is not null && cName.Contains("xray", StringComparison.OrdinalIgnoreCase) &&
                    container.TryGetProperty("xray", out JsonElement xrayObj) &&
                    TryExtractXrayOutboundFromAmnezia(xrayObj, description ?? hostName, out string? sbJson, out string? endpointSummary))
                {
                    parsed = new ParsedVpsConfig(
                        VpsBridgeKind.SingBoxUri,
                        description ?? $"Amnezia Xray ({hostName ?? endpointSummary})",
                        endpointSummary ?? hostName ?? "Xray",
                        uriText,
                        ExtractedWgConf: null,
                        SingBoxOutboundJson: sbJson,
                        ProxyUri: null,
                        SshSpec: null);
                    return true;
                }
            }

            errorMessage = "В ссылке vpn:// не найден поддерживаемый контейнер (AmneziaWG / WireGuard / Xray).";
            return false;
        }
        catch (Exception ex)
        {
            errorMessage = $"Не удалось распаковать vpn://: {ex.Message}";
            return false;
        }
    }

    private static bool TryExtractConfigFromAmneziaContainer(JsonElement containerObj, out string? wgConf)
    {
        wgConf = null;
        if (!containerObj.TryGetProperty("last_config", out JsonElement lcEl) || lcEl.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        string lcStr = lcEl.GetString() ?? string.Empty;
        if (lcStr.TrimStart().StartsWith('{'))
        {
            try
            {
                using JsonDocument lcDoc = JsonDocument.Parse(lcStr);
                if (lcDoc.RootElement.TryGetProperty("config", out JsonElement cfgEl) &&
                    cfgEl.ValueKind == JsonValueKind.String)
                {
                    wgConf = cfgEl.GetString();
                    return !string.IsNullOrWhiteSpace(wgConf);
                }
            }
            catch
            {
                // Fall back to raw INI check below if not valid JSON.
            }
        }

        if (lcStr.Contains("[Interface]", StringComparison.OrdinalIgnoreCase))
        {
            wgConf = lcStr;
            return true;
        }

        return false;
    }

    private static bool TryExtractXrayOutboundFromAmnezia(
        JsonElement xrayObj,
        string? fallbackName,
        out string? singBoxOutboundJson,
        out string? endpointSummary)
    {
        singBoxOutboundJson = null;
        endpointSummary = null;

        if (!xrayObj.TryGetProperty("last_config", out JsonElement lcEl) || lcEl.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        string? lcStr = lcEl.GetString();
        if (string.IsNullOrWhiteSpace(lcStr))
        {
            return false;
        }

        JsonDocument lcDoc = JsonDocument.Parse(lcStr);
        using (lcDoc)
        {
            if (!lcDoc.RootElement.TryGetProperty("outbounds", out JsonElement outbounds) ||
                outbounds.ValueKind != JsonValueKind.Array ||
                outbounds.GetArrayLength() == 0)
            {
                return false;
            }

            JsonElement first = outbounds[0];
            string protocol = first.TryGetProperty("protocol", out JsonElement pEl) ? (pEl.GetString() ?? string.Empty) : string.Empty;
            if (string.Equals(protocol, "vless", StringComparison.OrdinalIgnoreCase) &&
                first.TryGetProperty("settings", out JsonElement settings) &&
                settings.TryGetProperty("vnext", out JsonElement vnext) &&
                vnext.ValueKind == JsonValueKind.Array &&
                vnext.GetArrayLength() > 0)
            {
                JsonElement srv = vnext[0];
                string host = srv.GetProperty("address").GetString() ?? string.Empty;
                int port = srv.GetProperty("port").GetInt32();
                JsonElement user = srv.GetProperty("users")[0];
                string uuid = user.GetProperty("id").GetString() ?? string.Empty;
                string? flow = user.TryGetProperty("flow", out JsonElement flowEl) ? flowEl.GetString() : null;

                JsonObject outbound = new()
                {
                    ["type"] = "vless",
                    ["server"] = host,
                    ["server_port"] = port,
                    ["uuid"] = uuid
                };
                if (!string.IsNullOrWhiteSpace(flow))
                {
                    outbound["flow"] = flow;
                }

                if (first.TryGetProperty("streamSettings", out JsonElement ss))
                {
                    string security = ss.TryGetProperty("security", out JsonElement secEl) ? (secEl.GetString() ?? "none") : "none";
                    if (string.Equals(security, "reality", StringComparison.OrdinalIgnoreCase) &&
                        ss.TryGetProperty("realitySettings", out JsonElement rs))
                    {
                        outbound["tls"] = new JsonObject
                        {
                            ["enabled"] = true,
                            ["server_name"] = rs.TryGetProperty("serverName", out JsonElement snEl) ? (snEl.GetString() ?? host) : host,
                            ["utls"] = new JsonObject
                            {
                                ["enabled"] = true,
                                ["fingerprint"] = rs.TryGetProperty("fingerprint", out JsonElement fpEl) ? (fpEl.GetString() ?? "chrome") : "chrome"
                            },
                            ["reality"] = new JsonObject
                            {
                                ["enabled"] = true,
                                ["public_key"] = rs.TryGetProperty("publicKey", out JsonElement pkEl) ? (pkEl.GetString() ?? string.Empty) : string.Empty,
                                ["short_id"] = rs.TryGetProperty("shortId", out JsonElement sidEl) ? (sidEl.GetString() ?? string.Empty) : string.Empty
                            }
                        };
                    }
                    else if (string.Equals(security, "tls", StringComparison.OrdinalIgnoreCase))
                    {
                        outbound["tls"] = new JsonObject
                        {
                            ["enabled"] = true,
                            ["server_name"] = host
                        };
                    }
                }

                endpointSummary = $"{host}:{port}";
                singBoxOutboundJson = outbound.ToJsonString();
                return true;
            }
        }

        return false;
    }

    private static bool TryParseProxyUri(string uriText, out ParsedVpsConfig? parsed, out string? errorMessage)
    {
        parsed = null;
        errorMessage = null;
        string normalized = uriText.StartsWith("socks://", StringComparison.OrdinalIgnoreCase)
            ? "socks5://" + uriText["socks://".Length..]
            : uriText;

        if (!Uri.TryCreate(normalized, UriKind.Absolute, out Uri? uri) || string.IsNullOrWhiteSpace(uri.Host) || uri.Port is < 1 or > 65535)
        {
            errorMessage = "Некорректная ссылка прокси. Пример: socks5://user:pass@1.2.3.4:1080";
            return false;
        }

        VpsBridgeKind kind = uri.Scheme.StartsWith("socks", StringComparison.OrdinalIgnoreCase)
            ? VpsBridgeKind.Socks5Proxy
            : VpsBridgeKind.HttpProxy;

        string endpoint = $"{uri.Host}:{uri.Port}";
        string name = string.IsNullOrWhiteSpace(uri.Fragment)
            ? $"{GetKindBadgeLabel(kind)} ({uri.Host})"
            : Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));

        parsed = new ParsedVpsConfig(kind, name, endpoint, normalized, null, null, uri, null);
        return true;
    }

    private static bool TryParseSshUri(string uriText, out ParsedVpsConfig? parsed, out string? errorMessage)
    {
        parsed = null;
        errorMessage = null;
        if (!Uri.TryCreate(uriText, UriKind.Absolute, out Uri? uri) || string.IsNullOrWhiteSpace(uri.Host))
        {
            errorMessage = "Некорректная SSH-ссылка. Пример: ssh://root@1.2.3.4:22?key=C:/keys/id_ed25519";
            return false;
        }

        string user = "root";
        if (!string.IsNullOrWhiteSpace(uri.UserInfo))
        {
            user = Uri.UnescapeDataString(uri.UserInfo.Split(':')[0]);
        }

        string cleanHost = uri.Host.Trim('[', ']');
        if (!IsSafeSshUser(user) || !IsSafeSshHost(cleanHost))
        {
            errorMessage = "Некорректные имя пользователя или хост в SSH-ссылке (запрещены пробелы, кавычки и аргументы с дефиса).";
            return false;
        }

        int port = uri.Port > 0 ? uri.Port : 22;
        if (port is < 1 or > 65535)
        {
            errorMessage = "Некорректный SSH-порт (допустимо 1..65535).";
            return false;
        }

        NameValueCollection query = HttpUtility.ParseQueryString(uri.Query);
        string? keyPath = query["key"];
        if (!string.IsNullOrWhiteSpace(keyPath) && !IsSafeSshKeyPath(keyPath))
        {
            errorMessage = "Некорректный путь SSH-ключа (?key=...).";
            return false;
        }

        string endpoint = $"{user}@{cleanHost}:{port}";
        string name = string.IsNullOrWhiteSpace(uri.Fragment)
            ? $"SSH ({cleanHost})"
            : Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));

        parsed = new ParsedVpsConfig(
            VpsBridgeKind.SshTunnel,
            name,
            endpoint,
            uriText,
            null,
            null,
            null,
            new SshBridgeSpec(cleanHost, port, user, keyPath));
        return true;
    }

    private static bool TryParseVlessUri(string uriText, out ParsedVpsConfig? parsed, out string? errorMessage)
    {
        parsed = null;
        errorMessage = null;
        if (!Uri.TryCreate(uriText, UriKind.Absolute, out Uri? uri) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            uri.Port is < 1 or > 65535 ||
            string.IsNullOrWhiteSpace(uri.UserInfo))
        {
            errorMessage = "Некорректная VLESS-ссылка (нужны uuid, host и port).";
            return false;
        }

        NameValueCollection q = HttpUtility.ParseQueryString(uri.Query);
        string uuid = Uri.UnescapeDataString(uri.UserInfo);
        string security = q["security"] ?? "none";
        string sni = q["sni"] ?? q["peer"] ?? uri.Host;
        string fp = q["fp"] ?? "chrome";
        string flow = q["flow"] ?? string.Empty;
        string transportType = q["type"] ?? "tcp";

        JsonObject outbound = new()
        {
            ["type"] = "vless",
            ["server"] = uri.Host,
            ["server_port"] = uri.Port,
            ["uuid"] = uuid
        };
        if (!string.IsNullOrWhiteSpace(flow))
        {
            outbound["flow"] = flow;
        }

        ApplyTlsFromQuery(outbound, security, sni, fp, q["pbk"], q["sid"], string.Equals(q["allowInsecure"], "1", StringComparison.Ordinal));
        ApplyTransportFromQuery(outbound, transportType, q["path"], q["host"] ?? q["authority"], q["serviceName"]);

        string endpoint = $"{uri.Host}:{uri.Port}";
        string name = GetFragmentOrDefault(uri, $"VLESS ({uri.Host})");
        parsed = new ParsedVpsConfig(VpsBridgeKind.SingBoxUri, name, endpoint, uriText, null, outbound.ToJsonString(), null, null);
        return true;
    }

    private static bool TryParseTrojanUri(string uriText, out ParsedVpsConfig? parsed, out string? errorMessage)
    {
        parsed = null;
        errorMessage = null;
        if (!Uri.TryCreate(uriText, UriKind.Absolute, out Uri? uri) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            uri.Port is < 1 or > 65535 ||
            string.IsNullOrWhiteSpace(uri.UserInfo))
        {
            errorMessage = "Некорректная Trojan-ссылка.";
            return false;
        }

        NameValueCollection q = HttpUtility.ParseQueryString(uri.Query);
        JsonObject outbound = new()
        {
            ["type"] = "trojan",
            ["server"] = uri.Host,
            ["server_port"] = uri.Port,
            ["password"] = Uri.UnescapeDataString(uri.UserInfo)
        };

        string security = q["security"] ?? "tls";
        string sni = q["sni"] ?? q["peer"] ?? uri.Host;
        ApplyTlsFromQuery(outbound, security, sni, q["fp"] ?? "chrome", null, null, string.Equals(q["allowInsecure"], "1", StringComparison.Ordinal));
        ApplyTransportFromQuery(outbound, q["type"] ?? "tcp", q["path"], q["host"], q["serviceName"]);

        parsed = new ParsedVpsConfig(
            VpsBridgeKind.SingBoxUri,
            GetFragmentOrDefault(uri, $"Trojan ({uri.Host})"),
            $"{uri.Host}:{uri.Port}",
            uriText,
            null,
            outbound.ToJsonString(),
            null,
            null);
        return true;
    }

    private static bool TryParseHysteria2Uri(string uriText, out ParsedVpsConfig? parsed, out string? errorMessage)
    {
        parsed = null;
        errorMessage = null;
        string normalized = uriText.StartsWith("hy2://", StringComparison.OrdinalIgnoreCase)
            ? "hysteria2://" + uriText["hy2://".Length..]
            : uriText;

        if (!Uri.TryCreate(normalized, UriKind.Absolute, out Uri? uri) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            uri.Port is < 1 or > 65535 ||
            string.IsNullOrWhiteSpace(uri.UserInfo))
        {
            errorMessage = "Некорректная Hysteria2-ссылка.";
            return false;
        }

        NameValueCollection q = HttpUtility.ParseQueryString(uri.Query);
        JsonObject outbound = new()
        {
            ["type"] = "hysteria2",
            ["server"] = uri.Host,
            ["server_port"] = uri.Port,
            ["password"] = Uri.UnescapeDataString(uri.UserInfo),
            ["tls"] = new JsonObject
            {
                ["enabled"] = true,
                ["server_name"] = q["sni"] ?? uri.Host,
                ["insecure"] = string.Equals(q["insecure"], "1", StringComparison.Ordinal) ||
                               string.Equals(q["allowInsecure"], "1", StringComparison.Ordinal)
            }
        };

        if (!string.IsNullOrWhiteSpace(q["obfs"]) && !string.IsNullOrWhiteSpace(q["obfs-password"]))
        {
            outbound["obfs"] = new JsonObject
            {
                ["type"] = q["obfs"],
                ["password"] = q["obfs-password"]
            };
        }

        parsed = new ParsedVpsConfig(
            VpsBridgeKind.SingBoxUri,
            GetFragmentOrDefault(uri, $"Hysteria2 ({uri.Host})"),
            $"{uri.Host}:{uri.Port}",
            uriText,
            null,
            outbound.ToJsonString(),
            null,
            null);
        return true;
    }

    private static bool TryParseShadowsocksUri(string uriText, out ParsedVpsConfig? parsed, out string? errorMessage)
    {
        parsed = null;
        errorMessage = null;
        try
        {
            string body = uriText["ss://".Length..];
            string? fragment = null;
            int hashIdx = body.IndexOf('#');
            if (hashIdx >= 0)
            {
                fragment = Uri.UnescapeDataString(body[(hashIdx + 1)..]);
                body = body[..hashIdx];
            }

            int qIdx = body.IndexOf('?');
            if (qIdx >= 0)
            {
                body = body[..qIdx];
            }

            string userInfo;
            string hostPort;
            int atIdx = body.IndexOf('@');
            if (atIdx >= 0)
            {
                string rawCreds = body[..atIdx];
                userInfo = rawCreds.Contains(':') ? rawCreds : Encoding.UTF8.GetString(DecodeBase64Url(rawCreds));
                hostPort = body[(atIdx + 1)..];
            }
            else
            {
                string decoded = Encoding.UTF8.GetString(DecodeBase64Url(body));
                int decAt = decoded.LastIndexOf('@');
                if (decAt < 0)
                {
                    errorMessage = "Некорректная Shadowsocks-ссылка.";
                    return false;
                }

                userInfo = decoded[..decAt];
                hostPort = decoded[(decAt + 1)..];
            }

            int colonCred = userInfo.IndexOf(':');
            if (colonCred <= 0 || !TrySplitHostPort(hostPort, out string host, out int port))
            {
                errorMessage = "Некорректные данные сервера в ss:// ссылке.";
                return false;
            }

            JsonObject outbound = new()
            {
                ["type"] = "shadowsocks",
                ["server"] = host,
                ["server_port"] = port,
                ["method"] = userInfo[..colonCred],
                ["password"] = userInfo[(colonCred + 1)..]
            };

            parsed = new ParsedVpsConfig(
                VpsBridgeKind.SingBoxUri,
                string.IsNullOrWhiteSpace(fragment) ? $"Shadowsocks ({host})" : fragment,
                $"{host}:{port}",
                uriText,
                null,
                outbound.ToJsonString(),
                null,
                null);
            return true;
        }
        catch (Exception ex)
        {
            errorMessage = $"Ошибка разбора ss://: {ex.Message}";
            return false;
        }
    }

    private static bool TryParseVmessUri(string uriText, out ParsedVpsConfig? parsed, out string? errorMessage)
    {
        parsed = null;
        errorMessage = null;
        try
        {
            string b64 = uriText["vmess://".Length..].Trim();
            string json = Encoding.UTF8.GetString(DecodeBase64Url(b64));
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;

            string host = root.GetProperty("add").GetString() ?? string.Empty;
            int port = root.GetProperty("port").ValueKind == JsonValueKind.Number
                ? root.GetProperty("port").GetInt32()
                : int.Parse(root.GetProperty("port").GetString() ?? "0");
            string uuid = root.GetProperty("id").GetString() ?? string.Empty;
            int alterId = root.TryGetProperty("aid", out JsonElement aidEl) && aidEl.ValueKind == JsonValueKind.Number
                ? aidEl.GetInt32()
                : 0;
            string ps = root.TryGetProperty("ps", out JsonElement psEl) ? (psEl.GetString() ?? string.Empty) : string.Empty;
            string net = root.TryGetProperty("net", out JsonElement netEl) ? (netEl.GetString() ?? "tcp") : "tcp";
            string tls = root.TryGetProperty("tls", out JsonElement tlsEl) ? (tlsEl.GetString() ?? string.Empty) : string.Empty;
            string sni = root.TryGetProperty("sni", out JsonElement sniEl) ? (sniEl.GetString() ?? host) : host;
            string path = root.TryGetProperty("path", out JsonElement pathEl) ? (pathEl.GetString() ?? "/") : "/";
            string hostHeader = root.TryGetProperty("host", out JsonElement hhEl) ? (hhEl.GetString() ?? host) : host;

            if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535 || string.IsNullOrWhiteSpace(uuid))
            {
                errorMessage = "Некорректные поля add/port/id в vmess://.";
                return false;
            }

            JsonObject outbound = new()
            {
                ["type"] = "vmess",
                ["server"] = host,
                ["server_port"] = port,
                ["uuid"] = uuid,
                ["alter_id"] = alterId,
                ["security"] = "auto"
            };

            if (string.Equals(tls, "tls", StringComparison.OrdinalIgnoreCase))
            {
                ApplyTlsFromQuery(outbound, "tls", string.IsNullOrWhiteSpace(sni) ? host : sni, "chrome", null, null, false);
            }

            ApplyTransportFromQuery(outbound, net, path, hostHeader, null);

            parsed = new ParsedVpsConfig(
                VpsBridgeKind.SingBoxUri,
                string.IsNullOrWhiteSpace(ps) ? $"VMess ({host})" : ps,
                $"{host}:{port}",
                uriText,
                null,
                outbound.ToJsonString(),
                null,
                null);
            return true;
        }
        catch (Exception ex)
        {
            errorMessage = $"Ошибка разбора vmess://: {ex.Message}";
            return false;
        }
    }

    private static bool TryParseTuicUri(string uriText, out ParsedVpsConfig? parsed, out string? errorMessage)
    {
        parsed = null;
        errorMessage = null;
        if (!Uri.TryCreate(uriText, UriKind.Absolute, out Uri? uri) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            uri.Port is < 1 or > 65535 ||
            !uri.UserInfo.Contains(':'))
        {
            errorMessage = "Некорректная TUIC-ссылка.";
            return false;
        }

        string[] creds = uri.UserInfo.Split(':', 2);
        NameValueCollection q = HttpUtility.ParseQueryString(uri.Query);
        JsonObject outbound = new()
        {
            ["type"] = "tuic",
            ["server"] = uri.Host,
            ["server_port"] = uri.Port,
            ["uuid"] = Uri.UnescapeDataString(creds[0]),
            ["password"] = Uri.UnescapeDataString(creds[1]),
            ["congestion_control"] = q["congestion_control"] ?? "bbr",
            ["tls"] = new JsonObject
            {
                ["enabled"] = true,
                ["server_name"] = q["sni"] ?? uri.Host,
                ["insecure"] = string.Equals(q["allowInsecure"], "1", StringComparison.Ordinal) ||
                               string.Equals(q["allow_insecure"], "1", StringComparison.Ordinal)
            }
        };

        parsed = new ParsedVpsConfig(
            VpsBridgeKind.SingBoxUri,
            GetFragmentOrDefault(uri, $"TUIC ({uri.Host})"),
            $"{uri.Host}:{uri.Port}",
            uriText,
            null,
            outbound.ToJsonString(),
            null,
            null);
        return true;
    }

    private static void ApplyTlsFromQuery(
        JsonObject outbound,
        string security,
        string serverName,
        string fingerprint,
        string? pbk,
        string? sid,
        bool insecure)
    {
        if (string.Equals(security, "reality", StringComparison.OrdinalIgnoreCase))
        {
            outbound["tls"] = new JsonObject
            {
                ["enabled"] = true,
                ["server_name"] = serverName,
                ["utls"] = new JsonObject
                {
                    ["enabled"] = true,
                    ["fingerprint"] = string.IsNullOrWhiteSpace(fingerprint) ? "chrome" : fingerprint
                },
                ["reality"] = new JsonObject
                {
                    ["enabled"] = true,
                    ["public_key"] = pbk ?? string.Empty,
                    ["short_id"] = sid ?? string.Empty
                }
            };
        }
        else if (string.Equals(security, "tls", StringComparison.OrdinalIgnoreCase))
        {
            outbound["tls"] = new JsonObject
            {
                ["enabled"] = true,
                ["server_name"] = serverName,
                ["insecure"] = insecure
            };
        }
    }

    private static void ApplyTransportFromQuery(
        JsonObject outbound,
        string transportType,
        string? path,
        string? hostHeader,
        string? serviceName)
    {
        if (string.Equals(transportType, "ws", StringComparison.OrdinalIgnoreCase))
        {
            JsonObject ws = new()
            {
                ["type"] = "ws",
                ["path"] = string.IsNullOrWhiteSpace(path) ? "/" : path
            };
            if (!string.IsNullOrWhiteSpace(hostHeader))
            {
                ws["headers"] = new JsonObject { ["Host"] = hostHeader };
            }

            outbound["transport"] = ws;
        }
        else if (string.Equals(transportType, "grpc", StringComparison.OrdinalIgnoreCase))
        {
            outbound["transport"] = new JsonObject
            {
                ["type"] = "grpc",
                ["service_name"] = serviceName ?? string.Empty
            };
        }
    }

    private static string GetFragmentOrDefault(Uri uri, string fallback) =>
        string.IsNullOrWhiteSpace(uri.Fragment)
            ? fallback
            : Uri.UnescapeDataString(uri.Fragment.TrimStart('#'));

    private static string ExtractHostFromEndpoint(string endpoint)
    {
        int lastColon = endpoint.LastIndexOf(':');
        return lastColon > 0 ? endpoint[..lastColon].Trim('[', ']') : endpoint.Trim();
    }

    internal static string? NormalizeAwgBool(string raw)
    {
        return raw.Trim().ToLowerInvariant() switch
        {
            "on" or "yes" or "true" or "1" => "true",
            "off" or "no" or "false" or "0" => "false",
            _ => null
        };
    }

    internal static string NormalizeAwgRange(string raw)
    {
        int dash = raw.IndexOf('-');
        if (dash < 0)
        {
            return raw.Trim();
        }

        string left = raw[..dash].Trim();
        string right = raw[(dash + 1)..].Trim();
        return $"{left}-{right}";
    }

    internal static bool IsSafeSshUser(string? user)
    {
        if (string.IsNullOrWhiteSpace(user) || user.StartsWith('-'))
        {
            return false;
        }

        foreach (char c in user)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsSafeSshHost(string? host)
    {
        if (string.IsNullOrWhiteSpace(host) || host.StartsWith('-'))
        {
            return false;
        }

        foreach (char c in host)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or ':'))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsSafeSshKeyPath(string? keyPath)
    {
        if (string.IsNullOrWhiteSpace(keyPath))
        {
            return true;
        }

        string trimmed = keyPath.Trim();
        if (trimmed.StartsWith('-'))
        {
            return false;
        }

        return !trimmed.Contains('"') && !trimmed.Contains('\r') && !trimmed.Contains('\n') && !trimmed.Contains('\0');
    }

    private static bool TrySplitHostPort(string hostPort, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        int colon = hostPort.LastIndexOf(':');
        if (colon <= 0)
        {
            return false;
        }

        host = hostPort[..colon].Trim('[', ']');
        return !string.IsNullOrWhiteSpace(host) &&
               int.TryParse(hostPort[(colon + 1)..], out port) &&
               port is >= 1 and <= 65535;
    }

    private static string NormalizeLineEndings(string text) =>
        text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\n', '\r').Replace("\r", "\r\n", StringComparison.Ordinal);

    private static byte[] DecodeBase64Url(string input)
    {
        string s = input.Trim().Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }

        return Convert.FromBase64String(s);
    }

    private static byte[] ProtectWithDpapi(byte[] plainBytes)
    {
        DATA_BLOB inBlob = default;
        DATA_BLOB outBlob = default;
        GCHandle handle = GCHandle.Alloc(plainBytes, GCHandleType.Pinned);
        try
        {
            inBlob.cbData = plainBytes.Length;
            inBlob.pbData = handle.AddrOfPinnedObject();
            if (!CryptProtectData(ref inBlob, null, nint.Zero, nint.Zero, nint.Zero, 0x01, out outBlob))
            {
                throw new InvalidOperationException($"CryptProtectData failed: {Marshal.GetLastWin32Error()}");
            }

            byte[] output = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, output, 0, outBlob.cbData);
            return output;
        }
        finally
        {
            if (handle.IsAllocated)
            {
                handle.Free();
            }

            if (outBlob.pbData != nint.Zero)
            {
                _ = LocalFree(outBlob.pbData);
            }
        }
    }

    private static byte[] UnprotectWithDpapi(byte[] cipherBytes)
    {
        DATA_BLOB inBlob = default;
        DATA_BLOB outBlob = default;
        GCHandle handle = GCHandle.Alloc(cipherBytes, GCHandleType.Pinned);
        try
        {
            inBlob.cbData = cipherBytes.Length;
            inBlob.pbData = handle.AddrOfPinnedObject();
            if (!CryptUnprotectData(ref inBlob, nint.Zero, nint.Zero, nint.Zero, nint.Zero, 0x01, out outBlob))
            {
                throw new InvalidOperationException($"CryptUnprotectData failed: {Marshal.GetLastWin32Error()}");
            }

            byte[] output = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, output, 0, outBlob.cbData);
            return output;
        }
        finally
        {
            if (handle.IsAllocated)
            {
                handle.Free();
            }

            if (outBlob.pbData != nint.Zero)
            {
                _ = LocalFree(outBlob.pbData);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public nint pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        nint pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        nint ppszDataDescr,
        nint pOptionalEntropy,
        nint pvReserved,
        nint pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll")]
    private static extern nint LocalFree(nint hMem);
}
