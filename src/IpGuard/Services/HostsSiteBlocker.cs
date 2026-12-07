using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace IpGuard.Services;

public interface IHostsFileBackend
{
    string ReadAllText();
    bool WriteAllText(string content);
    void FlushDnsCache();
}

public sealed class WindowsHostsFileBackend : IHostsFileBackend
{
    private readonly string _hostsPath;

    public WindowsHostsFileBackend(string? hostsPath = null)
    {
        _hostsPath = !string.IsNullOrWhiteSpace(hostsPath)
            ? hostsPath
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\hosts");
    }

    public string ReadAllText()
    {
        try
        {
            return File.Exists(_hostsPath) ? File.ReadAllText(_hostsPath, Encoding.UTF8) : string.Empty;
        }
        catch
        {
            return string.Empty;
        }
    }

    public bool WriteAllText(string content)
    {
        string? dir = Path.GetDirectoryName(_hostsPath);
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                File.WriteAllText(_hostsPath, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
                return true;
            }
            catch (IOException) when (attempt < 2)
            {
                Thread.Sleep(40);
            }
            catch
            {
                return false;
            }
        }

        return false;
    }

    public void FlushDnsCache()
    {
        try
        {
            _ = DnsFlushResolverCache();
        }
        catch
        {
            // Non-fatal if DNS client service is restarting or unavailable.
        }
    }

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DnsFlushResolverCache();
}

public sealed class HostsSiteBlocker
{
    public const string StartMarker = "# >>> IpGuard SiteBlock START >>>";
    public const string EndMarker = "# <<< IpGuard SiteBlock END <<<";

    private static readonly string[] CommonSubdomainPrefixes =
    [
        "www",
        "api",
        "auth",
        "chat",
        "platform",
        "console",
        "cdn",
        "web",
        "app",
        "accounts",
        "login",
        "id",
        "ws"
    ];

    private readonly IHostsFileBackend _backend;
    private readonly object _sync = new();
    private string? _lastAppliedSignature;

    public bool IsBlockingActive { get; private set; }

    public HostsSiteBlocker(IHostsFileBackend? backend = null)
    {
        _backend = backend ?? new WindowsHostsFileBackend();
    }

    public static IReadOnlyList<string> ExpandHostnamesForDomain(string rawDomain)
    {
        string? normalized = SiteGuardProxy.NormalizeDomain(rawDomain);
        if (normalized is null)
        {
            return [];
        }

        List<string> hosts = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        void TryAddHost(string candidate)
        {
            if (!SiteGuardProxy.ExcludedHosts.Contains(candidate) &&
                !IPAddress.TryParse(candidate, out _) &&
                seen.Add(candidate))
            {
                hosts.Add(candidate);
            }
        }

        TryAddHost(normalized);

        if (!normalized.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
        {
            TryAddHost("www." + normalized);
        }

        int dotCount = normalized.Count(c => c == '.');
        if (dotCount == 1)
        {
            foreach (string prefix in CommonSubdomainPrefixes)
            {
                if (prefix == "www")
                {
                    continue;
                }

                TryAddHost($"{prefix}.{normalized}");
            }
        }

        return hosts;
    }

    public static string BuildUpdatedHostsContent(string existingContent, IEnumerable<string> blockedDomains)
    {
        List<string> keptLines = [];
        bool insideManaged = false;
        string normalizedLineEndings = (existingContent ?? string.Empty).Replace("\r\n", "\n", StringComparison.Ordinal);

        foreach (string rawLine in normalizedLineEndings.Split('\n'))
        {
            string trimmed = rawLine.Trim();
            if (string.Equals(trimmed, StartMarker, StringComparison.Ordinal))
            {
                insideManaged = true;
                continue;
            }

            if (string.Equals(trimmed, EndMarker, StringComparison.Ordinal))
            {
                insideManaged = false;
                continue;
            }

            if (!insideManaged)
            {
                keptLines.Add(rawLine);
            }
        }

        while (keptLines.Count > 0 && string.IsNullOrWhiteSpace(keptLines[^1]))
        {
            keptLines.RemoveAt(keptLines.Count - 1);
        }

        List<string> expandedHosts = [];
        HashSet<string> seenHosts = new(StringComparer.OrdinalIgnoreCase);
        foreach (string rawDomain in blockedDomains)
        {
            foreach (string h in ExpandHostnamesForDomain(rawDomain))
            {
                if (seenHosts.Add(h))
                {
                    expandedHosts.Add(h);
                }
            }
        }

        StringBuilder sb = new();
        foreach (string line in keptLines)
        {
            sb.Append(line).Append("\r\n");
        }

        if (expandedHosts.Count > 0)
        {
            if (keptLines.Count > 0)
            {
                sb.Append("\r\n");
            }

            sb.Append(StartMarker).Append("\r\n");
            foreach (string host in expandedHosts)
            {
                sb.Append("0.0.0.0 ").Append(host).Append("\r\n");
                sb.Append(":: ").Append(host).Append("\r\n");
            }
            sb.Append(EndMarker).Append("\r\n");
        }

        return sb.ToString();
    }

    public bool ApplyBlockedDomains(IEnumerable<string> blockedDomains)
    {
        List<string> normalizedDomains = blockedDomains
            .Select(SiteGuardProxy.NormalizeDomain)
            .Where(d => d is not null)
            .Select(d => d!)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(d => d, StringComparer.Ordinal)
            .ToList();

        string signature = string.Join('|', normalizedDomains);

        lock (_sync)
        {
            if (_lastAppliedSignature is not null &&
                string.Equals(_lastAppliedSignature, signature, StringComparison.Ordinal))
            {
                IsBlockingActive = normalizedDomains.Count > 0;
                return true;
            }

            string current = _backend.ReadAllText();
            string updated = BuildUpdatedHostsContent(current, normalizedDomains);
            IsBlockingActive = normalizedDomains.Count > 0;

            if (string.Equals(current, updated, StringComparison.Ordinal))
            {
                _lastAppliedSignature = signature;
                return true;
            }

            bool ok = _backend.WriteAllText(updated);
            if (ok)
            {
                _lastAppliedSignature = signature;
                _backend.FlushDnsCache();
            }

            return ok;
        }
    }

    public bool ClearBlockedDomains() => ApplyBlockedDomains([]);
}
