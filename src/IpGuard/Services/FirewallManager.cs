using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using IpGuard.Models;
using Windows.Management.Deployment;

namespace IpGuard.Services;

public interface IFirewallManager
{
    void BlockApp(GuardedApp app);
    void UnblockApp(string appId);
    void ApplyIsolationRules(GuardedApp app, bool blockIpv6 = true);
    void RemoveIsolationRules(string appId);
    void ApplyBridgeOnlyRules(GuardedApp app) { }
    void RemoveBridgeOnlyRules(string appId) { }
    void UnblockAllOwned();
    bool IsBlocked(string appId);
    bool HasActiveIsolationRules(string appId) => false;
}

public sealed class WindowsFirewallManager : IFirewallManager
{
    public const string RulePrefix = "IpGuard_Block_";
    public const string IsoLanRulePrefix = "IpGuard_IsoLan_";
    public const string IsoLanInRulePrefix = "IpGuard_IsoLanIn_";
    public const string IsoIpv6RulePrefix = "IpGuard_IsoIpv6_";
    public const string IsoIpv6InRulePrefix = "IpGuard_IsoIpv6In_";
    public const string BridgeOnlyRulePrefix = "IpGuard_BridgeOnly_";
    public const string BridgeOnlyIpv6RulePrefix = "IpGuard_BridgeOnlyV6_";
    public const string RuleGrouping = "IpGuard";
    public const string NonLoopbackIpv4Ranges = "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255";
    public const string NonLoopbackIpv6Ranges = "2000::/3,fc00::/7,fe80::/10,ff00::/8";

    private const int NetFwRuleDirIn = 1;
    private const int NetFwRuleDirOut = 2;
    private const int NetFwActionBlock = 0;
    private const int NetFwProfileAll = 0x7FFFFFFF;
    private const int NetFwIpProtocolAny = 256;

    private readonly object _sync = new();
    private readonly Dictionary<string, bool> _ruleStateCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _appliedRuleSignatures = new(StringComparer.OrdinalIgnoreCase);
    private readonly Func<bool>? _hasNonVpnIpv6Override;
    private static readonly object VpnAddrCacheLock = new();
    private static long _vpnAddrCacheExpireTicks;
    private static IReadOnlyCollection<IPAddress>? _cachedVpnAddresses;
    private static bool _cachedHasNonVpnRoutableIpv6;

    public WindowsFirewallManager()
    {
    }

    internal WindowsFirewallManager(Func<bool> hasNonVpnIpv6Override)
    {
        _hasNonVpnIpv6Override = hasNonVpnIpv6Override;
    }

    public static string BuildRuleName(string appId) => $"{RulePrefix}{appId}";
    public static string BuildIsoLanRuleName(string appId) => $"{IsoLanRulePrefix}{appId}";
    public static string BuildIsoLanInRuleName(string appId) => $"{IsoLanInRulePrefix}{appId}";
    public static string BuildIsoIpv6RuleName(string appId) => $"{IsoIpv6RulePrefix}{appId}";
    public static string BuildIsoIpv6InRuleName(string appId) => $"{IsoIpv6InRulePrefix}{appId}";
    public static string BuildBridgeOnlyRuleName(string appId) => $"{BridgeOnlyRulePrefix}{appId}";
    public static string BuildBridgeOnlyIpv6RuleName(string appId) => $"{BridgeOnlyIpv6RulePrefix}{appId}";

    public static bool IsOwnedRuleName(string? name) =>
        !string.IsNullOrWhiteSpace(name) &&
        (name.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase) ||
         name.StartsWith(IsoLanRulePrefix, StringComparison.OrdinalIgnoreCase) ||
         name.StartsWith(IsoLanInRulePrefix, StringComparison.OrdinalIgnoreCase) ||
         name.StartsWith(IsoIpv6RulePrefix, StringComparison.OrdinalIgnoreCase) ||
         name.StartsWith(IsoIpv6InRulePrefix, StringComparison.OrdinalIgnoreCase) ||
         name.StartsWith(BridgeOnlyRulePrefix, StringComparison.OrdinalIgnoreCase) ||
         name.StartsWith(BridgeOnlyIpv6RulePrefix, StringComparison.OrdinalIgnoreCase));

    public bool HasActiveIsolationRules(string appId) => IsRuleEnabled(BuildIsoLanRuleName(appId));

    public bool IsBlocked(string appId) => IsRuleEnabled(BuildRuleName(appId));

    private bool IsRuleEnabled(string ruleName)
    {
        if (string.IsNullOrWhiteSpace(ruleName))
        {
            return false;
        }

        lock (_sync)
        {
            if (_ruleStateCache.TryGetValue(ruleName, out bool cached))
            {
                return cached;
            }

            try
            {
                dynamic? policy = CreatePolicy();
                if (policy is null)
                {
                    return false;
                }

                try
                {
                    dynamic rule = policy.Rules.Item(ruleName);
                    bool enabled = (bool)rule.Enabled;
                    _ruleStateCache[ruleName] = enabled;
                    return enabled;
                }
                catch (FileNotFoundException)
                {
                    _ruleStateCache[ruleName] = false;
                    return false;
                }
                catch (COMException ex) when ((uint)ex.HResult == 0x80070002)
                {
                    _ruleStateCache[ruleName] = false;
                    return false;
                }
            }
            catch
            {
                return false;
            }
        }
    }

    public void BlockApp(GuardedApp app)
    {
        ArgumentNullException.ThrowIfNull(app);

        if (IfeoManager.IsProtectedSystemExe(app.ExeName))
        {
            throw new InvalidOperationException($"Системный процесс {app.ExeName} защищён от блокировки файрволом.");
        }

        string? exePath = ResolveApplicationPath(app);
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return;
        }

        lock (_sync)
        {
            dynamic? policy = CreatePolicy();
            if (policy is null)
            {
                return;
            }

            UpsertBlockRule(
                policy,
                BuildRuleName(app.Id),
                $"IpGuard block rule for {app.DisplayName}",
                exePath,
                remoteAddresses: null,
                direction: NetFwRuleDirOut);
        }
    }

    public void UnblockApp(string appId)
    {
        if (string.IsNullOrWhiteSpace(appId))
        {
            return;
        }

        lock (_sync)
        {
            dynamic? policy = CreatePolicy();
            if (policy is null)
            {
                return;
            }

            RemoveRuleByName(policy, BuildRuleName(appId));
        }
    }

    public void ApplyIsolationRules(GuardedApp app, bool blockIpv6 = true)
    {
        ArgumentNullException.ThrowIfNull(app);

        if (IfeoManager.IsProtectedSystemExe(app.ExeName))
        {
            throw new InvalidOperationException($"Системный процесс {app.ExeName} защищён от изоляции.");
        }

        string? exePath = ResolveApplicationPath(app);
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return;
        }

        IReadOnlyCollection<IPAddress> vpnAddresses = DiscoverActiveVpnAddressesCached();
        string lanRanges = BuildSafeLanBlockRanges(vpnAddresses);

        lock (_sync)
        {
            dynamic? policy = CreatePolicy();
            if (policy is null)
            {
                return;
            }

            if (!string.IsNullOrWhiteSpace(lanRanges))
            {
                UpsertBlockRule(
                    policy,
                    BuildIsoLanRuleName(app.Id),
                    $"IpGuard Outbound LAN/mDNS/SSDP isolation for {app.DisplayName}",
                    exePath,
                    remoteAddresses: lanRanges,
                    direction: NetFwRuleDirOut);
                UpsertBlockRule(
                    policy,
                    BuildIsoLanInRuleName(app.Id),
                    $"IpGuard Inbound LAN/mDNS/SSDP isolation for {app.DisplayName}",
                    exePath,
                    remoteAddresses: lanRanges,
                    direction: NetFwRuleDirIn);
            }

            string ipv6RuleName = BuildIsoIpv6RuleName(app.Id);
            string ipv6InRuleName = BuildIsoIpv6InRuleName(app.Id);
            bool shouldBlockIpv6 = blockIpv6 && (_hasNonVpnIpv6Override?.Invoke() ?? HasNonVpnRoutableIpv6Cached());
            if (shouldBlockIpv6)
            {
                UpsertBlockRule(
                    policy,
                    ipv6RuleName,
                    $"IpGuard Outbound IPv6 leak isolation for {app.DisplayName}",
                    exePath,
                    remoteAddresses: NonLoopbackIpv6Ranges,
                    direction: NetFwRuleDirOut);
                UpsertBlockRule(
                    policy,
                    ipv6InRuleName,
                    $"IpGuard Inbound IPv6 leak isolation for {app.DisplayName}",
                    exePath,
                    remoteAddresses: NonLoopbackIpv6Ranges,
                    direction: NetFwRuleDirIn);
            }
            else
            {
                RemoveRuleByName(policy, ipv6RuleName);
                RemoveRuleByName(policy, ipv6InRuleName);
            }
        }
    }

    public void RemoveIsolationRules(string appId)
    {
        if (string.IsNullOrWhiteSpace(appId))
        {
            return;
        }

        lock (_sync)
        {
            dynamic? policy = CreatePolicy();
            if (policy is null)
            {
                return;
            }

            RemoveRuleByName(policy, BuildIsoLanRuleName(appId));
            RemoveRuleByName(policy, BuildIsoLanInRuleName(appId));
            RemoveRuleByName(policy, BuildIsoIpv6RuleName(appId));
            RemoveRuleByName(policy, BuildIsoIpv6InRuleName(appId));
        }
    }

    public void ApplyBridgeOnlyRules(GuardedApp app)
    {
        ArgumentNullException.ThrowIfNull(app);

        if (IfeoManager.IsProtectedSystemExe(app.ExeName))
        {
            throw new InvalidOperationException($"Системный процесс {app.ExeName} защищён от изоляции.");
        }

        string? exePath = ResolveApplicationPath(app);
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return;
        }

        lock (_sync)
        {
            dynamic? policy = CreatePolicy();
            if (policy is null)
            {
                return;
            }

            UpsertBlockRule(
                policy,
                BuildBridgeOnlyRuleName(app.Id),
                $"IpGuard loopback-only IPv4 bridge lock for {app.DisplayName}",
                exePath,
                remoteAddresses: NonLoopbackIpv4Ranges,
                direction: NetFwRuleDirOut);
            UpsertBlockRule(
                policy,
                BuildBridgeOnlyIpv6RuleName(app.Id),
                $"IpGuard loopback-only IPv6 bridge lock for {app.DisplayName}",
                exePath,
                remoteAddresses: NonLoopbackIpv6Ranges,
                direction: NetFwRuleDirOut);
        }
    }

    public void RemoveBridgeOnlyRules(string appId)
    {
        if (string.IsNullOrWhiteSpace(appId))
        {
            return;
        }

        lock (_sync)
        {
            dynamic? policy = CreatePolicy();
            if (policy is null)
            {
                return;
            }

            RemoveRuleByName(policy, BuildBridgeOnlyRuleName(appId));
            RemoveRuleByName(policy, BuildBridgeOnlyIpv6RuleName(appId));
        }
    }

    public static string BuildSafeLanBlockRanges(IReadOnlyCollection<IPAddress> activeVpnAddresses)
    {
        List<string> ranges = [];

        bool vpnUses10 = activeVpnAddresses.Any(ip => ip.AddressFamily == AddressFamily.InterNetwork && ip.GetAddressBytes()[0] == 10);
        bool vpnUses172 = activeVpnAddresses.Any(ip =>
        {
            if (ip.AddressFamily != AddressFamily.InterNetwork)
            {
                return false;
            }

            byte[] b = ip.GetAddressBytes();
            return b[0] == 172 && b[1] >= 16 && b[1] <= 31;
        });
        bool vpnUses192 = activeVpnAddresses.Any(ip =>
        {
            if (ip.AddressFamily != AddressFamily.InterNetwork)
            {
                return false;
            }

            byte[] b = ip.GetAddressBytes();
            return b[0] == 192 && b[1] == 168;
        });

        // Never add 127.0.0.0/8 so localhost MCP/Agent IPC continues working cleanly.
        if (!vpnUses10)
        {
            ranges.Add("10.0.0.0/8");
        }

        if (!vpnUses172)
        {
            ranges.Add("172.16.0.0/12");
        }

        if (!vpnUses192)
        {
            ranges.Add("192.168.0.0/16");
        }

        ranges.Add("169.254.0.0/16");
        ranges.Add("224.0.0.0/4");
        ranges.Add("255.255.255.255");

        return string.Join(",", ranges);
    }

    private static IReadOnlyCollection<IPAddress> DiscoverActiveVpnAddressesCached()
    {
        RefreshNetworkAddressCacheIfNeeded();
        lock (VpnAddrCacheLock)
        {
            return _cachedVpnAddresses ?? [];
        }
    }

    public static bool HasNonVpnRoutableIpv6Now() => InspectNetworkInterfaces().HasNonVpnRoutableIpv6;

    private static bool HasNonVpnRoutableIpv6Cached()
    {
        RefreshNetworkAddressCacheIfNeeded();
        lock (VpnAddrCacheLock)
        {
            return _cachedHasNonVpnRoutableIpv6;
        }
    }

    private static void RefreshNetworkAddressCacheIfNeeded()
    {
        long nowTicks = DateTime.UtcNow.Ticks;
        lock (VpnAddrCacheLock)
        {
            if (_cachedVpnAddresses is not null && nowTicks < _vpnAddrCacheExpireTicks)
            {
                return;
            }
        }

        (IReadOnlyCollection<IPAddress> vpnAddresses, bool hasNonVpnRoutableIpv6) = InspectNetworkInterfaces();
        lock (VpnAddrCacheLock)
        {
            _cachedVpnAddresses = vpnAddresses;
            _cachedHasNonVpnRoutableIpv6 = hasNonVpnRoutableIpv6;
            _vpnAddrCacheExpireTicks = DateTime.UtcNow.Ticks + TimeSpan.FromSeconds(2).Ticks;
        }
    }

    public static bool HasNonVpnRoutableIpv6(IEnumerable<IPAddress> nonVpnAddresses)
    {
        foreach (IPAddress ip in nonVpnAddresses)
        {
            if (ip.AddressFamily != AddressFamily.InterNetworkV6 ||
                IPAddress.IsLoopback(ip) ||
                ip.IsIPv6LinkLocal ||
                ip.IsIPv6Multicast ||
                ip.IsIPv4MappedToIPv6)
            {
                continue;
            }

            return true;
        }

        return false;
    }

    public static IReadOnlyCollection<IPAddress> DiscoverActiveVpnAddresses() =>
        InspectNetworkInterfacesWithDetails().VpnAddresses;

    public static IReadOnlyCollection<IPAddress> DiscoverNonVpnAddresses() =>
        InspectNetworkInterfacesWithDetails().NonVpnAddresses;

    private static (IReadOnlyCollection<IPAddress> VpnAddresses, IReadOnlyCollection<IPAddress> NonVpnAddresses, bool HasNonVpnRoutableIpv6)
        InspectNetworkInterfacesWithDetails()
    {
        List<IPAddress> vpnAddresses = [];
        List<IPAddress> nonVpnAddresses = [];
        try
        {
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                string label = $"{ni.Name} {ni.Description}";
                bool isHyperVOrVirtualSwitch = label.Contains("vEthernet", StringComparison.OrdinalIgnoreCase) ||
                                               label.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase);
                if (isHyperVOrVirtualSwitch)
                {
                    continue;
                }

                bool isVpn = IsVpnInterface(ni, label);
                IPInterfaceProperties props = ni.GetIPProperties();
                List<IPAddress> target = isVpn ? vpnAddresses : nonVpnAddresses;
                foreach (UnicastIPAddressInformation uni in props.UnicastAddresses)
                {
                    target.Add(uni.Address);
                }

                if (isVpn)
                {
                    foreach (IPAddress dns in props.DnsAddresses)
                    {
                        vpnAddresses.Add(dns);
                    }
                }
            }
        }
        catch
        {
            // Fall back safely to empty address lists.
        }

        return (vpnAddresses, nonVpnAddresses, HasNonVpnRoutableIpv6(nonVpnAddresses));
    }

    private static (IReadOnlyCollection<IPAddress> VpnAddresses, bool HasNonVpnRoutableIpv6) InspectNetworkInterfaces()
    {
        var details = InspectNetworkInterfacesWithDetails();
        return (details.VpnAddresses, details.HasNonVpnRoutableIpv6);
    }

    private static bool IsVpnInterface(NetworkInterface ni, string label) =>
        ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
        ni.NetworkInterfaceType == NetworkInterfaceType.Ppp ||
        label.Contains("VPN", StringComparison.OrdinalIgnoreCase) ||
        label.Contains("Amnezia", StringComparison.OrdinalIgnoreCase) ||
        label.Contains("WireGuard", StringComparison.OrdinalIgnoreCase) ||
        label.Contains("Wintun", StringComparison.OrdinalIgnoreCase) ||
        label.Contains("TAP", StringComparison.OrdinalIgnoreCase) ||
        label.Contains("TUN", StringComparison.OrdinalIgnoreCase) ||
        label.Contains("Happ", StringComparison.OrdinalIgnoreCase) ||
        label.Contains("xray", StringComparison.OrdinalIgnoreCase) ||
        label.Contains("sing", StringComparison.OrdinalIgnoreCase) ||
        label.Contains("nekobox", StringComparison.OrdinalIgnoreCase) ||
        label.Contains("clash", StringComparison.OrdinalIgnoreCase);

    private void UpsertBlockRule(
        dynamic policy,
        string ruleName,
        string description,
        string exePath,
        string? remoteAddresses,
        int direction)
    {
        string normalizedRemote = string.IsNullOrWhiteSpace(remoteAddresses) ? "*" : remoteAddresses;
        string signature = $"{exePath}|{direction}|{normalizedRemote}|1";
        if (_appliedRuleSignatures.TryGetValue(ruleName, out string? existingSig) &&
            string.Equals(existingSig, signature, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        try
        {
            dynamic existing = policy.Rules.Item(ruleName);
            existing.ApplicationName = exePath;
            existing.Direction = direction;
            existing.Action = NetFwActionBlock;
            existing.Profiles = NetFwProfileAll;
            existing.Protocol = NetFwIpProtocolAny;
            existing.RemoteAddresses = normalizedRemote;
            existing.Enabled = true;
            _ruleStateCache[ruleName] = true;
            _appliedRuleSignatures[ruleName] = signature;
            return;
        }
        catch (FileNotFoundException)
        {
            // Rule doesn't exist yet; create it below.
        }
        catch (COMException ex) when ((uint)ex.HResult == 0x80070002)
        {
            // Rule doesn't exist yet; create it below.
        }

        Type? ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule");
        if (ruleType is null)
        {
            return;
        }

        dynamic rule = Activator.CreateInstance(ruleType)!;
        rule.Name = ruleName;
        rule.Description = description;
        rule.Grouping = RuleGrouping;
        rule.ApplicationName = exePath;
        rule.Protocol = NetFwIpProtocolAny;
        rule.Direction = direction;
        rule.Action = NetFwActionBlock;
        rule.Profiles = NetFwProfileAll;
        if (!string.IsNullOrWhiteSpace(remoteAddresses))
        {
            rule.RemoteAddresses = remoteAddresses;
        }

        rule.Enabled = true;
        policy.Rules.Add(rule);
        _ruleStateCache[ruleName] = true;
        _appliedRuleSignatures[ruleName] = signature;
    }

    private void RemoveRuleByName(dynamic policy, string ruleName)
    {
        try
        {
            policy.Rules.Remove(ruleName);
            _ruleStateCache[ruleName] = false;
            _appliedRuleSignatures.Remove(ruleName);
        }
        catch (FileNotFoundException)
        {
            _ruleStateCache[ruleName] = false;
            _appliedRuleSignatures.Remove(ruleName);
        }
        catch (COMException ex) when ((uint)ex.HResult == 0x80070002)
        {
            _ruleStateCache[ruleName] = false;
            _appliedRuleSignatures.Remove(ruleName);
        }
    }

    public void UnblockAllOwned()
    {
        lock (_sync)
        {
            dynamic? policy;
            try
            {
                policy = CreatePolicy();
            }
            catch
            {
                return;
            }

            if (policy is null)
            {
                return;
            }

            List<string> ownedNames = [];
            foreach (dynamic rule in policy.Rules)
            {
                try
                {
                    string? name = rule.Name as string;
                    if (IsOwnedRuleName(name))
                    {
                        ownedNames.Add(name!);
                    }
                }
                catch
                {
                    // Skip unreadable rule entries.
                }
            }

            foreach (string name in ownedNames)
            {
                try
                {
                    policy.Rules.Remove(name);
                }
                catch
                {
                    // Best-effort cleanup.
                }
            }

            _ruleStateCache.Clear();
            _appliedRuleSignatures.Clear();
        }
    }

    private static dynamic? CreatePolicy()
    {
        Type? policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
        return policyType is null ? null : Activator.CreateInstance(policyType);
    }

    internal static string? ResolveApplicationPath(GuardedApp app)
    {
        if (!string.IsNullOrWhiteSpace(app.ExecutablePath) && File.Exists(app.ExecutablePath))
        {
            return app.ExecutablePath;
        }

        // For MSIX apps (like Claude), resolve live install path if Store updated the package version folder.
        if (app.IsMsix && !string.IsNullOrWhiteSpace(app.Aumid))
        {
            int bangIdx = app.Aumid.IndexOf('!');
            string familyName = bangIdx > 0 ? app.Aumid[..bangIdx] : app.Aumid;
            try
            {
                PackageManager pm = new();
                foreach (Windows.ApplicationModel.Package pkg in pm.FindPackagesForUser(string.Empty))
                {
                    if (!string.Equals(pkg.Id.FamilyName, familyName, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string? installRoot = pkg.InstalledLocation?.Path;
                    if (!string.IsNullOrWhiteSpace(installRoot) && Directory.Exists(installRoot))
                    {
                        string? liveExe = Directory.EnumerateFiles(installRoot, app.ExeName, new EnumerationOptions
                        {
                            RecurseSubdirectories = true,
                            IgnoreInaccessible = true
                        }).FirstOrDefault();

                        if (!string.IsNullOrWhiteSpace(liveExe))
                        {
                            return liveExe;
                        }
                    }
                }
            }
            catch
            {
                // Fall back to saved path below.
            }
        }

        return string.IsNullOrWhiteSpace(app.ExecutablePath) ? null : app.ExecutablePath;
    }
}
