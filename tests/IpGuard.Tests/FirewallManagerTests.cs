using System.Net;
using System.Runtime.InteropServices;
using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class FirewallManagerTests
{
    [Fact]
    public void RuleNaming_UsesOwnedPrefixForBothOutboundAndInbound()
    {
        string name = WindowsFirewallManager.BuildRuleName("tg1");
        string isoLan = WindowsFirewallManager.BuildIsoLanRuleName("tg1");
        string isoLanIn = WindowsFirewallManager.BuildIsoLanInRuleName("tg1");
        string isoV6 = WindowsFirewallManager.BuildIsoIpv6RuleName("tg1");
        string isoV6In = WindowsFirewallManager.BuildIsoIpv6InRuleName("tg1");

        Assert.Equal("IpGuard_Block_tg1", name);
        Assert.Equal("IpGuard_IsoLan_tg1", isoLan);
        Assert.Equal("IpGuard_IsoLanIn_tg1", isoLanIn);
        Assert.Equal("IpGuard_IsoIpv6_tg1", isoV6);
        Assert.Equal("IpGuard_IsoIpv6In_tg1", isoV6In);

        Assert.True(WindowsFirewallManager.IsOwnedRuleName(name));
        Assert.True(WindowsFirewallManager.IsOwnedRuleName(isoLan));
        Assert.True(WindowsFirewallManager.IsOwnedRuleName(isoLanIn));
        Assert.True(WindowsFirewallManager.IsOwnedRuleName(isoV6));
        Assert.True(WindowsFirewallManager.IsOwnedRuleName(isoV6In));
        Assert.False(WindowsFirewallManager.IsOwnedRuleName("AmneziaVPN_Rule"));
    }

    [Fact]
    public void BuildSafeLanBlockRanges_UsesComValidBroadcastSyntax_ExcludesLocalhostAndActiveVpnSubnet()
    {
        string withAmnezia = WindowsFirewallManager.BuildSafeLanBlockRanges([IPAddress.Parse("10.8.1.2")]);

        Assert.DoesNotContain("127.0.0.0/8", withAmnezia);
        Assert.DoesNotContain("10.0.0.0/8", withAmnezia);
        Assert.DoesNotContain("255.255.255.255/32", withAmnezia);
        Assert.Contains("192.168.0.0/16", withAmnezia);
        Assert.Contains("172.16.0.0/12", withAmnezia);
        Assert.Contains("169.254.0.0/16", withAmnezia);
        Assert.Contains("224.0.0.0/4", withAmnezia);
        Assert.Contains("255.255.255.255", withAmnezia);

        string noVpnOverlap = WindowsFirewallManager.BuildSafeLanBlockRanges([]);
        Assert.Contains("10.0.0.0/8", noVpnOverlap);
        Assert.DoesNotContain("127.0.0.0/8", noVpnOverlap);
    }

    [Fact]
    public void NonLoopbackIpv6Ranges_BlocksLeaksWithoutLoopback()
    {
        string ranges = WindowsFirewallManager.NonLoopbackIpv6Ranges;

        Assert.Contains("2000::/3", ranges);
        Assert.Contains("fe80::/10", ranges);
        Assert.DoesNotContain("::1", ranges);
    }

    [Fact]
    public void WindowsComFwRule_AcceptsGeneratedIpv4AndIpv6RemoteAddresses()
    {
        Type? ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule");
        if (ruleType is null)
        {
            return;
        }

        // Pure in-memory COM validation; never touches system Firewall policy.
        dynamic rule = Activator.CreateInstance(ruleType)!;
        string ipv4Ranges = WindowsFirewallManager.BuildSafeLanBlockRanges([IPAddress.Parse("10.8.1.2")]);
        rule.RemoteAddresses = ipv4Ranges;
        Assert.Contains("192.168.0.0", (string)rule.RemoteAddresses);

        rule.RemoteAddresses = WindowsFirewallManager.NonLoopbackIpv6Ranges;
        Assert.Contains("2000::/3", (string)rule.RemoteAddresses);
    }

    [Theory]
    [InlineData("AmneziaVPN.exe")]
    [InlineData("AmneziaVPN-service.exe")]
    [InlineData("IpGuard.exe")]
    [InlineData("explorer.exe")]
    public void BlockAndIsolateApp_RefusesProtectedSystemExes(string exe)
    {
        WindowsFirewallManager fw = new();
        GuardedApp app = new()
        {
            Id = "bad",
            DisplayName = exe,
            ExeName = exe,
            ExecutablePath = $@"C:\Windows\{exe}"
        };

        Assert.Throws<InvalidOperationException>(() => fw.BlockApp(app));
        Assert.Throws<InvalidOperationException>(() => fw.ApplyIsolationRules(app));
    }

    [Fact]
    public void HasNonVpnRoutableIpv6_DistinguishesLinkLocalFromRoutableAddresses()
    {
        Assert.False(WindowsFirewallManager.HasNonVpnRoutableIpv6([
            IPAddress.Loopback,
            IPAddress.IPv6Loopback,
            IPAddress.Parse("192.168.1.25"),
            IPAddress.Parse("fe80::acd2:c2d8:66bf:7b62%9"),
            IPAddress.Parse("ff02::1"),
            IPAddress.Parse("::ffff:192.168.1.25")
        ]));

        Assert.True(WindowsFirewallManager.HasNonVpnRoutableIpv6([
            IPAddress.Parse("fe80::1"),
            IPAddress.Parse("2001:db8::10")
        ]));

        Assert.True(WindowsFirewallManager.HasNonVpnRoutableIpv6([
            IPAddress.Parse("fd00:abcd::1")
        ]));
    }
}
