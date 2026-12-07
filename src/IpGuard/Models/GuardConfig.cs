using System.Text.Json.Serialization;

namespace IpGuard.Models;

public sealed class GuardConfig
{
    public List<string> AllowedIps { get; set; } = [];
    public string PinHash { get; set; } = string.Empty;
    public string PinSalt { get; set; } = string.Empty;
    public bool ProtectionEnabled { get; set; }
    public bool BlockBackgroundTraffic { get; set; } = true;
    public bool CloseProcessOnTrayHide { get; set; } = true;
    public bool BlockGuardedAutostart { get; set; } = true;
    public bool IsolateGuardedApps { get; set; } = true;
    public bool VpnGuardEnabled { get; set; } = true;
    public bool RequirePinForVpnAction { get; set; } = true;
    public bool BlockDnsLeaks { get; set; } = true;
    public bool MaskAppGeoAndWebRtc { get; set; } = true;
    public string? PinnedAppTimezone { get; set; }
    public bool ForceEnglishBrowserUi { get; set; }
    public bool SyncWindowsTimezoneToVpn { get; set; }
    public bool QuietNotifications { get; set; }
    public bool SiteGuardEnabled { get; set; } = true;
    public List<string> GuardedDomains { get; set; } = ["claude.ai", "anthropic.com"];
    public List<SiteFolder> SiteFolders { get; set; } = [];
    public int VpnActionDelaySeconds { get; set; } = 4;
    public bool ShowSiteCheckBanner { get; set; } = false;
    public bool RestoreProtectionOnNextStart { get; set; }
    public bool OwnedAutoConfigUrl { get; set; }
    public string? PreviousAutoConfigUrl { get; set; }
    public string? PreferredLinkBrowserPath { get; set; }
    public string? ProtectedSitesBrowserPath { get; set; }
    public bool UseIsolatedProfileForProtectedSites { get; set; } = true;
    public bool RouteOnlyGuardedLinks { get; set; } = true;
    public bool BlockProtectedSitesInYandexBrowser { get; set; } = true;
    public List<string> CleanBrowserSourceApps { get; set; } = [];
    public string? LastVpnCountryCode { get; set; }
    public string? LastVpnCountryName { get; set; }
    public string? LastVpnIanaTimezone { get; set; }
    public string? OriginalWindowsTimezoneId { get; set; }
    public string? OriginalWindowsGeoId { get; set; }
    public bool OwnedDnsSmhnrPolicy { get; set; }
    public bool KillRunningOnIpMismatch { get; set; } = true;
    public bool StartWithWindows { get; set; }
    public List<GuardedApp> GuardedApps { get; set; } = [];
    public List<VpnClientApp> VpnClients { get; set; } = [];
    public bool VpsBridgeEnabled { get; set; }
    public bool BridgeApplyToAllApps { get; set; } = true;
    public bool BridgeWholeDeviceMode { get; set; }
    public bool BridgeStealthTunMode { get; set; } = true;
    public List<string> BridgeTunBypassExes { get; set; } = [];
    public bool OwnedManualSystemProxy { get; set; }
    public bool PreviousManualProxyEnabled { get; set; }
    public string? PreviousManualProxyServer { get; set; }
    public string? PreviousManualProxyOverride { get; set; }
    public string? ActiveVpsBridgeProfileId { get; set; }
    public List<VpsBridgeProfile> VpsBridgeProfiles { get; set; } = [];
    public bool BridgeAutoConnectOnStart { get; set; }
    public bool StartMinimizedToTray { get; set; } = true;
    public bool AutoCheckUpdates { get; set; } = true;
    public bool EnableFileLogging { get; set; }
    public bool BridgeSoftKillSwitch { get; set; } = true;
    public int BridgeDisconnectDelaySeconds { get; set; } = 3;
    public string BridgePrimaryDns { get; set; } = "1.1.1.1";
    public string BridgeSecondaryDns { get; set; } = "1.0.0.1";
    public List<string> BridgeDnsBypassIps { get; set; } = [];

    public bool IsAppRoutedThroughBridge(GuardedApp app) =>
        VpsBridgeEnabled && (BridgeApplyToAllApps || app.UseVpsBridge);

    [JsonIgnore]
    public bool HasPin => !string.IsNullOrWhiteSpace(PinHash) && !string.IsNullOrWhiteSpace(PinSalt);

    public List<string> GetEffectiveGuardedDomains()
    {
        if (SiteFolders.Count == 0)
        {
            return GuardedDomains;
        }

        List<string> effective = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (SiteFolder folder in SiteFolders)
        {
            if (!folder.Enabled)
            {
                continue;
            }

            foreach (string raw in folder.Domains)
            {
                string? trimmed = Services.SiteGuardProxy.NormalizeDomain(raw) ?? (string.IsNullOrWhiteSpace(raw) ? null : raw.Trim());
                if (trimmed is not null && seen.Add(trimmed))
                {
                    effective.Add(trimmed);
                }
            }
        }

        return effective;
    }

    public void SyncFlatGuardedDomainsFromFolders()
    {
        if (SiteFolders.Count > 0)
        {
            GuardedDomains = GetEffectiveGuardedDomains();
        }
    }
}
