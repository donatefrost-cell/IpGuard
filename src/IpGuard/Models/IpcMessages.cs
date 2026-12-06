namespace IpGuard.Models;

public enum IpcAction
{
    Ping,
    GetStatus,
    ShowWindow,
    RequestLaunch,
    RequestOpenUrl,
    DisableProtectionWithPin,
    UpdateConfig
}

public sealed class IpcRequest
{
    public IpcAction Action { get; set; }
    public string? AppId { get; set; }
    public string? Url { get; set; }
    public string? SourceAppExe { get; set; }
    public string? PinCode { get; set; }
    public bool AllowOnce { get; set; }
    public GuardConfig? Config { get; set; }
}

public sealed class IpcResponse
{
    public bool Ok { get; set; }
    public bool Allowed { get; set; }
    public string? DetectedIp { get; set; }
    public List<string> ExpectedIps { get; set; } = [];
    public string? ErrorMessage { get; set; }
    public bool ProtectionEnabled { get; set; }
    public string? AppDisplayName { get; set; }
    public string? ExecutablePath { get; set; }
    public string? Aumid { get; set; }
    public string? TargetBrowserPath { get; set; }
    public bool UseIsolatedBrowserProfile { get; set; }
    public bool IsGuardedUrl { get; set; }
    public bool IsBrowserPolicyBlock { get; set; }
    public string? VpnTimezone { get; set; }
    public string? IcuTimezoneDir { get; set; }
    public bool MaskAppGeoAndWebRtc { get; set; }
    public bool ForceEnglishBrowserUi { get; set; }
    public string? BridgeProxyUrl { get; set; }
}
