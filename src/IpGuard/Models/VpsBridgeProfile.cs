namespace IpGuard.Models;

public enum VpsBridgeKind
{
    AmneziaWg,
    WireGuard,
    SingBoxUri,
    AmneziaVpnUri,
    Socks5Proxy,
    HttpProxy,
    SshTunnel
}

public sealed class VpsBridgeProfile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public VpsBridgeKind Kind { get; set; }
    public string EndpointSummary { get; set; } = string.Empty;
    public string EncryptedPayloadBase64 { get; set; } = string.Empty;
    public string? ExpectedExitIp { get; set; }
    public string? ExpectedIanaTimezone { get; set; }
}
