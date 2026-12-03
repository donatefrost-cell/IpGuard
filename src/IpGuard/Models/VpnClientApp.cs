namespace IpGuard.Models;

public sealed class VpnClientApp
{
    public string Id { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string ExeName { get; set; } = string.Empty;
    public string ExecutablePath { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
}
