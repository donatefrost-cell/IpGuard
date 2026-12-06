using System.Text.Json.Serialization;

namespace IpGuard.Models;

public sealed class GuardedApp
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string DisplayName { get; set; } = string.Empty;
    public string ExeName { get; set; } = string.Empty;
    public string ExecutablePath { get; set; } = string.Empty;
    public string? Aumid { get; set; }
    public string? IconPath { get; set; }
    public bool Enabled { get; set; } = true;
    public bool UseVpsBridge { get; set; }

    [JsonIgnore]
    public bool IsMsix => !string.IsNullOrWhiteSpace(Aumid);

    [JsonIgnore]
    public string KindLabel => IsMsix ? "Microsoft Store / MSIX" : "Win32 (.exe)";
}
