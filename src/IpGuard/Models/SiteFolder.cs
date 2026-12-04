namespace IpGuard.Models;

public sealed class SiteFolder
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string? BuiltInPackId { get; set; }
    public bool Enabled { get; set; } = true;
    public bool BlockInYandexBrowser { get; set; }
    public List<string> Domains { get; set; } = [];
}
