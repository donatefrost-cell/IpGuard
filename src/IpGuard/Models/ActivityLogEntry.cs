namespace IpGuard.Models;

public enum ActivityLevel
{
    Info,
    Allow,
    Block,
    Warn
}

public sealed record ActivityLogEntry(
    DateTime Timestamp,
    ActivityLevel Level,
    string Message)
{
    public string TimeText => Timestamp.ToString("HH:mm:ss");
}
