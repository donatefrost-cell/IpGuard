namespace IpGuard.Models;

public sealed record IpCheckResult(
    bool Success,
    string? DetectedIp,
    string? ErrorMessage,
    string? Endpoint,
    long LatencyMs)
{
    public static IpCheckResult Ok(string ip, string endpoint, long latencyMs) =>
        new(true, ip, null, endpoint, latencyMs);

    public static IpCheckResult Fail(string errorMessage, string? endpoint = null, long latencyMs = 0) =>
        new(false, null, errorMessage, endpoint, latencyMs);
}
