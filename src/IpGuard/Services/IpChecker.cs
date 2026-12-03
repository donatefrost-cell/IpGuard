using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using IpGuard.Models;

namespace IpGuard.Services;

public interface IIpChecker
{
    Task<IpCheckResult> CheckAsync(CancellationToken ct = default);
}

public sealed class HttpIpChecker : IIpChecker, IDisposable
{
    private static readonly string[] PrimaryEndpoints =
    [
        "https://api4.ipify.org",
        "https://checkip.amazonaws.com"
    ];

    private static readonly string[] FallbackEndpoints =
    [
        "https://ipv4.icanhazip.com",
        "https://ifconfig.me/ip"
    ];

    private readonly HttpClient _httpClient;
    private readonly bool _ownsClient;
    private readonly TimeSpan _perAttemptTimeout;

    public HttpIpChecker(HttpMessageHandler? handler = null, TimeSpan? perAttemptTimeout = null)
    {
        _perAttemptTimeout = perAttemptTimeout ?? TimeSpan.FromMilliseconds(2500);

        if (handler is null)
        {
            SocketsHttpHandler socketsHandler = new()
            {
                PooledConnectionLifetime = TimeSpan.Zero,
                MaxConnectionsPerServer = 4,
                ConnectTimeout = TimeSpan.FromSeconds(2),
                AllowAutoRedirect = false
            };
            _httpClient = new HttpClient(socketsHandler, disposeHandler: true);
        }
        else
        {
            _httpClient = new HttpClient(handler, disposeHandler: false);
        }

        _httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("IpGuard/1.0");
        _httpClient.DefaultRequestHeaders.ConnectionClose = true;
        _httpClient.DefaultRequestHeaders.CacheControl = new CacheControlHeaderValue { NoCache = true };
        _ownsClient = true;
    }

    public async Task<IpCheckResult> CheckAsync(CancellationToken ct = default)
    {
        Stopwatch sw = Stopwatch.StartNew();

        foreach (string endpoint in PrimaryEndpoints)
        {
            if (ct.IsCancellationRequested)
            {
                break;
            }

            IpCheckResult? result = await QuerySingleAsync(endpoint, sw, ct).ConfigureAwait(false);
            if (result is not null)
            {
                return result;
            }
        }

        foreach (string endpoint in FallbackEndpoints)
        {
            if (ct.IsCancellationRequested)
            {
                break;
            }

            IpCheckResult? result = await QuerySingleAsync(endpoint, sw, ct).ConfigureAwait(false);
            if (result is not null)
            {
                return result;
            }
        }

        sw.Stop();
        return IpCheckResult.Fail(
            "Нет доступа к сети (VPN отключён или активен Kill Switch)",
            latencyMs: sw.ElapsedMilliseconds);
    }

    private async Task<IpCheckResult?> QuerySingleAsync(string endpoint, Stopwatch sw, CancellationToken ct)
    {
        using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(_perAttemptTimeout);

        try
        {
            using HttpRequestMessage request = new(HttpMethod.Get, endpoint);
            request.Headers.ConnectionClose = true;

            using HttpResponseMessage response = await _httpClient
                .SendAsync(request, HttpCompletionOption.ResponseContentRead, timeoutCts.Token)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return null;
            }

            string raw = (await response.Content.ReadAsStringAsync(timeoutCts.Token).ConfigureAwait(false)).Trim();
            if (!IPAddress.TryParse(raw, out IPAddress? ip))
            {
                return null;
            }

            return IpCheckResult.Ok(ip.ToString(), endpoint, sw.ElapsedMilliseconds);
        }
        catch
        {
            return null;
        }
    }

    public void Dispose()
    {
        if (_ownsClient)
        {
            _httpClient.Dispose();
        }
    }
}
