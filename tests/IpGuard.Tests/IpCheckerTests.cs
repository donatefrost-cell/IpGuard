using System.Net;
using System.Net.Http;
using System.Text;
using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class IpCheckerTests
{
    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> responder)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(responder(request));
        }
    }

    [Fact]
    public async Task CheckAsync_ReturnsValidIpv4_WhenPrimarySucceeds()
    {
        using StubHttpMessageHandler handler = new(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("203.0.113.10\n", Encoding.UTF8)
        });
        using HttpIpChecker checker = new(handler, TimeSpan.FromSeconds(1));

        IpCheckResult result = await checker.CheckAsync();

        Assert.True(result.Success);
        Assert.Equal("203.0.113.10", result.DetectedIp);
    }

    [Fact]
    public async Task CheckAsync_FallsBack_WhenFirstEndpointFails()
    {
        using StubHttpMessageHandler handler = new(req =>
        {
            if (req.RequestUri!.Host.Contains("ipify", StringComparison.OrdinalIgnoreCase))
            {
                throw new HttpRequestException("Simulated timeout");
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("203.0.113.10", Encoding.UTF8)
            };
        });
        using HttpIpChecker checker = new(handler, TimeSpan.FromSeconds(1));

        IpCheckResult result = await checker.CheckAsync();

        Assert.True(result.Success);
        Assert.Equal("203.0.113.10", result.DetectedIp);
    }

    [Fact]
    public async Task CheckAsync_FailsClosed_WhenKillSwitchBlocksNetwork()
    {
        using StubHttpMessageHandler handler = new(_ => throw new HttpRequestException("Network unreachable"));
        using HttpIpChecker checker = new(handler, TimeSpan.FromSeconds(1));

        IpCheckResult result = await checker.CheckAsync();

        Assert.False(result.Success);
        Assert.Null(result.DetectedIp);
        Assert.Contains("Kill Switch", result.ErrorMessage, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CheckAsync_RejectsNonIpHtmlGarbage()
    {
        using StubHttpMessageHandler handler = new(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("<html>Error 502</html>", Encoding.UTF8)
        });
        using HttpIpChecker checker = new(handler, TimeSpan.FromSeconds(1));

        IpCheckResult result = await checker.CheckAsync();

        Assert.False(result.Success);
        Assert.Null(result.DetectedIp);
    }
}
