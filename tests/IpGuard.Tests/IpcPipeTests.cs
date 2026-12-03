using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class IpcPipeTests : IDisposable
{
    private readonly string _tempDir;

    public IpcPipeTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ipguard_ipc_test_{Guid.NewGuid():N}");
    }

    private sealed class StubIpChecker(IpCheckResult result) : IIpChecker
    {
        public Task<IpCheckResult> CheckAsync(CancellationToken ct = default) => Task.FromResult(result);
    }

    private sealed class StubIfeoRegistry : IIfeoRegistry
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string? GetDebugger(string exeName) => Values.TryGetValue(exeName, out string? v) ? v : null;
        public void SetDebugger(string exeName, string debuggerCommand) => Values[exeName] = debuggerCommand;
        public void DeleteDebugger(string exeName) => Values.Remove(exeName);
    }

    [Fact]
    public async Task PipeServerAndClient_Roundtrip_PingRequestLaunchAndDisableWithPin()
    {
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("5678");
        store.Save(new GuardConfig
        {
            AllowedIps = ["203.0.113.10"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            GuardedApps =
            [
                new GuardedApp { Id = "tg1", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true }
            ]
        });

        using GuardDaemon daemon = new(
            store,
            new StubIpChecker(IpCheckResult.Ok("203.0.113.10", "mock", 5)),
            new IfeoManager(new StubIfeoRegistry()),
            ipGuardExePath: @"C:\IpGuard\IpGuard.exe");
        daemon.SyncIfeoRules();

        string pipeName = $"IpGuardPipe_Test_{Guid.NewGuid():N}";
        using IpcPipeServer server = new(daemon.HandleIpcRequestAsync, pipeName);
        server.Start();

        IpcResponse? ping = await IpcPipeClient.SendAsync(new IpcRequest { Action = IpcAction.Ping }, pipeName);
        Assert.NotNull(ping);
        Assert.True(ping.Ok);
        Assert.True(ping.ProtectionEnabled);

        IpcResponse? launch = await IpcPipeClient.SendAsync(new IpcRequest { Action = IpcAction.RequestLaunch, AppId = "tg1" }, pipeName);
        Assert.NotNull(launch);
        Assert.True(launch.Allowed);
        Assert.Equal("203.0.113.10", launch.DetectedIp);

        IpcResponse? badDisable = await IpcPipeClient.SendAsync(new IpcRequest { Action = IpcAction.DisableProtectionWithPin, PinCode = "0000" }, pipeName);
        Assert.NotNull(badDisable);
        Assert.False(badDisable.Ok);

        IpcResponse? okDisable = await IpcPipeClient.SendAsync(new IpcRequest { Action = IpcAction.DisableProtectionWithPin, PinCode = "5678" }, pipeName);
        Assert.NotNull(okDisable);
        Assert.True(okDisable.Ok);
        Assert.False(okDisable.ProtectionEnabled);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
