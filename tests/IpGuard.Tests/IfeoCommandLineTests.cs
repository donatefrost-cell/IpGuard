using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class IfeoCommandLineTests
{
    private sealed class FakeIfeoRegistry : IIfeoRegistry
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);

        public string? GetDebugger(string exeName) =>
            Values.TryGetValue(exeName, out string? v) ? v : null;

        public void SetDebugger(string exeName, string debuggerCommand) =>
            Values[exeName] = debuggerCommand;

        public void DeleteDebugger(string exeName) =>
            Values.Remove(exeName);
    }

    [Fact]
    public void BuildAndParse_QuotedTargetWithSpacesAndCyrillic_PreservesArgs()
    {
        string ipGuardPath = @"C:\Программы\Тест проекта\IpGuard\app\IpGuard.exe";
        string appId = "app123";
        string debugger = IfeoManager.BuildDebuggerCommand(ipGuardPath, appId);

        string fullCmd = $"{debugger} \"C:\\Users\\alice\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe\" tg://resolve?domain=test";
        InterceptInvocation? parsed = IfeoManager.ParseInterceptCommandLine(fullCmd, "Telegram.exe");

        Assert.NotNull(parsed);
        Assert.Equal("app123", parsed.AppId);
        Assert.Equal(@"C:\Users\alice\AppData\Roaming\Telegram Desktop\Telegram.exe", parsed.RawTargetExe);
        Assert.Equal("tg://resolve?domain=test", parsed.ExtraArgs);
        Assert.False(parsed.IsAutostart);
    }

    [Fact]
    public void Parse_UnquotedTargetWithSpacesAndAutostartFlag_DetectsAutostart()
    {
        string cmd = "\"C:\\Программы\\IpGuard.exe\" --intercept-id tg1 -- C:\\Users\\alice\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe -autostart";
        InterceptInvocation? parsed = IfeoManager.ParseInterceptCommandLine(cmd, "Telegram.exe");

        Assert.NotNull(parsed);
        Assert.Equal("tg1", parsed.AppId);
        Assert.Equal(@"C:\Users\alice\AppData\Roaming\Telegram Desktop\Telegram.exe", parsed.RawTargetExe);
        Assert.Equal("-autostart", parsed.ExtraArgs);
        Assert.True(parsed.IsAutostart);
    }

    [Theory]
    [InlineData("AmneziaVPN.exe")]
    [InlineData("AmneziaVPN-service.exe")]
    [InlineData("IpGuard.exe")]
    [InlineData("explorer.exe")]
    [InlineData("svchost.exe")]
    public void ProtectedSystemExes_CannotBeArmed(string exe)
    {
        Assert.True(IfeoManager.IsProtectedSystemExe(exe));

        FakeIfeoRegistry reg = new();
        IfeoManager mgr = new(reg);
        GuardedApp badApp = new() { Id = "x", DisplayName = exe, ExeName = exe };

        Assert.Throws<InvalidOperationException>(() => mgr.ArmApp(badApp, @"C:\IpGuard\IpGuard.exe"));
    }

    [Fact]
    public void DisarmAllOwned_DoesNotRemoveForeignDebugger()
    {
        FakeIfeoRegistry reg = new();
        reg.SetDebugger("OtherApp.exe", @"C:\Tools\vsjitdebugger.exe -p %ld");
        reg.SetDebugger("Telegram.exe", IfeoManager.BuildDebuggerCommand(@"C:\IpGuard\IpGuard.exe", "tg1"));

        IfeoManager mgr = new(reg);
        mgr.DisarmAllOwned(
        [
            new GuardedApp { Id = "tg1", ExeName = "Telegram.exe" },
            new GuardedApp { Id = "other", ExeName = "OtherApp.exe" }
        ]);

        Assert.False(reg.Values.ContainsKey("Telegram.exe"));
        Assert.Equal(@"C:\Tools\vsjitdebugger.exe -p %ld", reg.Values["OtherApp.exe"]);
    }

    [Fact]
    public void ArmAndDisarm_MsixAiApps_IncludesExecutionAliases()
    {
        FakeIfeoRegistry reg = new();
        IfeoManager mgr = new(reg);

        GuardedApp claude = new()
        {
            Id = "cl1",
            DisplayName = "Claude",
            ExeName = "Claude.exe",
            Aumid = "Claude_pzs8sxrjxfjjc!Claude",
            Enabled = true
        };
        GuardedApp chatGpt = new()
        {
            Id = "cg1",
            DisplayName = "ChatGPT",
            ExeName = "ChatGPT.exe",
            Aumid = "OpenAI.Codex_2p2nqsd0c76g0!App",
            Enabled = true
        };

        Assert.Contains("claude-desktop.exe", IfeoManager.GetExtraAliasExes(claude));
        Assert.Contains("chatgpt-desktop.exe", IfeoManager.GetExtraAliasExes(chatGpt));

        mgr.ArmApp(claude, @"C:\IpGuard\IpGuard.exe");
        mgr.ArmApp(chatGpt, @"C:\IpGuard\IpGuard.exe");
        Assert.True(reg.Values.ContainsKey("Claude.exe"));
        Assert.True(reg.Values.ContainsKey("claude-desktop.exe"));
        Assert.True(reg.Values.ContainsKey("ChatGPT.exe"));
        Assert.True(reg.Values.ContainsKey("chatgpt-desktop.exe"));

        mgr.DisarmApp("ChatGPT.exe");
        Assert.False(reg.Values.ContainsKey("ChatGPT.exe"));
        Assert.False(reg.Values.ContainsKey("chatgpt-desktop.exe"));

        mgr.DisarmAllOwned([claude]);
        Assert.False(reg.Values.ContainsKey("Claude.exe"));
        Assert.False(reg.Values.ContainsKey("claude-desktop.exe"));
    }
}
