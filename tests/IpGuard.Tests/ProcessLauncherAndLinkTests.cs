using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class ProcessLauncherAndLinkTests
{
    [Theory]
    [InlineData("--single-argument https://claude.ai/chat", "https://claude.ai/chat")]
    [InlineData("-osint -url \"https://example.org/test?a=1\"", "https://example.org/test?a=1")]
    [InlineData("-- \"tg://resolve?domain=telegram\"", "tg://resolve?domain=telegram")]
    [InlineData("-- \"claude://open/auth\"", "claude://open/auth")]
    [InlineData("-autostart", null)]
    [InlineData("", null)]
    public void ExtractUrlFromArgs_ExtractsSupportedProtocolUrls(string rawArgs, string? expectedUrl)
    {
        Assert.Equal(expectedUrl, ProcessLauncher.ExtractUrlFromArgs(rawArgs));
    }

    [Fact]
    public void ApplyChromiumHardeningArgs_PreservesRussianUiByDefaultAndWebRtcBlocksCleanly()
    {
        // Default: WebRTC masked, Russian UI untouched (--lang=en-US NOT added)
        string chromeRu = ProcessLauncher.ApplyChromiumHardeningArgs(
            "chrome.exe",
            "--single-argument \"https://example.com\"",
            maskLocaleAndWebRtc: true,
            forceEnglishUi: false);

        Assert.StartsWith("--force-webrtc-ip-handling-policy=disable_non_proxied_udp ", chromeRu);
        Assert.DoesNotContain("--lang=", chromeRu);
        Assert.EndsWith("--single-argument \"https://example.com\"", chromeRu);

        // Optional ForceEnglishBrowserUi adds --lang=en-US
        string claudeEn = ProcessLauncher.ApplyChromiumHardeningArgs(
            "Claude.exe",
            string.Empty,
            maskLocaleAndWebRtc: true,
            forceEnglishUi: true);
        Assert.Contains("--lang=en-US", claudeEn);
        Assert.Contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", claudeEn);

        // Non-Chromium apps must keep their original CLI flags untouched
        string tgArgs = ProcessLauncher.ApplyChromiumHardeningArgs(
            "Telegram.exe",
            "-- \"tg://resolve?domain=durov\"",
            maskLocaleAndWebRtc: true,
            forceEnglishUi: true);
        Assert.Equal("-- \"tg://resolve?domain=durov\"", tgArgs);

        string ffArgs = ProcessLauncher.ApplyChromiumHardeningArgs(
            "firefox.exe",
            "-new-tab \"https://example.com\"",
            maskLocaleAndWebRtc: true,
            forceEnglishUi: true);
        Assert.Equal("-new-tab \"https://example.com\"", ffArgs);
    }

    [Theory]
    [InlineData("ChatGPT.exe", true)]
    [InlineData("chatgpt-desktop.exe", true)]
    [InlineData("Codex.exe", true)]
    [InlineData("Claude.exe", true)]
    [InlineData("browser.exe", true)]
    [InlineData("chrome.exe", true)]
    [InlineData("Telegram.exe", false)]
    public void IsChromiumOrElectronExe_RecognizesAllChromiumAndElectronTargets(string exeName, bool expected)
    {
        Assert.Equal(expected, ProcessLauncher.IsChromiumOrElectronExe(exeName));
    }

    [Fact]
    public void BuildConfiguredStartInfo_SetsBothTzAndIcuTimezoneDirWhenMasked()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"IpGuard_ProcLaunch_{Guid.NewGuid():N}");
        try
        {
            string? icuDir = IcuTimezoneOverride.EnsureOverrideDirectory("Europe/Amsterdam", tempRoot);
            Assert.NotNull(icuDir);

            LaunchEnvironmentOptions opts = new(
                IanaTimezone: "Europe/Amsterdam",
                MaskLocaleAndWebRtc: true,
                ForceEnglishBrowserUi: false,
                IcuTimezoneDir: icuDir);

            var psi = ProcessLauncher.BuildConfiguredStartInfo(
                @"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "chrome.exe",
                "--single-argument \"https://chatgpt.com\"",
                opts);

            Assert.Equal("Europe/Amsterdam", psi.Environment["TZ"]);
            Assert.Equal(icuDir, psi.Environment["ICU_TIMEZONE_FILES_DIR"]);
            Assert.True(File.Exists(Path.Combine(icuDir!, IcuTimezoneOverride.WindowsZonesFileName)));
            Assert.Equal("en_US.UTF-8", psi.Environment["LANG"]);
            Assert.Contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", psi.Arguments);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }
}
