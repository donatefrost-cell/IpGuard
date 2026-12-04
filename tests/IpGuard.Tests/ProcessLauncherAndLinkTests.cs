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
        // Default: WebRTC masked + QUIC disabled, Russian UI untouched (--lang=en-US NOT added)
        string chromeRu = ProcessLauncher.ApplyChromiumHardeningArgs(
            "chrome.exe",
            "-- \"https://example.com\"",
            maskLocaleAndWebRtc: true,
            forceEnglishUi: false);

        Assert.Contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", chromeRu);
        Assert.Contains("--disable-quic", chromeRu);
        Assert.DoesNotContain("--lang=", chromeRu);
        Assert.EndsWith("-- \"https://example.com\"", chromeRu);

        // Optional ForceEnglishBrowserUi adds --lang=en-US
        string claudeEn = ProcessLauncher.ApplyChromiumHardeningArgs(
            "Claude.exe",
            string.Empty,
            maskLocaleAndWebRtc: true,
            forceEnglishUi: true);
        Assert.Contains("--lang=en-US", claudeEn);
        Assert.Contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", claudeEn);
        Assert.Contains("--disable-quic", claudeEn);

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

    [Fact]
    public void ApplyChromiumHardeningArgs_InjectsUserDataDirAndRecognizesYandexBrowser()
    {
        Assert.True(ProcessLauncher.IsYandexBrowserExe("browser.exe"));
        Assert.True(ProcessLauncher.IsYandexBrowserExe(@"C:\Users\alice\AppData\Local\Yandex\YandexBrowser\Application\browser.exe"));
        Assert.False(ProcessLauncher.IsYandexBrowserExe(@"C:\Program Files\Google\Chrome\Application\chrome.exe"));

        string tempProfile = Path.Combine(Path.GetTempPath(), $"IpGuard_ProfileTest_{Guid.NewGuid():N}");
        try
        {
            string args = ProcessLauncher.ApplyChromiumHardeningArgs(
                "chrome.exe",
                "\"https://claude.ai\"",
                maskLocaleAndWebRtc: true,
                forceEnglishUi: true,
                userDataDir: tempProfile);

            Assert.Contains($"--user-data-dir=\"{tempProfile}\"", args);
            Assert.Contains("--no-first-run", args);
            Assert.Contains("--no-default-browser-check", args);
            Assert.Contains("--lang=en-US", args);
            Assert.Contains("--force-webrtc-ip-handling-policy=disable_non_proxied_udp", args);
            Assert.EndsWith("\"https://claude.ai\"", args);
            Assert.True(Directory.Exists(tempProfile));
        }
        finally
        {
            if (Directory.Exists(tempProfile))
            {
                Directory.Delete(tempProfile, recursive: true);
            }
        }
    }

    [Fact]
    public void SanitizeExternalUrl_AcceptsHttpHttpsAndRejectsUnsafeSchemesOrFlags()
    {
        Assert.Equal("https://youtu.be/test?a=1", ProcessLauncher.SanitizeExternalUrl("  \"https://youtu.be/test?a=1\"  "));
        Assert.Equal("http://example.org/a%20b/%22c%22", ProcessLauncher.SanitizeExternalUrl("http://example.org/a b/\"c\""));
        Assert.Null(ProcessLauncher.SanitizeExternalUrl("javascript:alert(1)"));
        Assert.Null(ProcessLauncher.SanitizeExternalUrl("file:///C:/Windows/System32/cmd.exe"));
        Assert.Null(ProcessLauncher.SanitizeExternalUrl("--proxy-server=1.2.3.4:8080"));
        Assert.Null(ProcessLauncher.SanitizeExternalUrl("   "));
    }

    [Fact]
    public void BuildBrowserLaunchArgs_HandlesChromeYandexAndFirefoxIsolatedProfiles()
    {
        // Chrome and Yandex must NEVER receive `--single-argument "..."` (which turns into http://&quot;https//...)
        string chromeDirect = ProcessLauncher.BuildBrowserLaunchArgs("chrome.exe", "https://claude.ai/new", userDataDir: null);
        Assert.Equal("-- \"https://claude.ai/new\"", chromeDirect);
        Assert.DoesNotContain("--single-argument", chromeDirect);

        string yandexDirect = ProcessLauncher.BuildBrowserLaunchArgs("browser.exe", "https://youtu.be/abc", userDataDir: null);
        Assert.Equal("-- \"https://youtu.be/abc\"", yandexDirect);
        Assert.DoesNotContain("--single-argument", yandexDirect);

        Assert.Equal(
            "-- \"https://claude.ai/new\"",
            ProcessLauncher.BuildBrowserLaunchArgs("chrome.exe", "https://claude.ai/new", @"C:\Temp\AiProfile"));

        Assert.Equal(
            "-new-tab \"https://claude.ai/new\"",
            ProcessLauncher.BuildBrowserLaunchArgs("firefox.exe", "https://claude.ai/new", userDataDir: null));

        string ffProfile = Path.Combine(Path.GetTempPath(), $"IpGuard_FfProfile_{Guid.NewGuid():N}");
        try
        {
            string ffArgs = ProcessLauncher.BuildBrowserLaunchArgs("firefox.exe", "https://claude.ai/new", ffProfile);
            Assert.Equal($"-no-remote -profile \"{ffProfile}\" \"https://claude.ai/new\"", ffArgs);
            Assert.True(Directory.Exists(ffProfile));
        }
        finally
        {
            if (Directory.Exists(ffProfile))
            {
                Directory.Delete(ffProfile, recursive: true);
            }
        }
    }

    [Fact]
    public void BuildUnicodeEnvironmentBlock_EncodesTzAndIcuTimezoneDirAsUtf16Le()
    {
        Dictionary<string, string?> env = new(StringComparer.OrdinalIgnoreCase)
        {
            ["TZ"] = "Europe/Amsterdam",
            ["ICU_TIMEZONE_FILES_DIR"] = @"C:\ProgramData\IpGuardTz\Europe_Amsterdam"
        };

        byte[] block = ProcessLauncher.BuildUnicodeEnvironmentBlock(env);
        Assert.True(block.Length >= 4);
        Assert.Equal(0, block[^1]);
        Assert.Equal(0, block[^2]);
        Assert.Equal(0, block[^3]);
        Assert.Equal(0, block[^4]);

        string decoded = System.Text.Encoding.Unicode.GetString(block);
        Assert.Contains("TZ=Europe/Amsterdam\0", decoded, StringComparison.Ordinal);
        Assert.Contains("ICU_TIMEZONE_FILES_DIR=C:\\ProgramData\\IpGuardTz\\Europe_Amsterdam\0", decoded, StringComparison.Ordinal);
    }
}
