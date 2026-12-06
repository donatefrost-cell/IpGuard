using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class ExtrasToolsTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "IpGuard_Extras_" + Guid.NewGuid().ToString("N"));

    private sealed class FakeProcessInspector : IProcessInspector
    {
        public int KilledCount { get; private set; }
        public bool IsProcessRunning(string exeName) => false;
        public int TerminateProcesses(string exeName)
        {
            KilledCount++;
            return 1;
        }
    }

    [Fact]
    public void IpReputationChecker_ReverseIpv4_ValidatesAndReverses()
    {
        Assert.Equal("4.3.2.1", IpReputationChecker.ReverseIpv4("1.2.3.4"));
        Assert.Null(IpReputationChecker.ReverseIpv4("not-an-ip"));
        Assert.Null(IpReputationChecker.ReverseIpv4("2001:db8::1"));
    }

    [Fact]
    public async Task IpReputationChecker_DetectsBlacklists_IgnoresSpamhausPolicyError_AndDetectsGeoSplitAndIpv6Leak()
    {
        // Clean + Spamhaus resolver-policy error 127.255.255.254 ignored + consistent NL
        IpReputationChecker cleanChecker = new(
            dnsResolver: (host, _) =>
            {
                if (host.EndsWith("zen.spamhaus.org", StringComparison.OrdinalIgnoreCase))
                {
                    return Task.FromResult(new[] { IPAddress.Parse("127.255.255.254") });
                }

                return Task.FromResult(Array.Empty<IPAddress>());
            },
            httpGetAsync: (url, _) =>
            {
                if (url.Contains("ipwho.is"))
                {
                    return Task.FromResult<string?>("""{"success":true,"country_code":"NL","timezone":{"id":"Europe/Amsterdam"}}""");
                }

                if (url.Contains("ipapi.co"))
                {
                    return Task.FromResult<string?>("""{"country_code":"NL","timezone":"Europe/Amsterdam"}""");
                }

                return Task.FromResult<string?>("""{"status":"success","countryCode":"NL","timezone":"Europe/Amsterdam"}""");
            },
            ipv6LeakCheck: () => false);

        IpReputationReport clean = await cleanChecker.CheckAsync("203.0.113.10");
        Assert.True(clean.IsClean);
        Assert.Empty(clean.BlacklistHits);
        Assert.False(clean.HasGeoSplit);
        Assert.False(clean.HasNonVpnIpv6Leak);

        // Dirty: blacklisted in zen + split NL vs DE + IPv6 leak
        IpReputationChecker dirtyChecker = new(
            dnsResolver: (host, _) =>
            {
                if (host.EndsWith("zen.spamhaus.org", StringComparison.OrdinalIgnoreCase))
                {
                    return Task.FromResult(new[] { IPAddress.Parse("127.0.0.4") });
                }

                return Task.FromResult(Array.Empty<IPAddress>());
            },
            httpGetAsync: (url, _) =>
            {
                if (url.Contains("ipwho.is"))
                {
                    return Task.FromResult<string?>("""{"success":true,"country_code":"NL","timezone":{"id":"Europe/Amsterdam"}}""");
                }

                if (url.Contains("ipapi.co"))
                {
                    return Task.FromResult<string?>("""{"country_code":"DE","timezone":"Europe/Berlin"}""");
                }

                return Task.FromResult<string?>("""{"status":"success","countryCode":"NL","timezone":"Europe/Amsterdam"}""");
            },
            ipv6LeakCheck: () => true);

        IpReputationReport dirty = await dirtyChecker.CheckAsync("203.0.113.10");
        Assert.False(dirty.IsClean);
        Assert.Single(dirty.BlacklistHits);
        Assert.Equal("zen.spamhaus.org", dirty.BlacklistHits[0].Zone);
        Assert.True(dirty.HasGeoSplit);
        Assert.True(dirty.HasNonVpnIpv6Leak);
        Assert.Contains("раздвоение страны", dirty.Summary);
    }

    [Fact]
    public async Task GitHubUpdateChecker_ParsesRelease_VerifiesSha256_AndStagesAppFiles()
    {
        Assert.True(GitHubUpdateChecker.IsNewerVersion("1.1.1", "v1.2.0"));
        Assert.False(GitHubUpdateChecker.IsNewerVersion("1.1.1", "v1.1.1"));
        Assert.False(GitHubUpdateChecker.IsNewerVersion("1.2.0", "v1.1.1"));

        Directory.CreateDirectory(_tempDir);
        string fakeZipSrc = Path.Combine(_tempDir, "src_zip");
        Directory.CreateDirectory(Path.Combine(fakeZipSrc, "app"));
        File.WriteAllText(Path.Combine(fakeZipSrc, "app", "IpGuard.exe"), "new-binary-content");
        string preparedZip = Path.Combine(_tempDir, "IpGuard-v9.9.9-win-x64.zip");
        ZipFile.CreateFromDirectory(fakeZipSrc, preparedZip);

        byte[] zipBytes = File.ReadAllBytes(preparedZip);
        string shaHex = Convert.ToHexString(SHA256.HashData(zipBytes)).ToLowerInvariant();
        string sumsContent = $"{shaHex}  IpGuard-v9.9.9-win-x64.zip\n";

        string releaseJson = """
        {
          "tag_name": "v9.9.9",
          "html_url": "https://github.com/donatefrost-cell/IpGuard/releases/tag/v9.9.9",
          "body": "Test release",
          "assets": [
            { "name": "IpGuard-v9.9.9-win-x64.zip", "browser_download_url": "https://github.com/donatefrost-cell/IpGuard/releases/download/v9.9.9/IpGuard-v9.9.9-win-x64.zip" },
            { "name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/donatefrost-cell/IpGuard/releases/download/v9.9.9/SHA256SUMS.txt" }
          ]
        }
        """;

        GitHubUpdateChecker checker = new(
            httpGetStringAsync: (url, _) => Task.FromResult<string?>(url.Contains("SHA256SUMS") ? sumsContent : releaseJson),
            httpDownloadFileAsync: (_, dest, _) =>
            {
                File.Copy(preparedZip, dest, overwrite: true);
                return Task.CompletedTask;
            });

        UpdateCheckResult check = await checker.CheckLatestAsync();
        Assert.True(check.Success);
        Assert.True(check.UpdateAvailable);
        Assert.Equal("9.9.9", check.LatestVersion);

        string stagingDir = Path.Combine(_tempDir, "staging");
        (bool ok, string msg) = await checker.DownloadAndStageUpdateAsync(check, stagingDir);
        Assert.True(ok, msg);
        Assert.Equal("new-binary-content", File.ReadAllText(Path.Combine(stagingDir, "IpGuard.exe")));
    }

    [Fact]
    public void DeviceResetService_ResetsClaudeCookiesAndDeviceId_WhilePreservingMcpConfigAndCreatingBackup()
    {
        Directory.CreateDirectory(_tempDir);
        string claudeDir = Path.Combine(_tempDir, "ClaudeData");
        string backupRoot = Path.Combine(_tempDir, "Backups");
        Directory.CreateDirectory(claudeDir);
        Directory.CreateDirectory(Path.Combine(claudeDir, "Local Storage"));

        File.WriteAllText(Path.Combine(claudeDir, "Cookies"), "secret-cookie");
        File.WriteAllText(Path.Combine(claudeDir, "config.json"), """{"deviceId":"abc"}""");
        File.WriteAllText(Path.Combine(claudeDir, "Local Storage", "leveldb.log"), "ls-data");
        File.WriteAllText(Path.Combine(claudeDir, "claude_desktop_config.json"), """{"mcpServers":{"test":{}}}""");

        FakeProcessInspector procs = new();
        DeviceResetResult res = DeviceResetService.ResetClaudeDesktop(claudeDir, backupRoot, procs);

        Assert.True(res.Ok);
        Assert.True(res.RemovedEntriesCount >= 3);
        Assert.Equal(1, procs.KilledCount);
        Assert.False(File.Exists(Path.Combine(claudeDir, "Cookies")));
        Assert.False(File.Exists(Path.Combine(claudeDir, "config.json")));
        Assert.False(Directory.Exists(Path.Combine(claudeDir, "Local Storage")));
        Assert.True(File.Exists(Path.Combine(claudeDir, "claude_desktop_config.json")));
        Assert.NotNull(res.BackupPath);
        Assert.True(File.Exists(Path.Combine(res.BackupPath!, "Cookies")));
    }

    [Fact]
    public void DeviceResetService_ResetsCleanBrowserProfile_WithBackup()
    {
        Directory.CreateDirectory(_tempDir);
        string profDir = Path.Combine(_tempDir, "AiProfile");
        string backupRoot = Path.Combine(_tempDir, "Backups");
        Directory.CreateDirectory(Path.Combine(profDir, "Default"));
        File.WriteAllText(Path.Combine(profDir, "Local State"), "{}");
        File.WriteAllText(Path.Combine(profDir, "Default", "Cookies"), "c");

        DeviceResetResult res = DeviceResetService.ResetCleanAiBrowser(profDir, backupRoot);

        Assert.True(res.Ok);
        Assert.Empty(Directory.EnumerateFileSystemEntries(profDir));
        Assert.NotNull(res.BackupPath);
        Assert.True(File.Exists(Path.Combine(res.BackupPath!, "Default", "Cookies")));
    }

    [Fact]
    public void LocalTraceScanner_FindsSecretsAndRegion_ScansZip_AndRemovesLineWithBackup()
    {
        Directory.CreateDirectory(_tempDir);
        string fakeProfile = Path.Combine(_tempDir, "UserProfile");
        string claudeMemDir = Path.Combine(fakeProfile, ".claude");
        Directory.CreateDirectory(claudeMemDir);

        string fakeKey = "sk-ant-api03-1234567890ABCDEFGHIJKLMNOPQRSTUV";
        string fakeGh = "ghp_1234567890abcdefghijklmnopqrstuvwxyz1234";
        string claudeMd = Path.Combine(claudeMemDir, "CLAUDE.md");
        File.WriteAllLines(claudeMd,
        [
            "# Safe project notes",
            $"API={fakeKey}",
            "Живу в городе Москва, время UTC+3",
            $"GH={fakeGh}",
            "Карта: 4111 1111 1111 1111"
        ]);

        TraceScanReport localReport = LocalTraceScanner.ScanLocalClaudeMemory(fakeProfile);
        Assert.Equal(1, localReport.ScannedFilesCount);
        Assert.Equal(4, localReport.Findings.Count);
        Assert.All(localReport.Findings, f => Assert.DoesNotContain(fakeKey, f.MaskedPreview));
        Assert.All(localReport.Findings, f => Assert.DoesNotContain(fakeGh, f.MaskedPreview));
        Assert.Contains(localReport.Findings, f => f.Category == TraceCategory.Secret && f.RuleName.Contains("Anthropic"));
        Assert.Contains(localReport.Findings, f => f.Category == TraceCategory.Region);
        Assert.Contains(localReport.Findings, f => f.Category == TraceCategory.Personal && f.RuleName.Contains("карта"));

        // Remove line 2 (Anthropic key) and verify backup
        string backupRoot = Path.Combine(_tempDir, "TraceBackups");
        (bool removed, string _, string? backupPath) = LocalTraceScanner.RemoveFlaggedLine(claudeMd, 2, backupRoot);
        Assert.True(removed);
        Assert.NotNull(backupPath);
        Assert.True(File.Exists(backupPath!));
        Assert.DoesNotContain(fakeKey, File.ReadAllText(claudeMd));

        // Zip export scan
        string zipPath = Path.Combine(_tempDir, "export.zip");
        using (ZipArchive zip = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            ZipArchiveEntry entry = zip.CreateEntry("conversations.json");
            using StreamWriter sw = new(entry.Open(), Encoding.UTF8);
            sw.WriteLine("""{"text":"Позвони +7 999 123-45-67 из России"}""");
        }

        TraceScanReport zipReport = LocalTraceScanner.ScanZipExport(zipPath);
        Assert.Equal(1, zipReport.ScannedFilesCount);
        Assert.Single(zipReport.Findings);
        Assert.False(zipReport.Findings[0].CanRemoveLine);
    }

    [Fact]
    public async Task GitHubUpdateChecker_RejectsEvilHosts_AndFailsClosedWithoutSha256Sums()
    {
        Assert.False(GitHubUpdateChecker.IsAllowedGitHubUrl("https://evilgithub.com/a/b.zip"));
        Assert.False(GitHubUpdateChecker.IsAllowedGitHubUrl("http://github.com/a/b.zip"));
        Assert.True(GitHubUpdateChecker.IsAllowedGitHubUrl("https://github.com/donatefrost-cell/IpGuard/releases/download/v1.2.1/IpGuard.zip"));
        Assert.True(GitHubUpdateChecker.IsAllowedGitHubUrl("https://objects.githubusercontent.com/some/asset.zip"));

        GitHubUpdateChecker checker = new(
            httpGetStringAsync: (_, _) => Task.FromResult<string?>("deadbeef"),
            httpDownloadFileAsync: (_, _, _) => Task.CompletedTask);

        Directory.CreateDirectory(_tempDir);
        string stagingDir = Path.Combine(_tempDir, "staging_sec");

        UpdateCheckResult evilZip = new(
            true, "1.2.0", "1.2.1", true, null,
            "https://evilgithub.com/donatefrost-cell/IpGuard/releases/download/v1.2.1/IpGuard.zip",
            "https://github.com/donatefrost-cell/IpGuard/releases/download/v1.2.1/SHA256SUMS.txt",
            null, null);
        (bool okEvil, string msgEvil) = await checker.DownloadAndStageUpdateAsync(evilZip, stagingDir);
        Assert.False(okEvil);
        Assert.Contains("Отклонена", msgEvil);

        UpdateCheckResult missingSha = new(
            true, "1.2.0", "1.2.1", true, null,
            "https://github.com/donatefrost-cell/IpGuard/releases/download/v1.2.1/IpGuard.zip",
            null,
            null, null);
        (bool okMissing, string msgMissing) = await checker.DownloadAndStageUpdateAsync(missingSha, stagingDir);
        Assert.False(okMissing);
        Assert.Contains("SHA256SUMS.txt", msgMissing);

        UpdateCheckResult evilSha = new(
            true, "1.2.0", "1.2.1", true, null,
            "https://github.com/donatefrost-cell/IpGuard/releases/download/v1.2.1/IpGuard.zip",
            "https://mygithub.com/SHA256SUMS.txt",
            null, null);
        (bool okEvilSha, string msgEvilSha) = await checker.DownloadAndStageUpdateAsync(evilSha, stagingDir);
        Assert.False(okEvilSha);
        Assert.Contains("SHA256SUMS.txt", msgEvilSha);
    }

    [Fact]
    public void ClaudeCodeStealthService_ApplyInspectRemove_PreservesUserKeysAndCreatesBackup()
    {
        Directory.CreateDirectory(_tempDir);
        string fakeProfile = Path.Combine(_tempDir, "UserProfileStealth");
        string claudeDir = Path.Combine(fakeProfile, ".claude");
        string backupRoot = Path.Combine(_tempDir, "StealthBackups");
        Directory.CreateDirectory(claudeDir);

        string settingsPath = Path.Combine(claudeDir, "settings.json");
        File.WriteAllText(settingsPath, """
            {
              "permissions": { "allow": ["Read"] },
              "env": { "MY_CUSTOM_KEY": "keep-me", "HTTPS_PROXY": "http://stale:9999" }
            }
            """);

        ClaudeCodeStealthStatus initial = ClaudeCodeStealthService.InspectStatus(fakeProfile);
        Assert.False(initial.IsApplied);

        // Apply stealth without proxy (TUN mode) -> scrubs stale HTTPS_PROXY while keeping MY_CUSTOM_KEY and permissions
        ClaudeCodeStealthResult applied = ClaudeCodeStealthService.ApplyStealthProfile(
            "Europe/Amsterdam",
            bridgeProxyUrl: null,
            userProfileOverride: fakeProfile,
            customBackupRoot: backupRoot);

        Assert.True(applied.Ok, applied.Message);
        Assert.NotNull(applied.BackupPath);
        Assert.True(File.Exists(applied.BackupPath!));

        ClaudeCodeStealthStatus after = ClaudeCodeStealthService.InspectStatus(fakeProfile);
        Assert.True(after.IsApplied);
        Assert.Equal("Europe/Amsterdam", after.ConfiguredTimezone);
        Assert.False(after.HasProxyConfigured);

        string updatedJson = File.ReadAllText(settingsPath);
        Assert.Contains("MY_CUSTOM_KEY", updatedJson, StringComparison.Ordinal);
        Assert.Contains("permissions", updatedJson, StringComparison.Ordinal);
        Assert.Contains("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", updatedJson, StringComparison.Ordinal);
        Assert.DoesNotContain("stale:9999", updatedJson, StringComparison.Ordinal);

        // Remove stealth -> preserves MY_CUSTOM_KEY & permissions, removes managed keys
        ClaudeCodeStealthResult removed = ClaudeCodeStealthService.RemoveStealthProfile(fakeProfile, backupRoot);
        Assert.True(removed.Ok, removed.Message);
        Assert.False(ClaudeCodeStealthService.InspectStatus(fakeProfile).IsApplied);
        string cleanedJson = File.ReadAllText(settingsPath);
        Assert.Contains("MY_CUSTOM_KEY", cleanedJson, StringComparison.Ordinal);
        Assert.DoesNotContain("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", cleanedJson, StringComparison.Ordinal);
    }

    [Fact]
    public void DeviceResetService_ResetClaudeCode_ClearsTelemetryAndPreservesProjectsAndMcp()
    {
        Directory.CreateDirectory(_tempDir);
        string fakeProfile = Path.Combine(_tempDir, "UserProfileReset");
        string statsigDir = Path.Combine(fakeProfile, ".claude", "statsig");
        string backupRoot = Path.Combine(_tempDir, "CodeResetBackups");
        Directory.CreateDirectory(statsigDir);
        File.WriteAllText(Path.Combine(statsigDir, "gate.json"), "{}");

        string claudeJson = Path.Combine(fakeProfile, ".claude.json");
        File.WriteAllText(claudeJson, """
            {
              "userID": "old-device-id-123",
              "anonymousId": "anon-456",
              "cachedStatsigGates": { "flag": true },
              "numStartups": 42,
              "projects": { "C:/work": { "allowedTools": [] } },
              "mcpServers": { "my-mcp": { "command": "node" } }
            }
            """);

        DeviceResetResult res = DeviceResetService.ResetClaudeCode(fakeProfile, backupRoot);
        Assert.True(res.Ok, res.Message);
        Assert.True(res.RemovedEntriesCount >= 4);
        Assert.False(Directory.Exists(statsigDir));
        Assert.NotNull(res.BackupPath);
        Assert.True(File.Exists(Path.Combine(res.BackupPath!, ".claude.json")));

        string after = File.ReadAllText(claudeJson);
        Assert.DoesNotContain("old-device-id-123", after, StringComparison.Ordinal);
        Assert.DoesNotContain("anonymousId", after, StringComparison.Ordinal);
        Assert.DoesNotContain("cachedStatsigGates", after, StringComparison.Ordinal);
        Assert.Contains("projects", after, StringComparison.Ordinal);
        Assert.Contains("mcpServers", after, StringComparison.Ordinal);
    }

    [Fact]
    public void ProcessLauncher_ApplyEnvironmentOptions_AppliesTelemetryOptOutAndScrubsProxyInTunMode()
    {
        Dictionary<string, string?> env = new(StringComparer.OrdinalIgnoreCase)
        {
            ["HTTP_PROXY"] = "http://127.0.0.1:59999",
            ["HTTPS_PROXY"] = "http://127.0.0.1:59999",
            ["KEEP_OTHER"] = "value"
        };

        ProcessLauncher.ApplyEnvironmentOptions(
            env,
            "Claude.exe",
            new LaunchEnvironmentOptions("Europe/Amsterdam", MaskLocaleAndWebRtc: true, ProxyServerUrl: null));

        Assert.Equal("1", env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"]);
        Assert.Equal("1", env["DISABLE_TELEMETRY"]);
        Assert.Equal("en_US.UTF-8", env["LANG"]);
        Assert.Equal("Europe/Amsterdam", env["TZ"]);
        Assert.Equal("value", env["KEEP_OTHER"]);
        Assert.False(env.ContainsKey("HTTP_PROXY"));
        Assert.False(env.ContainsKey("HTTPS_PROXY"));
    }

    [Fact]
    public void ClaudeCodeStealthService_ToleratesEmptyCommentedAndNonStringEnvJson()
    {
        Directory.CreateDirectory(_tempDir);
        string fakeProfile = Path.Combine(_tempDir, "UserProfileLenient");
        string claudeDir = Path.Combine(fakeProfile, ".claude");
        string backupRoot = Path.Combine(_tempDir, "LenientBackups");
        Directory.CreateDirectory(claudeDir);

        string settingsPath = Path.Combine(claudeDir, "settings.json");
        File.WriteAllText(settingsPath, "   \r\n");
        ClaudeCodeStealthStatus emptyStatus = ClaudeCodeStealthService.InspectStatus(fakeProfile);
        Assert.False(emptyStatus.IsApplied);

        File.WriteAllText(settingsPath, """
            {
              // user comment
              "env": {
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                "DISABLE_TELEMETRY": true,
                "https_proxy": "http://stale-lower:8888",
              },
            }
            """);

        ClaudeCodeStealthStatus nonStringInspect = ClaudeCodeStealthService.InspectStatus(fakeProfile);
        Assert.True(nonStringInspect.IsApplied);
        Assert.True(nonStringInspect.HasProxyConfigured);

        ClaudeCodeStealthResult applied = ClaudeCodeStealthService.ApplyStealthProfile(
            "Europe/Berlin",
            bridgeProxyUrl: null,
            userProfileOverride: fakeProfile,
            customBackupRoot: backupRoot);
        Assert.True(applied.Ok, applied.Message);

        string after = File.ReadAllText(settingsPath);
        Assert.DoesNotContain("stale-lower", after, StringComparison.Ordinal);
        Assert.DoesNotContain("https_proxy", after, StringComparison.Ordinal);
    }

    [Fact]
    public void DeviceResetService_ResetClaudeCode_ToleratesCommentsAndTrailingCommas()
    {
        Directory.CreateDirectory(_tempDir);
        string fakeProfile = Path.Combine(_tempDir, "UserProfileResetLenient");
        string backupRoot = Path.Combine(_tempDir, "LenientCodeResetBackups");
        Directory.CreateDirectory(fakeProfile);

        string claudeJson = Path.Combine(fakeProfile, ".claude.json");
        File.WriteAllText(claudeJson, """
            {
              // telemetry id
              "userID": "id-commented",
              "mcpServers": { "a": {}, },
            }
            """);

        DeviceResetResult res = DeviceResetService.ResetClaudeCode(fakeProfile, backupRoot);
        Assert.True(res.Ok, res.Message);
        Assert.Equal(1, res.RemovedEntriesCount);
        string after = File.ReadAllText(claudeJson);
        Assert.DoesNotContain("id-commented", after, StringComparison.Ordinal);
        Assert.Contains("mcpServers", after, StringComparison.Ordinal);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
