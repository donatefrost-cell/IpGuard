using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class ConfigStoreTests : IDisposable
{
    private readonly string _tempDir;

    public ConfigStoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"ipguard_cfg_test_{Guid.NewGuid():N}");
    }

    [Fact]
    public void SaveAndLoad_RoundtripsCorrectly()
    {
        ConfigStore store = new(_tempDir);
        (string hash, string salt) = PinHasher.CreateHash("7788");

        GuardConfig original = new()
        {
            AllowedIps = ["203.0.113.10", "1.2.3.4"],
            PinHash = hash,
            PinSalt = salt,
            ProtectionEnabled = true,
            BlockBackgroundTraffic = false,
            KillRunningOnIpMismatch = true,
            StartWithWindows = true,
            GuardedApps =
            [
                new GuardedApp
                {
                    Id = "tg",
                    DisplayName = "Telegram Desktop",
                    ExeName = "Telegram.exe",
                    ExecutablePath = @"C:\Users\alice\AppData\Roaming\Telegram Desktop\Telegram.exe",
                    Enabled = true
                },
                new GuardedApp
                {
                    Id = "claude",
                    DisplayName = "Claude",
                    ExeName = "Claude.exe",
                    ExecutablePath = @"C:\Program Files\WindowsApps\Claude\app\Claude.exe",
                    Aumid = "Claude_pzs8sxrjxfjjc!Claude",
                    Enabled = true
                }
            ]
        };

        store.Save(original);
        GuardConfig loaded = store.LoadOrCreateDefault();

        Assert.Equal(original.AllowedIps, loaded.AllowedIps);
        Assert.Equal(original.PinHash, loaded.PinHash);
        Assert.Equal(original.PinSalt, loaded.PinSalt);
        Assert.True(loaded.ProtectionEnabled);
        Assert.False(loaded.BlockBackgroundTraffic);
        Assert.Equal(2, loaded.GuardedApps.Count);
        Assert.Equal("Claude_pzs8sxrjxfjjc!Claude", loaded.GuardedApps[1].Aumid);
        Assert.True(loaded.GuardedApps[1].IsMsix);
    }

    [Fact]
    public void LoadOrCreateDefault_SeedsInitialIpAndTelegram()
    {
        ConfigStore store = new(_tempDir);
        GuardedApp seededTg = new()
        {
            Id = "tg1",
            DisplayName = "Telegram Desktop",
            ExeName = "Telegram.exe",
            ExecutablePath = @"C:\Fake\Telegram.exe"
        };

        GuardConfig created = store.LoadOrCreateDefault(() =>
            ConfigStore.CreateDefaultConfig("203.0.113.10", seededTg));

        Assert.Contains("203.0.113.10", created.AllowedIps);
        Assert.Single(created.GuardedApps);
        Assert.Equal("Telegram.exe", created.GuardedApps[0].ExeName);
        Assert.False(created.ProtectionEnabled);
    }

    [Fact]
    public void LoadOrCreateDefault_LegacyJsonWithoutBlockBackgroundTraffic_DefaultsToTrue()
    {
        ConfigStore store = new(_tempDir);
        Directory.CreateDirectory(_tempDir);
        File.WriteAllText(store.FilePath, """
        {
          "AllowedIps": ["203.0.113.10"],
          "ProtectionEnabled": true,
          "KillRunningOnIpMismatch": true,
          "GuardedApps": []
        }
        """);

        GuardConfig loaded = store.LoadOrCreateDefault();
        Assert.True(loaded.BlockBackgroundTraffic);
        Assert.True(loaded.CloseProcessOnTrayHide);
    }

    [Fact]
    public void LoadOrCreateDefault_NewUserEmptyDirectory_DoesNotSeedPersonalIpAndStartsQuiet()
    {
        ConfigStore store = new(_tempDir);
        GuardConfig created = store.LoadOrCreateDefault();

        Assert.Empty(created.AllowedIps);
        Assert.False(created.ProtectionEnabled);
        Assert.False(created.ShowSiteCheckBanner);
        Assert.NotEmpty(created.SiteFolders);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
