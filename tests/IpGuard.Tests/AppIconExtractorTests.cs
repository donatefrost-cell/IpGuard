using System.Windows.Media;
using System.Windows.Media.Imaging;
using IpGuard.Models;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class AppIconExtractorTests
{
    [Fact]
    public async Task AppCatalog_And_IconExtractor_ReturnCrispHighResIcons_ForTelegramAndClaude()
    {
        List<GuardedApp> apps = await AppCatalog.DiscoverAppsAsync();

        GuardedApp? tg = apps.FirstOrDefault(a => string.Equals(a.ExeName, "Telegram.exe", StringComparison.OrdinalIgnoreCase));
        if (tg is not null)
        {
            ImageSource tgIcon = AppIconExtractor.GetIcon(tg);
            Assert.NotNull(tgIcon);
            Assert.True(tgIcon.IsFrozen);
            if (tgIcon is BitmapSource tgBmp)
            {
                Assert.True(tgBmp.PixelWidth >= 32, $"Expected Telegram icon >=32px, got {tgBmp.PixelWidth}");
            }
        }

        GuardedApp? claude = apps.FirstOrDefault(a => string.Equals(a.ExeName, "Claude.exe", StringComparison.OrdinalIgnoreCase));
        if (claude is not null)
        {
            Assert.False(string.IsNullOrWhiteSpace(claude.IconPath));
            Assert.True(File.Exists(claude.IconPath));

            ImageSource claudeIcon = AppIconExtractor.GetIcon(claude);
            Assert.NotNull(claudeIcon);
            Assert.True(claudeIcon.IsFrozen);
            if (claudeIcon is BitmapSource claudeBmp)
            {
                Assert.True(claudeBmp.PixelWidth >= 48, $"Expected Claude icon >=48px, got {claudeBmp.PixelWidth}");
            }
        }
    }
}
