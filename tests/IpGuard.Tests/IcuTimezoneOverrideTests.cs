using System.Text;
using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class IcuTimezoneOverrideTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"IpGuard_IcuTests_{Guid.NewGuid():N}");

    [Theory]
    [InlineData("Europe/Amsterdam", true)]
    [InlineData("America/New_York", true)]
    [InlineData("UTC", true)]
    [InlineData("Etc/GMT+2", true)]
    [InlineData("../bad", false)]
    [InlineData("/Europe/Amsterdam", false)]
    [InlineData("Europe/Amsterdam/", false)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    public void IsValidIanaTimezone_ValidatesCorrectly(string tz, bool expected)
    {
        Assert.Equal(expected, IcuTimezoneOverride.IsValidIanaTimezone(tz));
    }

    [Fact]
    public void BuildWindowsZonesRes_GeneratesValidLittleEndianResB20Bundle()
    {
        byte[] data = IcuTimezoneOverride.BuildWindowsZonesRes("Europe/Amsterdam");

        Assert.True(data.Length > 128);
        Assert.Equal(0, data.Length % 16);
        Assert.Equal(32, BitConverter.ToUInt16(data, 0)); // headerSize
        Assert.Equal(0xDA, data[2]);
        Assert.Equal(0x27, data[3]);
        Assert.Equal(0, data[8]); // little-endian
        Assert.Equal(0, data[9]); // ASCII charset
        Assert.Equal(2, data[10]); // sizeofUChar == 2
        Assert.Equal("ResB", Encoding.ASCII.GetString(data, 12, 4));
        Assert.Equal(new byte[] { 2, 0, 0, 0 }, data[16..20]);

        string asciiView = Encoding.ASCII.GetString(data);
        Assert.Contains("mapTimezones\0", asciiView);
        Assert.Contains("\0001\0", asciiView);
        Assert.Contains("Russian Standard Time\0", asciiView);

        byte[] utf16Tz = Encoding.Unicode.GetBytes("Europe/Amsterdam\0");
        Assert.True(IndexOf(data, utf16Tz) >= 0);
    }

    [Fact]
    public void EnsureOverrideDirectory_CreatesValidFileAndReusesWithoutRewrite()
    {
        string? dir = IcuTimezoneOverride.EnsureOverrideDirectory("Europe/Amsterdam", _tempDir);
        Assert.NotNull(dir);

        string resPath = Path.Combine(dir!, IcuTimezoneOverride.WindowsZonesFileName);
        Assert.True(File.Exists(resPath));
        byte[] expected = IcuTimezoneOverride.BuildWindowsZonesRes("Europe/Amsterdam");
        Assert.Equal(expected, File.ReadAllBytes(resPath));

        DateTime sentinelTime = new(2025, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(resPath, sentinelTime);

        string? dir2 = IcuTimezoneOverride.EnsureOverrideDirectory("Europe/Amsterdam", _tempDir);
        Assert.Equal(dir, dir2);
        Assert.Equal(sentinelTime, File.GetLastWriteTimeUtc(resPath));

        Assert.Null(IcuTimezoneOverride.EnsureOverrideDirectory("../escape", _tempDir));
        Assert.Null(IcuTimezoneOverride.EnsureOverrideDirectory("", _tempDir));
    }

    private static int IndexOf(byte[] haystack, byte[] needle)
    {
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
        {
            if (haystack.AsSpan(i, needle.Length).SequenceEqual(needle))
            {
                return i;
            }
        }

        return -1;
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
