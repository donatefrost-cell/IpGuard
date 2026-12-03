using IpGuard.Services;
using Xunit;

namespace IpGuard.Tests;

public sealed class PinHasherTests
{
    [Fact]
    public void CreateHash_And_Verify_ValidPin_Succeeds()
    {
        (string hash, string salt) = PinHasher.CreateHash("4829");

        Assert.False(string.IsNullOrWhiteSpace(hash));
        Assert.False(string.IsNullOrWhiteSpace(salt));
        Assert.True(PinHasher.Verify("4829", hash, salt));
    }

    [Fact]
    public void Verify_WrongPin_Fails()
    {
        (string hash, string salt) = PinHasher.CreateHash("mySecret1");

        Assert.False(PinHasher.Verify("mySecret2", hash, salt));
        Assert.False(PinHasher.Verify("", hash, salt));
        Assert.False(PinHasher.Verify(null, hash, salt));
    }

    [Fact]
    public void CreateHash_GeneratesUniqueSalts()
    {
        (string hash1, string salt1) = PinHasher.CreateHash("9999");
        (string hash2, string salt2) = PinHasher.CreateHash("9999");

        Assert.NotEqual(salt1, salt2);
        Assert.NotEqual(hash1, hash2);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("123")]
    public void CreateHash_ShortPin_Throws(string shortPin)
    {
        Assert.Throws<ArgumentException>(() => PinHasher.CreateHash(shortPin));
    }
}
