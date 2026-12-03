using System.Security.Cryptography;
using System.Text;

namespace IpGuard.Services;

public static class PinHasher
{
    public const int MinimumPinLength = 4;
    private const int Iterations = 100_000;
    private const int SaltBytes = 16;
    private const int HashBytes = 32;

    public static (string HashBase64, string SaltBase64) CreateHash(string pin)
    {
        if (string.IsNullOrWhiteSpace(pin) || pin.Trim().Length < MinimumPinLength)
        {
            throw new ArgumentException($"Код доступа должен содержать минимум {MinimumPinLength} символа.", nameof(pin));
        }

        byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
        byte[] hash = Derive(pin, salt);
        return (Convert.ToBase64String(hash), Convert.ToBase64String(salt));
    }

    public static bool Verify(string? pin, string? hashBase64, string? saltBase64)
    {
        if (string.IsNullOrEmpty(pin) || string.IsNullOrWhiteSpace(hashBase64) || string.IsNullOrWhiteSpace(saltBase64))
        {
            return false;
        }

        try
        {
            byte[] expectedHash = Convert.FromBase64String(hashBase64);
            byte[] salt = Convert.FromBase64String(saltBase64);
            if (expectedHash.Length != HashBytes || salt.Length != SaltBytes)
            {
                return false;
            }

            byte[] actualHash = Derive(pin, salt);
            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static byte[] Derive(string pin, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(pin),
            salt,
            Iterations,
            HashAlgorithmName.SHA256,
            HashBytes);
}
