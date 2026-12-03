using System.Security;
using IpGuard.Models;
using Microsoft.Win32;

namespace IpGuard.Services;

public interface IPrivacyConsentBackend
{
    void SetPackagedConsent(string capability, string packageFamilyName, string value);
    void DeletePackagedConsent(string capability, string packageFamilyName);
    void SetNonPackagedConsent(string capability, string encodedExePath, string value);
    void DeleteNonPackagedConsent(string capability, string encodedExePath);
}

public sealed class WindowsPrivacyConsentBackend : IPrivacyConsentBackend
{
    private const string ConsentStoreRoot =
        @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    public void SetPackagedConsent(string capability, string packageFamilyName, string value)
    {
        SetSubKeyValue($@"{ConsentStoreRoot}\{capability}\{packageFamilyName}", value);
    }

    public void DeletePackagedConsent(string capability, string packageFamilyName)
    {
        DeleteSubKey($@"{ConsentStoreRoot}\{capability}\{packageFamilyName}");
    }

    public void SetNonPackagedConsent(string capability, string encodedExePath, string value)
    {
        SetSubKeyValue($@"{ConsentStoreRoot}\{capability}\NonPackaged\{encodedExePath}", value);
    }

    public void DeleteNonPackagedConsent(string capability, string encodedExePath)
    {
        DeleteSubKey($@"{ConsentStoreRoot}\{capability}\NonPackaged\{encodedExePath}");
    }

    private static void SetSubKeyValue(string subKeyPath, string value)
    {
        try
        {
            using RegistryKey key = Registry.CurrentUser.CreateSubKey(subKeyPath, writable: true);
            key.SetValue("Value", value, RegistryValueKind.String);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            // Non-fatal in restricted environments.
        }
    }

    private static void DeleteSubKey(string subKeyPath)
    {
        try
        {
            Registry.CurrentUser.DeleteSubKeyTree(subKeyPath, throwOnMissingSubKey: false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            // Non-fatal.
        }
    }
}

public sealed class PrivacyIsolationManager
{
    /// <summary>
    /// Windows capability consent categories denied for isolated guarded apps.
    /// Deliberately excludes files/documents/pictures/videos/webcam/microphone so
    /// Claude Desktop, Cowork, and Claude Agent continue working without interference.
    /// </summary>
    public static readonly string[] IsolatedCapabilities =
    [
        "location",
        "radios",
        "bluetoothSync",
        "userAccountInformation",
        "contacts",
        "appointments",
        "phoneCall",
        "activity"
    ];

    private readonly IPrivacyConsentBackend _backend;

    public PrivacyIsolationManager(IPrivacyConsentBackend? backend = null)
    {
        _backend = backend ?? new WindowsPrivacyConsentBackend();
    }

    public void ApplyIsolation(GuardedApp app)
    {
        if (string.IsNullOrWhiteSpace(app.ExeName) || IfeoManager.IsProtectedSystemExe(app.ExeName))
        {
            return;
        }

        string? familyName = AutostartBlocker.ExtractPackageFamilyName(app.Aumid);
        string? encodedPath = EncodeNonPackagedPath(app);

        foreach (string capability in IsolatedCapabilities)
        {
            if (!string.IsNullOrWhiteSpace(familyName))
            {
                _backend.SetPackagedConsent(capability, familyName, "Deny");
            }

            if (!string.IsNullOrWhiteSpace(encodedPath))
            {
                _backend.SetNonPackagedConsent(capability, encodedPath, "Deny");
            }
        }
    }

    public void RemoveIsolation(GuardedApp app)
    {
        string? familyName = AutostartBlocker.ExtractPackageFamilyName(app.Aumid);
        string? encodedPath = EncodeNonPackagedPath(app);

        foreach (string capability in IsolatedCapabilities)
        {
            if (!string.IsNullOrWhiteSpace(familyName))
            {
                _backend.DeletePackagedConsent(capability, familyName);
            }

            if (!string.IsNullOrWhiteSpace(encodedPath))
            {
                _backend.DeleteNonPackagedConsent(capability, encodedPath);
            }
        }
    }

    public static string? EncodeNonPackagedPath(GuardedApp app)
    {
        string? path = WindowsFirewallManager.ResolveApplicationPath(app);
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        try
        {
            string full = Path.GetFullPath(path);
            return full.Replace('\\', '#');
        }
        catch
        {
            return path.Replace('\\', '#');
        }
    }
}
