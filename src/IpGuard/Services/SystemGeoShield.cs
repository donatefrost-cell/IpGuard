using System.Diagnostics;
using System.Security;
using Microsoft.Win32;

namespace IpGuard.Services;

public interface ISystemGeoBackend
{
    int? ReadDisableSmartNameResolution();
    bool WriteDisableSmartNameResolution(int? value);
    string GetCurrentWindowsTimezoneId();
    bool SetWindowsTimezone(string windowsTzId);
    string? GetCurrentGeoNation();
    bool SetGeoNation(string nationId);
}

public sealed class WindowsSystemGeoBackend : ISystemGeoBackend
{
    private const string DnsPolicySubKey = @"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
    private const string GeoSubKey = @"Control Panel\International\Geo";

    public int? ReadDisableSmartNameResolution()
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(DnsPolicySubKey, writable: false);
            object? val = key?.GetValue("DisableSmartNameResolution");
            return val is int i ? i : null;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            return null;
        }
    }

    public bool WriteDisableSmartNameResolution(int? value)
    {
        try
        {
            if (value is null)
            {
                using RegistryKey? key = Registry.LocalMachine.OpenSubKey(DnsPolicySubKey, writable: true);
                key?.DeleteValue("DisableSmartNameResolution", throwOnMissingValue: false);
                return true;
            }

            using RegistryKey created = Registry.LocalMachine.CreateSubKey(DnsPolicySubKey, writable: true);
            created.SetValue("DisableSmartNameResolution", value.Value, RegistryValueKind.DWord);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            return false;
        }
    }

    public string GetCurrentWindowsTimezoneId()
    {
        TimeZoneInfo.ClearCachedData();
        return TimeZoneInfo.Local.Id;
    }

    public bool SetWindowsTimezone(string windowsTzId)
    {
        if (string.IsNullOrWhiteSpace(windowsTzId))
        {
            return false;
        }

        try
        {
            ProcessStartInfo psi = new()
            {
                FileName = Path.Combine(Environment.SystemDirectory, "tzutil.exe"),
                Arguments = $"/s \"{windowsTzId}\"",
                CreateNoWindow = true,
                UseShellExecute = false
            };

            using Process? proc = Process.Start(psi);
            if (proc is null)
            {
                return false;
            }

            proc.WaitForExit(3000);
            TimeZoneInfo.ClearCachedData();
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    public string? GetCurrentGeoNation()
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(GeoSubKey, writable: false);
            return key?.GetValue("Nation")?.ToString();
        }
        catch
        {
            return null;
        }
    }

    public bool SetGeoNation(string nationId)
    {
        if (string.IsNullOrWhiteSpace(nationId))
        {
            return false;
        }

        try
        {
            using RegistryKey key = Registry.CurrentUser.CreateSubKey(GeoSubKey, writable: true);
            key.SetValue("Nation", nationId, RegistryValueKind.String);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            return false;
        }
    }
}

public sealed class SystemGeoShield
{
    private readonly ISystemGeoBackend _backend;

    public SystemGeoShield(ISystemGeoBackend? backend = null)
    {
        _backend = backend ?? new WindowsSystemGeoBackend();
    }

    public bool IsDnsLeakProtectionActive() =>
        _backend.ReadDisableSmartNameResolution() == 1;

    public bool IsOsGeoSynced(VpnGeoProfile? expectedProfile)
    {
        if (expectedProfile is null)
        {
            return false;
        }

        bool tzOk = string.IsNullOrWhiteSpace(expectedProfile.WindowsTimezoneId) ||
                    string.Equals(_backend.GetCurrentWindowsTimezoneId(), expectedProfile.WindowsTimezoneId, StringComparison.OrdinalIgnoreCase);
        bool geoOk = string.IsNullOrWhiteSpace(expectedProfile.WindowsGeoId) ||
                     string.Equals(_backend.GetCurrentGeoNation(), expectedProfile.WindowsGeoId, StringComparison.OrdinalIgnoreCase);

        return tzOk && geoOk;
    }

    public bool ApplyDnsLeakProtection(bool enable, ref bool ownedByIpGuard)
    {
        if (enable)
        {
            int? existing = _backend.ReadDisableSmartNameResolution();
            if (existing == 1)
            {
                return true;
            }

            if (_backend.WriteDisableSmartNameResolution(1))
            {
                ownedByIpGuard = true;
                return true;
            }

            return false;
        }

        if (ownedByIpGuard)
        {
            bool cleared = _backend.WriteDisableSmartNameResolution(null);
            if (cleared)
            {
                ownedByIpGuard = false;
            }

            return cleared;
        }

        return true;
    }

    public bool ApplyOsGeoSync(
        bool enable,
        VpnGeoProfile? vpnProfile,
        ref string? originalWindowsTz,
        ref string? originalWindowsGeoId)
    {
        if (enable)
        {
            if (vpnProfile is null)
            {
                return false;
            }

            bool ok = true;
            if (!string.IsNullOrWhiteSpace(vpnProfile.WindowsTimezoneId))
            {
                string currentTz = _backend.GetCurrentWindowsTimezoneId();
                if (string.IsNullOrWhiteSpace(originalWindowsTz))
                {
                    originalWindowsTz = currentTz;
                }

                if (!string.Equals(currentTz, vpnProfile.WindowsTimezoneId, StringComparison.OrdinalIgnoreCase))
                {
                    ok &= _backend.SetWindowsTimezone(vpnProfile.WindowsTimezoneId);
                }
            }

            if (!string.IsNullOrWhiteSpace(vpnProfile.WindowsGeoId))
            {
                string? currentGeo = _backend.GetCurrentGeoNation();
                if (string.IsNullOrWhiteSpace(originalWindowsGeoId) && !string.IsNullOrWhiteSpace(currentGeo))
                {
                    originalWindowsGeoId = currentGeo;
                }

                if (!string.Equals(currentGeo, vpnProfile.WindowsGeoId, StringComparison.OrdinalIgnoreCase))
                {
                    ok &= _backend.SetGeoNation(vpnProfile.WindowsGeoId);
                }
            }

            return ok;
        }

        bool restored = true;
        if (!string.IsNullOrWhiteSpace(originalWindowsTz))
        {
            restored &= _backend.SetWindowsTimezone(originalWindowsTz);
            originalWindowsTz = null;
        }

        if (!string.IsNullOrWhiteSpace(originalWindowsGeoId))
        {
            restored &= _backend.SetGeoNation(originalWindowsGeoId);
            originalWindowsGeoId = null;
        }

        return restored;
    }
}
