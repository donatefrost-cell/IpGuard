using System.Diagnostics;
using System.Security;
using Microsoft.Win32;

namespace IpGuard.Services;

public static class LinkHandlerRegistrar
{
    public const string ProgId = "IpGuardURL";

    private const string ClassesProgIdPath = @"Software\Classes\IpGuardURL";
    private const string StartMenuClientPath = @"Software\Clients\StartMenuInternet\IpGuard";
    private const string RegisteredAppsPath = @"Software\RegisteredApplications";
    private const string HttpsUserChoicePath = @"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice";
    private const string HttpUserChoicePath = @"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice";

    public static bool Register(string ipGuardExePath)
    {
        if (string.IsNullOrWhiteSpace(ipGuardExePath) || !File.Exists(ipGuardExePath))
        {
            return false;
        }

        try
        {
            using (RegistryKey progKey = Registry.CurrentUser.CreateSubKey(ClassesProgIdPath, writable: true))
            {
                progKey.SetValue(string.Empty, "IpGuard — Безопасное открытие ссылок", RegistryValueKind.String);
                progKey.SetValue("URL Protocol", string.Empty, RegistryValueKind.String);
                progKey.SetValue("FriendlyTypeName", "IpGuard — Проверка IP перед переходом", RegistryValueKind.String);

                using RegistryKey iconKey = progKey.CreateSubKey("DefaultIcon", writable: true);
                iconKey.SetValue(string.Empty, $"\"{ipGuardExePath}\",0", RegistryValueKind.String);

                using RegistryKey cmdKey = progKey.CreateSubKey(@"shell\open\command", writable: true);
                cmdKey.SetValue(string.Empty, $"\"{ipGuardExePath}\" --open-url \"%1\"", RegistryValueKind.String);
            }

            using (RegistryKey clientKey = Registry.CurrentUser.CreateSubKey(StartMenuClientPath, writable: true))
            {
                clientKey.SetValue(string.Empty, "IpGuard Safe Link", RegistryValueKind.String);

                using RegistryKey capsKey = clientKey.CreateSubKey("Capabilities", writable: true);
                capsKey.SetValue("ApplicationName", "IpGuard Safe Link", RegistryValueKind.String);
                capsKey.SetValue("ApplicationDescription", "Проверяет внешний IP перед открытием http/https ссылок в браузере", RegistryValueKind.String);

                using RegistryKey urlAssocKey = capsKey.CreateSubKey("URLAssociations", writable: true);
                urlAssocKey.SetValue("http", ProgId, RegistryValueKind.String);
                urlAssocKey.SetValue("https", ProgId, RegistryValueKind.String);
            }

            using (RegistryKey regApps = Registry.CurrentUser.CreateSubKey(RegisteredAppsPath, writable: true))
            {
                regApps.SetValue("IpGuard", $@"{StartMenuClientPath}\Capabilities", RegistryValueKind.String);
            }

            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            return false;
        }
    }

    public static bool IsDefaultHttpAndHttpsHandler()
    {
        try
        {
            using RegistryKey? httpsKey = Registry.CurrentUser.OpenSubKey(HttpsUserChoicePath, writable: false);
            using RegistryKey? httpKey = Registry.CurrentUser.OpenSubKey(HttpUserChoicePath, writable: false);
            string? httpsProg = httpsKey?.GetValue("ProgId") as string;
            string? httpProg = httpKey?.GetValue("ProgId") as string;
            return string.Equals(httpsProg, ProgId, StringComparison.OrdinalIgnoreCase) &&
                   string.Equals(httpProg, ProgId, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public static void OpenDefaultAppsSettings()
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "ms-settings:defaultapps",
                UseShellExecute = true
            });
        }
        catch
        {
            // Ignore on restricted environments.
        }
    }
}
