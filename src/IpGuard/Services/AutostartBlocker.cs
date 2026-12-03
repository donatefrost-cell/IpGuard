using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using IpGuard.Models;
using Microsoft.Win32;

namespace IpGuard.Services;

public sealed record AutostartCleanupResult(int RemovedCount, List<string> RemovedDescriptions);

public interface IAutostartBackend
{
    IReadOnlyList<(string ValueName, string CommandLine)> EnumerateRunEntries(RegistryHive hive, string subKeyPath);
    bool DeleteRunEntry(RegistryHive hive, string subKeyPath, string valueName);
    IReadOnlyList<string> EnumerateStartupShortcuts(string folderPath);
    string? ResolveShortcutTarget(string shortcutPath);
    bool DeleteShortcut(string shortcutPath);
    IReadOnlyList<string> EnumerateMsixStartupKeys(string packageFamilyName);
    bool IsMsixStartupEnabled(string subKeyPath);
    bool DisableMsixStartupKey(string subKeyPath);
}

public sealed class WindowsAutostartBackend : IAutostartBackend
{
    private const string SystemAppDataRoot =
        @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";

    public IReadOnlyList<(string ValueName, string CommandLine)> EnumerateRunEntries(RegistryHive hive, string subKeyPath)
    {
        List<(string, string)> results = [];
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
            using RegistryKey? key = baseKey.OpenSubKey(subKeyPath, writable: false);
            if (key is null)
            {
                return results;
            }

            foreach (string valueName in key.GetValueNames())
            {
                if (key.GetValue(valueName) is string cmd && !string.IsNullOrWhiteSpace(cmd))
                {
                    results.Add((valueName, cmd));
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            // Non-admin read restrictions are non-fatal.
        }

        return results;
    }

    public bool DeleteRunEntry(RegistryHive hive, string subKeyPath, string valueName)
    {
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
            using RegistryKey? key = baseKey.OpenSubKey(subKeyPath, writable: true);
            if (key?.GetValue(valueName) is null)
            {
                return false;
            }

            key.DeleteValue(valueName, throwOnMissingValue: false);
            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            return false;
        }
    }

    public IReadOnlyList<string> EnumerateStartupShortcuts(string folderPath)
    {
        if (string.IsNullOrWhiteSpace(folderPath) || !Directory.Exists(folderPath))
        {
            return [];
        }

        try
        {
            return Directory.EnumerateFiles(folderPath, "*.lnk", SearchOption.TopDirectoryOnly).ToList();
        }
        catch
        {
            return [];
        }
    }

    public string? ResolveShortcutTarget(string shortcutPath)
    {
        try
        {
            IShellLinkW link = (IShellLinkW)new ShellLink();
            IPersistFile file = (IPersistFile)link;
            file.Load(shortcutPath, 0);

            StringBuilder pathBuffer = new(260);
            link.GetPath(pathBuffer, pathBuffer.Capacity, IntPtr.Zero, 0);
            string resolved = pathBuffer.ToString();
            return string.IsNullOrWhiteSpace(resolved) ? null : resolved;
        }
        catch
        {
            return null;
        }
    }

    public bool DeleteShortcut(string shortcutPath)
    {
        try
        {
            if (File.Exists(shortcutPath))
            {
                File.Delete(shortcutPath);
                return true;
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return false;
        }

        return false;
    }

    public IReadOnlyList<string> EnumerateMsixStartupKeys(string packageFamilyName)
    {
        List<string> results = [];
        if (string.IsNullOrWhiteSpace(packageFamilyName))
        {
            return results;
        }

        try
        {
            string familyPath = $@"{SystemAppDataRoot}\{packageFamilyName}";
            using RegistryKey? familyKey = Registry.CurrentUser.OpenSubKey(familyPath, writable: false);
            if (familyKey is null)
            {
                return results;
            }

            foreach (string subName in familyKey.GetSubKeyNames())
            {
                string fullSubPath = $@"{familyPath}\{subName}";
                using RegistryKey? subKey = Registry.CurrentUser.OpenSubKey(fullSubPath, writable: false);
                if (subKey?.GetValue("State") is not null)
                {
                    results.Add(fullSubPath);
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            // Non-fatal.
        }

        return results;
    }

    public bool IsMsixStartupEnabled(string subKeyPath)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(subKeyPath, writable: false);
            if (key?.GetValue("State") is int state)
            {
                // In Windows AppModel SystemAppData, 0 or 2 means enabled / default; 1 means disabled by user.
                return state != 1;
            }
        }
        catch
        {
            // Ignore.
        }

        return false;
    }

    public bool DisableMsixStartupKey(string subKeyPath)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(subKeyPath, writable: true);
            if (key is null)
            {
                return false;
            }

            key.SetValue("State", 1, RegistryValueKind.DWord);
            if (key.GetValue("UserEnabledStartupOnce") is not null)
            {
                key.SetValue("UserEnabledStartupOnce", 1, RegistryValueKind.DWord);
            }

            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            return false;
        }
    }

    [ComImport]
    [Guid("00021401-0000-0000-C000-000000000046")]
    private class ShellLink
    {
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("000214F9-0000-0000-C000-000000000046")]
    private interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
        void GetIDList(out IntPtr ppidl);
        void SetIDList(IntPtr pidl);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
        void GetHotkey(out short pwHotkey);
        void SetHotkey(short wHotkey);
        void GetShowCmd(out int piShowCmd);
        void SetShowCmd(int iShowCmd);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, int dwReserved);
        void Resolve(IntPtr hwnd, uint fFlags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
    }

    [ComImport]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    [Guid("0000010b-0000-0000-C000-000000000046")]
    private interface IPersistFile
    {
        void GetClassID(out Guid pClassID);
        [PreserveSig] int IsDirty();
        void Load([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, uint dwMode);
        void Save([MarshalAs(UnmanagedType.LPWStr)] string pszFileName, [MarshalAs(UnmanagedType.Bool)] bool fRemember);
        void SaveCompleted([MarshalAs(UnmanagedType.LPWStr)] string pszFileName);
        void GetCurFile([MarshalAs(UnmanagedType.LPWStr)] out string ppszFileName);
    }
}

public sealed class AutostartBlocker
{
    private static readonly (RegistryHive Hive, string SubKeyPath)[] RunLocations =
    [
        (RegistryHive.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run"),
        (RegistryHive.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (RegistryHive.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run"),
        (RegistryHive.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")
    ];

    private readonly IAutostartBackend _backend;
    private readonly IReadOnlyList<string> _startupFolders;

    public AutostartBlocker(IAutostartBackend? backend = null, IReadOnlyList<string>? startupFolders = null)
    {
        _backend = backend ?? new WindowsAutostartBackend();
        _startupFolders = startupFolders ??
        [
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
        ];
    }

    public AutostartCleanupResult DisableAutostartForApps(IEnumerable<GuardedApp> apps)
    {
        List<GuardedApp> targets = apps
            .Where(a => a.Enabled && !string.IsNullOrWhiteSpace(a.ExeName) && !IfeoManager.IsProtectedSystemExe(a.ExeName))
            .ToList();

        if (targets.Count == 0)
        {
            return new AutostartCleanupResult(0, []);
        }

        int removed = 0;
        List<string> descriptions = [];

        // 1. Registry Run / RunOnce keys.
        foreach ((RegistryHive hive, string subKeyPath) in RunLocations)
        {
            foreach ((string valueName, string cmdLine) in _backend.EnumerateRunEntries(hive, subKeyPath))
            {
                if (MatchesProtectedExe(cmdLine))
                {
                    continue;
                }

                GuardedApp? matched = targets.FirstOrDefault(app => CommandLineMatchesApp(cmdLine, app));
                if (matched is not null && _backend.DeleteRunEntry(hive, subKeyPath, valueName))
                {
                    removed++;
                    descriptions.Add($"{matched.DisplayName} (Run: {valueName})");
                }
            }
        }

        // 2. Windows Startup folders (.lnk shortcuts).
        foreach (string folder in _startupFolders)
        {
            foreach (string shortcut in _backend.EnumerateStartupShortcuts(folder))
            {
                string? target = _backend.ResolveShortcutTarget(shortcut);
                if (!string.IsNullOrWhiteSpace(target) && MatchesProtectedExe(target))
                {
                    continue;
                }

                GuardedApp? matched = targets.FirstOrDefault(app => ShortcutMatchesApp(shortcut, target, app));
                if (matched is not null && _backend.DeleteShortcut(shortcut))
                {
                    removed++;
                    descriptions.Add($"{matched.DisplayName} (Ярлык: {Path.GetFileName(shortcut)})");
                }
            }
        }

        // 3. MSIX / Store StartupTask keys (e.g., ClaudeStartup).
        foreach (GuardedApp app in targets.Where(a => a.IsMsix))
        {
            string? familyName = ExtractPackageFamilyName(app.Aumid);
            if (string.IsNullOrWhiteSpace(familyName))
            {
                continue;
            }

            foreach (string subKeyPath in _backend.EnumerateMsixStartupKeys(familyName))
            {
                if (_backend.IsMsixStartupEnabled(subKeyPath) && _backend.DisableMsixStartupKey(subKeyPath))
                {
                    removed++;
                    string taskName = subKeyPath.Split('\\').LastOrDefault() ?? "Startup";
                    descriptions.Add($"{app.DisplayName} (MSIX: {taskName})");
                }
            }
        }

        return new AutostartCleanupResult(removed, descriptions);
    }

    private static bool CommandLineMatchesApp(string commandLine, GuardedApp app)
    {
        if (commandLine.Contains(app.ExeName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(app.ExecutablePath) &&
            commandLine.Contains(app.ExecutablePath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static bool ShortcutMatchesApp(string shortcutPath, string? resolvedTarget, GuardedApp app)
    {
        if (!string.IsNullOrWhiteSpace(resolvedTarget))
        {
            string targetFile = Path.GetFileName(resolvedTarget);
            if (string.Equals(targetFile, app.ExeName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (!string.IsNullOrWhiteSpace(app.ExecutablePath) &&
                string.Equals(resolvedTarget, app.ExecutablePath, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        string linkName = Path.GetFileNameWithoutExtension(shortcutPath);
        string exeStem = Path.GetFileNameWithoutExtension(app.ExeName);
        return string.Equals(linkName, exeStem, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(linkName, app.DisplayName, StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchesProtectedExe(string commandOrPath)
    {
        foreach (string protectedExe in IfeoManager.ProtectedSystemExes)
        {
            if (commandOrPath.Contains(protectedExe, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static string? ExtractPackageFamilyName(string? aumid)
    {
        if (string.IsNullOrWhiteSpace(aumid))
        {
            return null;
        }

        int bang = aumid.IndexOf('!');
        return bang > 0 ? aumid[..bang] : aumid;
    }
}
