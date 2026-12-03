using IpGuard.Models;
using IpGuard.Services;
using Microsoft.Win32;
using Xunit;

namespace IpGuard.Tests;

public sealed class AutostartBlockerTests
{
    private sealed class FakeAutostartBackend : IAutostartBackend
    {
        public Dictionary<(RegistryHive Hive, string Key, string Name), string> RunEntries { get; } = new();
        public List<(string Folder, string ShortcutPath, string? Target)> Shortcuts { get; } = [];
        public Dictionary<string, bool> MsixKeys { get; } = new(StringComparer.OrdinalIgnoreCase);

        public IReadOnlyList<(string ValueName, string CommandLine)> EnumerateRunEntries(RegistryHive hive, string subKeyPath) =>
            RunEntries
                .Where(kvp => kvp.Key.Hive == hive && string.Equals(kvp.Key.Key, subKeyPath, StringComparison.OrdinalIgnoreCase))
                .Select(kvp => (kvp.Key.Name, kvp.Value))
                .ToList();

        public bool DeleteRunEntry(RegistryHive hive, string subKeyPath, string valueName) =>
            RunEntries.Remove((hive, subKeyPath, valueName));

        public IReadOnlyList<string> EnumerateStartupShortcuts(string folderPath) =>
            Shortcuts
                .Where(s => string.Equals(s.Folder, folderPath, StringComparison.OrdinalIgnoreCase))
                .Select(s => s.ShortcutPath)
                .ToList();

        public string? ResolveShortcutTarget(string shortcutPath) =>
            Shortcuts.FirstOrDefault(s => string.Equals(s.ShortcutPath, shortcutPath, StringComparison.OrdinalIgnoreCase)).Target;

        public bool DeleteShortcut(string shortcutPath)
        {
            int removed = Shortcuts.RemoveAll(s => string.Equals(s.ShortcutPath, shortcutPath, StringComparison.OrdinalIgnoreCase));
            return removed > 0;
        }

        public IReadOnlyList<string> EnumerateMsixStartupKeys(string packageFamilyName) =>
            MsixKeys.Keys.Where(k => k.Contains(packageFamilyName, StringComparison.OrdinalIgnoreCase)).ToList();

        public bool IsMsixStartupEnabled(string subKeyPath) =>
            MsixKeys.TryGetValue(subKeyPath, out bool enabled) && enabled;

        public bool DisableMsixStartupKey(string subKeyPath)
        {
            if (!MsixKeys.ContainsKey(subKeyPath))
            {
                return false;
            }

            MsixKeys[subKeyPath] = false;
            return true;
        }
    }

    [Fact]
    public void DisableAutostartForApps_StripsRunShortcutAndMsixStartup_WhilePreservingAmneziaAndIpGuard()
    {
        FakeAutostartBackend backend = new();
        const string hkcuRun = @"Software\Microsoft\Windows\CurrentVersion\Run";
        const string startupFolder = @"C:\Startup";

        backend.RunEntries[(RegistryHive.CurrentUser, hkcuRun, "Telegram")] = @"""C:\Users\u\AppData\Roaming\Telegram Desktop\Telegram.exe"" -autostart";
        backend.RunEntries[(RegistryHive.CurrentUser, hkcuRun, "AmneziaVPN")] = @"""C:\Program Files\AmneziaVPN\AmneziaVPN.exe""";
        backend.RunEntries[(RegistryHive.CurrentUser, hkcuRun, "IpGuard")] = @"""C:\IpGuard\IpGuard.exe""";

        backend.Shortcuts.Add((startupFolder, @"C:\Startup\Telegram.lnk", @"C:\Users\u\AppData\Roaming\Telegram Desktop\Telegram.exe"));
        backend.Shortcuts.Add((startupFolder, @"C:\Startup\Amnezia.lnk", @"C:\Program Files\AmneziaVPN\AmneziaVPN.exe"));

        string claudeKey = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\Claude_pzs8sxrjxfjjc\ClaudeStartup";
        backend.MsixKeys[claudeKey] = true;

        AutostartBlocker blocker = new(backend, [startupFolder]);

        List<GuardedApp> apps =
        [
            new() { Id = "tg", DisplayName = "Telegram", ExeName = "Telegram.exe", Enabled = true },
            new() { Id = "cl", DisplayName = "Claude", ExeName = "Claude.exe", Aumid = "Claude_pzs8sxrjxfjjc!Claude", Enabled = true },
            // Even if someone crafted a bad entry for AmneziaVPN, blocker must never touch protected exes
            new() { Id = "vpn", DisplayName = "AmneziaVPN", ExeName = "AmneziaVPN.exe", Enabled = true }
        ];

        AutostartCleanupResult result = blocker.DisableAutostartForApps(apps);

        Assert.Equal(3, result.RemovedCount);
        Assert.False(backend.RunEntries.ContainsKey((RegistryHive.CurrentUser, hkcuRun, "Telegram")));
        Assert.True(backend.RunEntries.ContainsKey((RegistryHive.CurrentUser, hkcuRun, "AmneziaVPN")));
        Assert.True(backend.RunEntries.ContainsKey((RegistryHive.CurrentUser, hkcuRun, "IpGuard")));
        Assert.DoesNotContain(backend.Shortcuts, s => s.ShortcutPath.EndsWith("Telegram.lnk"));
        Assert.Contains(backend.Shortcuts, s => s.ShortcutPath.EndsWith("Amnezia.lnk"));
        Assert.False(backend.MsixKeys[claudeKey]);
    }
}
