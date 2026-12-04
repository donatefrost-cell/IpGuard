using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using IpGuard.Models;

namespace IpGuard.Services;

public sealed class ConfigStore
{
    public static readonly string[] DefaultCleanBrowserSourceApps = ["Claude.exe", "ChatGPT.exe", "Codex.exe"];

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private readonly object _sync = new();

    public string DirectoryPath { get; }
    public string FilePath { get; }

    public ConfigStore(string? directoryPath = null)
    {
        string? envOverride = Environment.GetEnvironmentVariable("IPGUARD_CONFIG_DIR");
        DirectoryPath = !string.IsNullOrWhiteSpace(directoryPath)
            ? directoryPath
            : !string.IsNullOrWhiteSpace(envOverride)
                ? envOverride
                : Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "IpGuard");

        FilePath = Path.Combine(DirectoryPath, "config.json");
    }

    public GuardConfig LoadOrCreateDefault(Func<GuardConfig>? defaultFactory = null)
    {
        lock (_sync)
        {
            if (File.Exists(FilePath))
            {
                try
                {
                    string json = File.ReadAllText(FilePath);
                    GuardConfig? parsed = JsonSerializer.Deserialize<GuardConfig>(json, JsonOptions);
                    if (parsed is not null)
                    {
                        parsed.AllowedIps ??= [];
                        parsed.GuardedApps ??= [];
                        parsed.VpnClients ??= [];
                        parsed.GuardedDomains ??= [];
                        parsed.SiteFolders ??= [];
                        parsed.CleanBrowserSourceApps ??= [];
                        parsed.VpnActionDelaySeconds = Math.Clamp(parsed.VpnActionDelaySeconds, 0, 15);
                        if (!json.Contains("\"VpnClients\"", StringComparison.OrdinalIgnoreCase) && parsed.VpnClients.Count == 0)
                        {
                            parsed.VpnClients.AddRange(FindDefaultVpnClients());
                        }
                        if (!json.Contains("\"GuardedDomains\"", StringComparison.OrdinalIgnoreCase) && parsed.GuardedDomains.Count == 0)
                        {
                            parsed.GuardedDomains.AddRange(["claude.ai", "anthropic.com"]);
                        }
                        if (!json.Contains("\"SiteFolders\"", StringComparison.OrdinalIgnoreCase) &&
                            parsed.SiteFolders.Count == 0 &&
                            parsed.GuardedDomains.Count > 0)
                        {
                            parsed.SiteFolders.AddRange(MigrateDomainsToFolders(parsed.GuardedDomains));
                            parsed.SyncFlatGuardedDomainsFromFolders();
                        }

                        bool prunedLegacyApiDomain = false;
                        foreach (SiteFolder folder in parsed.SiteFolders)
                        {
                            if (string.Equals(folder.BuiltInPackId, "gemini", StringComparison.OrdinalIgnoreCase) &&
                                folder.Domains.RemoveAll(d => string.Equals(d, "generativelanguage.googleapis.com", StringComparison.OrdinalIgnoreCase)) > 0)
                            {
                                prunedLegacyApiDomain = true;
                            }
                        }

                        if (prunedLegacyApiDomain)
                        {
                            parsed.SyncFlatGuardedDomainsFromFolders();
                            Save(parsed);
                        }
                        if (string.IsNullOrWhiteSpace(parsed.PreferredLinkBrowserPath))
                        {
                            parsed.PreferredLinkBrowserPath = FindDefaultBrowserPath();
                        }
                        if (!json.Contains("\"UseIsolatedProfileForProtectedSites\"", StringComparison.OrdinalIgnoreCase))
                        {
                            parsed.UseIsolatedProfileForProtectedSites = true;
                        }
                        if (!json.Contains("\"RouteOnlyGuardedLinks\"", StringComparison.OrdinalIgnoreCase))
                        {
                            parsed.RouteOnlyGuardedLinks = true;
                        }
                        if (!json.Contains("\"BlockProtectedSitesInYandexBrowser\"", StringComparison.OrdinalIgnoreCase))
                        {
                            parsed.BlockProtectedSitesInYandexBrowser = true;
                        }
                        if (!json.Contains("\"CleanBrowserSourceApps\"", StringComparison.OrdinalIgnoreCase) &&
                            parsed.CleanBrowserSourceApps.Count == 0)
                        {
                            parsed.CleanBrowserSourceApps.AddRange(DefaultCleanBrowserSourceApps);
                        }
                        if (!json.Contains("\"BlockInYandexBrowser\"", StringComparison.OrdinalIgnoreCase))
                        {
                            foreach (SiteFolder folder in parsed.SiteFolders)
                            {
                                folder.BlockInYandexBrowser = string.Equals(folder.BuiltInPackId, "claude", StringComparison.OrdinalIgnoreCase);
                            }
                        }
                        if (string.IsNullOrWhiteSpace(parsed.ProtectedSitesBrowserPath))
                        {
                            parsed.ProtectedSitesBrowserPath = FindDefaultCleanAiBrowserPath();
                        }
                        return parsed;
                    }
                }
                catch
                {
                    // Fall through to recreating default config if corrupted.
                }
            }

            GuardConfig created = defaultFactory is not null
                ? defaultFactory()
                : CreateDefaultConfig(initialAllowedIp: null, FindDefaultTelegramApp(), FindDefaultAiDesktopApps());

            Save(created);
            return created;
        }
    }

    public void Save(GuardConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        lock (_sync)
        {
            EnsureDirectoryWithPermissions();
            string json = JsonSerializer.Serialize(config, JsonOptions);
            string tempPath = FilePath + ".tmp";
            File.WriteAllText(tempPath, json);
            File.Move(tempPath, FilePath, overwrite: true);
        }
    }

    public static GuardConfig CreateDefaultConfig(
        string? initialAllowedIp,
        GuardedApp? initialTelegramApp,
        IEnumerable<GuardedApp>? extraInitialApps = null)
    {
        GuardConfig config = new()
        {
            ProtectionEnabled = false,
            KillRunningOnIpMismatch = true,
            StartWithWindows = false,
            ShowSiteCheckBanner = false
        };

        if (!string.IsNullOrWhiteSpace(initialAllowedIp))
        {
            config.AllowedIps.Add(initialAllowedIp.Trim());
        }

        if (initialTelegramApp is not null)
        {
            config.GuardedApps.Add(initialTelegramApp);
        }

        if (extraInitialApps is not null)
        {
            foreach (GuardedApp extra in extraInitialApps)
            {
                if (!config.GuardedApps.Any(a => string.Equals(a.ExeName, extra.ExeName, StringComparison.OrdinalIgnoreCase)))
                {
                    config.GuardedApps.Add(extra);
                }
            }
        }

        config.VpnClients.AddRange(FindDefaultVpnClients());
        config.CleanBrowserSourceApps.AddRange(DefaultCleanBrowserSourceApps);
        config.PreferredLinkBrowserPath = FindDefaultBrowserPath();
        config.ProtectedSitesBrowserPath = FindDefaultCleanAiBrowserPath();

        SiteDomainPack claudePack = SiteGuardProxy.BuiltInPacks[0];
        config.SiteFolders.Add(new SiteFolder
        {
            Name = claudePack.Label,
            BuiltInPackId = claudePack.Id,
            Enabled = true,
            BlockInYandexBrowser = true,
            Domains = [.. claudePack.Domains]
        });
        config.SyncFlatGuardedDomainsFromFolders();

        return config;
    }

    public static List<GuardedApp> FindDefaultAiDesktopApps()
    {
        List<GuardedApp> results = [];
        try
        {
            Windows.Management.Deployment.PackageManager pm = new();
            foreach (Windows.ApplicationModel.Package pkg in pm.FindPackagesForUser(string.Empty))
            {
                if (pkg.IsFramework || pkg.IsResourcePackage || pkg.IsBundle)
                {
                    continue;
                }

                string pkgName = pkg.Id.Name;
                if (!string.Equals(pkgName, "Claude", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(pkgName, "OpenAI.Codex", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string? installPath = pkg.InstalledLocation?.Path;
                if (string.IsNullOrWhiteSpace(installPath))
                {
                    continue;
                }

                bool isClaude = string.Equals(pkgName, "Claude", StringComparison.OrdinalIgnoreCase);
                string appId = isClaude ? "Claude" : "App";
                string exeRel = isClaude ? @"app\Claude.exe" : @"app\ChatGPT.exe";
                string exeFullPath = Path.Combine(installPath, exeRel);
                if (!File.Exists(exeFullPath))
                {
                    continue;
                }

                results.Add(new GuardedApp
                {
                    Id = Guid.NewGuid().ToString("N"),
                    DisplayName = isClaude ? "Claude" : "ChatGPT",
                    ExeName = Path.GetFileName(exeFullPath),
                    ExecutablePath = exeFullPath,
                    Aumid = $"{pkg.Id.FamilyName}!{appId}",
                    Enabled = true
                });
            }
        }
        catch
        {
            // Non-fatal in restricted environments without Store/PackageManager access.
        }

        return results;
    }

    public static List<SiteFolder> MigrateDomainsToFolders(IEnumerable<string> flatDomains)
    {
        List<string> remaining = [];
        foreach (string raw in flatDomains)
        {
            string? norm = SiteGuardProxy.NormalizeDomain(raw);
            if (norm is not null && !remaining.Contains(norm, StringComparer.OrdinalIgnoreCase))
            {
                remaining.Add(norm);
            }
        }

        List<SiteFolder> folders = [];
        foreach (SiteDomainPack pack in SiteGuardProxy.BuiltInPacks)
        {
            List<string> matched = remaining
                .Where(d => pack.Domains.Contains(d, StringComparer.OrdinalIgnoreCase))
                .ToList();
            if (matched.Count == 0)
            {
                continue;
            }

            foreach (string m in matched)
            {
                remaining.RemoveAll(d => string.Equals(d, m, StringComparison.OrdinalIgnoreCase));
            }

            folders.Add(new SiteFolder
            {
                Name = pack.Label,
                BuiltInPackId = pack.Id,
                Enabled = true,
                BlockInYandexBrowser = string.Equals(pack.Id, "claude", StringComparison.OrdinalIgnoreCase),
                Domains = matched
            });
        }

        if (remaining.Count > 0)
        {
            folders.Add(new SiteFolder
            {
                Name = "Свои сайты",
                BuiltInPackId = null,
                Enabled = true,
                Domains = remaining
            });
        }

        return folders;
    }

    public static string? FindDefaultBrowserPath() =>
        AppCatalog.DiscoverInstalledBrowsers().FirstOrDefault()?.ExePath;

    public static string? FindDefaultCleanAiBrowserPath()
    {
        IReadOnlyList<InstalledBrowserInfo> installed = AppCatalog.DiscoverInstalledBrowsers();
        string[] preferredOrder =
        [
            "chrome.exe",
            "msedge.exe",
            "brave.exe",
            "firefox.exe",
            "vivaldi.exe",
            "opera.exe"
        ];

        foreach (string targetExe in preferredOrder)
        {
            InstalledBrowserInfo? match = installed.FirstOrDefault(b =>
                string.Equals(Path.GetFileName(b.ExePath), targetExe, StringComparison.OrdinalIgnoreCase));
            if (match is not null)
            {
                return match.ExePath;
            }
        }

        InstalledBrowserInfo? nonYandex = installed.FirstOrDefault(b =>
            !ProcessLauncher.IsYandexBrowserExe(b.ExePath));
        return nonYandex?.ExePath;
    }

    public static List<VpnClientApp> FindDefaultVpnClients()
    {
        List<VpnClientApp> clients = [];
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        (string DisplayName, string ExeName, string[] Candidates)[] knownVpns =
        [
            ("AmneziaVPN", "AmneziaVPN.exe", [
                Path.Combine(programFiles, "AmneziaVPN", "AmneziaVPN.exe"),
                Path.Combine(programFilesX86, "AmneziaVPN", "AmneziaVPN.exe"),
                Path.Combine(localAppData, "AmneziaVPN", "AmneziaVPN.exe")
            ]),
            ("Happ", "Happ.exe", [
                Path.Combine(programFiles, "FlyFrogLLC", "Happ", "Happ.exe"),
                Path.Combine(programFiles, "Happ", "Happ.exe"),
                Path.Combine(programFilesX86, "FlyFrogLLC", "Happ", "Happ.exe"),
                Path.Combine(localAppData, "Programs", "Happ", "Happ.exe"),
                Path.Combine(appData, "Happ", "Happ.exe")
            ])
        ];

        foreach ((string displayName, string exeName, string[] candidates) in knownVpns)
        {
            string? found = candidates.FirstOrDefault(File.Exists);
            if (found is not null)
            {
                clients.Add(new VpnClientApp
                {
                    Id = Guid.NewGuid().ToString("N"),
                    DisplayName = displayName,
                    ExeName = exeName,
                    ExecutablePath = found,
                    Enabled = true
                });
            }
        }

        return clients;
    }

    public static GuardedApp? FindDefaultTelegramApp()
    {
        string[] candidates =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Telegram Desktop", "Telegram.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Telegram Desktop", "Telegram.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Telegram Desktop", "Telegram.exe")
        ];

        string? found = candidates.FirstOrDefault(File.Exists);
        if (found is null)
        {
            return null;
        }

        return new GuardedApp
        {
            Id = Guid.NewGuid().ToString("N"),
            DisplayName = "Telegram Desktop",
            ExeName = "Telegram.exe",
            ExecutablePath = found,
            Enabled = true
        };
    }

    private void EnsureDirectoryWithPermissions()
    {
        bool createdNew = !Directory.Exists(DirectoryPath);
        Directory.CreateDirectory(DirectoryPath);

        if (!createdNew || !ElevationHelper.IsAdministrator())
        {
            return;
        }

        try
        {
            DirectoryInfo dirInfo = new(DirectoryPath);
            DirectorySecurity security = dirInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            SecurityIdentifier systemSid = new(WellKnownSidType.LocalSystemSid, null);
            SecurityIdentifier adminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
            SecurityIdentifier usersSid = new(WellKnownSidType.BuiltinUsersSid, null);

            security.AddAccessRule(new FileSystemAccessRule(
                systemSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            security.AddAccessRule(new FileSystemAccessRule(
                adminsSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            security.AddAccessRule(new FileSystemAccessRule(
                usersSid,
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            dirInfo.SetAccessControl(security);
        }
        catch
        {
            // Non-fatal if ACL adjustment is restricted.
        }
    }
}
