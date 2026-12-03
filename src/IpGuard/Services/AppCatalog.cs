using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Xml.Linq;
using IpGuard.Models;
using Windows.Management.Deployment;

namespace IpGuard.Services;

public sealed record InstalledBrowserInfo(string DisplayName, string ExeName, string ExePath);

public static class AppCatalog
{
    public static Task<List<GuardedApp>> DiscoverAppsAsync(CancellationToken ct = default) =>
        Task.Run(() => DiscoverAppsCore(ct), ct);

    public static Task<List<VpnClientApp>> DiscoverVpnClientsAsync(CancellationToken ct = default) =>
        Task.Run(() => DiscoverVpnClientsCore(ct), ct);

    private static List<VpnClientApp> DiscoverVpnClientsCore(CancellationToken ct)
    {
        Dictionary<string, VpnClientApp> byExe = new(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string displayName, string exeName, string path)
        {
            if (string.IsNullOrWhiteSpace(exeName) ||
                string.Equals(exeName, "IpGuard.exe", StringComparison.OrdinalIgnoreCase) ||
                IsUninstallerOrHelper(exeName, displayName))
            {
                return;
            }

            if (!byExe.ContainsKey(exeName))
            {
                byExe[exeName] = new VpnClientApp
                {
                    Id = Guid.NewGuid().ToString("N"),
                    DisplayName = displayName,
                    ExeName = exeName,
                    ExecutablePath = path,
                    Enabled = true
                };
            }
        }

        foreach (VpnClientApp known in ConfigStore.FindDefaultVpnClients())
        {
            TryAdd(known.DisplayName, known.ExeName, known.ExecutablePath);
        }

        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        (string Name, string[] Paths)[] extraVpns =
        [
            ("AmneziaWG", [
                Path.Combine(programFiles, @"AmneziaWG\amneziawg.exe"),
                Path.Combine(programFilesX86, @"AmneziaWG\amneziawg.exe")
            ]),
            ("WireGuard", [
                Path.Combine(programFiles, @"WireGuard\wireguard.exe")
            ]),
            ("OpenVPN Connect", [
                Path.Combine(programFiles, @"OpenVPN Connect\OpenVPNConnect.exe"),
                Path.Combine(programFilesX86, @"OpenVPN Connect\OpenVPNConnect.exe")
            ]),
            ("OpenVPN GUI", [
                Path.Combine(programFiles, @"OpenVPN\bin\openvpn-gui.exe")
            ]),
            ("Hiddify", [
                Path.Combine(programFiles, @"Hiddify\Hiddify.exe"),
                Path.Combine(localAppData, @"Programs\Hiddify\Hiddify.exe")
            ]),
            ("v2rayN", [
                Path.Combine(localAppData, @"v2rayN\v2rayN.exe"),
                Path.Combine(programFiles, @"v2rayN\v2rayN.exe")
            ]),
            ("Nekoray", [
                Path.Combine(localAppData, @"nekoray\nekoray.exe"),
                Path.Combine(programFiles, @"nekoray\nekoray.exe")
            ]),
            ("Outline Client", [
                Path.Combine(programFilesX86, @"Outline\Outline.exe"),
                Path.Combine(localAppData, @"Programs\Outline\Outline.exe")
            ]),
            ("AURA VPN", [
                Path.Combine(localAppData, @"Programs\AURA VPN\AURA VPN.exe"),
                Path.Combine(appData, @"AURA VPN\AURA VPN.exe")
            ])
        ];

        foreach ((string name, string[] paths) in extraVpns)
        {
            string? match = paths.FirstOrDefault(File.Exists);
            if (match is not null)
            {
                TryAdd(name, Path.GetFileName(match), match);
            }
        }

        if (!ct.IsCancellationRequested)
        {
            foreach (GuardedApp app in DiscoverStartMenuApps(ct).Concat(DiscoverRunningApps(ct)))
            {
                if (IsLikelyVpnApp(app.DisplayName, app.ExeName, app.ExecutablePath))
                {
                    TryAdd(app.DisplayName, app.ExeName, app.ExecutablePath);
                }
            }
        }

        return byExe.Values
            .OrderByDescending(v => IsKnownTopVpn(v.ExeName, v.DisplayName))
            .ThenBy(v => v.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static bool IsKnownTopVpn(string exeName, string displayName) =>
        exeName.Contains("Amnezia", StringComparison.OrdinalIgnoreCase) ||
        exeName.Contains("Happ", StringComparison.OrdinalIgnoreCase) ||
        displayName.Contains("Amnezia", StringComparison.OrdinalIgnoreCase) ||
        displayName.Contains("Happ", StringComparison.OrdinalIgnoreCase);

    private static bool IsLikelyVpnApp(string displayName, string exeName, string path)
    {
        string combined = $"{displayName} {exeName} {path}";
        string[] keywords = ["vpn", "amnezia", "happ", "wireguard", "openvpn", "hiddify", "v2ray", "nekoray", "nekobox", "clash", "outline", "mullvad", "proton", "windscribe", "tunnel", "xray", "sing-box"];
        return keywords.Any(k => combined.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    private static List<GuardedApp> DiscoverAppsCore(CancellationToken ct)
    {
        Dictionary<string, GuardedApp> byExeName = new(StringComparer.OrdinalIgnoreCase);

        void TryAdd(GuardedApp? candidate)
        {
            if (candidate is null || string.IsNullOrWhiteSpace(candidate.ExeName))
            {
                return;
            }

            if (IfeoManager.IsProtectedSystemExe(candidate.ExeName))
            {
                return;
            }

            if (IsUninstallerOrHelper(candidate.ExeName, candidate.DisplayName))
            {
                return;
            }

            if (!byExeName.ContainsKey(candidate.ExeName))
            {
                byExeName[candidate.ExeName] = candidate;
            }
            else if (string.IsNullOrWhiteSpace(byExeName[candidate.ExeName].Aumid) && !string.IsNullOrWhiteSpace(candidate.Aumid))
            {
                // Prefer MSIX metadata if present for an MSIX app like Claude.
                byExeName[candidate.ExeName] = candidate;
            }
        }

        // 1. High-priority well-known user targets.
        TryAdd(ConfigStore.FindDefaultTelegramApp());
        foreach (GuardedApp browser in DiscoverWellKnownBrowsers())
        {
            TryAdd(browser);
        }

        // 2. Installed MSIX / Microsoft Store apps (e.g., Claude).
        if (!ct.IsCancellationRequested)
        {
            foreach (GuardedApp msix in DiscoverMsixApps(ct))
            {
                TryAdd(msix);
            }
        }

        // 3. Start Menu shortcuts (.lnk).
        if (!ct.IsCancellationRequested)
        {
            foreach (GuardedApp shortcut in DiscoverStartMenuApps(ct))
            {
                TryAdd(shortcut);
            }
        }

        // 4. Currently running desktop apps.
        if (!ct.IsCancellationRequested)
        {
            foreach (GuardedApp running in DiscoverRunningApps(ct))
            {
                TryAdd(running);
            }
        }

        return byExeName.Values
            .OrderByDescending(IsPriorityApp)
            .ThenBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static bool IsPriorityApp(GuardedApp app) =>
        app.DisplayName.Contains("Claude", StringComparison.OrdinalIgnoreCase) ||
        app.DisplayName.Contains("ChatGPT", StringComparison.OrdinalIgnoreCase) ||
        app.DisplayName.Contains("Codex", StringComparison.OrdinalIgnoreCase) ||
        app.DisplayName.Contains("Telegram", StringComparison.OrdinalIgnoreCase) ||
        app.DisplayName.Contains("Яндекс", StringComparison.OrdinalIgnoreCase) ||
        app.DisplayName.Contains("Yandex", StringComparison.OrdinalIgnoreCase) ||
        app.DisplayName.Contains("Firefox", StringComparison.OrdinalIgnoreCase) ||
        app.DisplayName.Contains("Chrome", StringComparison.OrdinalIgnoreCase) ||
        app.DisplayName.Contains("Brave", StringComparison.OrdinalIgnoreCase) ||
        app.DisplayName.Contains("Vivaldi", StringComparison.OrdinalIgnoreCase) ||
        app.DisplayName.Contains("Opera", StringComparison.OrdinalIgnoreCase) ||
        app.DisplayName.Contains("Edge", StringComparison.OrdinalIgnoreCase);

    private static bool IsUninstallerOrHelper(string exeName, string displayName)
    {
        return exeName.StartsWith("unins", StringComparison.OrdinalIgnoreCase) ||
               exeName.Contains("uninstall", StringComparison.OrdinalIgnoreCase) ||
               exeName.Contains("updater", StringComparison.OrdinalIgnoreCase) ||
               exeName.Contains("crashreporter", StringComparison.OrdinalIgnoreCase) ||
               exeName.Contains("helper", StringComparison.OrdinalIgnoreCase) ||
               displayName.Contains("Деинсталлировать", StringComparison.OrdinalIgnoreCase) ||
               displayName.Contains("Uninstall", StringComparison.OrdinalIgnoreCase);
    }

    public static List<InstalledBrowserInfo> DiscoverInstalledBrowsers(
        string? programFiles = null,
        string? programFilesX86 = null,
        string? localAppData = null)
    {
        string pf = programFiles ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string pf86 = programFilesX86 ?? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string local = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        (string Name, string[] Paths)[] known =
        [
            ("Google Chrome", [
                Path.Combine(pf, @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(pf86, @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(local, @"Google\Chrome\Application\chrome.exe")
            ]),
            ("Яндекс Браузер", [
                Path.Combine(pf, @"Yandex\YandexBrowser\Application\browser.exe"),
                Path.Combine(local, @"Yandex\YandexBrowser\Application\browser.exe"),
                Path.Combine(pf86, @"Yandex\YandexBrowser\Application\browser.exe")
            ]),
            ("Mozilla Firefox", [
                Path.Combine(pf, @"Mozilla Firefox\firefox.exe"),
                Path.Combine(pf86, @"Mozilla Firefox\firefox.exe")
            ]),
            ("Microsoft Edge", [
                Path.Combine(pf86, @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(pf, @"Microsoft\Edge\Application\msedge.exe")
            ]),
            ("Brave Browser", [
                Path.Combine(pf, @"BraveSoftware\Brave-Browser\Application\brave.exe"),
                Path.Combine(local, @"BraveSoftware\Brave-Browser\Application\brave.exe")
            ]),
            ("Vivaldi", [
                Path.Combine(local, @"Vivaldi\Application\vivaldi.exe"),
                Path.Combine(pf, @"Vivaldi\Application\vivaldi.exe")
            ]),
            ("Opera", [
                Path.Combine(local, @"Programs\Opera\opera.exe"),
                Path.Combine(pf, @"Opera\opera.exe")
            ])
        ];

        List<InstalledBrowserInfo> browsers = [];
        foreach ((string name, string[] paths) in known)
        {
            string? match = paths.FirstOrDefault(File.Exists);
            if (match is not null)
            {
                browsers.Add(new InstalledBrowserInfo(name, Path.GetFileName(match), match));
            }
        }

        return browsers;
    }

    private static IEnumerable<GuardedApp> DiscoverWellKnownBrowsers()
    {
        foreach (InstalledBrowserInfo browser in DiscoverInstalledBrowsers())
        {
            yield return new GuardedApp
            {
                DisplayName = browser.DisplayName,
                ExeName = browser.ExeName,
                ExecutablePath = browser.ExePath,
                Enabled = true
            };
        }
    }

    private static IEnumerable<GuardedApp> DiscoverMsixApps(CancellationToken ct)
    {
        List<GuardedApp> results = [];
        try
        {
            PackageManager pm = new();
            foreach (Windows.ApplicationModel.Package pkg in pm.FindPackagesForUser(string.Empty))
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                if (pkg.IsFramework || pkg.IsResourcePackage || pkg.IsBundle)
                {
                    continue;
                }

                string? installPath = null;
                try
                {
                    installPath = pkg.InstalledLocation?.Path;
                }
                catch
                {
                    continue;
                }

                if (string.IsNullOrWhiteSpace(installPath))
                {
                    continue;
                }

                string manifestPath = Path.Combine(installPath, "AppxManifest.xml");
                if (!File.Exists(manifestPath))
                {
                    continue;
                }

                try
                {
                    XDocument doc = XDocument.Load(manifestPath);
                    string pkgDisplay = doc.Root?
                        .Descendants()
                        .FirstOrDefault(e => e.Name.LocalName == "DisplayName")?.Value?.Trim()
                        ?? pkg.DisplayName;

                    foreach (XElement appEl in doc.Descendants().Where(e => e.Name.LocalName == "Application"))
                    {
                        string? appId = appEl.Attribute("Id")?.Value;
                        string? exeAttr = appEl.Attribute("Executable")?.Value;
                        if (string.IsNullOrWhiteSpace(appId) || string.IsNullOrWhiteSpace(exeAttr))
                        {
                            continue;
                        }

                        XElement? visualEl = appEl.Elements().FirstOrDefault(e => e.Name.LocalName == "VisualElements");
                        if (visualEl is null)
                        {
                            continue;
                        }

                        string? appListEntry = visualEl.Attribute("AppListEntry")?.Value;
                        if (string.Equals(appListEntry, "none", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        string? visualName = visualEl.Attribute("DisplayName")?.Value;
                        string displayName = ResolveDisplayName(visualName, pkgDisplay, pkg.Id.Name, exeAttr);

                        string? square44 = visualEl.Attribute("Square44x44Logo")?.Value;
                        string? square150 = visualEl.Attribute("Square150x150Logo")?.Value;
                        string? pkgLogo = doc.Root?.Descendants().FirstOrDefault(e => e.Name.LocalName == "Logo")?.Value;
                        string? iconPath = AppIconExtractor.ResolveMsixLogoPath(installPath, square44, square150, pkgLogo);

                        string exeFullPath = Path.Combine(installPath, exeAttr.Replace('/', '\\'));
                        string exeName = Path.GetFileName(exeFullPath);
                        if (!exeName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        results.Add(new GuardedApp
                        {
                            DisplayName = displayName,
                            ExeName = exeName,
                            ExecutablePath = exeFullPath,
                            Aumid = $"{pkg.Id.FamilyName}!{appId}",
                            IconPath = iconPath,
                            Enabled = true
                        });
                    }
                }
                catch
                {
                    // Skip unreadable manifests.
                }
            }
        }
        catch
        {
            // PackageManager may be unavailable in restricted sessions.
        }

        return results;
    }

    private static string ResolveDisplayName(string? visualName, string? pkgDisplay, string pkgIdName, string exeAttr)
    {
        if (!string.IsNullOrWhiteSpace(visualName) && !visualName.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
        {
            return visualName;
        }

        if (!string.IsNullOrWhiteSpace(pkgDisplay) && !pkgDisplay.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
        {
            return pkgDisplay;
        }

        if (!string.IsNullOrWhiteSpace(pkgIdName) && !pkgIdName.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase))
        {
            return pkgIdName;
        }

        return Path.GetFileNameWithoutExtension(exeAttr);
    }

    private static IEnumerable<GuardedApp> DiscoverStartMenuApps(CancellationToken ct)
    {
        List<GuardedApp> results = [];
        string[] roots =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.StartMenu),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu)
        ];

        foreach (string root in roots)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
            {
                continue;
            }

            IEnumerable<string> links;
            try
            {
                links = Directory.EnumerateFiles(root, "*.lnk", new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = true,
                    AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.System
                });
            }
            catch
            {
                continue;
            }

            foreach (string lnk in links)
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                string? target = ResolveShortcutTarget(lnk);
                if (string.IsNullOrWhiteSpace(target) ||
                    !target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                    !File.Exists(target))
                {
                    continue;
                }

                string displayName = Path.GetFileNameWithoutExtension(lnk);
                results.Add(new GuardedApp
                {
                    DisplayName = displayName,
                    ExeName = Path.GetFileName(target),
                    ExecutablePath = target,
                    Enabled = true
                });
            }
        }

        return results;
    }

    private static IEnumerable<GuardedApp> DiscoverRunningApps(CancellationToken ct)
    {
        List<GuardedApp> results = [];
        foreach (Process proc in Process.GetProcesses())
        {
            if (ct.IsCancellationRequested)
            {
                proc.Dispose();
                break;
            }

            try
            {
                if (proc.MainWindowHandle == nint.Zero)
                {
                    continue;
                }

                string? path = proc.MainModule?.FileName;
                if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                {
                    continue;
                }

                string title = string.IsNullOrWhiteSpace(proc.MainWindowTitle)
                    ? Path.GetFileNameWithoutExtension(path)
                    : Path.GetFileNameWithoutExtension(path);

                results.Add(new GuardedApp
                {
                    DisplayName = title,
                    ExeName = Path.GetFileName(path),
                    ExecutablePath = path,
                    Enabled = true
                });
            }
            catch
            {
                // Access denied on protected/elevated processes is expected.
            }
            finally
            {
                proc.Dispose();
            }
        }

        return results;
    }

    private static string? ResolveShortcutTarget(string shortcutPath)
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
