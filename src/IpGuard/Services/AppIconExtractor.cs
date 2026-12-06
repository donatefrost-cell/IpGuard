using System.Collections.Concurrent;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using IpGuard.Models;
using Windows.Management.Deployment;

namespace IpGuard.Services;

public static class AppIconExtractor
{
    private static readonly ConcurrentDictionary<string, ImageSource> Cache = new(StringComparer.OrdinalIgnoreCase);

    private static readonly string[] PreferredUnplatedSuffixes =
    [
        ".targetsize-256_altform-unplated.png",
        ".targetsize-96_altform-unplated.png",
        ".targetsize-64_altform-unplated.png",
        ".targetsize-48_altform-unplated.png",
        ".targetsize-256.png",
        ".targetsize-96.png",
        ".targetsize-64.png",
        ".scale-200.png",
        ".scale-150.png",
        ".scale-125.png",
        ".png"
    ];

    public static ImageSource GetIcon(GuardedApp app)
    {
        ArgumentNullException.ThrowIfNull(app);

        string key = $"{app.Id}|{app.ExeName}|{app.ExecutablePath}|{app.Aumid}|{app.IconPath}";
        return Cache.GetOrAdd(key, _ => ExtractCore(app));
    }

    public static ImageSource GetIcon(VpnClientApp vpn)
    {
        ArgumentNullException.ThrowIfNull(vpn);
        return GetIcon(new GuardedApp
        {
            Id = vpn.Id,
            DisplayName = vpn.DisplayName,
            ExeName = vpn.ExeName,
            ExecutablePath = vpn.ExecutablePath,
            Enabled = vpn.Enabled
        });
    }

    internal static string? ResolveMsixLogoPath(string installPath, params string?[] relativeCandidates)
    {
        if (string.IsNullOrWhiteSpace(installPath) || !Directory.Exists(installPath))
        {
            return null;
        }

        foreach (string? rel in relativeCandidates)
        {
            if (string.IsNullOrWhiteSpace(rel))
            {
                continue;
            }

            string normalized = rel.Replace('/', '\\').TrimStart('\\');
            string basePath = Path.Combine(installPath, normalized);
            string? dir = Path.GetDirectoryName(basePath);
            string stem = Path.GetFileNameWithoutExtension(basePath);
            string ext = Path.GetExtension(basePath);

            if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir) && !string.IsNullOrWhiteSpace(stem))
            {
                foreach (string suffix in PreferredUnplatedSuffixes)
                {
                    string candidate = Path.Combine(dir, stem + suffix);
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }

                // Try generic scale/targetsize search excluding lightunplated when possible.
                try
                {
                    string[] matches = Directory.GetFiles(dir, $"{stem}*{ext}");
                    string? nonLight = matches
                        .Where(m => !m.Contains("lightunplated", StringComparison.OrdinalIgnoreCase))
                        .OrderByDescending(m => new FileInfo(m).Length)
                        .FirstOrDefault();
                    if (nonLight is not null)
                    {
                        return nonLight;
                    }

                    if (matches.Length > 0)
                    {
                        return matches[0];
                    }
                }
                catch
                {
                    // Ignore inaccessible asset folders.
                }
            }

            if (File.Exists(basePath))
            {
                return basePath;
            }
        }

        return null;
    }

    private static ImageSource ExtractCore(GuardedApp app)
    {
        // 1. Explicit PNG icon path (e.g. MSIX high-res asset)
        if (!string.IsNullOrWhiteSpace(app.IconPath) && File.Exists(app.IconPath))
        {
            ImageSource? png = TryLoadPng(app.IconPath);
            if (png is not null)
            {
                return png;
            }
        }

        // 2. If MSIX app without cached IconPath (e.g. loaded from older config.json), resolve live from PackageManager
        if (app.IsMsix && !string.IsNullOrWhiteSpace(app.Aumid))
        {
            string? msixLogo = TryResolveLiveMsixLogo(app.Aumid);
            if (!string.IsNullOrWhiteSpace(msixLogo))
            {
                ImageSource? png = TryLoadPng(msixLogo);
                if (png is not null)
                {
                    return png;
                }
            }
        }

        // 3. Win32 executable icon extraction (256 -> 128 -> 64 -> 48, falling back to ExtractAssociatedIcon)
        string? exePath = ResolveExePath(app);
        if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
        {
            ImageSource? win32 = TryExtractExeIcon(exePath, 256)
                              ?? TryExtractExeIcon(exePath, 128)
                              ?? TryExtractExeIcon(exePath, 64)
                              ?? TryExtractExeIcon(exePath, 48)
                              ?? TryExtractAssociatedIcon(exePath);
            if (win32 is not null)
            {
                return win32;
            }
        }

        // 4. Clean fallback tile
        return CreateFallbackIcon();
    }

    private static string? ResolveExePath(GuardedApp app)
    {
        if (!string.IsNullOrWhiteSpace(app.ExecutablePath) && File.Exists(app.ExecutablePath))
        {
            return app.ExecutablePath;
        }

        return FirewallManagerPathFallback(app);
    }

    private static string? FirewallManagerPathFallback(GuardedApp app) =>
        WindowsFirewallManager.ResolveApplicationPath(app);

    private static string? TryResolveLiveMsixLogo(string aumid)
    {
        int bangIdx = aumid.IndexOf('!');
        string familyName = bangIdx > 0 ? aumid[..bangIdx] : aumid;
        try
        {
            PackageManager pm = new();
            foreach (Windows.ApplicationModel.Package pkg in pm.FindPackagesForUser(string.Empty))
            {
                if (!string.Equals(pkg.Id.FamilyName, familyName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string? installPath = pkg.InstalledLocation?.Path;
                if (string.IsNullOrWhiteSpace(installPath))
                {
                    continue;
                }

                return ResolveMsixLogoPath(
                    installPath,
                    @"Assets\Square44x44Logo.png",
                    @"Assets\AppList.png",
                    @"Assets\Square150x150Logo.png",
                    @"Assets\StoreLogo.png",
                    @"assets\Square44x44Logo.png",
                    @"assets\StoreLogo.png");
            }
        }
        catch
        {
            // Ignore PackageManager errors.
        }

        return null;
    }

    private static ImageSource? TryLoadPng(string path)
    {
        try
        {
            BitmapImage bmp = new();
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.CreateOptions = BitmapCreateOptions.IgnoreColorProfile;
            bmp.DecodePixelWidth = 128;
            bmp.UriSource = new Uri(path, UriKind.Absolute);
            bmp.EndInit();
            bmp.Freeze();
            return bmp;
        }
        catch
        {
            return null;
        }
    }

    private static ImageSource? TryExtractExeIcon(string exePath, int desiredSize)
    {
        nint[] hIcons = new nint[1];
        uint[] iconIds = new uint[1];

        try
        {
            uint extracted = PrivateExtractIconsW(
                exePath,
                0,
                desiredSize,
                desiredSize,
                hIcons,
                iconIds,
                1,
                0);

            if (extracted == 0 || hIcons[0] == nint.Zero)
            {
                return null;
            }

            BitmapSource src = Imaging.CreateBitmapSourceFromHIcon(
                hIcons[0],
                Int32Rect.Empty,
                BitmapSizeOptions.FromEmptyOptions());
            src.Freeze();
            return src;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (hIcons[0] != nint.Zero)
            {
                _ = DestroyIcon(hIcons[0]);
            }
        }
    }

    private static ImageSource? TryExtractAssociatedIcon(string exePath)
    {
        try
        {
            using Icon? ico = Icon.ExtractAssociatedIcon(exePath);
            if (ico is null)
            {
                return null;
            }

            BitmapSource src = Imaging.CreateBitmapSourceFromHIcon(
                ico.Handle,
                Int32Rect.Empty,
                BitmapSizeOptions.FromEmptyOptions());
            src.Freeze();
            return src;
        }
        catch
        {
            return null;
        }
    }

    private static ImageSource CreateFallbackIcon()
    {
        using Bitmap bmp = new(48, 48, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using Graphics g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(System.Drawing.Color.Transparent);

        using SolidBrush bg = new(System.Drawing.Color.FromArgb(255, 36, 46, 66));
        using System.Drawing.Pen border = new(System.Drawing.Color.FromArgb(255, 68, 86, 120), 2f);
        g.FillEllipse(bg, 4, 4, 40, 40);
        g.DrawEllipse(border, 4, 4, 40, 40);

        using SolidBrush dot = new(System.Drawing.Color.FromArgb(255, 148, 163, 184));
        g.FillRectangle(dot, 16, 16, 7, 7);
        g.FillRectangle(dot, 25, 16, 7, 7);
        g.FillRectangle(dot, 16, 25, 7, 7);
        g.FillRectangle(dot, 25, 25, 7, 7);

        nint hBmp = bmp.GetHbitmap();
        try
        {
            BitmapSource src = Imaging.CreateBitmapSourceFromHBitmap(
                hBmp,
                nint.Zero,
                Int32Rect.Empty,
                BitmapSizeOptions.FromEmptyOptions());
            src.Freeze();
            return src;
        }
        finally
        {
            _ = DeleteObject(hBmp);
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint PrivateExtractIconsW(
        string szFileName,
        int nIconIndex,
        int cxIcon,
        int cyIcon,
        [Out] nint[] phicon,
        [Out] uint[] piconid,
        uint nIcons,
        uint flags);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(nint hIcon);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern bool DeleteObject(nint hObject);
}
