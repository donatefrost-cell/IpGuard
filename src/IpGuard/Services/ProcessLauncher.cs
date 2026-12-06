using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using IpGuard.Models;

namespace IpGuard.Services;

public sealed record LaunchEnvironmentOptions(
    string? IanaTimezone,
    bool MaskLocaleAndWebRtc,
    bool ForceEnglishBrowserUi = false,
    string? IcuTimezoneDir = null,
    string? UserDataDir = null,
    string? ProxyServerUrl = null);

public static partial class ProcessLauncher
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenQuery = 0x0008;
    private const uint TokenAssignPrimary = 0x0001;
    private const uint TokenAdjustDefault = 0x0080;
    private const uint TokenAdjustSessionId = 0x0100;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;
    private const uint LogonWithProfile = 0x00000001;
    private const uint CreateUnicodeEnvironment = 0x00000400;

    [GeneratedRegex(@"(?i)(https?|tg|claude)://[^\s""'<>]+")]
    private static partial Regex UrlTokenRegex();

    private static readonly HashSet<string> ChromiumOrElectronExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe",
        "msedge.exe",
        "brave.exe",
        "vivaldi.exe",
        "opera.exe",
        "browser.exe",
        "Claude.exe",
        "claude-desktop.exe",
        "ChatGPT.exe",
        "chatgpt-desktop.exe",
        "Codex.exe",
        "Cursor.exe",
        "Antigravity.exe",
        "Code.exe"
    };

    private static readonly Dictionary<string, string> KnownMsixAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Claude.exe"] = "claude-desktop.exe",
        ["ChatGPT.exe"] = "chatgpt-desktop.exe"
    };

    private static readonly HashSet<string> ShellBrokerExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe",
        "svchost.exe",
        "RuntimeBroker.exe",
        "ShellExperienceHost.exe",
        "StartMenuExperienceHost.exe",
        "SearchHost.exe",
        "ApplicationFrameHost.exe",
        "cmd.exe",
        "conhost.exe",
        "IpGuard.exe",
        "dllhost.exe",
        "sihost.exe"
    };

    private static readonly HashSet<string> ClaudeCodeFamilyExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Claude.exe",
        "claude-desktop.exe",
        "Cursor.exe",
        "Code.exe",
        "Antigravity.exe",
        "claude.exe"
    };

    public static bool Launch(
        GuardedApp app,
        string? rawTargetExe,
        string extraArgs,
        out string? errorMessage,
        LaunchEnvironmentOptions? envOptions = null)
    {
        ArgumentNullException.ThrowIfNull(app);

        try
        {
            string? extractedUrl = ExtractUrlFromArgs(extraArgs);

            if (app.IsMsix)
            {
                // Prefer the WindowsApps AppExecutionAlias so TZ, ICU_TIMEZONE_FILES_DIR, LANG and Chromium flags take effect cleanly,
                // even when handling claude:// protocol links.
                string? aliasPath = TryFindMsixExecutionAliasPath(app);
                if (!string.IsNullOrWhiteSpace(aliasPath))
                {
                    string effectiveArgs = !string.IsNullOrWhiteSpace(extraArgs)
                        ? extraArgs
                        : (!string.IsNullOrWhiteSpace(extractedUrl) ? $"\"{extractedUrl}\"" : string.Empty);
                    try
                    {
                        ProcessStartInfo aliasPsi = BuildConfiguredStartInfo(aliasPath, app.ExeName, effectiveArgs, envOptions);
                        if (StartProcessPreservingIntegrity(aliasPsi))
                        {
                            errorMessage = null;
                            return true;
                        }
                    }
                    catch
                    {
                        // Fall back to protocol shell launch or explorer.exe shell:AppsFolder\{app.Aumid} below if alias launch fails.
                    }
                }

                // Protocol links (e.g., claude://...) bypass AppsFolder argument limits when no alias is available.
                if (!string.IsNullOrWhiteSpace(extractedUrl) &&
                    extractedUrl.StartsWith("claude:", StringComparison.OrdinalIgnoreCase))
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = extractedUrl,
                        UseShellExecute = true
                    });
                    errorMessage = null;
                    return true;
                }

                ProcessStartInfo psi = new()
                {
                    FileName = "explorer.exe",
                    Arguments = $"shell:AppsFolder\\{app.Aumid}",
                    UseShellExecute = true
                };
                Process.Start(psi);
                errorMessage = null;
                return true;
            }

            string? resolvedPath = ResolveExecutablePath(app.ExecutablePath, rawTargetExe);
            if (string.IsNullOrWhiteSpace(resolvedPath) || !File.Exists(resolvedPath))
            {
                errorMessage = $"Не найден исполняемый файл: {app.ExecutablePath}";
                return false;
            }

            ProcessStartInfo win32Psi = BuildConfiguredStartInfo(resolvedPath, app.ExeName, extraArgs, envOptions);
            _ = StartProcessPreservingIntegrity(win32Psi);
            errorMessage = null;
            return true;
        }
        catch (Exception ex)
        {
            errorMessage = $"Ошибка запуска {app.DisplayName}: {ex.Message}";
            return false;
        }
    }

    public static bool LaunchUrlInBrowser(
        string? browserExePath,
        string url,
        LaunchEnvironmentOptions? envOptions,
        out string? errorMessage)
    {
        string? cleanUrl = SanitizeExternalUrl(url);
        if (string.IsNullOrWhiteSpace(cleanUrl))
        {
            errorMessage = "Некорректная или небезопасная ссылка (поддерживаются только http/https).";
            return false;
        }

        string? resolved = !string.IsNullOrWhiteSpace(browserExePath) && File.Exists(browserExePath)
            ? browserExePath
            : ConfigStore.FindDefaultBrowserPath();

        if (string.IsNullOrWhiteSpace(resolved) || !File.Exists(resolved))
        {
            errorMessage = "Не найден браузер для открытия ссылки.";
            return false;
        }

        string exeName = Path.GetFileName(resolved);
        string rawArg = BuildBrowserLaunchArgs(exeName, cleanUrl, envOptions?.UserDataDir);

        try
        {
            ProcessStartInfo psi = BuildConfiguredStartInfo(resolved, exeName, rawArg, envOptions);
            _ = StartProcessPreservingIntegrity(psi);
            errorMessage = null;
            return true;
        }
        catch (Exception ex)
        {
            errorMessage = $"Не удалось открыть ссылку: {ex.Message}";
            return false;
        }
    }

    public static bool LaunchCleanAiBrowser(
        string? cleanBrowserPath,
        string url,
        LaunchEnvironmentOptions? envOptions,
        out string? errorMessage)
    {
        string? resolved = !string.IsNullOrWhiteSpace(cleanBrowserPath) && File.Exists(cleanBrowserPath)
            ? cleanBrowserPath
            : ConfigStore.FindDefaultCleanAiBrowserPath();

        if (string.IsNullOrWhiteSpace(resolved) || !File.Exists(resolved))
        {
            errorMessage = "Не найден чистый браузер (Chrome/Edge/Brave/Firefox). Установите один из них или выберите во вкладке «VPN и изоляция».";
            return false;
        }

        string profileDir = GetIsolatedAiBrowserProfileDir();
        LaunchEnvironmentOptions isolatedOpts = envOptions is null
            ? new LaunchEnvironmentOptions(null, MaskLocaleAndWebRtc: true, ForceEnglishBrowserUi: true, IcuTimezoneDir: null, UserDataDir: profileDir)
            : envOptions with
            {
                MaskLocaleAndWebRtc = true,
                ForceEnglishBrowserUi = true,
                UserDataDir = profileDir
            };

        return LaunchUrlInBrowser(resolved, url, isolatedOpts, out errorMessage);
    }

    public static string GetIsolatedAiBrowserProfileDir() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IpGuard", "AiBrowserProfile");

    public static bool IsYandexBrowserExe(string? exeNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(exeNameOrPath))
        {
            return false;
        }

        string name = Path.GetFileName(exeNameOrPath.Trim());
        return string.Equals(name, "browser.exe", StringComparison.OrdinalIgnoreCase);
    }

    public static string? ExtractUrlFromArgs(string? args)
    {
        if (string.IsNullOrWhiteSpace(args))
        {
            return null;
        }

        Match match = UrlTokenRegex().Match(args);
        if (!match.Success)
        {
            return null;
        }

        return match.Value.TrimEnd('"', '\'', ')', ']');
    }

    public static string? SanitizeExternalUrl(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return null;
        }

        string cleaned = rawUrl
            .Replace("\r", string.Empty, StringComparison.Ordinal)
            .Replace("\n", string.Empty, StringComparison.Ordinal)
            .Replace("\0", string.Empty, StringComparison.Ordinal)
            .Trim();

        while (cleaned.Length >= 2 &&
               ((cleaned[0] == '"' && cleaned[^1] == '"') ||
                (cleaned[0] == '\'' && cleaned[^1] == '\'')))
        {
            cleaned = cleaned[1..^1].Trim();
        }

        if (string.IsNullOrWhiteSpace(cleaned))
        {
            return null;
        }

        cleaned = cleaned
            .Replace("\"", "%22", StringComparison.Ordinal)
            .Replace(" ", "%20", StringComparison.Ordinal);

        if (!Uri.TryCreate(cleaned, UriKind.Absolute, out Uri? uri) ||
            string.IsNullOrWhiteSpace(uri.Host))
        {
            return null;
        }

        bool isHttpOrHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        return isHttpOrHttps ? cleaned : null;
    }

    internal static string BuildBrowserLaunchArgs(string exeName, string url, string? userDataDir)
    {
        bool hasIsolatedProfile = !string.IsNullOrWhiteSpace(userDataDir);
        if (IsChromiumOrElectronExe(exeName))
        {
            return $"-- \"{url}\"";
        }

        if (string.Equals(Path.GetFileName(exeName.Trim()), "firefox.exe", StringComparison.OrdinalIgnoreCase))
        {
            if (hasIsolatedProfile)
            {
                try
                {
                    Directory.CreateDirectory(userDataDir!);
                }
                catch
                {
                    // Ignore directory creation failure; Firefox will still attempt or report.
                }

                return $"-no-remote -profile \"{userDataDir}\" \"{url}\"";
            }

            return $"-new-tab \"{url}\"";
        }

        return $"\"{url}\"";
    }

    public static bool IsChromiumOrElectronExe(string? exeName) =>
        !string.IsNullOrWhiteSpace(exeName) &&
        ChromiumOrElectronExes.Contains(Path.GetFileName(exeName.Trim()));

    public static string ApplyChromiumHardeningArgs(
        string exeName,
        string? extraArgs,
        bool maskLocaleAndWebRtc,
        bool forceEnglishUi = false,
        string? userDataDir = null,
        string? proxyServerUrl = null)
    {
        string baseArgs = extraArgs?.Trim() ?? string.Empty;
        if (!IsChromiumOrElectronExe(exeName))
        {
            return baseArgs;
        }

        List<string> injected = [];
        if (!string.IsNullOrWhiteSpace(proxyServerUrl) &&
            !baseArgs.Contains("--proxy-server=", StringComparison.OrdinalIgnoreCase))
        {
            injected.Add($"--proxy-server=\"{proxyServerUrl}\"");
            if (!baseArgs.Contains("--proxy-bypass-list=", StringComparison.OrdinalIgnoreCase))
            {
                injected.Add("--proxy-bypass-list=\"localhost;127.0.0.1;[::1]\"");
            }
        }
        if (!string.IsNullOrWhiteSpace(userDataDir) &&
            !baseArgs.Contains("--user-data-dir=", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                Directory.CreateDirectory(userDataDir);
            }
            catch
            {
                // Ignore directory creation failure; Chromium will still attempt or report.
            }

            injected.Add($"--user-data-dir=\"{userDataDir}\"");
            if (!baseArgs.Contains("--no-first-run", StringComparison.OrdinalIgnoreCase))
            {
                injected.Add("--no-first-run");
            }

            if (!baseArgs.Contains("--no-default-browser-check", StringComparison.OrdinalIgnoreCase))
            {
                injected.Add("--no-default-browser-check");
            }
        }

        if (forceEnglishUi && !baseArgs.Contains("--lang=", StringComparison.OrdinalIgnoreCase))
        {
            injected.Add("--lang=en-US");
        }

        if (maskLocaleAndWebRtc)
        {
            if (!baseArgs.Contains("--force-webrtc-ip-handling-policy", StringComparison.OrdinalIgnoreCase))
            {
                injected.Add("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
            }

            if (!baseArgs.Contains("--disable-quic", StringComparison.OrdinalIgnoreCase))
            {
                injected.Add("--disable-quic");
            }
        }

        if (injected.Count == 0)
        {
            return baseArgs;
        }

        string prefix = string.Join(" ", injected);
        return string.IsNullOrWhiteSpace(baseArgs)
            ? prefix
            : $"{prefix} {baseArgs}";
    }

    public static string? TryFindClaudeExecutionAliasPath() =>
        FindExecutionAliasFile("claude-desktop.exe");

    public static string? TryFindMsixExecutionAliasPath(GuardedApp app)
    {
        if (KnownMsixAliases.TryGetValue(app.ExeName, out string? knownAlias))
        {
            string? path = FindExecutionAliasFile(knownAlias);
            if (path is not null)
            {
                return path;
            }
        }

        string? manifestPath = FindAppxManifestPath(app.ExecutablePath);
        if (manifestPath is null)
        {
            return null;
        }

        try
        {
            XDocument doc = XDocument.Load(manifestPath);
            string? targetAppId = ExtractAumidAppId(app.Aumid);

            foreach (XElement appEl in doc.Descendants().Where(e => e.Name.LocalName == "Application"))
            {
                string? appId = appEl.Attribute("Id")?.Value;
                string? exeAttr = appEl.Attribute("Executable")?.Value;

                bool idMatches = !string.IsNullOrWhiteSpace(targetAppId) &&
                                 string.Equals(appId, targetAppId, StringComparison.OrdinalIgnoreCase);
                bool exeMatches = !string.IsNullOrWhiteSpace(exeAttr) &&
                                  string.Equals(Path.GetFileName(exeAttr), app.ExeName, StringComparison.OrdinalIgnoreCase);

                if (!idMatches && !exeMatches)
                {
                    continue;
                }

                string? alias = appEl.Descendants()
                    .Where(e => e.Name.LocalName == "ExecutionAlias")
                    .Select(e => e.Attribute("Alias")?.Value)
                    .FirstOrDefault(a => !string.IsNullOrWhiteSpace(a));

                string? resolvedAlias = FindExecutionAliasFile(alias);
                if (resolvedAlias is not null)
                {
                    return resolvedAlias;
                }
            }
        }
        catch
        {
            // Ignore unreadable AppxManifest.xml files.
        }

        return null;
    }

    internal static string ResolveWorkingDirectory(string executablePath)
    {
        if (!string.IsNullOrWhiteSpace(executablePath) &&
            (executablePath.Contains(@"\Microsoft\WindowsApps", StringComparison.OrdinalIgnoreCase) ||
             executablePath.Contains("/Microsoft/WindowsApps", StringComparison.OrdinalIgnoreCase)))
        {
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrWhiteSpace(profile) && Directory.Exists(profile))
            {
                return profile;
            }

            return AppContext.BaseDirectory;
        }

        return Path.GetDirectoryName(executablePath) ?? Environment.CurrentDirectory;
    }

    internal static ProcessStartInfo BuildConfiguredStartInfo(
        string executablePath,
        string exeName,
        string? extraArgs,
        LaunchEnvironmentOptions? envOptions)
    {
        bool mask = envOptions?.MaskLocaleAndWebRtc == true;
        bool forceEn = envOptions?.ForceEnglishBrowserUi == true;
        string finalArgs = ApplyChromiumHardeningArgs(exeName, extraArgs, mask, forceEn, envOptions?.UserDataDir, envOptions?.ProxyServerUrl);

        ProcessStartInfo psi = new()
        {
            FileName = executablePath,
            Arguments = finalArgs,
            WorkingDirectory = ResolveWorkingDirectory(executablePath),
            UseShellExecute = false
        };

        if (envOptions is not null)
        {
            ApplyEnvironmentOptions(psi.Environment, exeName, envOptions);
        }

        return psi;
    }

    internal static void ApplyEnvironmentOptions(
        IDictionary<string, string?> environment,
        string exeName,
        LaunchEnvironmentOptions envOptions)
    {
        bool mask = envOptions.MaskLocaleAndWebRtc;
        if (!string.IsNullOrWhiteSpace(envOptions.IanaTimezone))
        {
            environment["TZ"] = envOptions.IanaTimezone;

            if (mask)
            {
                string? icuDir = !string.IsNullOrWhiteSpace(envOptions.IcuTimezoneDir) &&
                                 File.Exists(Path.Combine(envOptions.IcuTimezoneDir, IcuTimezoneOverride.WindowsZonesFileName))
                    ? envOptions.IcuTimezoneDir
                    : IcuTimezoneOverride.EnsureOverrideDirectory(envOptions.IanaTimezone);
                if (!string.IsNullOrWhiteSpace(icuDir))
                {
                    environment["ICU_TIMEZONE_FILES_DIR"] = icuDir;
                }
            }
        }

        if (mask)
        {
            environment["LANG"] = "en_US.UTF-8";
            environment["LC_ALL"] = "en_US.UTF-8";

            string normalizedExe = Path.GetFileName(exeName.Trim());
            if (ClaudeCodeFamilyExes.Contains(normalizedExe))
            {
                environment["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1";
                environment["DISABLE_TELEMETRY"] = "1";
                environment["DISABLE_ERROR_REPORTING"] = "1";
                environment["CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"] = "1";
            }
        }

        if (!string.IsNullOrWhiteSpace(envOptions.ProxyServerUrl))
        {
            environment["HTTP_PROXY"] = envOptions.ProxyServerUrl;
            environment["HTTPS_PROXY"] = envOptions.ProxyServerUrl;
            environment["ALL_PROXY"] = envOptions.ProxyServerUrl;
            environment["NO_PROXY"] = "localhost,127.0.0.1,::1";
            environment["http_proxy"] = envOptions.ProxyServerUrl;
            environment["https_proxy"] = envOptions.ProxyServerUrl;
            environment["all_proxy"] = envOptions.ProxyServerUrl;
            environment["no_proxy"] = "localhost,127.0.0.1,::1";
        }
        else if (mask)
        {
            environment.Remove("HTTP_PROXY");
            environment.Remove("HTTPS_PROXY");
            environment.Remove("ALL_PROXY");
            environment.Remove("http_proxy");
            environment.Remove("https_proxy");
            environment.Remove("all_proxy");
        }
    }

    private static bool StartProcessPreservingIntegrity(ProcessStartInfo psi)
    {
        if (ElevationHelper.IsAdministrator() && TryStartWithShellMediumToken(psi))
        {
            return true;
        }

        using Process? proc = Process.Start(psi);
        return proc is not null;
    }

    private static bool TryStartWithShellMediumToken(ProcessStartInfo psi)
    {
        nint hShellProc = nint.Zero;
        nint hShellToken = nint.Zero;
        nint hPrimaryToken = nint.Zero;
        nint envPtr = nint.Zero;

        try
        {
            nint shellHwnd = GetShellWindow();
            if (shellHwnd == nint.Zero)
            {
                return false;
            }

            _ = GetWindowThreadProcessId(shellHwnd, out uint shellPid);
            if (shellPid == 0)
            {
                return false;
            }

            hShellProc = OpenProcess(ProcessQueryLimitedInformation, false, shellPid);
            if (hShellProc == nint.Zero)
            {
                return false;
            }

            if (!OpenProcessToken(hShellProc, TokenDuplicate | TokenQuery, out hShellToken))
            {
                return false;
            }

            if (!DuplicateTokenEx(
                    hShellToken,
                    TokenAssignPrimary | TokenDuplicate | TokenQuery | TokenAdjustDefault | TokenAdjustSessionId,
                    nint.Zero,
                    SecurityImpersonation,
                    TokenPrimary,
                    out hPrimaryToken))
            {
                return false;
            }

            byte[] envBlock = BuildUnicodeEnvironmentBlock(psi.Environment);
            envPtr = Marshal.AllocHGlobal(envBlock.Length);
            Marshal.Copy(envBlock, 0, envPtr, envBlock.Length);

            string cmdLine = string.IsNullOrWhiteSpace(psi.Arguments)
                ? $"\"{psi.FileName}\""
                : $"\"{psi.FileName}\" {psi.Arguments}";
            StringBuilder cmdBuf = new(cmdLine);

            STARTUPINFOW si = new() { cb = Marshal.SizeOf<STARTUPINFOW>() };
            string? workDir = string.IsNullOrWhiteSpace(psi.WorkingDirectory) ? null : psi.WorkingDirectory;

            if (!CreateProcessWithTokenW(
                    hPrimaryToken,
                    LogonWithProfile,
                    null,
                    cmdBuf,
                    CreateUnicodeEnvironment,
                    envPtr,
                    workDir,
                    ref si,
                    out PROCESS_INFORMATION pi))
            {
                return false;
            }

            if (pi.hThread != nint.Zero)
            {
                _ = CloseHandle(pi.hThread);
            }

            if (pi.hProcess != nint.Zero)
            {
                _ = CloseHandle(pi.hProcess);
            }

            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (envPtr != nint.Zero)
            {
                Marshal.FreeHGlobal(envPtr);
            }

            if (hPrimaryToken != nint.Zero)
            {
                _ = CloseHandle(hPrimaryToken);
            }

            if (hShellToken != nint.Zero)
            {
                _ = CloseHandle(hShellToken);
            }

            if (hShellProc != nint.Zero)
            {
                _ = CloseHandle(hShellProc);
            }
        }
    }

    internal static byte[] BuildUnicodeEnvironmentBlock(IDictionary<string, string?> env)
    {
        StringBuilder sb = new();
        foreach (KeyValuePair<string, string?> kv in env.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (string.IsNullOrEmpty(kv.Key) || kv.Value is null)
            {
                continue;
            }

            sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
        }

        sb.Append('\0');
        return Encoding.Unicode.GetBytes(sb.ToString());
    }

    private static string? FindExecutionAliasFile(string? aliasFileName)
    {
        if (string.IsNullOrWhiteSpace(aliasFileName))
        {
            return null;
        }

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            return null;
        }

        string candidate = Path.Combine(localAppData, "Microsoft", "WindowsApps", aliasFileName.Trim());
        return File.Exists(candidate) ? candidate : null;
    }

    private static string? FindAppxManifestPath(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        string? dir = Path.GetDirectoryName(executablePath);
        for (int depth = 0; depth < 3 && !string.IsNullOrWhiteSpace(dir); depth++)
        {
            string candidate = Path.Combine(dir, "AppxManifest.xml");
            if (File.Exists(candidate))
            {
                return candidate;
            }

            dir = Path.GetDirectoryName(dir);
        }

        return null;
    }

    private static string? ExtractAumidAppId(string? aumid)
    {
        if (string.IsNullOrWhiteSpace(aumid))
        {
            return null;
        }

        int bang = aumid.IndexOf('!');
        return bang >= 0 && bang + 1 < aumid.Length ? aumid[(bang + 1)..] : null;
    }

    private static string? ResolveExecutablePath(string? configuredPath, string? rawTargetExe)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath) && File.Exists(configuredPath))
        {
            return configuredPath;
        }

        if (!string.IsNullOrWhiteSpace(rawTargetExe) && File.Exists(rawTargetExe))
        {
            return rawTargetExe;
        }

        return configuredPath ?? rawTargetExe;
    }

    public static string? DetectLinkCallerExeName(int currentPid)
    {
        try
        {
            int pid = currentPid > 0 ? currentPid : Environment.ProcessId;
            for (int hop = 0; hop < 4; hop++)
            {
                int parentPid = TryGetParentProcessId(pid);
                if (parentPid <= 4 || parentPid == pid)
                {
                    break;
                }

                string? parentExe = TryGetProcessExeName(parentPid);
                if (!string.IsNullOrWhiteSpace(parentExe) && !ShellBrokerExes.Contains(parentExe))
                {
                    return parentExe;
                }

                pid = parentPid;
            }
        }
        catch
        {
            // Fall through to foreground window check below.
        }

        try
        {
            nint fgHwnd = GetForegroundWindow();
            if (fgHwnd != nint.Zero)
            {
                _ = GetWindowThreadProcessId(fgHwnd, out uint fgPid);
                if (fgPid > 4 && fgPid != (uint)Environment.ProcessId)
                {
                    string? fgExe = TryGetProcessExeName((int)fgPid);
                    if (!string.IsNullOrWhiteSpace(fgExe) && !ShellBrokerExes.Contains(fgExe))
                    {
                        return fgExe;
                    }
                }
            }
        }
        catch
        {
            // Ignore UI/window inspection failures.
        }

        return null;
    }

    private static string? TryGetProcessExeName(int pid)
    {
        try
        {
            using Process proc = Process.GetProcessById(pid);
            return string.IsNullOrWhiteSpace(proc.ProcessName) ? null : $"{proc.ProcessName}.exe";
        }
        catch
        {
            return null;
        }
    }

    private static int TryGetParentProcessId(int pid)
    {
        nint hProc = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
        if (hProc == nint.Zero)
        {
            return 0;
        }

        try
        {
            PROCESS_BASIC_INFORMATION pbi = default;
            int status = NtQueryInformationProcess(hProc, 0, ref pbi, Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(), out _);
            return status == 0 ? (int)pbi.InheritedFromUniqueProcessId : 0;
        }
        finally
        {
            _ = CloseHandle(hProc);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_BASIC_INFORMATION
    {
        public nint Reserved1;
        public nint PebBaseAddress;
        public nint Reserved2_0;
        public nint Reserved2_1;
        public nint UniqueProcessId;
        public nint InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFOW
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public nint lpReserved2;
        public nint hStdInput;
        public nint hStdOutput;
        public nint hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public nint hProcess;
        public nint hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("user32.dll")]
    private static extern nint GetShellWindow();

    [DllImport("user32.dll")]
    private static extern nint GetForegroundWindow();

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        nint processHandle,
        int processInformationClass,
        ref PROCESS_BASIC_INFORMATION processInformation,
        int processInformationLength,
        out int returnLength);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, uint dwProcessId);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(nint ProcessHandle, uint DesiredAccess, out nint TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateTokenEx(
        nint hExistingToken,
        uint dwDesiredAccess,
        nint lpTokenAttributes,
        int ImpersonationLevel,
        int TokenType,
        out nint phNewToken);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessWithTokenW(
        nint hToken,
        uint dwLogonFlags,
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        uint dwCreationFlags,
        nint lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOW lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);
}
