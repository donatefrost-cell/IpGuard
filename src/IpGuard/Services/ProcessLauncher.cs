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
    string? IcuTimezoneDir = null);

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
        "Codex.exe"
    };

    private static readonly Dictionary<string, string> KnownMsixAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Claude.exe"] = "claude-desktop.exe",
        ["ChatGPT.exe"] = "chatgpt-desktop.exe"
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
                // Protocol links (e.g., claude://...) bypass AppsFolder argument limits directly.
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

                // Prefer the WindowsApps AppExecutionAlias so TZ, ICU_TIMEZONE_FILES_DIR, LANG and Chromium flags take effect cleanly.
                string? aliasPath = TryFindMsixExecutionAliasPath(app);
                if (!string.IsNullOrWhiteSpace(aliasPath))
                {
                    try
                    {
                        ProcessStartInfo aliasPsi = BuildConfiguredStartInfo(aliasPath, app.ExeName, extraArgs, envOptions);
                        if (StartProcessPreservingIntegrity(aliasPsi))
                        {
                            errorMessage = null;
                            return true;
                        }
                    }
                    catch
                    {
                        // Fall back to explorer.exe shell:AppsFolder\{app.Aumid} below if alias launch fails.
                    }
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
        if (string.IsNullOrWhiteSpace(url))
        {
            errorMessage = "Пустая ссылка.";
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
        string rawArg = IsChromiumOrElectronExe(exeName)
            ? $"--single-argument \"{url}\""
            : string.Equals(exeName, "firefox.exe", StringComparison.OrdinalIgnoreCase)
                ? $"-new-tab \"{url}\""
                : $"\"{url}\"";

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

    public static bool IsChromiumOrElectronExe(string? exeName) =>
        !string.IsNullOrWhiteSpace(exeName) &&
        ChromiumOrElectronExes.Contains(Path.GetFileName(exeName.Trim()));

    public static string ApplyChromiumHardeningArgs(
        string exeName,
        string? extraArgs,
        bool maskLocaleAndWebRtc,
        bool forceEnglishUi = false)
    {
        string baseArgs = extraArgs?.Trim() ?? string.Empty;
        if (!IsChromiumOrElectronExe(exeName))
        {
            return baseArgs;
        }

        List<string> injected = [];
        if (forceEnglishUi && !baseArgs.Contains("--lang=", StringComparison.OrdinalIgnoreCase))
        {
            injected.Add("--lang=en-US");
        }

        if (maskLocaleAndWebRtc && !baseArgs.Contains("--force-webrtc-ip-handling-policy", StringComparison.OrdinalIgnoreCase))
        {
            injected.Add("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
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

    internal static ProcessStartInfo BuildConfiguredStartInfo(
        string executablePath,
        string exeName,
        string? extraArgs,
        LaunchEnvironmentOptions? envOptions)
    {
        bool mask = envOptions?.MaskLocaleAndWebRtc == true;
        bool forceEn = envOptions?.ForceEnglishBrowserUi == true;
        string finalArgs = ApplyChromiumHardeningArgs(exeName, extraArgs, mask, forceEn);

        ProcessStartInfo psi = new()
        {
            FileName = executablePath,
            Arguments = finalArgs,
            WorkingDirectory = Path.GetDirectoryName(executablePath) ?? Environment.CurrentDirectory,
            UseShellExecute = false
        };

        if (envOptions is not null)
        {
            if (!string.IsNullOrWhiteSpace(envOptions.IanaTimezone))
            {
                psi.Environment["TZ"] = envOptions.IanaTimezone;

                if (mask)
                {
                    string? icuDir = !string.IsNullOrWhiteSpace(envOptions.IcuTimezoneDir) &&
                                     File.Exists(Path.Combine(envOptions.IcuTimezoneDir, IcuTimezoneOverride.WindowsZonesFileName))
                        ? envOptions.IcuTimezoneDir
                        : IcuTimezoneOverride.EnsureOverrideDirectory(envOptions.IanaTimezone);
                    if (!string.IsNullOrWhiteSpace(icuDir))
                    {
                        psi.Environment["ICU_TIMEZONE_FILES_DIR"] = icuDir;
                    }
                }
            }

            if (mask)
            {
                psi.Environment["LANG"] = "en_US.UTF-8";
                psi.Environment["LC_ALL"] = "en_US.UTF-8";
            }
        }

        return psi;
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

    private static byte[] BuildUnicodeEnvironmentBlock(IDictionary<string, string?> env)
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
