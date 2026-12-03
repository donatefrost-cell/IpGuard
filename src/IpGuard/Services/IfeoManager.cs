using System.Security.AccessControl;
using System.Security.Principal;
using IpGuard.Models;
using Microsoft.Win32;

namespace IpGuard.Services;

public interface IIfeoRegistry
{
    string? GetDebugger(string exeName);
    void SetDebugger(string exeName, string debuggerCommand);
    void DeleteDebugger(string exeName);
}

public sealed class WindowsIfeoRegistry : IIfeoRegistry
{
    private const string IfeoBasePath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

    public string? GetDebugger(string exeName)
    {
        using RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using RegistryKey? appKey = baseKey.OpenSubKey($@"{IfeoBasePath}\{exeName}", writable: false);
        return appKey?.GetValue("Debugger") as string;
    }

    public void SetDebugger(string exeName, string debuggerCommand)
    {
        using RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using RegistryKey appKey = baseKey.CreateSubKey($@"{IfeoBasePath}\{exeName}", writable: true);
        appKey.SetValue("Debugger", debuggerCommand, RegistryValueKind.String);
    }

    public void DeleteDebugger(string exeName)
    {
        using RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using RegistryKey? appKey = baseKey.OpenSubKey($@"{IfeoBasePath}\{exeName}", writable: true);
        if (appKey is null)
        {
            return;
        }

        if (appKey.GetValue("Debugger") is not null)
        {
            appKey.DeleteValue("Debugger", throwOnMissingValue: false);
        }
    }
}

public sealed record InterceptInvocation(
    string AppId,
    string? RawTargetExe,
    string ExtraArgs,
    bool IsAutostart);

public sealed class IfeoManager
{
    public const string InterceptMarker = "--intercept-id";

    private static readonly string[] AutostartFlags =
    [
        "-autostart",
        "--autostart",
        "-startintray",
        "--start-in-tray",
        "--background",
        "--hidden",
        "-minimized"
    ];

    public static readonly HashSet<string> ProtectedSystemExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "IpGuard.exe",
        "AmneziaVPN.exe",
        "AmneziaVPN-service.exe",
        "Happ.exe",
        "amneziawg.exe",
        "wireguard.exe",
        "explorer.exe",
        "svchost.exe",
        "csrss.exe",
        "winlogon.exe",
        "lsass.exe",
        "services.exe",
        "smss.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "regedit.exe",
        "taskmgr.exe",
        "mmc.exe",
        "conhost.exe",
        "schtasks.exe",
        "rundll32.exe",
        "msiexec.exe",
        "WerFault.exe",
        "dwm.exe",
        "wininit.exe"
    };

    private readonly IIfeoRegistry _registry;

    public IfeoManager(IIfeoRegistry? registry = null)
    {
        _registry = registry ?? new WindowsIfeoRegistry();
    }

    public static bool IsProtectedSystemExe(string? exeNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(exeNameOrPath))
        {
            return true;
        }

        string fileName = Path.GetFileName(exeNameOrPath.Trim());
        return string.IsNullOrWhiteSpace(fileName) || ProtectedSystemExes.Contains(fileName);
    }

    public static string BuildDebuggerCommand(string ipGuardExePath, string appId)
    {
        if (string.IsNullOrWhiteSpace(ipGuardExePath))
        {
            throw new ArgumentException("IpGuard executable path is required.", nameof(ipGuardExePath));
        }

        if (string.IsNullOrWhiteSpace(appId))
        {
            throw new ArgumentException("AppId is required.", nameof(appId));
        }

        return $"\"{ipGuardExePath}\" {InterceptMarker} {appId} --";
    }

    public static bool IsOwnedDebuggerValue(string? value) =>
        !string.IsNullOrWhiteSpace(value) &&
        value.Contains(InterceptMarker, StringComparison.OrdinalIgnoreCase);

    public static InterceptInvocation? ParseInterceptCommandLine(string rawCommandLine, string? expectedExeName = null)
    {
        if (string.IsNullOrWhiteSpace(rawCommandLine))
        {
            return null;
        }

        int markerIdx = rawCommandLine.IndexOf(InterceptMarker, StringComparison.OrdinalIgnoreCase);
        if (markerIdx < 0)
        {
            return null;
        }

        string afterMarker = rawCommandLine[(markerIdx + InterceptMarker.Length)..].TrimStart();
        int spaceIdx = afterMarker.IndexOfAny([' ', '\t']);
        if (spaceIdx <= 0)
        {
            return null;
        }

        string appId = afterMarker[..spaceIdx].Trim();
        string rest = afterMarker[spaceIdx..].TrimStart();

        if (!rest.StartsWith("--", StringComparison.Ordinal))
        {
            return null;
        }

        string targetAndArgs = rest.Length > 2 ? rest[2..].TrimStart() : string.Empty;
        (string? targetExe, string extraArgs) = SplitTargetExeAndArgs(targetAndArgs, expectedExeName);

        bool isAutostart = AutostartFlags.Any(flag =>
            ContainsArgumentToken(extraArgs, flag));

        return new InterceptInvocation(appId, targetExe, extraArgs, isAutostart);
    }

    public bool IsArmed(string exeName)
    {
        string? existing = _registry.GetDebugger(exeName);
        return IsOwnedDebuggerValue(existing);
    }

    public void ArmApp(GuardedApp app, string ipGuardExePath)
    {
        ArgumentNullException.ThrowIfNull(app);

        if (IsProtectedSystemExe(app.ExeName))
        {
            throw new InvalidOperationException($"Системный процесс {app.ExeName} защищён от перехвата.");
        }

        ArmSingleExe(app.ExeName, ipGuardExePath, app.Id);
        foreach (string aliasExe in GetExtraAliasExes(app))
        {
            ArmSingleExe(aliasExe, ipGuardExePath, app.Id);
        }
    }

    private void ArmSingleExe(string exeName, string ipGuardExePath, string appId)
    {
        string desired = BuildDebuggerCommand(ipGuardExePath, appId);
        string? current = _registry.GetDebugger(exeName);
        if (!string.Equals(current, desired, StringComparison.Ordinal))
        {
            _registry.SetDebugger(exeName, desired);
        }
    }

    public void DisarmApp(string exeName)
    {
        if (string.IsNullOrWhiteSpace(exeName))
        {
            return;
        }

        string fileName = Path.GetFileName(exeName.Trim());
        DisarmSingleExe(fileName);
        if (string.Equals(fileName, "Claude.exe", StringComparison.OrdinalIgnoreCase))
        {
            DisarmSingleExe("claude-desktop.exe");
        }
        else if (string.Equals(fileName, "ChatGPT.exe", StringComparison.OrdinalIgnoreCase))
        {
            DisarmSingleExe("chatgpt-desktop.exe");
        }
    }

    private void DisarmSingleExe(string exeName)
    {
        string? current = _registry.GetDebugger(exeName);
        if (IsOwnedDebuggerValue(current))
        {
            _registry.DeleteDebugger(exeName);
        }
    }

    public static IReadOnlyList<string> GetExtraAliasExes(GuardedApp app)
    {
        if (!app.IsMsix)
        {
            return [];
        }

        HashSet<string> aliases = new(StringComparer.OrdinalIgnoreCase);
        if (string.Equals(app.ExeName, "Claude.exe", StringComparison.OrdinalIgnoreCase))
        {
            aliases.Add("claude-desktop.exe");
        }
        else if (string.Equals(app.ExeName, "ChatGPT.exe", StringComparison.OrdinalIgnoreCase))
        {
            aliases.Add("chatgpt-desktop.exe");
        }

        string? discoveredAliasPath = ProcessLauncher.TryFindMsixExecutionAliasPath(app);
        if (!string.IsNullOrWhiteSpace(discoveredAliasPath))
        {
            string discoveredExe = Path.GetFileName(discoveredAliasPath);
            if (!string.IsNullOrWhiteSpace(discoveredExe) &&
                !string.Equals(discoveredExe, app.ExeName, StringComparison.OrdinalIgnoreCase) &&
                !IsProtectedSystemExe(discoveredExe))
            {
                aliases.Add(discoveredExe);
            }
        }

        return [.. aliases];
    }

    public void DisarmAllOwned(IEnumerable<GuardedApp> apps)
    {
        foreach (GuardedApp app in apps)
        {
            DisarmApp(app.ExeName);
            foreach (string aliasExe in GetExtraAliasExes(app))
            {
                DisarmSingleExe(aliasExe);
            }
        }
    }

    public static void GrantMsixReadAclIfNeeded(string ipGuardDirectory)
    {
        if (string.IsNullOrWhiteSpace(ipGuardDirectory) || !Directory.Exists(ipGuardDirectory) || !ElevationHelper.IsAdministrator())
        {
            return;
        }

        try
        {
            SecurityIdentifier allAppPackagesSid = new("S-1-15-2-1");
            DirectoryInfo dirInfo = new(ipGuardDirectory);
            DirectorySecurity security = dirInfo.GetAccessControl();
            foreach (FileSystemAccessRule existingRule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (existingRule.IdentityReference == allAppPackagesSid &&
                    existingRule.AccessControlType == AccessControlType.Allow &&
                    (existingRule.FileSystemRights & FileSystemRights.ReadAndExecute) == FileSystemRights.ReadAndExecute)
                {
                    return;
                }
            }

            security.AddAccessRule(new FileSystemAccessRule(
                allAppPackagesSid,
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(security);
        }
        catch
        {
            // Non-fatal; standard folders often already allow Users / All Application Packages.
        }
    }

    private static (string? TargetExe, string ExtraArgs) SplitTargetExeAndArgs(string input, string? expectedExeName)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return (null, string.Empty);
        }

        string trimmed = input.TrimStart();
        if (trimmed.StartsWith('"'))
        {
            int closingQuote = trimmed.IndexOf('"', 1);
            if (closingQuote > 1)
            {
                string target = trimmed[1..closingQuote];
                string args = trimmed[(closingQuote + 1)..].TrimStart();
                return (target, args);
            }
        }

        // Unquoted path (may contain spaces, e.g. C:\Users\...\Telegram Desktop\Telegram.exe -autostart).
        if (!string.IsNullOrWhiteSpace(expectedExeName))
        {
            int exeIdx = trimmed.IndexOf(expectedExeName, StringComparison.OrdinalIgnoreCase);
            if (exeIdx >= 0)
            {
                int endIdx = exeIdx + expectedExeName.Length;
                if (endIdx == trimmed.Length || char.IsWhiteSpace(trimmed[endIdx]))
                {
                    string target = trimmed[..endIdx];
                    string args = trimmed[endIdx..].TrimStart();
                    return (target, args);
                }
            }
        }

        int genericExeIdx = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (genericExeIdx > 0)
        {
            int endIdx = genericExeIdx + 4;
            if (endIdx == trimmed.Length || char.IsWhiteSpace(trimmed[endIdx]))
            {
                string target = trimmed[..endIdx];
                string args = trimmed[endIdx..].TrimStart();
                return (target, args);
            }
        }

        int firstSpace = trimmed.IndexOfAny([' ', '\t']);
        if (firstSpace > 0)
        {
            return (trimmed[..firstSpace], trimmed[(firstSpace + 1)..].TrimStart());
        }

        return (trimmed, string.Empty);
    }

    private static bool ContainsArgumentToken(string args, string token)
    {
        if (string.IsNullOrWhiteSpace(args))
        {
            return false;
        }

        string[] parts = args.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        return parts.Any(p => string.Equals(p.Trim('"'), token, StringComparison.OrdinalIgnoreCase));
    }
}
