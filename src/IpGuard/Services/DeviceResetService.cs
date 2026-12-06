using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using IpGuard.Models;

namespace IpGuard.Services;

public enum DeviceResetTarget
{
    ClaudeDesktop,
    CleanAiBrowser
}

public sealed record DeviceResetResult(
    bool Ok,
    string Message,
    string? BackupPath,
    int RemovedEntriesCount);

/// <summary>
/// Safely resets local telemetry/Device ID, cookies and caches for Claude Desktop or
/// the isolated clean AI browser profile while keeping backups and MCP server settings.
/// </summary>
public static class DeviceResetService
{
    private static readonly string[] ClaudeResetFiles =
    [
        "Cookies",
        "Cookies-journal",
        "Preferences",
        "config.json",
        "window-state.json",
        "SharedStorage"
    ];

    private static readonly string[] ClaudeResetDirectories =
    [
        "Network",
        "Local Storage",
        "Session Storage",
        "IndexedDB",
        "Cache",
        "Code Cache",
        "GPUCache",
        "sentry",
        "Session"
    ];

    public static DeviceResetResult ResetClaudeDesktop(
        string? customDataDir = null,
        string? customBackupRoot = null,
        IProcessInspector? processInspector = null)
    {
        IProcessInspector inspector = processInspector ?? new WindowsProcessInspector();
        _ = inspector.TerminateProcesses("Claude.exe");

        List<string> dataDirs = DiscoverClaudeDataDirectories(customDataDir);
        if (dataDirs.Count == 0)
        {
            return new DeviceResetResult(
                true,
                "Папка данных Claude Desktop не найдена (следов входа и кэша нет).",
                null,
                0);
        }

        string backupRoot = ResolveBackupRoot(customBackupRoot);
        string backupDir = Path.Combine(backupRoot, $"claude_{DateTime.Now:yyyyMMdd_HHmmss}");
        Directory.CreateDirectory(backupDir);

        int removed = 0;
        int failed = 0;
        int dirIndex = 0;

        foreach (string dataDir in dataDirs)
        {
            string backupSubDir = dataDirs.Count == 1
                ? backupDir
                : Path.Combine(backupDir, $"profile_{++dirIndex}");
            Directory.CreateDirectory(backupSubDir);

            foreach (string fileName in ClaudeResetFiles)
            {
                string src = Path.Combine(dataDir, fileName);
                if (!File.Exists(src))
                {
                    continue;
                }

                try
                {
                    File.Copy(src, Path.Combine(backupSubDir, fileName), overwrite: true);
                    File.Delete(src);
                    removed++;
                }
                catch
                {
                    failed++;
                }
            }

            foreach (string subDirName in ClaudeResetDirectories)
            {
                string srcDir = Path.Combine(dataDir, subDirName);
                if (!Directory.Exists(srcDir))
                {
                    continue;
                }

                try
                {
                    CopyDirectoryRecursive(srcDir, Path.Combine(backupSubDir, subDirName));
                    Directory.Delete(srcDir, recursive: true);
                    removed++;
                }
                catch
                {
                    failed++;
                }
            }
        }

        if (removed == 0 && failed == 0)
        {
            return new DeviceResetResult(
                true,
                "Следы устройства и куки Claude уже чистые (claude_desktop_config.json сохранён).",
                null,
                0);
        }

        string msg = failed > 0
            ? $"Очищено элементов Claude: {removed} (пропущено занятых: {failed}). Настройки MCP (claude_desktop_config.json) сохранены. Бэкап: {backupDir}"
            : $"Claude сброшен «как новый ПК» (очищено элементов: {removed}, claude_desktop_config.json сохранён). Бэкап: {backupDir}";

        return new DeviceResetResult(removed > 0 || failed == 0, msg, backupDir, removed);
    }

    public static DeviceResetResult ResetCleanAiBrowser(
        string? customProfileDir = null,
        string? customBackupRoot = null)
    {
        string profileDir = !string.IsNullOrWhiteSpace(customProfileDir)
            ? customProfileDir
            : ProcessLauncher.GetIsolatedAiBrowserProfileDir();

        if (!Directory.Exists(profileDir))
        {
            return new DeviceResetResult(
                true,
                "Чистый профиль браузера ещё не создан — сбрасывать нечего.",
                null,
                0);
        }

        string backupRoot = ResolveBackupRoot(customBackupRoot);
        string backupDir = Path.Combine(backupRoot, $"clean_browser_{DateTime.Now:yyyyMMdd_HHmmss}");

        try
        {
            CopyDirectoryRecursive(profileDir, backupDir);
        }
        catch (IOException)
        {
            return new DeviceResetResult(
                false,
                "Не удалось создать резервную копию: закройте окно чистого браузера (Chrome/Edge) и повторите сброс.",
                null,
                0);
        }

        int removed = 0;
        bool hadLockedFiles = false;

        foreach (string entry in Directory.EnumerateFileSystemEntries(profileDir))
        {
            try
            {
                if (Directory.Exists(entry))
                {
                    Directory.Delete(entry, recursive: true);
                }
                else
                {
                    File.Delete(entry);
                }

                removed++;
            }
            catch (IOException)
            {
                hadLockedFiles = true;
            }
            catch (UnauthorizedAccessException)
            {
                hadLockedFiles = true;
            }
        }

        if (hadLockedFiles)
        {
            return new DeviceResetResult(
                false,
                $"Закройте окно чистого браузера (Chrome/Edge) и нажмите сброс ещё раз (часть файлов занята процессом браузера). Бэкап: {backupDir}",
                backupDir,
                removed);
        }

        return new DeviceResetResult(
            true,
            $"Чистый профиль браузера сброшен «как новый» (удалено элементов: {removed}). Обычный Яндекс Браузер не затронут. Бэкап: {backupDir}",
            backupDir,
            removed);
    }

    private static readonly string[] ClaudeCodeFingerprintKeys =
    [
        "userID",
        "anonymousId",
        "cachedStatsigGates",
        "cachedDynamicConfigs",
        "firstStartTime",
        "numStartups",
        "tipsHistory"
    ];

    public static DeviceResetResult ResetClaudeCode(
        string? userProfileOverride = null,
        string? customBackupRoot = null)
    {
        string profileDir = !string.IsNullOrWhiteSpace(userProfileOverride)
            ? userProfileOverride
            : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(profileDir) || !Directory.Exists(profileDir))
        {
            return new DeviceResetResult(false, "Папка профиля пользователя не найдена.", null, 0);
        }

        string claudeJsonPath = Path.Combine(profileDir, ".claude.json");
        string statsigDir = Path.Combine(profileDir, ".claude", "statsig");
        bool hasClaudeJson = File.Exists(claudeJsonPath);
        bool hasStatsig = Directory.Exists(statsigDir);
        if (!hasClaudeJson && !hasStatsig)
        {
            return new DeviceResetResult(
                true,
                "Следы телеметрии Claude Code (~/.claude.json / statsig) не найдены.",
                null,
                0);
        }

        string backupRoot = ResolveBackupRoot(customBackupRoot);
        string backupDir = Path.Combine(backupRoot, $"claude_code_{DateTime.Now:yyyyMMdd_HHmmss}");
        Directory.CreateDirectory(backupDir);

        int removed = 0;
        if (hasClaudeJson)
        {
            try
            {
                File.Copy(claudeJsonPath, Path.Combine(backupDir, ".claude.json"), overwrite: true);
                string raw = File.ReadAllText(claudeJsonPath, Encoding.UTF8);
                if (!string.IsNullOrWhiteSpace(raw) &&
                    JsonNode.Parse(raw, documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }) is JsonObject root)
                {
                    foreach (string key in ClaudeCodeFingerprintKeys)
                    {
                        if (root.Remove(key))
                        {
                            removed++;
                        }
                    }

                    string tmp = claudeJsonPath + ".tmp";
                    string formatted = root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
                    File.WriteAllText(tmp, formatted, new UTF8Encoding(false));
                    File.Move(tmp, claudeJsonPath, overwrite: true);
                }
            }
            catch (Exception ex)
            {
                return new DeviceResetResult(
                    false,
                    $"Не удалось очистить ~/.claude.json: {ex.Message}. Бэкап: {backupDir}",
                    backupDir,
                    removed);
            }
        }

        if (hasStatsig)
        {
            try
            {
                CopyDirectoryRecursive(statsigDir, Path.Combine(backupDir, "statsig"));
                Directory.Delete(statsigDir, recursive: true);
                removed++;
            }
            catch
            {
                // Best-effort statsig cleanup; continue returning reset summary.
            }
        }

        return new DeviceResetResult(
            true,
            removed > 0
                ? $"Телеметрия и Device ID Claude Code сброшены (элементов: {removed}; проекты и MCP сохранены). Бэкап: {backupDir}"
                : $"Следы телеметрии Claude Code уже были чистыми (проекты и MCP сохранены). Бэкап: {backupDir}",
            backupDir,
            removed);
    }

    private static List<string> DiscoverClaudeDataDirectories(string? customDataDir)
    {
        if (!string.IsNullOrWhiteSpace(customDataDir))
        {
            return Directory.Exists(customDataDir) ? [customDataDir] : [];
        }

        List<string> dirs = [];
        string roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        if (!string.IsNullOrWhiteSpace(roaming))
        {
            string win32Dir = Path.Combine(roaming, "Claude");
            if (Directory.Exists(win32Dir))
            {
                dirs.Add(win32Dir);
            }
        }

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            string packagesDir = Path.Combine(localAppData, "Packages");
            if (Directory.Exists(packagesDir))
            {
                foreach (string pkgDir in Directory.EnumerateDirectories(packagesDir, "Claude_*"))
                {
                    string msixClaudeDir = Path.Combine(pkgDir, "LocalCache", "Roaming", "Claude");
                    if (Directory.Exists(msixClaudeDir) &&
                        !dirs.Contains(msixClaudeDir, StringComparer.OrdinalIgnoreCase))
                    {
                        dirs.Add(msixClaudeDir);
                    }
                }
            }
        }

        return dirs;
    }

    private static string ResolveBackupRoot(string? customBackupRoot)
    {
        if (!string.IsNullOrWhiteSpace(customBackupRoot))
        {
            Directory.CreateDirectory(customBackupRoot);
            return customBackupRoot;
        }

        string root = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "IpGuard",
            "ResetBackups");
        Directory.CreateDirectory(root);
        return root;
    }

    private static void CopyDirectoryRecursive(string sourceDir, string destDir)
    {
        Directory.CreateDirectory(destDir);
        foreach (string file in Directory.GetFiles(sourceDir))
        {
            string destFile = Path.Combine(destDir, Path.GetFileName(file));
            File.Copy(file, destFile, overwrite: true);
        }

        foreach (string subDir in Directory.GetDirectories(sourceDir))
        {
            string destSubDir = Path.Combine(destDir, Path.GetFileName(subDir));
            CopyDirectoryRecursive(subDir, destSubDir);
        }
    }
}
