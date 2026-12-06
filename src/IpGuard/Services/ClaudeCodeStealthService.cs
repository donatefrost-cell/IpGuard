using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace IpGuard.Services;

public sealed record ClaudeCodeStealthStatus(
    bool IsApplied,
    string? ConfiguredTimezone,
    bool HasProxyConfigured,
    string SettingsPath,
    string Summary);

public sealed record ClaudeCodeStealthResult(
    bool Ok,
    string Message,
    string? BackupPath);

/// <summary>
/// Manages ~/.claude/settings.json environment variables for Claude Code CLI / IDE extensions:
/// disables non-essential telemetry/surveys, aligns locale & timezone (TZ + ICU), and clears or sets
/// proxy hints depending on whether IpGuard runs in TUN/System VPN mode or selective bridge mode.
/// </summary>
public static class ClaudeCodeStealthService
{
    private static readonly JsonDocumentOptions LenientJsonOptions = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    private static readonly string[] ManagedKeys =
    [
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
        "DISABLE_TELEMETRY",
        "DISABLE_ERROR_REPORTING",
        "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY",
        "LANG",
        "LC_ALL",
        "TZ",
        "ICU_TIMEZONE_FILES_DIR",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy"
    ];

    private static string? TryGetStringValue(JsonNode? node)
    {
        if (node is JsonValue val)
        {
            if (val.TryGetValue<string>(out string? s))
            {
                return s;
            }

            if (val.TryGetValue<bool>(out bool b))
            {
                return b ? "1" : "0";
            }

            if (val.TryGetValue<long>(out long l))
            {
                return l.ToString();
            }
        }

        return null;
    }

    public static string GetSettingsPath(string? userProfileOverride = null)
    {
        string profileDir = ResolveProfileDir(userProfileOverride);
        return Path.Combine(profileDir, ".claude", "settings.json");
    }

    public static ClaudeCodeStealthStatus InspectStatus(string? userProfileOverride = null)
    {
        string settingsPath = GetSettingsPath(userProfileOverride);
        if (!File.Exists(settingsPath))
        {
            return new ClaudeCodeStealthStatus(
                IsApplied: false,
                ConfiguredTimezone: null,
                HasProxyConfigured: false,
                SettingsPath: settingsPath,
                Summary: "Claude Code: стелс-профиль не применён (~/.claude/settings.json не настроен).");
        }

        try
        {
            string json = File.ReadAllText(settingsPath, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(json))
            {
                return new ClaudeCodeStealthStatus(
                    IsApplied: false,
                    ConfiguredTimezone: null,
                    HasProxyConfigured: false,
                    SettingsPath: settingsPath,
                    Summary: "Claude Code: стелс-профиль не применён (settings.json пуст).");
            }

            JsonNode? rootNode = JsonNode.Parse(json, documentOptions: LenientJsonOptions);
            if (rootNode is not JsonObject root ||
                root["env"] is not JsonObject envObj)
            {
                return new ClaudeCodeStealthStatus(
                    IsApplied: false,
                    ConfiguredTimezone: null,
                    HasProxyConfigured: false,
                    SettingsPath: settingsPath,
                    Summary: "Claude Code: стелс-профиль не применён (блок env пуст).");
            }

            bool telemetryOff = string.Equals(TryGetStringValue(envObj["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"]), "1", StringComparison.Ordinal) &&
                                string.Equals(TryGetStringValue(envObj["DISABLE_TELEMETRY"]), "1", StringComparison.Ordinal);
            string? tz = TryGetStringValue(envObj["TZ"]);
            bool hasProxy = !string.IsNullOrWhiteSpace(TryGetStringValue(envObj["HTTPS_PROXY"])) ||
                            !string.IsNullOrWhiteSpace(TryGetStringValue(envObj["HTTP_PROXY"])) ||
                            !string.IsNullOrWhiteSpace(TryGetStringValue(envObj["ALL_PROXY"])) ||
                            !string.IsNullOrWhiteSpace(TryGetStringValue(envObj["https_proxy"])) ||
                            !string.IsNullOrWhiteSpace(TryGetStringValue(envObj["http_proxy"])) ||
                            !string.IsNullOrWhiteSpace(TryGetStringValue(envObj["all_proxy"]));

            if (!telemetryOff)
            {
                return new ClaudeCodeStealthStatus(
                    IsApplied: false,
                    ConfiguredTimezone: tz,
                    HasProxyConfigured: hasProxy,
                    SettingsPath: settingsPath,
                    Summary: "Claude Code: стелс-профиль пока не включён.");
            }

            string tzLabel = string.IsNullOrWhiteSpace(tz) ? "пояс не задан" : $"TZ={tz}";
            string proxyLabel = hasProxy ? "мост 127.0.0.1" : "TUN / чистая сеть (без прокси)";
            return new ClaudeCodeStealthStatus(
                IsApplied: true,
                ConfiguredTimezone: tz,
                HasProxyConfigured: hasProxy,
                SettingsPath: settingsPath,
                Summary: $"Claude Code: стелс активен • {tzLabel} • телеметрия выкл • {proxyLabel}");
        }
        catch (Exception ex)
        {
            return new ClaudeCodeStealthStatus(
                IsApplied: false,
                ConfiguredTimezone: null,
                HasProxyConfigured: false,
                SettingsPath: settingsPath,
                Summary: $"Claude Code: не удалось прочитать settings.json ({ex.Message}).");
        }
    }

    public static ClaudeCodeStealthResult ApplyStealthProfile(
        string? ianaTimezone,
        string? bridgeProxyUrl = null,
        string? userProfileOverride = null,
        string? customBackupRoot = null)
    {
        string settingsPath = GetSettingsPath(userProfileOverride);
        string? claudeDir = Path.GetDirectoryName(settingsPath);
        if (string.IsNullOrWhiteSpace(claudeDir))
        {
            return new ClaudeCodeStealthResult(false, "Не удалось определить путь ~/.claude.", null);
        }

        Directory.CreateDirectory(claudeDir);
        string? backupPath = null;

        try
        {
            JsonObject root;
            if (File.Exists(settingsPath))
            {
                backupPath = CreateBackupFile(settingsPath, "claude_code_settings", customBackupRoot);
                string existingText = File.ReadAllText(settingsPath, Encoding.UTF8);
                if (string.IsNullOrWhiteSpace(existingText))
                {
                    root = new JsonObject();
                }
                else
                {
                    root = JsonNode.Parse(existingText, documentOptions: LenientJsonOptions) as JsonObject
                        ?? throw new InvalidOperationException("Файл ~/.claude/settings.json не является JSON-объектом.");
                }
            }
            else
            {
                root = new JsonObject();
            }

            JsonObject envObj = root["env"] as JsonObject ?? new JsonObject();
            root["env"] = envObj;

            envObj["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1";
            envObj["DISABLE_TELEMETRY"] = "1";
            envObj["DISABLE_ERROR_REPORTING"] = "1";
            envObj["CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY"] = "1";
            envObj["LANG"] = "en_US.UTF-8";
            envObj["LC_ALL"] = "en_US.UTF-8";

            if (IcuTimezoneOverride.IsValidIanaTimezone(ianaTimezone))
            {
                string cleanTz = ianaTimezone!.Trim();
                envObj["TZ"] = cleanTz;
                string? icuDir = IcuTimezoneOverride.EnsureOverrideDirectory(cleanTz);
                if (!string.IsNullOrWhiteSpace(icuDir))
                {
                    envObj["ICU_TIMEZONE_FILES_DIR"] = icuDir;
                }
            }
            else
            {
                envObj.Remove("TZ");
                envObj.Remove("ICU_TIMEZONE_FILES_DIR");
            }

            if (!string.IsNullOrWhiteSpace(bridgeProxyUrl))
            {
                string cleanProxy = bridgeProxyUrl.Trim();
                envObj["HTTP_PROXY"] = cleanProxy;
                envObj["HTTPS_PROXY"] = cleanProxy;
                envObj["ALL_PROXY"] = cleanProxy;
                envObj["NO_PROXY"] = "localhost,127.0.0.1,::1";
                envObj.Remove("http_proxy");
                envObj.Remove("https_proxy");
                envObj.Remove("all_proxy");
                envObj.Remove("no_proxy");
            }
            else
            {
                envObj.Remove("HTTP_PROXY");
                envObj.Remove("HTTPS_PROXY");
                envObj.Remove("ALL_PROXY");
                envObj.Remove("NO_PROXY");
                envObj.Remove("http_proxy");
                envObj.Remove("https_proxy");
                envObj.Remove("all_proxy");
                envObj.Remove("no_proxy");
            }

            WriteJsonAtomically(settingsPath, root);

            string tzText = envObj["TZ"]?.GetValue<string>() ?? "системный";
            string proxyText = !string.IsNullOrWhiteSpace(bridgeProxyUrl)
                ? $"прокси {bridgeProxyUrl.Trim()}"
                : "без proxy-переменных (для TUN / VPN)";
            return new ClaudeCodeStealthResult(
                true,
                $"Стелс-профиль Claude Code применён (TZ={tzText}, LANG=en_US, телеметрия=0, {proxyText}). Перезапустите терминал/IDE.",
                backupPath);
        }
        catch (Exception ex)
        {
            return new ClaudeCodeStealthResult(false, $"Не удалось обновить ~/.claude/settings.json: {ex.Message}", backupPath);
        }
    }

    public static ClaudeCodeStealthResult RemoveStealthProfile(
        string? userProfileOverride = null,
        string? customBackupRoot = null)
    {
        string settingsPath = GetSettingsPath(userProfileOverride);
        if (!File.Exists(settingsPath))
        {
            return new ClaudeCodeStealthResult(true, "Файл ~/.claude/settings.json не найден — удалять нечего.", null);
        }

        string? backupPath = null;
        try
        {
            backupPath = CreateBackupFile(settingsPath, "claude_code_settings", customBackupRoot);
            string existingText = File.ReadAllText(settingsPath, Encoding.UTF8);
            if (string.IsNullOrWhiteSpace(existingText) ||
                JsonNode.Parse(existingText, documentOptions: LenientJsonOptions) is not JsonObject root ||
                root["env"] is not JsonObject envObj)
            {
                return new ClaudeCodeStealthResult(true, "Стелс-переменные Claude Code уже отсутствуют.", backupPath);
            }

            int removed = 0;
            foreach (string key in ManagedKeys)
            {
                if (envObj.Remove(key))
                {
                    removed++;
                }
            }

            if (envObj.Count == 0)
            {
                root.Remove("env");
            }

            WriteJsonAtomically(settingsPath, root);
            return new ClaudeCodeStealthResult(
                true,
                removed > 0
                    ? $"Стелс-профиль Claude Code снят (удалено ключей: {removed}, остальные настройки сохранены)."
                    : "Стелс-переменные Claude Code не найдены.",
                backupPath);
        }
        catch (Exception ex)
        {
            return new ClaudeCodeStealthResult(false, $"Ошибка снятия стелс-профиля: {ex.Message}", backupPath);
        }
    }

    private static string ResolveProfileDir(string? userProfileOverride)
    {
        string dir = !string.IsNullOrWhiteSpace(userProfileOverride)
            ? userProfileOverride
            : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(dir))
        {
            throw new InvalidOperationException("Не найдена домашняя папка пользователя.");
        }

        return dir;
    }

    private static string CreateBackupFile(string sourcePath, string prefix, string? customBackupRoot)
    {
        string backupRoot = !string.IsNullOrWhiteSpace(customBackupRoot)
            ? customBackupRoot
            : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "IpGuard",
                "ResetBackups");
        Directory.CreateDirectory(backupRoot);
        string dest = Path.Combine(backupRoot, $"{prefix}_{DateTime.Now:yyyyMMdd_HHmmss_fff}.json");
        File.Copy(sourcePath, dest, overwrite: true);
        return dest;
    }

    private static void WriteJsonAtomically(string path, JsonObject root)
    {
        string tmp = path + ".tmp";
        string formatted = root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(tmp, formatted, new UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);
    }
}
