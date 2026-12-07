using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace IpGuard.Services;

public enum DiagnosticSeverity
{
    Info = 0,
    Warning = 1,
    Error = 2
}

public sealed record DiagnosticLogEntry(
    DateTime TimestampLocal,
    DiagnosticSeverity Severity,
    string Category,
    string Message)
{
    public string SeverityLabel => Severity switch
    {
        DiagnosticSeverity.Error => "Ошибка",
        DiagnosticSeverity.Warning => "Предупр.",
        _ => "Инфо"
    };
}

/// <summary>
/// Thread-safe in-memory ring buffer (1000 entries) with optional rolling file logging
/// and automatic secret redaction for VPN keys, proxy passwords, and auth headers.
/// </summary>
public static partial class AppDiagnosticsLog
{
    private const int MaxEntries = 1000;
    private const long MaxLogFileBytes = 2 * 1024 * 1024;

    private static readonly object Sync = new();
    private static readonly List<DiagnosticLogEntry> Entries = [];
    private static bool _fileLoggingEnabled;
    private static string? _customLogDirectory;

    [GeneratedRegex(@"(?i)((?:PrivateKey|PresharedKey|PublicKey)\s*=\s*)(\S+)")]
    private static partial Regex WgKeyRegex();

    [GeneratedRegex(@"(?i)((?:socks5|socks4a?|https?|vless|vmess|trojan|hy2|hysteria2|tuic|ss|ssh)://[^:\s/@]+:)([^@\s/""']+)(@)")]
    private static partial Regex UriPasswordRegex();

    [GeneratedRegex(@"(?i)(Proxy-Authorization:\s*(?:Basic|Bearer)\s+)([^\r\n]+)")]
    private static partial Regex ProxyAuthRegex();

    [GeneratedRegex(@"(?i)(Bearer\s+)([A-Za-z0-9._\-~+/]+=*)")]
    private static partial Regex BearerTokenRegex();

    public static event Action<DiagnosticLogEntry>? EntryAdded;

    public static int ErrorCount
    {
        get
        {
            lock (Sync)
            {
                return Entries.Count(e => e.Severity == DiagnosticSeverity.Error);
            }
        }
    }

    public static int WarningCount
    {
        get
        {
            lock (Sync)
            {
                return Entries.Count(e => e.Severity == DiagnosticSeverity.Warning);
            }
        }
    }

    public static string GetLogFilePath()
    {
        string dir = !string.IsNullOrWhiteSpace(_customLogDirectory)
            ? _customLogDirectory!
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IpGuard", "Logs");
        return Path.Combine(dir, "ipguard.log");
    }

    public static void SetFileLogging(bool enabled, string? customLogDirectory = null)
    {
        lock (Sync)
        {
            _fileLoggingEnabled = enabled;
            if (!string.IsNullOrWhiteSpace(customLogDirectory))
            {
                _customLogDirectory = customLogDirectory;
            }
        }
    }

    public static string RedactSecrets(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return string.Empty;
        }

        string s = WgKeyRegex().Replace(text, "$1***");
        s = UriPasswordRegex().Replace(s, "$1***$3");
        s = ProxyAuthRegex().Replace(s, "$1***");
        s = BearerTokenRegex().Replace(s, "$1***");
        return s;
    }

    public static void LogInfo(string category, string message) =>
        Log(DiagnosticSeverity.Info, category, message);

    public static void LogWarn(string category, string message) =>
        Log(DiagnosticSeverity.Warning, category, message);

    public static void LogError(string category, string message) =>
        Log(DiagnosticSeverity.Error, category, message);

    public static void LogException(string category, Exception ex, string? context = null)
    {
        string prefix = string.IsNullOrWhiteSpace(context) ? string.Empty : $"{context}: ";
        string detail = $"{prefix}{ex.GetType().Name}: {ex.Message}";
        Log(DiagnosticSeverity.Error, category, detail);
    }

    public static void Log(DiagnosticSeverity severity, string category, string message)
    {
        string safeCat = string.IsNullOrWhiteSpace(category) ? "System" : category.Trim();
        string safeMsg = RedactSecrets(message).Trim();
        if (string.IsNullOrWhiteSpace(safeMsg))
        {
            return;
        }

        DiagnosticLogEntry entry = new(DateTime.Now, severity, safeCat, safeMsg);
        bool writeFile;
        string? logPath = null;

        lock (Sync)
        {
            Entries.Add(entry);
            if (Entries.Count > MaxEntries)
            {
                Entries.RemoveRange(0, Entries.Count - MaxEntries);
            }

            writeFile = _fileLoggingEnabled;
            if (writeFile)
            {
                logPath = GetLogFilePath();
            }
        }

        if (writeFile && !string.IsNullOrWhiteSpace(logPath))
        {
            TryAppendToFile(logPath, entry);
        }

        try
        {
            EntryAdded?.Invoke(entry);
        }
        catch
        {
            // Never let UI subscriber crash daemon logging.
        }
    }

    public static IReadOnlyList<DiagnosticLogEntry> Snapshot()
    {
        lock (Sync)
        {
            return [.. Entries];
        }
    }

    public static void Clear()
    {
        lock (Sync)
        {
            Entries.Clear();
        }
    }

    public static string ExportText()
    {
        IReadOnlyList<DiagnosticLogEntry> snap = Snapshot();
        StringBuilder sb = new();
        foreach (DiagnosticLogEntry e in snap)
        {
            sb.Append(e.TimestampLocal.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture))
              .Append(" [").Append(e.SeverityLabel).Append("] [")
              .Append(e.Category).Append("] ")
              .AppendLine(e.Message);
        }

        return sb.ToString();
    }

    private static void TryAppendToFile(string logPath, DiagnosticLogEntry entry)
    {
        try
        {
            string? dir = Path.GetDirectoryName(logPath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            FileInfo fi = new(logPath);
            if (fi.Exists && fi.Length > MaxLogFileBytes)
            {
                string rotated = logPath + ".old";
                if (File.Exists(rotated))
                {
                    File.Delete(rotated);
                }

                File.Move(logPath, rotated);
            }

            string line = $"{entry.TimestampLocal:yyyy-MM-dd HH:mm:ss} [{entry.SeverityLabel}] [{entry.Category}] {entry.Message}{Environment.NewLine}";
            File.AppendAllText(logPath, line, new UTF8Encoding(false));
        }
        catch
        {
            // Ignore file I/O failure during background logging.
        }
    }
}
