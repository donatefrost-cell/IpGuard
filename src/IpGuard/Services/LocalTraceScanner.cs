using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace IpGuard.Services;

public enum TraceCategory
{
    Secret,
    Personal,
    Region
}

public sealed record TraceFinding(
    string SourcePath,
    string SourceLabel,
    int LineNumber,
    TraceCategory Category,
    string RuleName,
    string MaskedPreview,
    bool CanRemoveLine);

public sealed record TraceScanReport(
    int ScannedFilesCount,
    IReadOnlyList<TraceFinding> Findings,
    string Summary);

/// <summary>
/// 100% offline scanner inspecting local Claude Code memory files (<c>CLAUDE.md</c>, <c>memory/*.md</c>)
/// or user-selected chat export zip archives for leaked API keys, payment cards, phone numbers,
/// and explicit Russian locale/timezone markers without transmitting any data over the network.
/// </summary>
public static partial class LocalTraceScanner
{
    private const int MaxFindings = 200;
    private const int MaxZipEntriesScanned = 500;
    private const long MaxMarkdownFileBytes = 2 * 1024 * 1024;
    private const long MaxZipEntryBytes = 25 * 1024 * 1024;

    private sealed record TraceRule(
        string Name,
        TraceCategory Category,
        Regex Pattern,
        Func<Match, bool>? Validator = null,
        bool HeavySecretMask = false);

    private static readonly IReadOnlyList<TraceRule> Rules =
    [
        new("Приватный ключ", TraceCategory.Secret, PrivateKeyRegex(), HeavySecretMask: true),
        new("Anthropic API ключ", TraceCategory.Secret, AnthropicKeyRegex(), HeavySecretMask: true),
        new("OpenAI API ключ", TraceCategory.Secret, OpenAiKeyRegex(), HeavySecretMask: true),
        new("GitHub токен", TraceCategory.Secret, GitHubTokenRegex(), HeavySecretMask: true),
        new("AWS ключ", TraceCategory.Secret, AwsKeyRegex(), HeavySecretMask: true),
        new("Telegram Bot токен", TraceCategory.Secret, TelegramBotTokenRegex(), HeavySecretMask: true),
        new("Банковская карта", TraceCategory.Personal, CardNumberRegex(), Validator: m => IsValidLuhn(ExtractDigits(m.Value)), HeavySecretMask: true),
        new("Телефон (+7/8)", TraceCategory.Personal, RussianPhoneRegex(), HeavySecretMask: true),
        new("Регион / пояс РФ", TraceCategory.Region, RegionMarkerRegex(), HeavySecretMask: false)
    ];

    public static bool IsValidLuhn(string digitsOnly)
    {
        if (string.IsNullOrWhiteSpace(digitsOnly) || digitsOnly.Length < 13 || digitsOnly.Length > 19)
        {
            return false;
        }

        int sum = 0;
        bool alternate = false;
        for (int i = digitsOnly.Length - 1; i >= 0; i--)
        {
            char c = digitsOnly[i];
            if (c < '0' || c > '9')
            {
                return false;
            }

            int n = c - '0';
            if (alternate)
            {
                n *= 2;
                if (n > 9)
                {
                    n -= 9;
                }
            }

            sum += n;
            alternate = !alternate;
        }

        return sum > 0 && sum % 10 == 0;
    }

    public static TraceScanReport ScanLocalClaudeMemory(string? userProfileOverride = null)
    {
        string profileDir = !string.IsNullOrWhiteSpace(userProfileOverride)
            ? userProfileOverride
            : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        if (string.IsNullOrWhiteSpace(profileDir) || !Directory.Exists(profileDir))
        {
            return new TraceScanReport(0, [], "Папка профиля пользователя не найдена.");
        }

        string claudeRoot = Path.Combine(profileDir, ".claude");
        if (!Directory.Exists(claudeRoot))
        {
            return new TraceScanReport(0, [], "Папка ~/.claude не найдена (память Claude Code пока пуста).");
        }

        List<string> candidateFiles = [];
        string rootClaudeMd = Path.Combine(claudeRoot, "CLAUDE.md");
        if (File.Exists(rootClaudeMd))
        {
            candidateFiles.Add(rootClaudeMd);
        }

        string projectsDir = Path.Combine(claudeRoot, "projects");
        if (Directory.Exists(projectsDir))
        {
            foreach (string projectDir in Directory.EnumerateDirectories(projectsDir))
            {
                string projClaudeMd = Path.Combine(projectDir, "CLAUDE.md");
                if (File.Exists(projClaudeMd))
                {
                    candidateFiles.Add(projClaudeMd);
                }

                string memDir = Path.Combine(projectDir, "memory");
                if (Directory.Exists(memDir))
                {
                    foreach (string mdFile in Directory.EnumerateFiles(memDir, "*.md", SearchOption.TopDirectoryOnly))
                    {
                        candidateFiles.Add(mdFile);
                    }
                }
            }
        }

        List<TraceFinding> findings = [];
        int scanned = 0;
        foreach (string filePath in candidateFiles.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (findings.Count >= MaxFindings)
            {
                break;
            }

            try
            {
                FileInfo info = new(filePath);
                if (!info.Exists || info.Length > MaxMarkdownFileBytes)
                {
                    continue;
                }

                scanned++;
                string label = MakeFriendlyLabel(claudeRoot, filePath);
                string[] lines = File.ReadAllLines(filePath);
                ScanLines(filePath, label, lines, canRemoveLine: true, findings);
            }
            catch
            {
                // Skip unreadable file.
            }
        }

        return BuildReport(scanned, findings, "памяти Claude Code");
    }

    public static TraceScanReport ScanZipExport(string zipFilePath)
    {
        if (string.IsNullOrWhiteSpace(zipFilePath) || !File.Exists(zipFilePath))
        {
            return new TraceScanReport(0, [], "Выбранный zip-архив не найден.");
        }

        List<TraceFinding> findings = [];
        int scanned = 0;

        try
        {
            using ZipArchive archive = ZipFile.OpenRead(zipFilePath);
            int entriesVisited = 0;
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                if (findings.Count >= MaxFindings || entriesVisited >= MaxZipEntriesScanned)
                {
                    break;
                }

                if (string.IsNullOrEmpty(entry.Name) || entry.Length <= 0 || entry.Length > MaxZipEntryBytes)
                {
                    continue;
                }

                if (!entry.Name.EndsWith(".json", StringComparison.OrdinalIgnoreCase) &&
                    !entry.Name.EndsWith(".md", StringComparison.OrdinalIgnoreCase) &&
                    !entry.Name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                entriesVisited++;
                scanned++;
                using Stream rawStream = entry.Open();
                using BoundedReadStream bounded = new(rawStream, MaxZipEntryBytes);
                using StreamReader reader = new(bounded, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                List<string> lines = [];
                while (reader.ReadLine() is { } line)
                {
                    lines.Add(line);
                }

                ScanLines(zipFilePath, entry.FullName, lines, canRemoveLine: false, findings);
            }
        }
        catch (Exception ex)
        {
            return new TraceScanReport(scanned, findings, $"Не удалось прочитать архив: {ex.Message}");
        }

        return BuildReport(scanned, findings, Path.GetFileName(zipFilePath));
    }

    public static (bool Ok, string Message, string? BackupPath) RemoveFlaggedLine(
        string filePath,
        int oneBasedLineNumber,
        string? backupRoot = null)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return (false, "Файл не найден.", null);
        }

        if (!filePath.EndsWith(".md", StringComparison.OrdinalIgnoreCase) &&
            !filePath.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
        {
            return (false, "Безопасное удаление строк поддерживается только для .md и .txt файлов.", null);
        }

        try
        {
            List<string> lines = File.ReadAllLines(filePath).ToList();
            if (oneBasedLineNumber < 1 || oneBasedLineNumber > lines.Count)
            {
                return (false, "Строка уже изменена или удалена — повторите сканирование.", null);
            }

            string resolvedBackupRoot = !string.IsNullOrWhiteSpace(backupRoot)
                ? backupRoot
                : Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "IpGuard",
                    "TraceBackups");
            Directory.CreateDirectory(resolvedBackupRoot);

            string backupPath = Path.Combine(
                resolvedBackupRoot,
                $"{Path.GetFileNameWithoutExtension(filePath)}_{DateTime.Now:yyyyMMdd_HHmmss_fff}{Path.GetExtension(filePath)}");
            File.Copy(filePath, backupPath, overwrite: true);

            lines.RemoveAt(oneBasedLineNumber - 1);
            File.WriteAllLines(filePath, lines, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            return (true, $"Строка {oneBasedLineNumber} удалена из {Path.GetFileName(filePath)}. Копия: {backupPath}", backupPath);
        }
        catch (Exception ex)
        {
            return (false, $"Не удалось обновить файл: {ex.Message}", null);
        }
    }

    private static void ScanLines(
        string sourcePath,
        string sourceLabel,
        IReadOnlyList<string> lines,
        bool canRemoveLine,
        List<TraceFinding> findings)
    {
        for (int i = 0; i < lines.Count && findings.Count < MaxFindings; i++)
        {
            string line = lines[i];
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            foreach (TraceRule rule in Rules)
            {
                Match match = rule.Pattern.Match(line);
                if (!match.Success)
                {
                    continue;
                }

                if (rule.Validator is not null && !rule.Validator(match))
                {
                    continue;
                }

                string preview = BuildMaskedPreview(line, match, rule.HeavySecretMask);
                findings.Add(new TraceFinding(
                    sourcePath,
                    sourceLabel,
                    i + 1,
                    rule.Category,
                    rule.Name,
                    preview,
                    canRemoveLine));
                break; // Highest-priority rule wins per line to avoid duplicate noise.
            }
        }
    }

    private static string BuildMaskedPreview(string line, Match match, bool maskMatchedToken)
    {
        string trimmed = line.Trim();
        if (maskMatchedToken)
        {
            string val = match.Value;
            string masked = val.Length <= 8
                ? new string('*', val.Length)
                : $"{val[..4]}...{val[^2..]}";
            trimmed = trimmed.Replace(val, masked, StringComparison.Ordinal);
        }

        return trimmed.Length <= 110
            ? trimmed
            : trimmed[..107] + "...";
    }

    private static TraceScanReport BuildReport(int scannedFilesCount, List<TraceFinding> findings, string targetLabel)
    {
        if (scannedFilesCount == 0)
        {
            return new TraceScanReport(0, findings, $"Файлы в {targetLabel} не найдены.");
        }

        if (findings.Count == 0)
        {
            return new TraceScanReport(scannedFilesCount, findings, $"Проверено файлов ({targetLabel}): {scannedFilesCount}. Рискованных следов не найдено.");
        }

        int secrets = findings.Count(f => f.Category == TraceCategory.Secret);
        int personal = findings.Count(f => f.Category == TraceCategory.Personal);
        int region = findings.Count(f => f.Category == TraceCategory.Region);
        return new TraceScanReport(
            scannedFilesCount,
            findings,
            $"Проверено файлов: {scannedFilesCount}. Найдено: ключи/секреты={secrets}, личное={personal}, регион/РФ={region}.");
    }

    private static string MakeFriendlyLabel(string claudeRoot, string fullPath)
    {
        string rel = Path.GetRelativePath(claudeRoot, fullPath);
        return string.IsNullOrWhiteSpace(rel) ? Path.GetFileName(fullPath) : rel;
    }

    private static string ExtractDigits(string s)
    {
        StringBuilder sb = new(s.Length);
        foreach (char c in s)
        {
            if (c >= '0' && c <= '9')
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }

    private sealed class BoundedReadStream(Stream inner, long maxBytes) : Stream
    {
        private long _totalRead;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _totalRead; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            long remaining = maxBytes - _totalRead;
            if (remaining <= 0)
            {
                return 0;
            }

            int capped = (int)Math.Min(count, remaining);
            int read = inner.Read(buffer, offset, capped);
            _totalRead += read;
            return read;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [GeneratedRegex(@"-----BEGIN [A-Z ]*PRIVATE KEY-----")]
    private static partial Regex PrivateKeyRegex();

    [GeneratedRegex(@"sk-ant-[A-Za-z0-9_\-]{20,}")]
    private static partial Regex AnthropicKeyRegex();

    [GeneratedRegex(@"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{28,}")]
    private static partial Regex OpenAiKeyRegex();

    [GeneratedRegex(@"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")]
    private static partial Regex GitHubTokenRegex();

    [GeneratedRegex(@"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")]
    private static partial Regex AwsKeyRegex();

    [GeneratedRegex(@"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b")]
    private static partial Regex TelegramBotTokenRegex();

    [GeneratedRegex(@"(?<!\d)(?:\d{4}[ \-]?){3}\d{4}(?!\d)")]
    private static partial Regex CardNumberRegex();

    [GeneratedRegex(@"(?<!\d)(?:\+7|8)[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}(?!\d)")]
    private static partial Regex RussianPhoneRegex();

    [GeneratedRegex(@"(?i)(?:Europe/Moscow|UTC\+3|GMT\+3|\bМСК\b|\bМосква\b|\bМосквы\b|\bМоскве\b|\bСанкт-Петербург|\bРоссия\b|\bРоссии\b|\bСбербанк|\bТинькофф|\bТ-Банк|\bГосуслуг|\bЯндекс)")]
    private static partial Regex RegionMarkerRegex();
}
