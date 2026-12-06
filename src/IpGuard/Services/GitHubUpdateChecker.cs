using System.IO.Compression;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;

namespace IpGuard.Services;

public sealed record UpdateCheckResult(
    bool Success,
    string CurrentVersion,
    string? LatestVersion,
    bool UpdateAvailable,
    string? ReleaseUrl,
    string? ZipDownloadUrl,
    string? Sha256SumsUrl,
    string? ReleaseNotes,
    string? ErrorMessage);

/// <summary>
/// Checks the GitHub repository releases for newer versions of IpGuard and downloads/verifies
/// updates into <c>staging\</c> without interrupting the running daemon.
/// </summary>
public sealed class GitHubUpdateChecker
{
    public const string RepoOwner = "donatefrost-cell";
    public const string RepoName = "IpGuard";
    private const string LatestReleaseApiUrl = $"https://api.github.com/repos/{RepoOwner}/{RepoName}/releases/latest";

    private static readonly HttpClient SharedHttpClient = new()
    {
        Timeout = TimeSpan.FromSeconds(15)
    };

    private static readonly HttpClient DownloadHttpClient = new()
    {
        Timeout = TimeSpan.FromMinutes(10)
    };

    private readonly Func<string, CancellationToken, Task<string?>> _httpGetStringAsync;
    private readonly Func<string, string, CancellationToken, Task> _httpDownloadFileAsync;

    public GitHubUpdateChecker(
        Func<string, CancellationToken, Task<string?>>? httpGetStringAsync = null,
        Func<string, string, CancellationToken, Task>? httpDownloadFileAsync = null)
    {
        _httpGetStringAsync = httpGetStringAsync ?? DefaultGetStringAsync;
        _httpDownloadFileAsync = httpDownloadFileAsync ?? DefaultDownloadFileAsync;
    }

    public static string GetCurrentAppVersion()
    {
        Assembly asm = typeof(GitHubUpdateChecker).Assembly;
        string? infoVer = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (TryNormalizeVersion(infoVer, out Version? v) && v is not null)
        {
            return $"{v.Major}.{v.Minor}.{Math.Max(0, v.Build)}";
        }

        Version? asmVer = asm.GetName().Version;
        return asmVer is not null
            ? $"{asmVer.Major}.{asmVer.Minor}.{Math.Max(0, asmVer.Build)}"
            : "1.0.0";
    }

    public static bool IsNewerVersion(string currentVersion, string? latestTag)
    {
        if (!TryNormalizeVersion(currentVersion, out Version? cur) || cur is null ||
            !TryNormalizeVersion(latestTag, out Version? lat) || lat is null)
        {
            return false;
        }

        return lat > cur;
    }

    public static string? ExtractSha256ForAsset(string? sha256SumsContent, string assetName)
    {
        if (string.IsNullOrWhiteSpace(sha256SumsContent) || string.IsNullOrWhiteSpace(assetName))
        {
            return null;
        }

        foreach (string rawLine in sha256SumsContent.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();
            string[] parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2 &&
                parts[0].Length == 64 &&
                string.Equals(Path.GetFileName(parts[^1].Trim('*')), assetName, StringComparison.OrdinalIgnoreCase))
            {
                return parts[0].ToLowerInvariant();
            }
        }

        return null;
    }

    public async Task<UpdateCheckResult> CheckLatestAsync(CancellationToken ct = default)
    {
        string current = GetCurrentAppVersion();
        try
        {
            string? json = await _httpGetStringAsync(LatestReleaseApiUrl, ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(json))
            {
                return new UpdateCheckResult(false, current, null, false, null, null, null, null, "GitHub не вернул информацию о релизе.");
            }

            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            string? tag = root.TryGetProperty("tag_name", out JsonElement tagEl) ? tagEl.GetString() : null;
            string? htmlUrl = root.TryGetProperty("html_url", out JsonElement urlEl) ? urlEl.GetString() : null;
            string? body = root.TryGetProperty("body", out JsonElement bodyEl) ? bodyEl.GetString() : null;

            string? zipUrl = null;
            string? shaUrl = null;
            if (root.TryGetProperty("assets", out JsonElement assetsEl) && assetsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement asset in assetsEl.EnumerateArray())
                {
                    string? name = asset.TryGetProperty("name", out JsonElement nEl) ? nEl.GetString() : null;
                    string? dlUrl = asset.TryGetProperty("browser_download_url", out JsonElement dEl) ? dEl.GetString() : null;
                    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(dlUrl))
                    {
                        continue;
                    }

                    if (name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) && zipUrl is null)
                    {
                        zipUrl = dlUrl;
                    }
                    else if (string.Equals(name, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                    {
                        shaUrl = dlUrl;
                    }
                }
            }

            string normalizedLatest = tag?.Trim().TrimStart('v', 'V') ?? string.Empty;
            bool available = IsNewerVersion(current, tag);
            return new UpdateCheckResult(true, current, normalizedLatest, available, htmlUrl, zipUrl, shaUrl, body, null);
        }
        catch (Exception ex)
        {
            return new UpdateCheckResult(false, current, null, false, null, null, null, null, $"Ошибка проверки обновлений: {ex.Message}");
        }
    }

    internal static bool IsAllowedGitHubUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) ||
            !Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) ||
            uri.Scheme != Uri.UriSchemeHttps)
        {
            return false;
        }

        string host = uri.Host;
        return host.Equals("github.com", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".github.com", StringComparison.OrdinalIgnoreCase) ||
               host.Equals("githubusercontent.com", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase);
    }

    public async Task<(bool Ok, string Message)> DownloadAndStageUpdateAsync(
        UpdateCheckResult update,
        string stagingDir,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(update.ZipDownloadUrl))
        {
            return (false, "В релизе на GitHub не найден zip-архив для скачивания.");
        }

        if (!IsAllowedGitHubUrl(update.ZipDownloadUrl) || !Uri.TryCreate(update.ZipDownloadUrl, UriKind.Absolute, out Uri? zipUri))
        {
            return (false, "Отклонена неподтверждённая ссылка скачивания.");
        }

        if (string.IsNullOrWhiteSpace(update.Sha256SumsUrl))
        {
            return (false, "В релизе отсутствует SHA256SUMS.txt — обновление отклонено из соображений безопасности.");
        }

        if (!IsAllowedGitHubUrl(update.Sha256SumsUrl))
        {
            return (false, "Отклонена неподтверждённая ссылка на SHA256SUMS.txt.");
        }

        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuard_Update_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string assetFileName = Path.GetFileName(zipUri.LocalPath);
        if (string.IsNullOrWhiteSpace(assetFileName))
        {
            assetFileName = "IpGuard-update.zip";
        }

        string tempZip = Path.Combine(tempDir, assetFileName);
        try
        {
            await _httpDownloadFileAsync(update.ZipDownloadUrl, tempZip, ct).ConfigureAwait(false);

            string? sumsText = await _httpGetStringAsync(update.Sha256SumsUrl, ct).ConfigureAwait(false);
            string? expectedHash = ExtractSha256ForAsset(sumsText, assetFileName);
            if (expectedHash is null)
            {
                return (false, $"Не удалось подтвердить SHA-256 для {assetFileName} в SHA256SUMS.txt.");
            }

            await using (FileStream fs = File.OpenRead(tempZip))
            {
                byte[] actualBytes = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
                string actualHash = Convert.ToHexString(actualBytes).ToLowerInvariant();
                if (!string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase))
                {
                    return (false, $"Контрольная сумма SHA-256 не совпала (ожидалось {expectedHash[..12]}..., получено {actualHash[..12]}...).");
                }
            }

            Directory.CreateDirectory(stagingDir);
            string fullStagingRoot = Path.GetFullPath(stagingDir);
            if (!fullStagingRoot.EndsWith(Path.DirectorySeparatorChar))
            {
                fullStagingRoot += Path.DirectorySeparatorChar;
            }

            int extracted = 0;
            using (ZipArchive archive = ZipFile.OpenRead(tempZip))
            {
                foreach (ZipArchiveEntry entry in archive.Entries)
                {
                    if (string.IsNullOrEmpty(entry.Name))
                    {
                        continue;
                    }

                    string normEntry = entry.FullName.Replace('\\', '/');
                    if (!normEntry.StartsWith("app/", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string relPath = normEntry["app/".Length..].Replace('/', Path.DirectorySeparatorChar);
                    string destPath = Path.GetFullPath(Path.Combine(fullStagingRoot, relPath));
                    if (!destPath.StartsWith(fullStagingRoot, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    Directory.CreateDirectory(Path.GetDirectoryName(destPath)!);
                    entry.ExtractToFile(destPath, overwrite: true);
                    extracted++;
                }
            }

            if (extracted == 0)
            {
                return (false, "Архив скачан, но не содержит файлов в папке app/.");
            }

            return (true, $"Версия v{update.LatestVersion} скачана, проверена по SHA-256 и готова в staging ({extracted} файл.). Перезапустите IpGuard через «Запустить IpGuard.bat».");
        }
        catch (Exception ex)
        {
            return (false, $"Ошибка скачивания обновления: {ex.Message}");
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
                // Ignore temp cleanup failure.
            }
        }
    }

    private static bool TryNormalizeVersion(string? raw, out Version? version)
    {
        version = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string clean = raw.Trim().TrimStart('v', 'V');
        int cut = clean.IndexOfAny(['+', '-']);
        if (cut >= 0)
        {
            clean = clean[..cut];
        }

        if (!Version.TryParse(clean, out Version? parsed))
        {
            return false;
        }

        version = new Version(parsed.Major, Math.Max(0, parsed.Minor), Math.Max(0, parsed.Build));
        return true;
    }

    private static async Task<string?> DefaultGetStringAsync(string url, CancellationToken ct)
    {
        using HttpRequestMessage req = new(HttpMethod.Get, url);
        req.Headers.UserAgent.ParseAdd("IpGuard-Updater/1.1");
        req.Headers.Accept.ParseAdd("application/vnd.github+json");
        using HttpResponseMessage resp = await SharedHttpClient.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            return null;
        }

        return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
    }

    private static async Task DefaultDownloadFileAsync(string url, string destinationPath, CancellationToken ct)
    {
        using HttpRequestMessage req = new(HttpMethod.Get, url);
        req.Headers.UserAgent.ParseAdd("IpGuard-Updater/1.2");
        using HttpResponseMessage resp = await DownloadHttpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using Stream netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using FileStream fs = File.Create(destinationPath);
        await netStream.CopyToAsync(fs, ct).ConfigureAwait(false);
    }
}
