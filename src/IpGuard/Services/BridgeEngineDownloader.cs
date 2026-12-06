using System.IO.Compression;
using System.Net.Http;
using System.Security.Cryptography;

namespace IpGuard.Services;

/// <summary>
/// Downloads optional user-space bridge engines (awg-wireproxy for AmneziaWG/WireGuard and sing-box for
/// VLESS/VMess/Trojan/Hysteria2/SS/TUIC) into %LOCALAPPDATA%\IpGuard\Engines with SHA-256 verification.
/// </summary>
public static class BridgeEngineDownloader
{
    public const string AwgWireproxyVersion = "2.1.0";
    public const string AwgWireproxyZipUrl =
        $"https://github.com/bropines/awg-wireproxy/releases/download/v{AwgWireproxyVersion}/awg-wireproxy_{AwgWireproxyVersion}_windows_amd64.zip";
    public const string AwgWireproxyChecksumsUrl =
        $"https://github.com/bropines/awg-wireproxy/releases/download/v{AwgWireproxyVersion}/checksums.txt";

    public const string SingBoxVersion = "1.14.8";
    public const string SingBoxZipUrl =
        $"https://github.com/SagerNet/sing-box/releases/download/v{SingBoxVersion}/sing-box-{SingBoxVersion}-windows-amd64.zip";

    private static readonly HttpClient Client = new()
    {
        Timeout = TimeSpan.FromMinutes(2)
    };

    public static string GetEnginesDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IpGuard", "Engines");

    public static string GetAwgWireproxyPath()
    {
        string dir = GetEnginesDirectory();
        string primary = Path.Combine(dir, "awg-wireproxy.exe");
        if (File.Exists(primary))
        {
            return primary;
        }

        string alt = Path.Combine(dir, "wireproxy.exe");
        return File.Exists(alt) ? alt : primary;
    }

    public static string GetSingBoxPath() =>
        Path.Combine(GetEnginesDirectory(), "sing-box.exe");

    public static async Task<(bool Ok, string? ExePath, string Message)> EnsureAwgWireproxyAsync(CancellationToken ct = default)
    {
        string existing = GetAwgWireproxyPath();
        if (File.Exists(existing))
        {
            return (true, existing, "awg-wireproxy готов.");
        }

        return await DownloadAndExtractExeAsync(
            AwgWireproxyZipUrl,
            AwgWireproxyChecksumsUrl,
            $"awg-wireproxy_{AwgWireproxyVersion}_windows_amd64.zip",
            candidateNames: ["awg-wireproxy.exe", "wireproxy.exe"],
            targetFileName: "awg-wireproxy.exe",
            ct).ConfigureAwait(false);
    }

    public static async Task<(bool Ok, string? ExePath, string Message)> EnsureSingBoxAsync(CancellationToken ct = default)
    {
        string existing = GetSingBoxPath();
        if (File.Exists(existing))
        {
            return (true, existing, "sing-box готов.");
        }

        return await DownloadAndExtractExeAsync(
            SingBoxZipUrl,
            checksumsUrl: null,
            $"sing-box-{SingBoxVersion}-windows-amd64.zip",
            candidateNames: ["sing-box.exe"],
            targetFileName: "sing-box.exe",
            ct).ConfigureAwait(false);
    }

    private static async Task<(bool Ok, string? ExePath, string Message)> DownloadAndExtractExeAsync(
        string zipUrl,
        string? checksumsUrl,
        string zipAssetName,
        IReadOnlyList<string> candidateNames,
        string targetFileName,
        CancellationToken ct)
    {
        string enginesDir = GetEnginesDirectory();
        Directory.CreateDirectory(enginesDir);
        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuard_Engine_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string tempZip = Path.Combine(tempDir, zipAssetName);
        string destExe = Path.Combine(enginesDir, targetFileName);
        string tempDestExe = destExe + ".tmp";

        try
        {
            using (HttpRequestMessage req = new(HttpMethod.Get, zipUrl))
            {
                req.Headers.UserAgent.ParseAdd("IpGuard-EngineDownloader/1.2");
                using HttpResponseMessage resp = await Client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                resp.EnsureSuccessStatusCode();
                await using Stream netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                await using FileStream fs = File.Create(tempZip);
                await netStream.CopyToAsync(fs, ct).ConfigureAwait(false);
            }

            if (!string.IsNullOrWhiteSpace(checksumsUrl))
            {
                using HttpRequestMessage cReq = new(HttpMethod.Get, checksumsUrl);
                cReq.Headers.UserAgent.ParseAdd("IpGuard-EngineDownloader/1.2");
                using HttpResponseMessage cResp = await Client.SendAsync(cReq, ct).ConfigureAwait(false);
                if (cResp.IsSuccessStatusCode)
                {
                    string sums = await cResp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    string? expected = GitHubUpdateChecker.ExtractSha256ForAsset(sums, zipAssetName);
                    if (expected is null)
                    {
                        return (false, null, $"Не найдена SHA-256 запись для {zipAssetName}.");
                    }

                    await using FileStream fsCheck = File.OpenRead(tempZip);
                    string actual = Convert.ToHexString(await SHA256.HashDataAsync(fsCheck, ct).ConfigureAwait(false)).ToLowerInvariant();
                    if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
                    {
                        return (false, null, $"SHA-256 ядра {targetFileName} не совпала.");
                    }
                }
            }

            bool found = false;
            using (ZipArchive zip = ZipFile.OpenRead(tempZip))
            {
                foreach (ZipArchiveEntry entry in zip.Entries)
                {
                    string entryFile = Path.GetFileName(entry.FullName);
                    if (candidateNames.Any(n => string.Equals(n, entryFile, StringComparison.OrdinalIgnoreCase)))
                    {
                        entry.ExtractToFile(tempDestExe, overwrite: true);
                        File.Move(tempDestExe, destExe, overwrite: true);
                        found = true;
                        break;
                    }
                }
            }

            if (!found || !File.Exists(destExe))
            {
                return (false, null, $"В архиве не найден файл {targetFileName}.");
            }

            return (true, destExe, $"Ядро {targetFileName} скачано и готово.");
        }
        catch (Exception ex)
        {
            try
            {
                if (File.Exists(tempDestExe))
                {
                    File.Delete(tempDestExe);
                }
            }
            catch
            {
                // Ignore temp delete failure.
            }

            return (false, null, $"Ошибка загрузки {targetFileName}: {ex.Message}");
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
                // Ignore temp dir cleanup failure.
            }
        }
    }
}
