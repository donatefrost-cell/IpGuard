using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace IpGuard.Services;

/// <summary>
/// Downloads optional user-space bridge engines (awg-wireproxy for AmneziaWG/WireGuard and sing-box for
/// VLESS/VMess/Trojan/Hysteria2/SS/TUIC) with pinned fail-closed SHA-256 verification and protected ACL storage.
/// </summary>
public static class BridgeEngineDownloader
{
    public const string AwgWireproxyVersion = "2.1.0";
    public const string AwgWireproxyZipUrl =
        $"https://github.com/bropines/awg-wireproxy/releases/download/v{AwgWireproxyVersion}/awg-wireproxy_{AwgWireproxyVersion}_windows_amd64.zip";
    public const string AwgWireproxyChecksumsUrl =
        $"https://github.com/bropines/awg-wireproxy/releases/download/v{AwgWireproxyVersion}/checksums.txt";
    public const string AwgWireproxyExpectedSha256 = "6d86151aea7befce55ebb2a1b74e0ccaf553c4ae44f224a4e4ceb0c8362ebd40";

    public const string SingBoxVersion = "1.14.8";
    public const string SingBoxZipUrl =
        $"https://github.com/SagerNet/sing-box/releases/download/v{SingBoxVersion}/sing-box-{SingBoxVersion}-windows-amd64.zip";
    public const string SingBoxExpectedSha256 = "2d92eebbfe43cba7830eabac506309a97bf7ba6b2e8ba54543dc49baf3fb84f6";

    public const string WintunVersion = "0.14.1";
    public const string WintunZipUrl =
        $"https://www.wintun.net/builds/wintun-{WintunVersion}.zip";
    public const string WintunExpectedSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";

    private static HttpClient CreateDownloadHttpClient(string? proxyUrl, TimeSpan attemptTimeout)
    {
        bool hasProxy = !string.IsNullOrWhiteSpace(proxyUrl) && Uri.TryCreate(proxyUrl.Trim(), UriKind.Absolute, out _);
        SocketsHttpHandler handler = new()
        {
            ConnectTimeout = TimeSpan.FromSeconds(8),
            PooledConnectionLifetime = TimeSpan.FromMinutes(1),
            UseProxy = hasProxy,
            Proxy = hasProxy ? new WebProxy(proxyUrl!.Trim()) : null
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = attemptTimeout
        };
    }

    public static string GetEnginesDirectory() =>
        ElevationHelper.IsAdministrator()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "IpGuard", "Engines")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IpGuard", "Engines");

    public static string EnsureSecureEnginesDirectory()
    {
        string dir = GetEnginesDirectory();
        Directory.CreateDirectory(dir);

        if (ElevationHelper.IsAdministrator())
        {
            try
            {
                DirectoryInfo dirInfo = new(dir);
                DirectorySecurity security = dirInfo.GetAccessControl();
                security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

                SecurityIdentifier systemSid = new(WellKnownSidType.LocalSystemSid, null);
                SecurityIdentifier adminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
                SecurityIdentifier usersSid = new(WellKnownSidType.BuiltinUsersSid, null);

                security.AddAccessRule(new FileSystemAccessRule(
                    systemSid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));

                security.AddAccessRule(new FileSystemAccessRule(
                    adminsSid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));

                security.AddAccessRule(new FileSystemAccessRule(
                    usersSid,
                    FileSystemRights.ReadAndExecute,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));

                dirInfo.SetAccessControl(security);
            }
            catch
            {
                // Ignore ACL restriction errors on non-NTFS volumes.
            }
        }

        return dir;
    }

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

    public static string GetWintunDllPath() =>
        Path.Combine(GetEnginesDirectory(), "wintun.dll");

    public static async Task<(bool Ok, string? ExePath, string Message)> EnsureAwgWireproxyAsync(
        string? proxyUrl = null,
        CancellationToken ct = default)
    {
        string existing = GetAwgWireproxyPath();
        if (File.Exists(existing))
        {
            return (true, existing, "awg-wireproxy готов.");
        }

        return await DownloadAndExtractExeAsync(
            AwgWireproxyZipUrl,
            AwgWireproxyChecksumsUrl,
            AwgWireproxyExpectedSha256,
            $"awg-wireproxy_{AwgWireproxyVersion}_windows_amd64.zip",
            candidateNames: ["awg-wireproxy.exe", "wireproxy.exe"],
            targetFileName: "awg-wireproxy.exe",
            attemptTimeout: TimeSpan.FromSeconds(90),
            proxyUrl: proxyUrl,
            ct: ct).ConfigureAwait(false);
    }

    public static async Task<(bool Ok, string? ExePath, string Message)> EnsureSingBoxAsync(
        string? proxyUrl = null,
        CancellationToken ct = default)
    {
        string existing = GetSingBoxPath();
        if (File.Exists(existing))
        {
            return (true, existing, "sing-box готов.");
        }

        return await DownloadAndExtractExeAsync(
            SingBoxZipUrl,
            checksumsUrl: null,
            SingBoxExpectedSha256,
            $"sing-box-{SingBoxVersion}-windows-amd64.zip",
            candidateNames: ["sing-box.exe"],
            targetFileName: "sing-box.exe",
            attemptTimeout: TimeSpan.FromSeconds(90),
            proxyUrl: proxyUrl,
            ct: ct).ConfigureAwait(false);
    }

    public static async Task<(bool Ok, string? DllPath, string Message)> EnsureWintunAsync(
        string? proxyUrl = null,
        CancellationToken ct = default)
    {
        string existing = GetWintunDllPath();
        if (File.Exists(existing))
        {
            return (true, existing, "wintun.dll готов.");
        }

        return await DownloadAndExtractExeAsync(
            WintunZipUrl,
            checksumsUrl: null,
            WintunExpectedSha256,
            $"wintun-{WintunVersion}.zip",
            candidateNames: ["amd64/wintun.dll"],
            targetFileName: "wintun.dll",
            attemptTimeout: TimeSpan.FromSeconds(25),
            proxyUrl: proxyUrl,
            ct: ct).ConfigureAwait(false);
    }

    private static async Task<(bool Ok, string? ExePath, string Message)> DownloadAndExtractExeAsync(
        string zipUrl,
        string? checksumsUrl,
        string expectedSha256,
        string zipAssetName,
        IReadOnlyList<string> candidateNames,
        string targetFileName,
        TimeSpan attemptTimeout,
        string? proxyUrl,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(expectedSha256) || expectedSha256.Length != 64)
        {
            return (false, null, $"Отсутствует эталонная контрольная сумма SHA-256 для {targetFileName}.");
        }

        string enginesDir = EnsureSecureEnginesDirectory();
        string tempDir = Path.Combine(Path.GetTempPath(), "IpGuard_Engine_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string tempZip = Path.Combine(tempDir, zipAssetName);
        string destExe = Path.Combine(enginesDir, targetFileName);
        string tempDestExe = destExe + ".tmp";

        List<string?> proxyAttempts = [];
        if (!string.IsNullOrWhiteSpace(proxyUrl) && Uri.TryCreate(proxyUrl.Trim(), UriKind.Absolute, out _))
        {
            proxyAttempts.Add(proxyUrl.Trim());
        }

        // Direct fallback (never using stuck system WinINET/PAC proxy).
        proxyAttempts.Add(null);

        try
        {
            Exception? lastDownloadErr = null;
            string? winningProxy = null;
            bool downloaded = false;

            foreach (string? attemptProxy in proxyAttempts)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using HttpClient client = CreateDownloadHttpClient(attemptProxy, attemptTimeout);
                    using HttpRequestMessage req = new(HttpMethod.Get, zipUrl);
                    req.Headers.UserAgent.ParseAdd("IpGuard-EngineDownloader/1.2");
                    using HttpResponseMessage resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                    resp.EnsureSuccessStatusCode();
                    await using Stream netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                    await using FileStream fs = File.Create(tempZip);
                    await netStream.CopyToAsync(fs, ct).ConfigureAwait(false);

                    winningProxy = attemptProxy;
                    downloaded = true;
                    break;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    lastDownloadErr = ex;
                    try
                    {
                        if (File.Exists(tempZip))
                        {
                            File.Delete(tempZip);
                        }
                    }
                    catch
                    {
                        // Ignore partial zip cleanup failure.
                    }
                }
            }

            if (!downloaded)
            {
                throw lastDownloadErr ?? new HttpRequestException($"Не удалось скачать {zipAssetName}.");
            }

            string actualHash;
            await using (FileStream fsCheck = File.OpenRead(tempZip))
            {
                actualHash = Convert.ToHexString(await SHA256.HashDataAsync(fsCheck, ct).ConfigureAwait(false)).ToLowerInvariant();
            }

            if (!string.Equals(actualHash, expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                return (false, null, $"SHA-256 ядра {targetFileName} не совпала с эталоном.");
            }

            if (!string.IsNullOrWhiteSpace(checksumsUrl))
            {
                using HttpClient checksumClient = CreateDownloadHttpClient(winningProxy, attemptTimeout);
                using HttpRequestMessage cReq = new(HttpMethod.Get, checksumsUrl);
                cReq.Headers.UserAgent.ParseAdd("IpGuard-EngineDownloader/1.2");
                using HttpResponseMessage cResp = await checksumClient.SendAsync(cReq, ct).ConfigureAwait(false);
                if (!cResp.IsSuccessStatusCode)
                {
                    return (false, null, $"Не удалось скачать checksums.txt для {targetFileName} (HTTP {(int)cResp.StatusCode}).");
                }

                string sums = await cResp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                string? checksumsEntry = GitHubUpdateChecker.ExtractSha256ForAsset(sums, zipAssetName);
                if (checksumsEntry is null || !string.Equals(actualHash, checksumsEntry, StringComparison.OrdinalIgnoreCase))
                {
                    return (false, null, $"Контрольная сумма в checksums.txt для {targetFileName} не совпала.");
                }
            }

            bool found = false;
            using (ZipArchive zip = ZipFile.OpenRead(tempZip))
            {
                foreach (ZipArchiveEntry entry in zip.Entries)
                {
                    string normalizedPath = entry.FullName.Replace('\\', '/');
                    string entryFile = Path.GetFileName(normalizedPath);
                    bool matched = candidateNames.Any(candidate =>
                    {
                        string normalizedCandidate = candidate.Replace('\\', '/');
                        if (normalizedCandidate.Contains('/', StringComparison.Ordinal))
                        {
                            return normalizedPath.EndsWith("/" + normalizedCandidate, StringComparison.OrdinalIgnoreCase) ||
                                   string.Equals(normalizedPath, normalizedCandidate, StringComparison.OrdinalIgnoreCase);
                        }

                        return string.Equals(normalizedCandidate, entryFile, StringComparison.OrdinalIgnoreCase);
                    });

                    if (matched)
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
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return (false, null, $"Загрузка {targetFileName} отменена.");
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
