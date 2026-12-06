using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using IpGuard.Models;

namespace IpGuard.Services;

/// <summary>
/// Manages an optional local loopback proxy bridge (127.0.0.1:&lt;port&gt;) backed by
/// awg-wireproxy (AmneziaWG/WireGuard), sing-box (VLESS/VMess/Trojan/Hysteria2/SS/TUIC),
/// built-in OpenSSH dynamic SOCKS5, or built-in authenticated HTTP/SOCKS5 forwarding.
/// </summary>
public sealed class LocalVpsBridgeManager : IDisposable
{
    private readonly object _sync = new();
    private CancellationTokenSource? _runCts;
    private TcpListener? _listener;
    private Task? _acceptLoopTask;
    private Process? _engineProcess;
    private string? _tempRunDir;

    public bool IsRunning { get; private set; }
    public int ListenPort { get; private set; }
    public string? LocalHttpProxyUrl => IsRunning && ListenPort > 0 ? $"http://127.0.0.1:{ListenPort}" : null;
    public string? ActiveProfileId { get; private set; }
    public string? ActiveProfileName { get; private set; }
    public string? LastBridgeExitIp { get; private set; }
    public VpnGeoProfile? LastBridgeGeo { get; private set; }

    public event Action? StateChanged;

    public async Task<(bool Ok, string? ExitIp, string Message)> StartAsync(VpsBridgeProfile profile, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(profile);

        string decrypted = VpsConfigParser.UnprotectSecret(profile.EncryptedPayloadBase64);
        if (!VpsConfigParser.TryParse(decrypted, out ParsedVpsConfig? parsed, out string? parseErr) || parsed is null)
        {
            return (false, null, parseErr ?? "Не удалось расшифровать или разобрать профиль моста.");
        }

        Stop();

        string runDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "IpGuard",
            "BridgeRun",
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(runDir);

        int httpPort = AllocateFreeLoopbackPort();
        int socksPort = AllocateFreeLoopbackPort(exclude: httpPort);

        CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        bool started = false;
        string? startErr = null;

        try
        {
            switch (parsed.Kind)
            {
                case VpsBridgeKind.AmneziaWg:
                case VpsBridgeKind.WireGuard:
                {
                    (bool dlOk, string? awgExe, string dlMsg) = await BridgeEngineDownloader.EnsureAwgWireproxyAsync(ct).ConfigureAwait(false);
                    if (!dlOk || string.IsNullOrWhiteSpace(awgExe))
                    {
                        startErr = dlMsg;
                        break;
                    }

                    string wgConfPath = Path.Combine(runDir, "wg.conf");
                    string proxyConfPath = Path.Combine(runDir, "wireproxy.conf");
                    await File.WriteAllTextAsync(wgConfPath, parsed.ExtractedWgConf!, new UTF8Encoding(false), ct).ConfigureAwait(false);
                    await File.WriteAllTextAsync(proxyConfPath, VpsConfigParser.BuildAwgWireproxyConfig(wgConfPath, httpPort, socksPort), new UTF8Encoding(false), ct).ConfigureAwait(false);

                    Process proc = SpawnEngineProcess(awgExe, $"-c \"{proxyConfPath}\"", runDir);
                    bool listening = await WaitForPortAsync(httpPort, proc, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
                    if (!listening)
                    {
                        SafeKillProcess(proc);
                        startErr = "awg-wireproxy не открыл локальный порт (проверьте параметры Endpoint и ключи конфига).";
                        break;
                    }

                    lock (_sync)
                    {
                        _engineProcess = proc;
                        _runCts = cts;
                        _tempRunDir = runDir;
                        ListenPort = httpPort;
                        ActiveProfileId = profile.Id;
                        ActiveProfileName = profile.Name;
                        IsRunning = true;
                    }
                    started = true;
                    break;
                }

                case VpsBridgeKind.SingBoxUri:
                {
                    (bool dlOk, string? sbExe, string dlMsg) = await BridgeEngineDownloader.EnsureSingBoxAsync(ct).ConfigureAwait(false);
                    if (!dlOk || string.IsNullOrWhiteSpace(sbExe))
                    {
                        startErr = dlMsg;
                        break;
                    }

                    string sbConfPath = Path.Combine(runDir, "sing-box.json");
                    string sbJson = VpsConfigParser.BuildSingBoxRuntimeConfigJson(parsed.SingBoxOutboundJson!, httpPort);
                    await File.WriteAllTextAsync(sbConfPath, sbJson, new UTF8Encoding(false), ct).ConfigureAwait(false);

                    Process proc = SpawnEngineProcess(sbExe, $"run -c \"{sbConfPath}\"", runDir);
                    bool listening = await WaitForPortAsync(httpPort, proc, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
                    if (!listening)
                    {
                        SafeKillProcess(proc);
                        startErr = "sing-box не смог запустить туннель (проверьте ключ/ссылку).";
                        break;
                    }

                    lock (_sync)
                    {
                        _engineProcess = proc;
                        _runCts = cts;
                        _tempRunDir = runDir;
                        ListenPort = httpPort;
                        ActiveProfileId = profile.Id;
                        ActiveProfileName = profile.Name;
                        IsRunning = true;
                    }
                    started = true;
                    break;
                }

                case VpsBridgeKind.HttpProxy:
                case VpsBridgeKind.Socks5Proxy:
                {
                    StartLoopbackAdapterLocked(parsed.ProxyUri!, httpPort, runDir, profile.Id, profile.Name, proc: null, cts);
                    started = true;
                    break;
                }

                case VpsBridgeKind.SshTunnel:
                {
                    SshBridgeSpec spec = parsed.SshSpec!;
                    string sshExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "OpenSSH", "ssh.exe");
                    if (!File.Exists(sshExe))
                    {
                        startErr = "Встроенный клиент OpenSSH (ssh.exe) не найден в Windows.";
                        break;
                    }

                    StringBuilder args = new();
                    args.Append($"-N -D 127.0.0.1:{socksPort} -o ExitOnForwardFailure=yes -o BatchMode=yes -o ServerAliveInterval=15 -o StrictHostKeyChecking=accept-new -p {spec.Port} ");
                    if (!string.IsNullOrWhiteSpace(spec.PrivateKeyPath))
                    {
                        args.Append($"-i \"{spec.PrivateKeyPath}\" ");
                    }

                    args.Append($"{spec.Username}@{spec.Host}");
                    Process proc = SpawnEngineProcess(sshExe, args.ToString(), runDir);
                    bool listening = await WaitForPortAsync(socksPort, proc, TimeSpan.FromSeconds(8), ct).ConfigureAwait(false);
                    if (!listening)
                    {
                        SafeKillProcess(proc);
                        startErr = "SSH-туннель не подключился (проверьте IP, логин и SSH-ключ).";
                        break;
                    }

                    Uri localSocks = new($"socks5://127.0.0.1:{socksPort}");
                    StartLoopbackAdapterLocked(localSocks, httpPort, runDir, profile.Id, profile.Name, proc, cts);
                    started = true;
                    break;
                }
            }
        }
        catch (Exception ex)
        {
            startErr = $"Ошибка запуска моста: {ex.Message}";
        }

        if (!started)
        {
            cts.Dispose();
            TryDeleteDirectory(runDir);
            StateChanged?.Invoke();
            return (false, null, startErr ?? "Не удалось запустить мост VPS.");
        }

        IpCheckResult check = await CheckBridgeExternalIpAsync(ct).ConfigureAwait(false);
        StateChanged?.Invoke();
        if (check.Success && !string.IsNullOrWhiteSpace(check.DetectedIp))
        {
            return (true, check.DetectedIp, $"Мост активен (127.0.0.1:{ListenPort}) • внешний IP: {check.DetectedIp}");
        }

        return (true, null, $"Мост запущен (127.0.0.1:{ListenPort}), но внешний IP пока не ответил: {check.ErrorMessage ?? "проверьте соединение"}.");
    }

    public Task<int> StartLoopbackForwarderForTestAsync(Uri upstreamProxyUri, CancellationToken ct = default)
    {
        Stop();
        int httpPort = AllocateFreeLoopbackPort();
        CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        StartLoopbackAdapterLocked(upstreamProxyUri, httpPort, tempDir: null, "test", "Test", proc: null, cts);
        return Task.FromResult(httpPort);
    }

    public async Task<IpCheckResult> CheckBridgeExternalIpAsync(CancellationToken ct = default)
    {
        string? proxyUrl = LocalHttpProxyUrl;
        if (!IsRunning || string.IsNullOrWhiteSpace(proxyUrl))
        {
            return IpCheckResult.Fail("Мост VPS сейчас не запущен.", endpoint: null, latencyMs: 0);
        }

        Stopwatch sw = Stopwatch.StartNew();
        using HttpClientHandler handler = new()
        {
            Proxy = new WebProxy(proxyUrl),
            UseProxy = true
        };
        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(7)
        };

        string[] endpoints = ["https://api4.ipify.org", "https://checkip.amazonaws.com"];
        string? lastErr = null;
        foreach (string ep in endpoints)
        {
            try
            {
                string raw = (await client.GetStringAsync(ep, ct).ConfigureAwait(false)).Trim();
                if (IPAddress.TryParse(raw, out IPAddress? parsed) &&
                    parsed.AddressFamily == AddressFamily.InterNetwork)
                {
                    string ip = parsed.ToString();
                    LastBridgeExitIp = ip;
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            VpnGeoProfile? geo = await GeoIpLookup.LookupAsync(ip, CancellationToken.None).ConfigureAwait(false);
                            if (geo is not null)
                            {
                                LastBridgeGeo = geo;
                                StateChanged?.Invoke();
                            }
                        }
                        catch
                        {
                            // Ignore background GeoIP lookup error.
                        }
                    }, CancellationToken.None);

                    StateChanged?.Invoke();
                    return IpCheckResult.Ok(ip, ep, sw.ElapsedMilliseconds);
                }
            }
            catch (Exception ex)
            {
                lastErr = ex.Message;
            }
        }

        return IpCheckResult.Fail($"Нет выхода через мост ({lastErr ?? "таймаут"}).", endpoint: null, latencyMs: sw.ElapsedMilliseconds);
    }

    public void Stop()
    {
        Process? proc;
        TcpListener? listener;
        CancellationTokenSource? cts;
        string? runDir;

        lock (_sync)
        {
            proc = _engineProcess;
            _engineProcess = null;
            listener = _listener;
            _listener = null;
            cts = _runCts;
            _runCts = null;
            runDir = _tempRunDir;
            _tempRunDir = null;

            IsRunning = false;
            ListenPort = 0;
            ActiveProfileId = null;
            ActiveProfileName = null;
            LastBridgeExitIp = null;
            LastBridgeGeo = null;
        }

        try { cts?.Cancel(); } catch { }
        try { listener?.Stop(); } catch { }
        SafeKillProcess(proc);
        try { cts?.Dispose(); } catch { }
        TryDeleteDirectory(runDir);
        StateChanged?.Invoke();
    }

    public void Dispose() => Stop();

    private void StartLoopbackAdapterLocked(
        Uri upstreamProxyUri,
        int httpPort,
        string? tempDir,
        string profileId,
        string profileName,
        Process? proc,
        CancellationTokenSource cts)
    {
        TcpListener listener = new(IPAddress.Loopback, httpPort);
        listener.Start();

        lock (_sync)
        {
            _engineProcess = proc;
            _listener = listener;
            _runCts = cts;
            _tempRunDir = tempDir;
            ListenPort = httpPort;
            ActiveProfileId = profileId;
            ActiveProfileName = profileName;
            IsRunning = true;
            _acceptLoopTask = Task.Run(() => AcceptLoopAsync(listener, upstreamProxyUri, cts.Token), cts.Token);
        }
    }

    private static async Task AcceptLoopAsync(TcpListener listener, Uri upstreamProxyUri, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                if (ct.IsCancellationRequested)
                {
                    break;
                }

                continue;
            }

            _ = Task.Run(() => HandleProxyClientAsync(client, upstreamProxyUri, ct), ct);
        }
    }

    private static async Task HandleProxyClientAsync(TcpClient client, Uri upstreamUri, CancellationToken ct)
    {
        using TcpClient ownedClient = client;
        ownedClient.NoDelay = true;
        using NetworkStream clientStream = ownedClient.GetStream();

        byte[] headerBuf = new byte[16384];
        int filled = 0;
        int headerEnd = -1;

        try
        {
            while (filled < headerBuf.Length)
            {
                int read = await clientStream.ReadAsync(headerBuf.AsMemory(filled), ct).ConfigureAwait(false);
                if (read <= 0)
                {
                    return;
                }

                filled += read;
                headerEnd = IndexOfDoubleCrlf(headerBuf, filled);
                if (headerEnd >= 0)
                {
                    break;
                }
            }

            if (headerEnd < 0)
            {
                return;
            }

            string headerText = Encoding.ASCII.GetString(headerBuf, 0, headerEnd);
            int firstCrlf = headerText.IndexOf("\r\n", StringComparison.Ordinal);
            string requestLine = firstCrlf >= 0 ? headerText[..firstCrlf] : headerText;
            string[] parts = requestLine.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                return;
            }

            string method = parts[0];
            string target = parts[1];
            bool isConnect = string.Equals(method, "CONNECT", StringComparison.OrdinalIgnoreCase);

            string targetHost;
            int targetPort;
            if (isConnect)
            {
                int colon = target.LastIndexOf(':');
                targetHost = colon > 0 ? target[..colon].Trim('[', ']') : target;
                targetPort = colon > 0 && int.TryParse(target[(colon + 1)..], out int p) ? p : 443;
            }
            else if (Uri.TryCreate(target, UriKind.Absolute, out Uri? absUri) && !string.IsNullOrWhiteSpace(absUri.Host))
            {
                targetHost = absUri.Host;
                targetPort = absUri.Port > 0 ? absUri.Port : (absUri.Scheme == "https" ? 443 : 80);
            }
            else
            {
                return;
            }

            using TcpClient upstream = new() { NoDelay = true };
            await upstream.ConnectAsync(upstreamUri.Host, upstreamUri.Port, ct).ConfigureAwait(false);
            using NetworkStream upStream = upstream.GetStream();

            int bodyOffset = headerEnd + 4;
            int trailingBodyLen = filled - bodyOffset;

            if (upstreamUri.Scheme.StartsWith("socks", StringComparison.OrdinalIgnoreCase))
            {
                await ConnectUpstreamSocks5Async(upStream, upstreamUri, targetHost, targetPort, ct).ConfigureAwait(false);

                if (isConnect)
                {
                    await clientStream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), ct).ConfigureAwait(false);
                }
                else
                {
                    await upStream.WriteAsync(headerBuf.AsMemory(0, filled), ct).ConfigureAwait(false);
                    trailingBodyLen = 0;
                }
            }
            else
            {
                string rewritten = InjectUpstreamProxyAuthHeader(headerText, upstreamUri);
                byte[] outBytes = Encoding.ASCII.GetBytes(rewritten + "\r\n\r\n");
                await upStream.WriteAsync(outBytes, ct).ConfigureAwait(false);
            }

            if (trailingBodyLen > 0)
            {
                await upStream.WriteAsync(headerBuf.AsMemory(bodyOffset, trailingBodyLen), ct).ConfigureAwait(false);
            }

            await Task.WhenAny(
                clientStream.CopyToAsync(upStream, ct),
                upStream.CopyToAsync(clientStream, ct)).ConfigureAwait(false);
        }
        catch
        {
            // Close client gracefully on upstream failure.
        }
    }

    private static string InjectUpstreamProxyAuthHeader(string rawHeaders, Uri upstreamUri)
    {
        if (string.IsNullOrWhiteSpace(upstreamUri.UserInfo))
        {
            return rawHeaders;
        }

        string[] creds = upstreamUri.UserInfo.Split(':', 2);
        string user = Uri.UnescapeDataString(creds[0]);
        string pass = creds.Length > 1 ? Uri.UnescapeDataString(creds[1]) : string.Empty;
        string basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{pass}"));
        return $"{rawHeaders}\r\nProxy-Authorization: Basic {basic}";
    }

    private static async Task ConnectUpstreamSocks5Async(
        NetworkStream s,
        Uri socksUri,
        string destHost,
        int destPort,
        CancellationToken ct)
    {
        bool hasCreds = !string.IsNullOrWhiteSpace(socksUri.UserInfo);
        byte[] greeting = hasCreds ? [0x05, 0x02, 0x00, 0x02] : [0x05, 0x01, 0x00];
        await s.WriteAsync(greeting, ct).ConfigureAwait(false);

        byte[] methodResp = new byte[2];
        await s.ReadExactlyAsync(methodResp, ct).ConfigureAwait(false);
        if (methodResp[0] != 0x05)
        {
            throw new IOException("Invalid SOCKS5 greeting.");
        }

        if (methodResp[1] == 0x02)
        {
            if (!hasCreds)
            {
                throw new IOException("SOCKS5 proxy requested authentication.");
            }

            string[] creds = socksUri.UserInfo.Split(':', 2);
            byte[] uBytes = Encoding.UTF8.GetBytes(Uri.UnescapeDataString(creds[0]));
            byte[] pBytes = Encoding.UTF8.GetBytes(creds.Length > 1 ? Uri.UnescapeDataString(creds[1]) : string.Empty);
            byte[] authReq = new byte[3 + uBytes.Length + pBytes.Length];
            authReq[0] = 0x01;
            authReq[1] = (byte)Math.Min(255, uBytes.Length);
            Buffer.BlockCopy(uBytes, 0, authReq, 2, authReq[1]);
            authReq[2 + authReq[1]] = (byte)Math.Min(255, pBytes.Length);
            Buffer.BlockCopy(pBytes, 0, authReq, 3 + authReq[1], authReq[2 + authReq[1]]);

            await s.WriteAsync(authReq, ct).ConfigureAwait(false);
            byte[] authResp = new byte[2];
            await s.ReadExactlyAsync(authResp, ct).ConfigureAwait(false);
            if (authResp[1] != 0x00)
            {
                throw new IOException("SOCKS5 authentication failed.");
            }
        }
        else if (methodResp[1] != 0x00)
        {
            throw new IOException("SOCKS5 rejected auth methods.");
        }

        byte[] hostBytes = Encoding.ASCII.GetBytes(destHost);
        byte[] req = new byte[7 + hostBytes.Length];
        req[0] = 0x05;
        req[1] = 0x01; // CONNECT
        req[2] = 0x00;
        req[3] = 0x03; // DOMAINNAME -> resolves DNS remotely on the VPS
        req[4] = (byte)Math.Min(255, hostBytes.Length);
        Buffer.BlockCopy(hostBytes, 0, req, 5, req[4]);
        req[5 + req[4]] = (byte)(destPort >> 8);
        req[6 + req[4]] = (byte)(destPort & 0xFF);

        await s.WriteAsync(req, ct).ConfigureAwait(false);

        byte[] head = new byte[4];
        await s.ReadExactlyAsync(head, ct).ConfigureAwait(false);
        if (head[1] != 0x00)
        {
            throw new IOException($"SOCKS5 CONNECT failed with code {head[1]}.");
        }

        int addrLen = head[3] switch
        {
            0x01 => 4,
            0x04 => 16,
            0x03 => await ReadSingleByteLengthAsync(s, ct).ConfigureAwait(false),
            _ => throw new IOException("Unknown SOCKS5 ATYP.")
        };
        byte[] skip = new byte[addrLen + 2];
        await s.ReadExactlyAsync(skip, ct).ConfigureAwait(false);
    }

    private static async Task<int> ReadSingleByteLengthAsync(NetworkStream s, CancellationToken ct)
    {
        byte[] lenBuf = new byte[1];
        await s.ReadExactlyAsync(lenBuf, ct).ConfigureAwait(false);
        return lenBuf[0];
    }

    private static int IndexOfDoubleCrlf(byte[] buf, int length)
    {
        for (int i = 0; i <= length - 4; i++)
        {
            if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
            {
                return i;
            }
        }

        return -1;
    }

    private static Process SpawnEngineProcess(string exePath, string args, string workDir)
    {
        ProcessStartInfo psi = new()
        {
            FileName = exePath,
            Arguments = args,
            WorkingDirectory = workDir,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        return Process.Start(psi) ?? throw new InvalidOperationException($"Не удалось запустить {Path.GetFileName(exePath)}.");
    }

    private static async Task<bool> WaitForPortAsync(int port, Process proc, TimeSpan timeout, CancellationToken ct)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
        {
            if (proc.HasExited)
            {
                return false;
            }

            try
            {
                using TcpClient probe = new();
                await probe.ConnectAsync(IPAddress.Loopback, port, ct).ConfigureAwait(false);
                return true;
            }
            catch
            {
                await Task.Delay(120, ct).ConfigureAwait(false);
            }
        }

        return false;
    }

    private static int AllocateFreeLoopbackPort(int exclude = 0)
    {
        for (int attempt = 0; attempt < 5; attempt++)
        {
            using TcpListener probe = new(IPAddress.Loopback, 0);
            probe.Start();
            int port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            if (port != exclude)
            {
                return port;
            }
        }

        using TcpListener fallback = new(IPAddress.Loopback, 0);
        fallback.Start();
        int res = ((IPEndPoint)fallback.LocalEndpoint).Port;
        fallback.Stop();
        return res;
    }

    private static void SafeKillProcess(Process? proc)
    {
        if (proc is null)
        {
            return;
        }

        try
        {
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // Ignore already-exited or permission race.
        }
        finally
        {
            proc.Dispose();
        }
    }

    private static void TryDeleteDirectory(string? dir)
    {
        if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
        {
            return;
        }

        try
        {
            Directory.Delete(dir, recursive: true);
        }
        catch
        {
            // Ignore locked temp file cleanup failure.
        }
    }
}
