using System.Buffers;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json.Nodes;
using IpGuard.Models;

namespace IpGuard.Services;

/// <summary>
/// Manages an optional local loopback proxy bridge (127.0.0.1:&lt;port&gt;) backed by
/// awg-wireproxy (AmneziaWG/WireGuard), sing-box (VLESS/VMess/Trojan/Hysteria2/SS/TUIC),
/// built-in OpenSSH dynamic SOCKS5, or built-in authenticated HTTP/SOCKS5 forwarding.
/// </summary>
public sealed class LocalVpsBridgeManager : IDisposable
{
    public const int PreferredHttpPort = 10808;
    public const int PreferredSocksPort = 10809;

    private const int MaxConcurrentProxyClients = 512;

    private readonly object _sync = new();
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);
    private readonly SemaphoreSlim _proxySlots = new(MaxConcurrentProxyClients, MaxConcurrentProxyClients);
    private CancellationTokenSource? _activeOpCts;
    private bool _isRunning;
    private bool _isTunActive;
    private CancellationTokenSource? _runCts;
    private TcpListener? _listener;
    private TcpListener? _socksListener;
    private Task? _acceptLoopTask;
    private Task? _socksAcceptLoopTask;
    private Process? _engineProcess;
    private Process? _tunProcess;
    private string? _tempRunDir;
    private string? _tunRunDir;
    private Uri? _activeUpstreamProxyUri;

    public LocalVpsBridgeManager()
    {
        CleanupStaleRunDirectories();
    }

    public bool IsRunning
    {
        get
        {
            lock (_sync)
            {
                return _isRunning && (_engineProcess is null || !SafeHasExited(_engineProcess));
            }
        }
    }
    public bool IsTunActive
    {
        get
        {
            lock (_sync)
            {
                return _isTunActive && _tunProcess is not null && !SafeHasExited(_tunProcess);
            }
        }
    }
    public int ListenPort { get; private set; }
    public int SocksListenPort { get; private set; }
    public string? LocalHttpProxyUrl => IsRunning && ListenPort > 0 ? $"http://127.0.0.1:{ListenPort}" : null;
    public string? LocalSocksProxyUrl => IsRunning && SocksListenPort > 0 ? $"socks5://127.0.0.1:{SocksListenPort}" : null;
    public string? ActiveProfileId { get; private set; }
    public string? ActiveProfileName { get; private set; }
    public string? ActiveEndpointHost { get; private set; }
    public VpsBridgeKind? ActiveKind { get; private set; }
    public string ActiveTunInterfaceName { get; private set; } = "LocalNet";
    public string? LastTunError { get; private set; }
    public string? LastBridgeExitIp { get; private set; }
    public VpnGeoProfile? LastBridgeGeo { get; private set; }

    public event Action? StateChanged;
    public event Action<string, string>? DiagnosticLogged;

    private void EmitDiagnostic(string severity, string message)
    {
        DiagnosticSeverity sev = severity.Equals("Error", StringComparison.OrdinalIgnoreCase)
            ? DiagnosticSeverity.Error
            : (severity.Equals("Warning", StringComparison.OrdinalIgnoreCase) ? DiagnosticSeverity.Warning : DiagnosticSeverity.Info);
        AppDiagnosticsLog.Log(sev, "Bridge", message);
        try
        {
            DiagnosticLogged?.Invoke(severity, message);
        }
        catch
        {
            // Ignore listener failure.
        }
    }

    public async Task<(bool Ok, string? ExitIp, string Message)> StartAsync(VpsBridgeProfile profile, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(profile);

        string decrypted = VpsConfigParser.UnprotectSecret(profile.EncryptedPayloadBase64);
        if (!VpsConfigParser.TryParse(decrypted, out ParsedVpsConfig? parsed, out string? parseErr) || parsed is null)
        {
            return (false, null, parseErr ?? "Не удалось расшифровать или разобрать профиль моста.");
        }

        CancellationTokenSource opCts = BeginActiveOperation(ct);
        CancellationToken opToken = opCts.Token;
        string? preDownloadedAwgExe = null;
        string? preDownloadedSbExe = null;
        try
        {
            // Network engine downloads run outside _lifecycleLock so StopAsync() can cancel immediately.
            switch (parsed.Kind)
            {
                case VpsBridgeKind.AmneziaWg:
                case VpsBridgeKind.WireGuard:
                {
                    (bool dlOk, string? awgExe, string dlMsg) = await BridgeEngineDownloader
                        .EnsureAwgWireproxyAsync(ct: opToken)
                        .ConfigureAwait(false);
                    if (!dlOk || string.IsNullOrWhiteSpace(awgExe))
                    {
                        return (false, null, dlMsg);
                    }

                    preDownloadedAwgExe = awgExe;
                    break;
                }

                case VpsBridgeKind.SingBoxUri:
                {
                    (bool dlOk, string? sbExe, string dlMsg) = await BridgeEngineDownloader
                        .EnsureSingBoxAsync(ct: opToken)
                        .ConfigureAwait(false);
                    if (!dlOk || string.IsNullOrWhiteSpace(sbExe))
                    {
                        return (false, null, dlMsg);
                    }

                    preDownloadedSbExe = sbExe;
                    break;
                }
            }

            await _lifecycleLock.WaitAsync(opToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            EndActiveOperation(opCts);
            return (false, null, "Запуск моста отменён.");
        }

        string runDir;
        CancellationTokenSource cts;
        bool started = false;
        string? startErr = null;
        try
        {
            opToken.ThrowIfCancellationRequested();
            StopCore();
            CleanupStaleRunDirectories();

            runDir = Path.Combine(GetBridgeRunRoot(), Guid.NewGuid().ToString("N"));
            EnsureRestrictedBridgeRunDirectory(runDir);

            int httpPort = AllocateFreeLoopbackPort(PreferredHttpPort);
            int socksPort = AllocateFreeLoopbackPort(PreferredSocksPort, exclude: httpPort);

            cts = CancellationTokenSource.CreateLinkedTokenSource(ct);

            try
            {
                switch (parsed.Kind)
                {
                    case VpsBridgeKind.AmneziaWg:
                    case VpsBridgeKind.WireGuard:
                    {
                        string awgExe = preDownloadedAwgExe!;
                        string wgConfPath = Path.Combine(runDir, "wg.conf");
                        string proxyConfPath = Path.Combine(runDir, "wireproxy.conf");
                        await File.WriteAllTextAsync(wgConfPath, parsed.ExtractedWgConf!, new UTF8Encoding(false), opToken).ConfigureAwait(false);
                        // Run awg-wireproxy as pure SOCKS5 (httpPort: 0); C# loopback adapter handles HTTP CONNECT/GET/POST reliably.
                        await File.WriteAllTextAsync(proxyConfPath, VpsConfigParser.BuildAwgWireproxyConfig(wgConfPath, 0, socksPort), new UTF8Encoding(false), opToken).ConfigureAwait(false);

                        Process proc = SpawnEngineProcess(awgExe, ["-c", proxyConfPath], runDir, out List<string> engineErrors);
                        bool listening = await WaitForPortAsync(socksPort, proc, TimeSpan.FromSeconds(8), opToken).ConfigureAwait(false);
                        if (!listening)
                        {
                            SafeKillProcess(proc);
                            startErr = FormatStartFailure(
                                "awg-wireproxy не открыл локальный порт (проверьте Endpoint, ключи и параметры [Interface]/[Peer]).",
                                engineErrors);
                            break;
                        }

                        Uri localSocks = new($"socks5://127.0.0.1:{socksPort}");
                        StartLoopbackAdapterLocked(localSocks, httpPort, runDir, profile.Id, profile.Name, proc, cts, socksPort);
                        AttachExitWatcher(proc);
                        started = true;
                        break;
                    }

                    case VpsBridgeKind.SingBoxUri:
                    {
                        string sbExe = preDownloadedSbExe!;
                        string sbConfPath = Path.Combine(runDir, "sing-box.json");
                        string sbJson = VpsConfigParser.BuildSingBoxRuntimeConfigJson(parsed.SingBoxOutboundJson!, httpPort);
                        await File.WriteAllTextAsync(sbConfPath, sbJson, new UTF8Encoding(false), opToken).ConfigureAwait(false);

                        Process proc = SpawnEngineProcess(sbExe, ["run", "-c", sbConfPath], runDir, out List<string> engineErrors);
                        bool listening = await WaitForPortAsync(httpPort, proc, TimeSpan.FromSeconds(8), opToken).ConfigureAwait(false);
                        if (!listening)
                        {
                            SafeKillProcess(proc);
                            startErr = FormatStartFailure(
                                "sing-box не смог запустить туннель (проверьте ключ/ссылку).",
                                engineErrors);
                            break;
                        }

                        lock (_sync)
                        {
                            _engineProcess = proc;
                            _runCts = cts;
                            _tempRunDir = runDir;
                            ListenPort = httpPort;
                            SocksListenPort = httpPort;
                            ActiveProfileId = profile.Id;
                            ActiveProfileName = profile.Name;
                            _isRunning = true;
                        }
                        AttachExitWatcher(proc);
                        started = true;
                        break;
                    }

                    case VpsBridgeKind.HttpProxy:
                    case VpsBridgeKind.Socks5Proxy:
                    {
                        StartLoopbackAdapterLocked(parsed.ProxyUri!, httpPort, runDir, profile.Id, profile.Name, proc: null, cts, socksPort: socksPort);
                        StartLoopbackSocks5AdapterLocked(parsed.ProxyUri!, socksPort, cts);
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

                        IReadOnlyList<string> sshArgs;
                        try
                        {
                            sshArgs = BuildSshArgumentList(spec, socksPort);
                        }
                        catch (Exception ex)
                        {
                            startErr = ex.Message;
                            break;
                        }

                        Process proc = SpawnEngineProcess(sshExe, sshArgs, runDir, out List<string> engineErrors);
                        bool listening = await WaitForPortAsync(socksPort, proc, TimeSpan.FromSeconds(8), opToken).ConfigureAwait(false);
                        if (!listening)
                        {
                            SafeKillProcess(proc);
                            startErr = FormatStartFailure(
                                "SSH-туннель не подключился (проверьте IP, логин и SSH-ключ).",
                                engineErrors);
                            break;
                        }

                        Uri localSocks = new($"socks5://127.0.0.1:{socksPort}");
                        StartLoopbackAdapterLocked(localSocks, httpPort, runDir, profile.Id, profile.Name, proc, cts, socksPort);
                        AttachExitWatcher(proc);
                        started = true;
                        break;
                    }
                }
            }
            catch (OperationCanceledException)
            {
                startErr = "Запуск моста отменён.";
            }
            catch (Exception ex)
            {
                startErr = $"Ошибка запуска моста: {ex.Message}";
            }

            if (!started)
            {
                cts.Dispose();
                TryDeleteDirectory(runDir);
                string finalErr = startErr ?? "Не удалось запустить мост VPS.";
                EmitDiagnostic("Error", finalErr);
                StateChanged?.Invoke();
                return (false, null, finalErr);
            }

            lock (_sync)
            {
                ActiveKind = parsed.Kind;
                ActiveEndpointHost = ExtractHostOnly(parsed);
                _activeUpstreamProxyUri = parsed.ProxyUri;
                LastTunError = null;
            }
        }
        catch (OperationCanceledException)
        {
            return (false, null, "Запуск моста отменён.");
        }
        finally
        {
            EndActiveOperation(opCts);
            _lifecycleLock.Release();
        }

        IpCheckResult check = await CheckBridgeExternalIpAsync(ct).ConfigureAwait(false);
        StateChanged?.Invoke();
        if (check.Success && !string.IsNullOrWhiteSpace(check.DetectedIp))
        {
            return (true, check.DetectedIp, $"Мост активен (127.0.0.1:{ListenPort}) • внешний IP: {check.DetectedIp}");
        }

        return (true, null, $"Мост запущен (127.0.0.1:{ListenPort}), но внешний IP пока не ответил: {check.ErrorMessage ?? "проверьте соединение"}.");
    }

    public Task<(int HttpPort, int SocksPort)> StartLoopbackForwarderPairForTestAsync(Uri upstreamProxyUri, CancellationToken ct = default)
    {
        Stop();
        int httpPort = AllocateFreeLoopbackPort();
        int socksPort = AllocateFreeLoopbackPort(exclude: httpPort);
        CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        StartLoopbackAdapterLocked(upstreamProxyUri, httpPort, tempDir: null, "test", "Test", proc: null, cts, socksPort);
        StartLoopbackSocks5AdapterLocked(upstreamProxyUri, socksPort, cts);
        return Task.FromResult((httpPort, socksPort));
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
        string? profileIdAtCheck;
        lock (_sync)
        {
            profileIdAtCheck = ActiveProfileId;
        }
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
                    lock (_sync)
                    {
                        if (!_isRunning || !string.Equals(ActiveProfileId, profileIdAtCheck, StringComparison.Ordinal))
                        {
                            return IpCheckResult.Fail("Профиль моста изменился во время проверки IP.", endpoint: ep, latencyMs: sw.ElapsedMilliseconds);
                        }

                        LastBridgeExitIp = ip;
                    }

                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            VpnGeoProfile? geo = await GeoIpLookup.LookupAsync(ip, CancellationToken.None, proxyUrl).ConfigureAwait(false);
                            if (geo is not null)
                            {
                                bool updated = false;
                                lock (_sync)
                                {
                                    if (_isRunning && string.Equals(ActiveProfileId, profileIdAtCheck, StringComparison.Ordinal))
                                    {
                                        LastBridgeGeo = geo;
                                        updated = true;
                                    }
                                }

                                if (updated)
                                {
                                    StateChanged?.Invoke();
                                }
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

    public async Task<(bool Ok, string Message)> SetWholeDeviceTunAsync(
        bool enable,
        IEnumerable<string>? bypassProcessNames = null,
        bool stealthAdapter = true,
        bool restartIfActive = false,
        string? primaryDns = null,
        string? secondaryDns = null,
        IEnumerable<string>? dnsBypassIps = null,
        CancellationToken ct = default)
    {
        if (!enable)
        {
            CancelActiveOperation();
            bool lockTaken = false;
            try
            {
                lockTaken = await _lifecycleLock.WaitAsync(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
                bool wasActive = StopTunProcessInternal();
                StateChanged?.Invoke();
                return (true, wasActive ? $"TUN-адаптер {ActiveTunInterfaceName} остановлен." : "TUN-адаптер уже выключен.");
            }
            catch (OperationCanceledException)
            {
                _ = StopTunProcessInternal();
                throw;
            }
            finally
            {
                if (lockTaken)
                {
                    _lifecycleLock.Release();
                }
            }
        }

        string ifaceName = stealthAdapter ? "LocalNet" : "IpGuardTun";
        if (IsTunActive && !restartIfActive)
        {
            return (true, $"TUN-режим {ActiveTunInterfaceName} уже активен.");
        }

        string? bridgeProxyUrl;
        string? endpointHost;
        lock (_sync)
        {
            if (!_isRunning || (_engineProcess is not null && SafeHasExited(_engineProcess)))
            {
                LastTunError = "Сначала запустите локальный мост VPS.";
                return (false, LastTunError);
            }

            bridgeProxyUrl = ListenPort > 0 ? $"http://127.0.0.1:{ListenPort}" : null;
            endpointHost = ActiveEndpointHost;
        }

        if (!ElevationHelper.IsAdministrator())
        {
            LastTunError = "Для режима TUN (все приложения) запустите IpGuard от имени администратора.";
            return (false, LastTunError);
        }

        CancellationTokenSource opCts = BeginActiveOperation(ct);
        CancellationToken opToken = opCts.Token;
        string? sbExe;
        string? bypassIp;
        try
        {
            // Download missing TUN engines & resolve endpoint outside _lifecycleLock so StopAsync/Stop cancels immediately.
            (bool sbOk, string? downloadedSbExe, string sbMsg) = await BridgeEngineDownloader
                .EnsureSingBoxAsync(proxyUrl: bridgeProxyUrl, ct: opToken)
                .ConfigureAwait(false);
            if (!sbOk || string.IsNullOrWhiteSpace(downloadedSbExe))
            {
                LastTunError = sbMsg;
                return (false, sbMsg);
            }

            sbExe = downloadedSbExe;

            (bool wtOk, string? wtDll, string wtMsg) = await BridgeEngineDownloader
                .EnsureWintunAsync(proxyUrl: bridgeProxyUrl, ct: opToken)
                .ConfigureAwait(false);
            if (!wtOk || string.IsNullOrWhiteSpace(wtDll))
            {
                LastTunError = wtMsg;
                return (false, wtMsg);
            }

            bypassIp = await ResolveBypassIpv4Async(endpointHost, opToken).ConfigureAwait(false);
            await _lifecycleLock.WaitAsync(opToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            EndActiveOperation(opCts);
            LastTunError = "Запуск режима TUN отменён.";
            return (false, LastTunError);
        }

        try
        {
            opToken.ThrowIfCancellationRequested();

            if (IsTunActive && !restartIfActive)
            {
                return (true, $"TUN-режим {ActiveTunInterfaceName} уже активен.");
            }

            int httpPort;
            int socksPort;
            VpsBridgeKind? kind;
            Uri? upstreamProxyUri;
            lock (_sync)
            {
                if (!_isRunning || (_engineProcess is not null && SafeHasExited(_engineProcess)))
                {
                    LastTunError = "Сначала запустите локальный мост VPS.";
                    return (false, LastTunError);
                }

                httpPort = ListenPort;
                socksPort = SocksListenPort;
                kind = ActiveKind;
                upstreamProxyUri = _activeUpstreamProxyUri;
            }

            string enginesDir = BridgeEngineDownloader.GetEnginesDirectory();
            bool upstreamTcpOnly = IsUpstreamTcpOnlyKind(kind);
            JsonObject? upstreamOutbound = BuildTunUpstreamOutbound(
                kind,
                socksPort,
                httpPort,
                upstreamProxyUri,
                bypassIp);
            if (upstreamOutbound is null)
            {
                LastTunError = "Локальный порт моста не инициализирован.";
                return (false, LastTunError);
            }

            string tunConfigJson = VpsConfigParser.BuildSingBoxWholeDeviceTunConfigJson(
                upstreamOutbound.ToJsonString(),
                mixedListenPort: null,
                bypassEndpointHost: bypassIp,
                upstreamTcpOnly: upstreamTcpOnly,
                bypassProcessNames: bypassProcessNames,
                stealthAdapter: stealthAdapter,
                primaryDns: primaryDns,
                secondaryDns: secondaryDns,
                dnsBypassIps: dnsBypassIps);

            // Stop previous TUN only right before spawning the replacement process.
            StopTunProcessInternal();
            string tunDir = Path.Combine(GetBridgeRunRoot(), "tun-" + Guid.NewGuid().ToString("N"));
            EnsureRestrictedBridgeRunDirectory(tunDir);
            string tunConfPath = Path.Combine(tunDir, "tun-sing-box.json");
            await File.WriteAllTextAsync(tunConfPath, tunConfigJson, new UTF8Encoding(false), opToken).ConfigureAwait(false);

            Process? proc = null;
            try
            {
                proc = SpawnEngineProcess(sbExe!, ["run", "-c", tunConfPath], enginesDir, out List<string> errors);
                bool alive = await WaitForTunInterfaceAsync(proc, ifaceName, TimeSpan.FromSeconds(8), opToken).ConfigureAwait(false);
                if (!alive || SafeHasExited(proc))
                {
                    SafeKillProcess(proc);
                    TryDeleteDirectory(tunDir);
                    string err = FormatStartFailure($"Не удалось поднять TUN-интерфейс {ifaceName}.", errors);
                    LastTunError = err;
                    EmitDiagnostic("Error", err);
                    return (false, err);
                }

                lock (_sync)
                {
                    if (!_isRunning || opToken.IsCancellationRequested)
                    {
                        SafeKillProcess(proc);
                        TryDeleteDirectory(tunDir);
                        LastTunError = "Мост был остановлен во время запуска TUN.";
                        return (false, LastTunError);
                    }

                    _tunProcess = proc;
                    _tunRunDir = tunDir;
                    _isTunActive = true;
                    ActiveTunInterfaceName = ifaceName;
                    LastTunError = null;
                }

                AttachTunExitWatcher(proc);
                StateChanged?.Invoke();
                return (true, $"Весь трафик устройства направлен через TUN {ifaceName} (без утечек).");
            }
            catch (OperationCanceledException)
            {
                SafeKillProcess(proc);
                TryDeleteDirectory(tunDir);
                LastTunError = "Запуск режима TUN отменён.";
                return (false, LastTunError);
            }
            catch (Exception ex)
            {
                SafeKillProcess(proc);
                TryDeleteDirectory(tunDir);
                LastTunError = $"Ошибка запуска TUN: {ex.Message}";
                return (false, LastTunError);
            }
        }
        catch (OperationCanceledException)
        {
            LastTunError = "Запуск режима TUN отменён.";
            return (false, LastTunError);
        }
        finally
        {
            EndActiveOperation(opCts);
            _lifecycleLock.Release();
        }
    }

    public async Task StopAsync(CancellationToken ct = default)
    {
        CancelActiveOperation();
        bool acquired = false;
        try
        {
            acquired = await _lifecycleLock.WaitAsync(TimeSpan.FromSeconds(2), ct).ConfigureAwait(false);
            StopCore();
        }
        catch (OperationCanceledException)
        {
            StopCore();
            throw;
        }
        finally
        {
            if (acquired)
            {
                _lifecycleLock.Release();
            }
        }
    }

    public void Stop()
    {
        CancelActiveOperation();
        bool acquired = false;
        try
        {
            acquired = _lifecycleLock.Wait(TimeSpan.FromSeconds(2));
            StopCore();
        }
        finally
        {
            if (acquired)
            {
                _lifecycleLock.Release();
            }
        }
    }

    private CancellationTokenSource BeginActiveOperation(CancellationToken callerCt)
    {
        CancellationTokenSource opCts = CancellationTokenSource.CreateLinkedTokenSource(callerCt);
        CancellationTokenSource? prev;
        lock (_sync)
        {
            prev = _activeOpCts;
            _activeOpCts = opCts;
        }

        try { prev?.Cancel(); } catch { }
        return opCts;
    }

    private void EndActiveOperation(CancellationTokenSource opCts)
    {
        lock (_sync)
        {
            if (ReferenceEquals(_activeOpCts, opCts))
            {
                _activeOpCts = null;
            }
        }

        try { opCts.Dispose(); } catch { }
    }

    private void CancelActiveOperation()
    {
        CancellationTokenSource? op;
        lock (_sync)
        {
            op = _activeOpCts;
            _activeOpCts = null;
        }

        try { op?.Cancel(); } catch { }
    }

    private void StopCore()
    {
        Process? proc;
        Process? tunProc;
        TcpListener? listener;
        TcpListener? socksListener;
        CancellationTokenSource? cts;
        string? runDir;
        string? tunDir;

        lock (_sync)
        {
            proc = _engineProcess;
            _engineProcess = null;
            tunProc = _tunProcess;
            _tunProcess = null;
            listener = _listener;
            _listener = null;
            socksListener = _socksListener;
            _socksListener = null;
            cts = _runCts;
            _runCts = null;
            runDir = _tempRunDir;
            _tempRunDir = null;
            tunDir = _tunRunDir;
            _tunRunDir = null;

            _isRunning = false;
            _isTunActive = false;
            ListenPort = 0;
            SocksListenPort = 0;
            ActiveProfileId = null;
            ActiveProfileName = null;
            ActiveEndpointHost = null;
            ActiveKind = null;
            _activeUpstreamProxyUri = null;
            LastBridgeExitIp = null;
            LastBridgeGeo = null;
        }

        SafeKillProcess(tunProc);
        TryDeleteDirectory(tunDir);
        try { cts?.Cancel(); } catch { }
        try { listener?.Stop(); } catch { }
        try { socksListener?.Stop(); } catch { }
        SafeKillProcess(proc);
        try { cts?.Dispose(); } catch { }
        TryDeleteDirectory(runDir);
        StateChanged?.Invoke();
    }

    public void Dispose() => Stop();

    internal static bool IsUpstreamTcpOnlyKind(VpsBridgeKind? kind) =>
        kind is VpsBridgeKind.HttpProxy or VpsBridgeKind.SshTunnel;

    internal static JsonObject? BuildTunUpstreamOutbound(
        VpsBridgeKind? kind,
        int socksPort,
        int httpPort,
        Uri? upstreamProxyUri,
        string? bypassIpv4)
    {
        if (kind == VpsBridgeKind.Socks5Proxy && upstreamProxyUri is not null)
        {
            string serverHost = !string.IsNullOrWhiteSpace(bypassIpv4)
                ? bypassIpv4.Trim()
                : upstreamProxyUri.IdnHost;
            int serverPort = upstreamProxyUri.Port > 0 ? upstreamProxyUri.Port : 1080;

            JsonObject socksObj = new()
            {
                ["type"] = "socks",
                ["server"] = serverHost,
                ["server_port"] = serverPort,
                ["version"] = "5"
            };

            if (!string.IsNullOrWhiteSpace(upstreamProxyUri.UserInfo))
            {
                string[] creds = upstreamProxyUri.UserInfo.Split(':', 2);
                string username = Uri.UnescapeDataString(creds[0]);
                string password = creds.Length > 1 ? Uri.UnescapeDataString(creds[1]) : string.Empty;
                if (!string.IsNullOrEmpty(username))
                {
                    socksObj["username"] = username;
                }
                if (!string.IsNullOrEmpty(password))
                {
                    socksObj["password"] = password;
                }
            }

            return socksObj;
        }

        if (socksPort > 0)
        {
            return new JsonObject
            {
                ["type"] = "socks",
                ["server"] = "127.0.0.1",
                ["server_port"] = socksPort,
                ["version"] = "5"
            };
        }

        if (httpPort > 0)
        {
            return new JsonObject
            {
                ["type"] = "http",
                ["server"] = "127.0.0.1",
                ["server_port"] = httpPort
            };
        }

        return null;
    }

    private void StartLoopbackAdapterLocked(
        Uri upstreamProxyUri,
        int httpPort,
        string? tempDir,
        string profileId,
        string profileName,
        Process? proc,
        CancellationTokenSource cts,
        int socksPort = 0)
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
            SocksListenPort = socksPort;
            ActiveProfileId = profileId;
            ActiveProfileName = profileName;
            _isRunning = true;
            _acceptLoopTask = Task.Run(() => AcceptLoopAsync(listener, upstreamProxyUri, _proxySlots, cts.Token), cts.Token);
        }
    }

    private void StartLoopbackSocks5AdapterLocked(Uri upstreamProxyUri, int socksPort, CancellationTokenSource cts)
    {
        if (socksPort <= 0)
        {
            return;
        }

        TcpListener socksListener = new(IPAddress.Loopback, socksPort);
        socksListener.Start();

        lock (_sync)
        {
            _socksListener = socksListener;
            SocksListenPort = socksPort;
            _socksAcceptLoopTask = Task.Run(() => AcceptSocks5LoopAsync(socksListener, upstreamProxyUri, _proxySlots, cts.Token), cts.Token);
        }
    }

    private static async Task AcceptSocks5LoopAsync(TcpListener listener, Uri upstreamProxyUri, SemaphoreSlim proxySlots, CancellationToken ct)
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

            if (!proxySlots.Wait(0))
            {
                client.Dispose();
                continue;
            }

            _ = Task.Run(async () =>
            {
                try
                {
                    await HandleSocks5ClientAsync(client, upstreamProxyUri, ct).ConfigureAwait(false);
                }
                finally
                {
                    proxySlots.Release();
                }
            }, CancellationToken.None);
        }
    }

    private static async Task HandleSocks5ClientAsync(TcpClient client, Uri upstreamUri, CancellationToken ct)
    {
        using TcpClient ownedClient = client;
        ConfigureRelaySocket(ownedClient);
        using NetworkStream clientStream = ownedClient.GetStream();

        try
        {
            using CancellationTokenSource handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            handshakeCts.CancelAfter(TimeSpan.FromSeconds(15));
            CancellationToken hsCt = handshakeCts.Token;

            byte[] greetHead = new byte[2];
            await clientStream.ReadExactlyAsync(greetHead, hsCt).ConfigureAwait(false);
            if (greetHead[0] != 0x05)
            {
                return;
            }

            int nMethods = greetHead[1];
            if (nMethods > 0)
            {
                byte[] methods = new byte[nMethods];
                await clientStream.ReadExactlyAsync(methods, hsCt).ConfigureAwait(false);
            }

            // Local loopback listener accepts NO AUTH (0x00).
            await clientStream.WriteAsync(new byte[] { 0x05, 0x00 }, hsCt).ConfigureAwait(false);

            byte[] reqHead = new byte[4];
            await clientStream.ReadExactlyAsync(reqHead, hsCt).ConfigureAwait(false);
            if (reqHead[0] != 0x05)
            {
                return;
            }

            if (reqHead[1] != 0x01) // CONNECT only
            {
                await clientStream.WriteAsync(new byte[] { 0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, hsCt).ConfigureAwait(false);
                return;
            }

            string destHost;
            switch (reqHead[3])
            {
                case 0x01: // IPv4
                {
                    byte[] addr = new byte[4];
                    await clientStream.ReadExactlyAsync(addr, hsCt).ConfigureAwait(false);
                    destHost = new IPAddress(addr).ToString();
                    break;
                }

                case 0x03: // DOMAINNAME
                {
                    byte[] lenBuf = new byte[1];
                    await clientStream.ReadExactlyAsync(lenBuf, hsCt).ConfigureAwait(false);
                    int len = lenBuf[0];
                    if (len == 0)
                    {
                        await clientStream.WriteAsync(new byte[] { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, hsCt).ConfigureAwait(false);
                        return;
                    }

                    byte[] nameBytes = new byte[len];
                    await clientStream.ReadExactlyAsync(nameBytes, hsCt).ConfigureAwait(false);
                    destHost = Encoding.ASCII.GetString(nameBytes);
                    break;
                }

                case 0x04: // IPv6
                {
                    byte[] addr = new byte[16];
                    await clientStream.ReadExactlyAsync(addr, hsCt).ConfigureAwait(false);
                    destHost = new IPAddress(addr).ToString();
                    break;
                }

                default:
                    await clientStream.WriteAsync(new byte[] { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, hsCt).ConfigureAwait(false);
                    return;
            }

            byte[] portBytes = new byte[2];
            await clientStream.ReadExactlyAsync(portBytes, hsCt).ConfigureAwait(false);
            int destPort = (portBytes[0] << 8) | portBytes[1];
            if (destPort is < 1 or > 65535)
            {
                await clientStream.WriteAsync(new byte[] { 0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, hsCt).ConfigureAwait(false);
                return;
            }

            if (IsLoopbackOrUnspecifiedTarget(destHost))
            {
                // 0x02 = connection not allowed by ruleset (loopback SSRF guard).
                await clientStream.WriteAsync(new byte[] { 0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, hsCt).ConfigureAwait(false);
                return;
            }

            using TcpClient upstream = new();
            ConfigureRelaySocket(upstream);
            await upstream.ConnectAsync(upstreamUri.Host, upstreamUri.Port, hsCt).ConfigureAwait(false);
            using NetworkStream upStream = upstream.GetStream();

            if (upstreamUri.Scheme.StartsWith("socks", StringComparison.OrdinalIgnoreCase))
            {
                await ConnectUpstreamSocks5Async(upStream, upstreamUri, destHost, destPort, hsCt).ConfigureAwait(false);
            }
            else
            {
                string authorityHost = destHost.Contains(':', StringComparison.Ordinal) ? $"[{destHost}]" : destHost;
                string connectHeaders = InjectUpstreamProxyAuthHeader(
                    $"CONNECT {authorityHost}:{destPort} HTTP/1.1\r\nHost: {authorityHost}:{destPort}",
                    upstreamUri);
                await upStream.WriteAsync(Encoding.ASCII.GetBytes(connectHeaders + "\r\n\r\n"), hsCt).ConfigureAwait(false);

                byte[] upBuf = new byte[4096];
                int upFilled = 0;
                int upHeaderEnd = -1;
                while (upFilled < upBuf.Length)
                {
                    int r = await upStream.ReadAsync(upBuf.AsMemory(upFilled), hsCt).ConfigureAwait(false);
                    if (r <= 0)
                    {
                        break;
                    }

                    upFilled += r;
                    upHeaderEnd = IndexOfDoubleCrlf(upBuf, upFilled);
                    if (upHeaderEnd >= 0)
                    {
                        break;
                    }
                }

                if (upHeaderEnd < 0)
                {
                    await clientStream.WriteAsync(new byte[] { 0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, hsCt).ConfigureAwait(false);
                    return;
                }

                string statusLine = Encoding.ASCII.GetString(upBuf, 0, upHeaderEnd).Split("\r\n", 2)[0];
                if (!statusLine.Contains(" 200", StringComparison.Ordinal))
                {
                    await clientStream.WriteAsync(new byte[] { 0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, hsCt).ConfigureAwait(false);
                    return;
                }
            }

            await clientStream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, hsCt).ConfigureAwait(false);
            await RelayBidirectionalAsync(ownedClient, upstream, clientStream, upStream, ct).ConfigureAwait(false);
        }
        catch
        {
            // Close client gracefully on SOCKS5 handshake or upstream error.
        }
    }

    private static async Task AcceptLoopAsync(TcpListener listener, Uri upstreamProxyUri, SemaphoreSlim proxySlots, CancellationToken ct)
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

            if (!proxySlots.Wait(0))
            {
                client.Dispose();
                continue;
            }

            _ = Task.Run(async () =>
            {
                try
                {
                    await HandleProxyClientAsync(client, upstreamProxyUri, ct).ConfigureAwait(false);
                }
                finally
                {
                    proxySlots.Release();
                }
            }, CancellationToken.None);
        }
    }

    private static async Task HandleProxyClientAsync(TcpClient client, Uri upstreamUri, CancellationToken ct)
    {
        using TcpClient ownedClient = client;
        ConfigureRelaySocket(ownedClient);
        using NetworkStream clientStream = ownedClient.GetStream();

        byte[] headerBuf = new byte[16384];
        int filled = 0;
        int headerEnd = -1;

        try
        {
            using CancellationTokenSource handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            handshakeCts.CancelAfter(TimeSpan.FromSeconds(15));
            CancellationToken hsCt = handshakeCts.Token;

            while (filled < headerBuf.Length)
            {
                int read = await clientStream.ReadAsync(headerBuf.AsMemory(filled), hsCt).ConfigureAwait(false);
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

            if (targetPort is < 1 or > 65535)
            {
                return;
            }

            if (IsLoopbackOrUnspecifiedTarget(targetHost))
            {
                await clientStream.WriteAsync(
                    "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"u8.ToArray(),
                    hsCt).ConfigureAwait(false);
                return;
            }

            using TcpClient upstream = new();
            ConfigureRelaySocket(upstream);
            await upstream.ConnectAsync(upstreamUri.Host, upstreamUri.Port, hsCt).ConfigureAwait(false);
            using NetworkStream upStream = upstream.GetStream();

            int bodyOffset = headerEnd + 4;
            int trailingBodyLen = filled - bodyOffset;

            if (upstreamUri.Scheme.StartsWith("socks", StringComparison.OrdinalIgnoreCase))
            {
                await ConnectUpstreamSocks5Async(upStream, upstreamUri, targetHost, targetPort, hsCt).ConfigureAwait(false);

                if (isConnect)
                {
                    await clientStream.WriteAsync("HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray(), hsCt).ConfigureAwait(false);
                }
                else
                {
                    string originHeaders = RewriteHttpRequestForOriginServer(headerText);
                    await upStream.WriteAsync(Encoding.ASCII.GetBytes(originHeaders + "\r\n\r\n"), hsCt).ConfigureAwait(false);
                }
            }
            else
            {
                string rewritten = InjectUpstreamProxyAuthHeader(headerText, upstreamUri);
                byte[] outBytes = Encoding.ASCII.GetBytes(rewritten + "\r\n\r\n");
                await upStream.WriteAsync(outBytes, hsCt).ConfigureAwait(false);
            }

            if (trailingBodyLen > 0)
            {
                await upStream.WriteAsync(headerBuf.AsMemory(bodyOffset, trailingBodyLen), hsCt).ConfigureAwait(false);
            }

            await RelayBidirectionalAsync(ownedClient, upstream, clientStream, upStream, ct).ConfigureAwait(false);
        }
        catch
        {
            // Close client gracefully on upstream failure.
        }
    }

    internal static bool IsLoopbackOrUnspecifiedTarget(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return true;
        }

        string normalized = host.Trim().Trim('[', ']').TrimEnd('.');
        if (normalized.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            normalized.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IPAddress.TryParse(normalized, out IPAddress? ip))
        {
            return IPAddress.IsLoopback(ip) ||
                   ip.Equals(IPAddress.Any) ||
                   ip.Equals(IPAddress.IPv6Any);
        }

        return false;
    }

    internal static string InjectUpstreamProxyAuthHeader(string rawHeaders, Uri upstreamUri)
    {
        string[] lines = rawHeaders.Split("\r\n", StringSplitOptions.None);
        List<string> filtered = new(lines.Length + 1);
        for (int i = 0; i < lines.Length; i++)
        {
            if (i > 0 && lines[i].StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            filtered.Add(lines[i]);
        }

        if (!string.IsNullOrWhiteSpace(upstreamUri.UserInfo))
        {
            string[] creds = upstreamUri.UserInfo.Split(':', 2);
            string user = Uri.UnescapeDataString(creds[0]);
            string pass = creds.Length > 1 ? Uri.UnescapeDataString(creds[1]) : string.Empty;
            string basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{pass}"));
            filtered.Add($"Proxy-Authorization: Basic {basic}");
        }

        return string.Join("\r\n", filtered);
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
            if (uBytes.Length > 255 || pBytes.Length > 255)
            {
                throw new IOException("SOCKS5 credentials exceed 255 bytes.");
            }

            byte[] authReq = new byte[3 + uBytes.Length + pBytes.Length];
            authReq[0] = 0x01;
            authReq[1] = (byte)uBytes.Length;
            Buffer.BlockCopy(uBytes, 0, authReq, 2, uBytes.Length);
            authReq[2 + uBytes.Length] = (byte)pBytes.Length;
            Buffer.BlockCopy(pBytes, 0, authReq, 3 + uBytes.Length, pBytes.Length);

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

        byte[] req;
        if (IPAddress.TryParse(destHost, out IPAddress? parsedIp))
        {
            byte[] ipBytes = parsedIp.GetAddressBytes();
            if (parsedIp.AddressFamily == AddressFamily.InterNetwork && ipBytes.Length == 4)
            {
                req = new byte[10];
                req[0] = 0x05;
                req[1] = 0x01; // CONNECT
                req[2] = 0x00;
                req[3] = 0x01; // IPv4
                Buffer.BlockCopy(ipBytes, 0, req, 4, 4);
                req[8] = (byte)(destPort >> 8);
                req[9] = (byte)(destPort & 0xFF);
            }
            else if (parsedIp.AddressFamily == AddressFamily.InterNetworkV6 && ipBytes.Length == 16)
            {
                req = new byte[22];
                req[0] = 0x05;
                req[1] = 0x01; // CONNECT
                req[2] = 0x00;
                req[3] = 0x04; // IPv6
                Buffer.BlockCopy(ipBytes, 0, req, 4, 16);
                req[20] = (byte)(destPort >> 8);
                req[21] = (byte)(destPort & 0xFF);
            }
            else
            {
                throw new IOException("Unsupported IP address family for SOCKS5.");
            }
        }
        else
        {
            byte[] hostBytes = Encoding.ASCII.GetBytes(destHost);
            if (hostBytes.Length == 0 || hostBytes.Length > 255)
            {
                throw new IOException("Destination hostname length invalid for SOCKS5.");
            }

            req = new byte[7 + hostBytes.Length];
            req[0] = 0x05;
            req[1] = 0x01; // CONNECT
            req[2] = 0x00;
            req[3] = 0x03; // DOMAINNAME -> resolves DNS remotely on the VPS
            req[4] = (byte)hostBytes.Length;
            Buffer.BlockCopy(hostBytes, 0, req, 5, hostBytes.Length);
            req[5 + hostBytes.Length] = (byte)(destPort >> 8);
            req[6 + hostBytes.Length] = (byte)(destPort & 0xFF);
        }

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

    internal static string RewriteHttpRequestForOriginServer(string rawHeaders)
    {
        string[] lines = rawHeaders.Split("\r\n", StringSplitOptions.None);
        if (lines.Length == 0)
        {
            return rawHeaders;
        }

        List<string> rewritten = [];
        string[] firstParts = lines[0].Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
        if (firstParts.Length == 3 && Uri.TryCreate(firstParts[1], UriKind.Absolute, out Uri? abs))
        {
            string pathAndQuery = string.IsNullOrEmpty(abs.PathAndQuery) ? "/" : abs.PathAndQuery;
            rewritten.Add($"{firstParts[0]} {pathAndQuery} {firstParts[2]}");
        }
        else
        {
            rewritten.Add(lines[0]);
        }

        bool hasConnectionHeader = false;
        for (int i = 1; i < lines.Length; i++)
        {
            string headerLine = lines[i];
            if (headerLine.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase) ||
                headerLine.StartsWith("Proxy-Authorization:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (headerLine.StartsWith("Connection:", StringComparison.OrdinalIgnoreCase))
            {
                rewritten.Add("Connection: close");
                hasConnectionHeader = true;
                continue;
            }

            rewritten.Add(headerLine);
        }

        if (!hasConnectionHeader)
        {
            rewritten.Add("Connection: close");
        }

        return string.Join("\r\n", rewritten);
    }

    private static void ConfigureRelaySocket(TcpClient client)
    {
        try
        {
            client.NoDelay = true;
            client.ReceiveBufferSize = 65536;
            client.SendBufferSize = 65536;
            client.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
        }
        catch
        {
            // Ignore socket option failures on closed handles.
        }
    }

    private static async Task RelayBidirectionalAsync(
        TcpClient client,
        TcpClient upstream,
        NetworkStream clientStream,
        NetworkStream upStream,
        CancellationToken ct)
    {
        using CancellationTokenSource peerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        Task c2u = CopyHalfAsync(clientStream, upStream, upstream, peerCts.Token);
        Task u2c = CopyHalfAsync(upStream, clientStream, client, peerCts.Token);

        Task firstDone = await Task.WhenAny(c2u, u2c).ConfigureAwait(false);
        Task remaining = ReferenceEquals(firstDone, c2u) ? u2c : c2u;
        await Task.WhenAny(remaining, Task.Delay(TimeSpan.FromSeconds(2), CancellationToken.None)).ConfigureAwait(false);
        try { peerCts.Cancel(); } catch { }

        try
        {
            await Task.WhenAll(c2u, u2c).ConfigureAwait(false);
        }
        catch
        {
            // Ignore expected cancellation on peer close.
        }
    }

    private static async Task CopyHalfAsync(NetworkStream src, NetworkStream dst, TcpClient dstTcp, CancellationToken ct)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int read = await src.ReadAsync(buffer, ct).ConfigureAwait(false);
                if (read <= 0)
                {
                    break;
                }

                await dst.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
            }
        }
        catch
        {
            // Normal socket shutdown or cancellation.
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            try { dstTcp.Client.Shutdown(SocketShutdown.Send); } catch { }
        }
    }

    internal static IReadOnlyList<string> BuildSshArgumentList(SshBridgeSpec spec, int socksPort)
    {
        if (!VpsConfigParser.IsSafeSshUser(spec.Username) || !VpsConfigParser.IsSafeSshHost(spec.Host))
        {
            throw new InvalidOperationException("Некорректные имя пользователя или хост в SSH-ссылке.");
        }

        if (spec.Port is < 1 or > 65535)
        {
            throw new InvalidOperationException("Некорректный SSH-порт (допустимо 1..65535).");
        }

        if (!string.IsNullOrWhiteSpace(spec.PrivateKeyPath) && !VpsConfigParser.IsSafeSshKeyPath(spec.PrivateKeyPath))
        {
            throw new InvalidOperationException("Некорректный путь SSH-ключа.");
        }

        List<string> args =
        [
            "-N",
            "-D",
            $"127.0.0.1:{socksPort}",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "BatchMode=yes",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-p",
            spec.Port.ToString(CultureInfo.InvariantCulture)
        ];

        if (!string.IsNullOrWhiteSpace(spec.PrivateKeyPath))
        {
            args.Add("-i");
            args.Add(spec.PrivateKeyPath.Trim());
        }

        args.Add("--");
        args.Add($"{spec.Username}@{spec.Host}");
        return args;
    }

    private static Process SpawnEngineProcess(string exePath, IReadOnlyList<string> args, string workDir, out List<string> errorLines)
    {
        List<string> captured = [];
        errorLines = captured;
        ProcessStartInfo psi = new()
        {
            FileName = exePath,
            WorkingDirectory = workDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        };
        foreach (string arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        Process proc = Process.Start(psi) ?? throw new InvalidOperationException($"Не удалось запустить {Path.GetFileName(exePath)}.");
        void CollectLine(string? line)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                return;
            }

            string trimmed = line.Trim();
            if (trimmed.StartsWith("DEBUG:", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            lock (captured)
            {
                if (captured.Count < 25)
                {
                    captured.Add(trimmed);
                }
            }
        }

        proc.ErrorDataReceived += (_, e) => CollectLine(e.Data);
        proc.OutputDataReceived += (_, e) => CollectLine(e.Data);
        try
        {
            proc.BeginErrorReadLine();
            proc.BeginOutputReadLine();
        }
        catch
        {
            // Ignore async read setup failures.
        }

        return proc;
    }

    private static string FormatStartFailure(string fallbackMessage, List<string> errorLines)
    {
        string? lastLine;
        lock (errorLines)
        {
            lastLine = errorLines.LastOrDefault();
        }

        return string.IsNullOrWhiteSpace(lastLine)
            ? fallbackMessage
            : $"{fallbackMessage} Детали: {lastLine}";
    }

    private static string? ExtractHostOnly(ParsedVpsConfig parsed)
    {
        if (parsed.SshSpec is not null && !string.IsNullOrWhiteSpace(parsed.SshSpec.Host))
        {
            return parsed.SshSpec.Host.Trim();
        }

        if (parsed.ProxyUri is not null && !string.IsNullOrWhiteSpace(parsed.ProxyUri.Host))
        {
            return parsed.ProxyUri.Host.Trim();
        }

        if (!string.IsNullOrWhiteSpace(parsed.EndpointSummary))
        {
            string s = parsed.EndpointSummary.Trim();
            int at = s.LastIndexOf('@');
            if (at >= 0)
            {
                s = s[(at + 1)..];
            }

            int colon = s.LastIndexOf(':');
            return colon > 0 ? s[..colon].Trim('[', ']') : s.Trim('[', ']');
        }

        return null;
    }

    private static async Task<string?> ResolveBypassIpv4Async(string? host, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return null;
        }

        string trimmed = host.Trim().Trim('[', ']');
        if (IPAddress.TryParse(trimmed, out IPAddress? ip))
        {
            return ip.AddressFamily == AddressFamily.InterNetwork ? ip.ToString() : null;
        }

        try
        {
            using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(2));
            IPAddress[] addrs = await Dns.GetHostAddressesAsync(trimmed, timeoutCts.Token).ConfigureAwait(false);
            return addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)?.ToString();
        }
        catch
        {
            return null;
        }
    }

    private bool StopTunProcessInternal()
    {
        Process? tunProc;
        string? tunDir;
        bool wasActive;
        lock (_sync)
        {
            tunProc = _tunProcess;
            _tunProcess = null;
            tunDir = _tunRunDir;
            _tunRunDir = null;
            wasActive = _isTunActive;
            _isTunActive = false;
        }

        SafeKillProcess(tunProc);
        TryDeleteDirectory(tunDir);
        return wasActive || tunProc is not null;
    }

    private void AttachTunExitWatcher(Process proc)
    {
        try
        {
            proc.EnableRaisingEvents = true;
            proc.Exited += (_, _) => HandleTunProcessExited(proc);
            if (SafeHasExited(proc))
            {
                HandleTunProcessExited(proc);
            }
        }
        catch
        {
            // Ignore race if process exited immediately.
        }
    }

    private void HandleTunProcessExited(Process exitedProc)
    {
        string? tunDir = null;
        bool wasActive = false;
        lock (_sync)
        {
            if (!ReferenceEquals(_tunProcess, exitedProc))
            {
                return;
            }

            wasActive = _isTunActive;
            _tunProcess = null;
            _isTunActive = false;
            tunDir = _tunRunDir;
            _tunRunDir = null;
            if (wasActive)
            {
                LastTunError = "TUN-процесс sing-box завершился неожиданно.";
            }
        }

        try { exitedProc.Dispose(); } catch { }
        TryDeleteDirectory(tunDir);
        if (wasActive)
        {
            EmitDiagnostic("Error", "TUN-процесс sing-box завершился неожиданно.");
            StateChanged?.Invoke();
        }
    }

    private static async Task<bool> WaitForTunInterfaceAsync(Process proc, string interfaceName, TimeSpan timeout, CancellationToken ct)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
        {
            if (SafeHasExited(proc))
            {
                return false;
            }

            try
            {
                bool found = NetworkInterface.GetAllNetworkInterfaces().Any(n =>
                    string.Equals(n.Name, interfaceName, StringComparison.OrdinalIgnoreCase) &&
                    n.OperationalStatus == OperationalStatus.Up);
                if (found)
                {
                    return true;
                }
            }
            catch
            {
                // Continue polling until process exits or deadline expires.
            }

            await Task.Delay(120, ct).ConfigureAwait(false);
        }

        return false;
    }

    private void AttachExitWatcher(Process proc)
    {
        try
        {
            proc.EnableRaisingEvents = true;
            proc.Exited += (_, _) => HandleEngineProcessExited(proc);
            if (SafeHasExited(proc))
            {
                HandleEngineProcessExited(proc);
            }
        }
        catch
        {
            // Ignore race if process exited immediately.
        }
    }

    private void HandleEngineProcessExited(Process exitedProc)
    {
        Process? tunToStop = null;
        string? tunDirToDelete = null;
        TcpListener? listenerToStop = null;
        TcpListener? socksListenerToStop = null;
        CancellationTokenSource? ctsToCancel = null;
        string? dirToDelete = null;
        bool wasActive = false;

        lock (_sync)
        {
            if (!ReferenceEquals(_engineProcess, exitedProc))
            {
                return;
            }

            wasActive = true;
            _engineProcess = null;
            tunToStop = _tunProcess;
            _tunProcess = null;
            tunDirToDelete = _tunRunDir;
            _tunRunDir = null;
            listenerToStop = _listener;
            _listener = null;
            socksListenerToStop = _socksListener;
            _socksListener = null;
            ctsToCancel = _runCts;
            _runCts = null;
            dirToDelete = _tempRunDir;
            _tempRunDir = null;

            _isRunning = false;
            _isTunActive = false;
            ListenPort = 0;
            SocksListenPort = 0;
            ActiveProfileId = null;
            ActiveProfileName = null;
            ActiveEndpointHost = null;
            ActiveKind = null;
            _activeUpstreamProxyUri = null;
            LastBridgeExitIp = null;
            LastBridgeGeo = null;
        }

        if (!wasActive)
        {
            return;
        }

        EmitDiagnostic("Error", "Движок локального моста VPS неожиданно завершился.");
        SafeKillProcess(tunToStop);
        TryDeleteDirectory(tunDirToDelete);
        try { ctsToCancel?.Cancel(); } catch { }
        try { listenerToStop?.Stop(); } catch { }
        try { socksListenerToStop?.Stop(); } catch { }
        try { exitedProc.Dispose(); } catch { }
        try { ctsToCancel?.Dispose(); } catch { }
        TryDeleteDirectory(dirToDelete);
        StateChanged?.Invoke();
    }

    private static bool SafeHasExited(Process proc)
    {
        try
        {
            return proc.HasExited;
        }
        catch
        {
            return true;
        }
    }

    private static string GetBridgeRunRoot() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "IpGuard", "BridgeRun");

    private static void EnsureRestrictedBridgeRunDirectory(string runDir)
    {
        Directory.CreateDirectory(runDir);
        try
        {
            DirectoryInfo dirInfo = new(runDir);
            DirectorySecurity security = dirInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            SecurityIdentifier? currentUser = WindowsIdentity.GetCurrent().User;
            if (currentUser is not null)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    currentUser,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            dirInfo.SetAccessControl(security);
        }
        catch
        {
            // Ignore ACL adjustment errors on non-NTFS volumes.
        }
    }

    private static void CleanupStaleRunDirectories()
    {
        string root = GetBridgeRunRoot();
        if (!Directory.Exists(root))
        {
            return;
        }

        DateTime cutoff = DateTime.UtcNow.AddMinutes(-2);
        try
        {
            foreach (string subDir in Directory.EnumerateDirectories(root))
            {
                try
                {
                    if (Directory.GetCreationTimeUtc(subDir) < cutoff)
                    {
                        Directory.Delete(subDir, recursive: true);
                    }
                }
                catch
                {
                    // Skip active or locked directories.
                }
            }
        }
        catch
        {
            // Ignore enumeration failure.
        }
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

    private static int AllocateFreeLoopbackPort(int preferredPort = 0, int exclude = 0)
    {
        if (preferredPort > 0 && preferredPort != exclude)
        {
            try
            {
                using TcpListener fixedProbe = new(IPAddress.Loopback, preferredPort);
                fixedProbe.Start();
                fixedProbe.Stop();
                return preferredPort;
            }
            catch
            {
                // Fall back to ephemeral port allocation if preferred port is busy.
            }
        }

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
                try
                {
                    proc.WaitForExit(1000);
                }
                catch
                {
                    // Ignore wait race.
                }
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
            foreach (string file in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            {
                if (file.EndsWith(".conf", StringComparison.OrdinalIgnoreCase) ||
                    file.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        FileInfo fi = new(file);
                        long len = fi.Exists ? fi.Length : 0;
                        if (len > 0 && len <= 1024 * 1024)
                        {
                            using FileStream fs = new(file, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
                            byte[] zeros = new byte[(int)len];
                            fs.Write(zeros, 0, zeros.Length);
                            fs.Flush();
                        }
                    }
                    catch
                    {
                        // Ignore wipe failure if file is still locked.
                    }
                }
            }
        }
        catch
        {
            // Ignore enumeration errors during cleanup.
        }

        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                Directory.Delete(dir, recursive: true);
                return;
            }
            catch
            {
                if (attempt < 2)
                {
                    Thread.Sleep(50);
                }
            }
        }
    }
}
