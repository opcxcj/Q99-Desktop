using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Q99.Models;
using Q99.Services.Config;
using Q99.Services.Security;

namespace Q99.Services.Cores;

public sealed record ConnectionProgress(int Percent, string Stage);

public sealed partial class TunnelOrchestrator : IDisposable
{
    private const int MaxLogLines = 200;

    private readonly ProcessSupervisor _supervisor = new();
    private readonly LeakGuard _leakGuard = new();
    private readonly GeoSpoofService _geoSpoof = new();
    private readonly LocalProxyBridge _proxyBridge = new();
    private readonly SemaphoreSlim _opLock = new(1, 1);
    private readonly Queue<string> _logs = new(MaxLogLines + 1);
    private readonly Queue<string> _recentErrors = new(8);
    private readonly object _logLock = new();
    private readonly object _ctsLock = new();
    private readonly object _apiInfoLock = new();
    private readonly Task _initialCleanupTask;

    private CancellationTokenSource? _opCts;
    private CancellationTokenSource? _watchdogCts;
    private long _watchdogGeneration;
    private Q99Settings? _activeCfg;
    private Process? _activeAether;
    private Process? _activeTor;
    private Process? _activeConfigProxy;
    private Process? _activeSingBox;
    private int _activeClashApiPort;
    private string _activeClashApiSecret = "";
    private volatile bool _activeIsTcpOnly;
    private volatile bool _torBootstrapped;
    private volatile bool _leakGuardActive;
    private volatile bool _leakGuardNeedsRestore;
    private volatile bool _isAutoReconnecting;
    private volatile bool _isPaused;
    private bool _networkHooked;
    private long _lastNetworkRefreshTick;
    private volatile bool _userStopping;
    private volatile int _stateValue = (int)ConnectionState.Disconnected;
    private volatile bool _disposed;

    public string ActiveTunInterfaceName { get; private set; } = SingBoxConfigBuilder.TunInterfaceName;
    public TunnelMode ActiveTunnelMode { get; private set; } = TunnelMode.Vpn;
    public int ActiveSocksPort { get; private set; } = 1819;
    public int ActiveProxyListenPort { get; private set; } = 9940;
    public string ActiveProxyBindHost { get; private set; } = "127.0.0.1";
    public bool IsLeakGuardApplied => _leakGuardActive;
    public bool IsSingleProcessTun { get; private set; }
    public bool LastConnectWasFastResume { get; private set; }
    public string? ActiveGeoSpoofStatus { get; private set; }
    public ConnectionState State => (ConnectionState)_stateValue;

    public event Action<ConnectionState>? StateChanged;
    public event Action<ConnectionProgress>? ProgressChanged;
    public event Action<string>? ConnectionLost;
    public event Action<string?>? GeoSpoofStatusChanged;
    public event Action? LogsUpdated;

    public TunnelOrchestrator()
    {
        _initialCleanupTask = Task.Run(() =>
        {
            _leakGuard.CleanupStaleRules();
            WintunCleanup.RemoveStaleQ99Adapters();
            CleanupRuntimeArtifacts(keepSingBoxConfig: false);
        });
    }

    public (long TxBytes, long RxBytes) GetProxyStats() => _proxyBridge.GetStats();

    public (int Port, string Secret) GetTunClashApiInfo()
    {
        lock (_apiInfoLock)
            return (_activeClashApiPort, _activeClashApiSecret);
    }

    private void SetTunClashApiInfo(int port, string secret)
    {
        lock (_apiInfoLock)
        {
            _activeClashApiPort = port;
            _activeClashApiSecret = secret;
        }
    }

    public string GetLogsSnapshot()
    {
        lock (_logLock)
            return string.Join(Environment.NewLine, _logs);
    }

    public void ClearLogs()
    {
        lock (_logLock)
        {
            _logs.Clear();
            _recentErrors.Clear();
        }
        LogsUpdated?.Invoke();
    }

    public void ApplyGeoSpoof(string? ianaTimeZone, string? countryCode)
    {
        if (_disposed || _userStopping || _isPaused || State != ConnectionState.Connected || _activeCfg?.EnableGeoSpoof != true)
            return;

        _geoSpoof.ApplyForExit(ianaTimeZone, countryCode, out string label, Log);

        if (_disposed || _userStopping || _isPaused || State != ConnectionState.Connected)
        {
            _geoSpoof.RestoreOriginal(Log);
            SetGeoSpoofStatus(null);
            return;
        }

        SetGeoSpoofStatus(label);
    }

    public async Task ConnectAsync(Q99Settings cfg, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _initialCleanupTask.WaitAsync(ct);

        await _opLock.WaitAsync(ct);
        try
        {
            if (State != ConnectionState.Disconnected || _disposed) return;

            _userStopping = false;
            _isPaused = false;
            _leakGuardNeedsRestore = false;
            IsSingleProcessTun = false;
            LastConnectWasFastResume = false;
            _activeCfg = cfg;
            ActiveTunnelMode = cfg.TunnelMode;
            ActiveTunInterfaceName = SingBoxConfigBuilder.TunInterfaceName;
            SetGeoSpoofStatus(null);
            lock (_logLock) _recentErrors.Clear();

            var opCts = ResetOpCts(ct);
            SetState(ConnectionState.Connecting);
            try
            {
                await ConnectInternalAsync(cfg, isAutoReconnect: false, preserveGatewayCache: cfg.QuickReconnect, opCts.Token);
            }
            catch
            {
                await Task.Run(() =>
                {
                    StopCoresOnly(keepLeakGuard: false);
                    EnsureCacheClean(logAlways: false, preserveGatewayCache: false);
                });
                IsSingleProcessTun = false;
                ActiveTunInterfaceName = SingBoxConfigBuilder.TunInterfaceName;
                ReportProgress(0, "Disconnected");
                SetState(ConnectionState.Disconnected);
                throw;
            }
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task PauseAsync()
    {
        if (_disposed || _activeCfg == null) return;
        await _opLock.WaitAsync();
        try
        {
            if (State != ConnectionState.Connected || _userStopping || _disposed || _activeCfg == null)
                return;

            StopWatchdog();
            _isPaused = true;
            _leakGuardNeedsRestore = false;
            _geoSpoof.RestoreOriginal(Log);
            SetGeoSpoofStatus(null);

            if (ActiveTunnelMode == TunnelMode.ProxyOnly)
            {
                _proxyBridge.Stop();
            }
            else
            {
                HookNetworkChange(false);
                _leakGuardActive = false;
                SetTunClashApiInfo(0, "");
                var sb = Interlocked.Exchange(ref _activeSingBox, null);
                _supervisor.StopProcess(sb);
                _leakGuard.CleanupStaleRules();
                WintunCleanup.RemoveStaleQ99Adapters(Log);
            }

            SetState(ConnectionState.Paused);
            ReportProgress(100, IsSingleProcessTun ? "Paused · TUN Standby" : "Paused · Core Standby");
            Log(IsSingleProcessTun
                ? "Tunnel paused (TUN torn down; static config ready for fast resume)."
                : "Tunnel paused (cores kept alive to preserve exit IP).");

            if (!IsSingleProcessTun)
                StartWatchdog();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task ResumeAsync(CancellationToken ct = default)
    {
        if (_disposed || _activeCfg == null) return;

        StopWatchdog();

        await _opLock.WaitAsync(ct);
        try
        {
            if (State != ConnectionState.Paused || _userStopping || _disposed || _activeCfg == null)
                return;

            var cfg = _activeCfg;
            var opCts = ResetOpCts(ct);
            _isPaused = false;

            try
            {
                if (!IsSingleProcessTun && AreCarrierCoresAlive(cfg))
                {
                    LastConnectWasFastResume = true;
                    SetState(ConnectionState.Connecting);

                    if (ActiveTunnelMode == TunnelMode.ProxyOnly)
                    {
                        ReportProgress(92, "Resuming local proxy...");
                        StartLocalProxyBridge(cfg, ActiveSocksPort);
                        ReportProgress(100, $"Proxy Active · {ActiveProxyBindHost}:{ActiveProxyListenPort}");
                    }
                    else
                    {
                        ReportProgress(85, "Resuming TUN tunnel...");
                        await ActivateVpnTunAsync(cfg, ActiveSocksPort, _activeIsTcpOnly, opCts.Token);
                        ReportProgress(100, "Connected");
                    }

                    if (_userStopping || _disposed || opCts.Token.IsCancellationRequested)
                        throw new OperationCanceledException(opCts.Token);

                    SetState(ConnectionState.Connected);
                    Log("Tunnel resumed with preserved exit session.");
                    StartWatchdog();
                }
                else
                {
                    LastConnectWasFastResume = false;
                    Log(IsSingleProcessTun ? "Resuming single-core TUN..." : "Cores exited while paused, reconnecting...");
                    SetState(ConnectionState.Connecting);
                    await ConnectInternalAsync(cfg, isAutoReconnect: false, preserveGatewayCache: cfg.QuickReconnect, opCts.Token);
                }
            }
            catch
            {
                StopWatchdog();
                LastConnectWasFastResume = false;
                await Task.Run(() =>
                {
                    StopCoresOnly(keepLeakGuard: false);
                    EnsureCacheClean(logAlways: false, preserveGatewayCache: false);
                });
                IsSingleProcessTun = false;
                ActiveTunInterfaceName = SingBoxConfigBuilder.TunInterfaceName;
                ReportProgress(0, "Disconnected");
                SetState(ConnectionState.Disconnected);
                throw;
            }
        }
        finally
        {
            _opLock.Release();
        }
    }

    private (bool NeedAether, bool NeedTor, bool NeedConfigProxy) GetCoreRequirements(Q99Settings cfg) => cfg.Mode switch
    {
        CoreMode.AetherOnly => (true, false, false),
        CoreMode.ChainedAetherFirst => (true, false, false),
        CoreMode.TorOnly => (false, true, false),
        CoreMode.WarpThenTor => (true, true, false),
        CoreMode.TorThenPsiphon => (true, true, false),
        CoreMode.ConfigOnly => (false, false, !IsSingleProcessTun),
        CoreMode.ConfigThenPsiphon => (true, false, true),
        CoreMode.ConfigThenTor => (false, true, true),
        CoreMode.TorThenConfig => (false, true, true),
        _ => (true, false, false)
    };

    private bool AreCarrierCoresAlive(Q99Settings cfg)
    {
        var (needAether, needTor, needConfig) = GetCoreRequirements(cfg);
        bool aetherOk = !needAether || (_activeAether != null && IsProcessRunning(_activeAether));
        bool torOk = !needTor || (_activeTor != null && IsProcessRunning(_activeTor));
        bool configOk = !needConfig || (_activeConfigProxy != null && IsProcessRunning(_activeConfigProxy));
        return aetherOk && torOk && configOk;
    }

    private async Task ConnectInternalAsync(Q99Settings cfg, bool isAutoReconnect, bool preserveGatewayCache, CancellationToken ct)
    {
        ReportProgress(8, "Checking cache & core binaries...");

        try
        {
            string normUpstream = cfg.GetNormalizedUpstream();
            bool useSingleTunConfig = cfg.Mode == CoreMode.ConfigOnly &&
                                      cfg.TunnelMode == TunnelMode.Vpn &&
                                      string.IsNullOrWhiteSpace(normUpstream);

            IsSingleProcessTun = useSingleTunConfig;
            ValidateRequiredBinaries(cfg);
            EnsureCacheClean(
                logAlways: !isAutoReconnect,
                keepSingBoxConfig: isAutoReconnect && !useSingleTunConfig,
                preserveGatewayCache: preserveGatewayCache);

            if (useSingleTunConfig)
            {
                var node = ValidateSelectedConfigForMode(cfg);
                int socksPort = ResolveAvailablePort(Q99Settings.SanitizePort(cfg.ConfigSocksPort, 10810));
                ActiveSocksPort = socksPort;
                _activeIsTcpOnly = node.IsHttpOnly;

                if (_isPaused)
                {
                    SetState(ConnectionState.Paused);
                    ReportProgress(100, "Paused · TUN Standby");
                    return;
                }

                await ActivateSingleConfigVpnTunAsync(cfg, node, socksPort, ct);
                ReportProgress(100, "Connected");
                SetState(ConnectionState.Connected);
                Log($"Q99 single-core config tunnel verified and active ({ActiveTunInterfaceName}).");
                StartWatchdog();
                return;
            }

            int upstreamPort = LocalPortInspector.TryParseLocalUpstreamPort(normUpstream, out int upPort) ? upPort : -1;

            int finalSocksPort;
            bool isTcpOnly = IsTcpOnlyMode(cfg.Mode);

            switch (cfg.Mode)
            {
                case CoreMode.TorOnly:
                    finalSocksPort = await StartAndVerifyTorAsync(cfg, upstreamSocksPort: null, excludedPort: upstreamPort, baseProgress: 18, maxProgress: 82, ct);
                    break;

                case CoreMode.WarpThenTor:
                {
                    int warpPort = await StartAndVerifyAetherAsync(cfg, minProgress: 20, maxProgress: 48, upstreamOverride: null, excludedPort: upstreamPort, ct);
                    finalSocksPort = await StartAndVerifyTorAsync(cfg, upstreamSocksPort: warpPort, excludedPort: upstreamPort, baseProgress: 50, maxProgress: 84, ct);
                    break;
                }

                case CoreMode.TorThenPsiphon:
                {
                    int torPort = await StartAndVerifyTorAsync(cfg, upstreamSocksPort: null, excludedPort: upstreamPort, baseProgress: 16, maxProgress: 54, ct);
                    finalSocksPort = await StartAndVerifyPsiphonWithUpstreamAsync(cfg, torPort, "Tor", minProgress: 58, maxProgress: 83, ct);
                    break;
                }

                case CoreMode.ConfigOnly:
                {
                    var (cfgPort, cfgTcpOnly) = await StartAndVerifyConfigProxyAsync(
                        cfg, torUpstreamPort: null, externalUpstream: normUpstream, excludedPort: upstreamPort, baseProgress: 20, maxProgress: 82, ct);
                    finalSocksPort = cfgPort;
                    isTcpOnly = cfgTcpOnly;
                    break;
                }

                case CoreMode.ConfigThenPsiphon:
                {
                    var (cfgPort, _) = await StartAndVerifyConfigProxyAsync(
                        cfg, torUpstreamPort: null, externalUpstream: normUpstream, excludedPort: upstreamPort, baseProgress: 16, maxProgress: 50, ct);
                    finalSocksPort = await StartAndVerifyPsiphonWithUpstreamAsync(cfg, cfgPort, "Config", minProgress: 54, maxProgress: 83, ct);
                    isTcpOnly = true;
                    break;
                }

                case CoreMode.ConfigThenTor:
                {
                    var (cfgPort, _) = await StartAndVerifyConfigProxyAsync(
                        cfg, torUpstreamPort: null, externalUpstream: normUpstream, excludedPort: upstreamPort, baseProgress: 16, maxProgress: 46, ct);
                    finalSocksPort = await StartAndVerifyTorAsync(cfg, upstreamSocksPort: cfgPort, excludedPort: upstreamPort, baseProgress: 48, maxProgress: 84, ct);
                    isTcpOnly = true;
                    break;
                }

                case CoreMode.TorThenConfig:
                {
                    ValidateSelectedConfigForMode(cfg);
                    int torPort = await StartAndVerifyTorAsync(cfg, upstreamSocksPort: null, excludedPort: upstreamPort, baseProgress: 16, maxProgress: 56, ct);
                    var (cfgPort, _) = await StartAndVerifyConfigProxyAsync(
                        cfg, torUpstreamPort: torPort, externalUpstream: null, excludedPort: torPort, baseProgress: 60, maxProgress: 84, ct);
                    finalSocksPort = cfgPort;
                    isTcpOnly = true;
                    break;
                }

                default:
                    finalSocksPort = await StartAndVerifyAetherAsync(cfg, minProgress: 20, maxProgress: 82, upstreamOverride: null, excludedPort: upstreamPort, ct);
                    break;
            }

            int previousSocksPort = ActiveSocksPort;
            bool previousIsTcpOnly = _activeIsTcpOnly;

            ActiveSocksPort = finalSocksPort;
            _activeIsTcpOnly = isTcpOnly;

            if (cfg.TunnelMode == TunnelMode.ProxyOnly)
            {
                if (_isPaused)
                {
                    SetState(ConnectionState.Paused);
                    ReportProgress(100, "Paused · Core Standby");
                    StartWatchdog();
                    return;
                }

                StartLocalProxyBridge(cfg, finalSocksPort);
                ReportProgress(100, $"Proxy Active · {ActiveProxyBindHost}:{ActiveProxyListenPort}");
                SetState(ConnectionState.Connected);
                Log($"Q99 SOCKS5/HTTP proxy ready on {ActiveProxyBindHost}:{ActiveProxyListenPort}.");
                StartWatchdog();
                return;
            }

            if (_isPaused)
            {
                SetState(ConnectionState.Paused);
                ReportProgress(100, "Paused · Core Standby");
                StartWatchdog();
                return;
            }

            bool canReuseSingBox = isAutoReconnect &&
                                   _activeSingBox != null &&
                                   IsProcessRunning(_activeSingBox) &&
                                   finalSocksPort == previousSocksPort &&
                                   isTcpOnly == previousIsTcpOnly;

            if (canReuseSingBox)
            {
                if (cfg.EnableDnsLeakGuard)
                {
                    if (!_leakGuardActive)
                        ApplyLeakGuard(ActiveTunInterfaceName);
                    HookNetworkChange(true);
                }
                Log($"Kept active TUN kill-switch ({ActiveTunInterfaceName}) during reconnect.");
            }
            else
            {
                await ActivateVpnTunAsync(cfg, finalSocksPort, isTcpOnly, ct);
            }

            ReportProgress(100, "Connected");
            SetState(ConnectionState.Connected);
            Log($"Q99 tunnel verified and active ({ActiveTunInterfaceName}).");

            StartWatchdog();
        }
        catch
        {
            if (isAutoReconnect)
                StopCarrierCoresOnly();
            throw;
        }
    }

    private async Task ActivateSingleConfigVpnTunAsync(
        Q99Settings cfg,
        ConfigNodeItem node,
        int socksPort,
        CancellationToken ct)
    {
        var (bypassNames, bypassPaths) = LocalPortInspector.SplitBypassEntries(cfg.GetBypassProcessList());

        WintunCleanup.RemoveStaleQ99Adapters(Log);

        if (cfg.EnableDnsLeakGuard)
        {
            ReportProgress(35, "Applying DNS leak firewall guard...");
            Log("Applying DNS leak firewall guard...");
            ApplyLeakGuard(ActiveTunInterfaceName);
            HookNetworkChange(true);
        }
        else
        {
            _leakGuardActive = false;
            _leakGuardNeedsRestore = false;
        }

        if (_activeSingBox != null)
        {
            SetTunClashApiInfo(0, "");
            _supervisor.StopProcess(_activeSingBox);
            _activeSingBox = null;
        }

        string[] candidates =
        {
            SingBoxConfigBuilder.TunInterfaceName,
            $"{SingBoxConfigBuilder.TunInterfaceName}2",
            $"{SingBoxConfigBuilder.TunInterfaceName}_{Environment.TickCount64 % 900 + 100}"
        };

        Exception? lastEx = null;
        string sbPath = Path.Combine(AppPaths.RuntimeDir, "sing-box.json");
        int clashApiPort = GetFreeLoopbackPort();
        string clashApiSecret = Guid.NewGuid().ToString("N");

        for (int i = 0; i < candidates.Length; i++)
        {
            ct.ThrowIfCancellationRequested();
            string iface = candidates[i];
            bool tunAdapterOpened = false;

            ReportProgress(50 + i * 10, i == 0
                ? $"Starting single-core TUN '{node.Tag}' ({node.Protocol.ToUpperInvariant()})..."
                : $"Retrying single-core TUN with '{iface}'...");

            string sbJson = SingBoxConfigBuilder.BuildConfigVpnJson(
                node, cfg, socksPort, iface, bypassNames, bypassPaths, clashApiPort, clashApiSecret);
            await File.WriteAllTextAsync(sbPath, sbJson, ct);

            var sbProc = _supervisor.StartManaged(
                Path.Combine(AppPaths.CoresDir, "sing-box.exe"),
                new[] { "run", "-c", sbPath },
                AppPaths.CoresDir,
                m => Log($"[sing-box] {m}"));

            try
            {
                string actualName = await WaitForTunAdapterAsync(sbProc, sbProc, iface, TimeSpan.FromSeconds(25), ct);
                tunAdapterOpened = true;
                ActiveTunInterfaceName = actualName;
                _activeSingBox = sbProc;
                SetTunClashApiInfo(clashApiPort, clashApiSecret);

                if (cfg.EnableDnsLeakGuard && !string.Equals(actualName, SingBoxConfigBuilder.TunInterfaceName, StringComparison.OrdinalIgnoreCase))
                    ApplyLeakGuard(actualName);

                await WaitForPortAsync(sbProc, socksPort, TimeSpan.FromSeconds(10), ct);
                await VerifySocksConnectivityAsync(sbProc, socksPort, TimeSpan.FromSeconds(30), 75, 97, ct);
                return;
            }
            catch (Exception ex) when (i < candidates.Length - 1 && !ct.IsCancellationRequested && !tunAdapterOpened)
            {
                lastEx = ex;
                Log($"Single-core TUN attempt '{iface}' failed ({ex.Message}), cleaning up and trying fallback...");
                _supervisor.StopProcess(sbProc);
                _activeSingBox = null;
                SetTunClashApiInfo(0, "");
                WintunCleanup.RemoveStaleQ99Adapters(Log);
                clashApiPort = GetFreeLoopbackPort();
                await Task.Delay(500, ct);
            }
            catch
            {
                _supervisor.StopProcess(sbProc);
                _activeSingBox = null;
                SetTunClashApiInfo(0, "");
                throw;
            }
        }

        throw lastEx ?? new InvalidOperationException("Failed to start single-core sing-box TUN adapter.");
    }

    private static bool IsTcpOnlyMode(CoreMode mode) =>
        mode is CoreMode.TorOnly
             or CoreMode.WarpThenTor
             or CoreMode.TorThenPsiphon
             or CoreMode.ChainedAetherFirst
             or CoreMode.ConfigThenPsiphon
             or CoreMode.ConfigThenTor
             or CoreMode.TorThenConfig;

    private static ConfigNodeItem ValidateSelectedConfigForMode(Q99Settings cfg)
    {
        var (_, node) = ConfigStore.FindSelected(cfg);
        if (node == null)
        {
            throw new InvalidOperationException(
                "No sing-box config selected. Open Settings → Configs & Subscriptions to add a subscription or import configs.");
        }

        if (cfg.Mode == CoreMode.TorThenConfig && node.IsUdpOnlyForTor)
        {
            throw new InvalidOperationException(
                $"Tor only supports TCP traffic, but '{node.Tag}' uses {node.Protocol.ToUpperInvariant()} (UDP/QUIC). " +
                "Please select a TCP config (VLESS, VMess, Trojan, Shadowsocks, SOCKS or HTTP).");
        }

        return node;
    }

    private async Task<(int ConfigPort, bool IsTcpOnly)> StartAndVerifyConfigProxyAsync(
        Q99Settings cfg,
        int? torUpstreamPort,
        string? externalUpstream,
        int excludedPort,
        int baseProgress,
        int maxProgress,
        CancellationToken ct)
    {
        var node = ValidateSelectedConfigForMode(cfg);
        int configPort = ResolveAvailablePort(Q99Settings.SanitizePort(cfg.ConfigSocksPort, 10810), excludedPort);

        var (proxyJson, isTcpOnly) = SingBoxProxyConfigBuilder.BuildProxyJson(
            node, cfg, configPort, torUpstreamPort, externalUpstream);

        string cfgPath = Path.Combine(AppPaths.RuntimeDir, "sing-box-proxy.json");
        await File.WriteAllTextAsync(cfgPath, proxyJson, ct);

        string modeLabel = torUpstreamPort.HasValue
            ? $"Starting sing-box config '{node.Tag}' over Tor..."
            : $"Starting sing-box config '{node.Tag}' ({node.Protocol.ToUpperInvariant()})...";
        ReportProgress(baseProgress, modeLabel);
        Log(modeLabel);

        var proc = _supervisor.StartManaged(
            Path.Combine(AppPaths.CoresDir, "sing-box.exe"),
            new[] { "run", "-c", cfgPath },
            AppPaths.CoresDir,
            m => Log($"[sb-cfg] {m}"));
        _activeConfigProxy = proc;

        await WaitForPortAsync(proc, configPort, TimeSpan.FromSeconds(15), ct);
        await VerifySocksConnectivityAsync(proc, configPort, TimeSpan.FromSeconds(35), baseProgress + 6, maxProgress, ct);
        return (configPort, isTcpOnly);
    }

    private void StartLocalProxyBridge(Q99Settings cfg, int targetCorePort)
    {
        string bindHost = cfg.GetProxyBindAddress();
        int listenPort = Q99Settings.SanitizePort(cfg.LocalProxyPort, 9940);
        ActiveProxyBindHost = bindHost;
        ActiveProxyListenPort = listenPort;
        _proxyBridge.Start(bindHost, listenPort, targetCorePort, Log);
    }

    private async Task ActivateVpnTunAsync(Q99Settings cfg, int finalSocksPort, bool isTcpOnly, CancellationToken ct)
    {
        var autoDetected = new List<ProcessBypassCandidate>();
        string normUpstream = cfg.GetNormalizedUpstream();
        if (LocalPortInspector.TryParseLocalUpstreamPort(normUpstream, out int upPort))
        {
            var found = LocalPortInspector.FindListenersOnPort(upPort);
            if (found.Count > 0)
            {
                autoDetected.AddRange(found);
                Log($"Auto-bypassed localhost upstream listener(s) on :{upPort}: {string.Join(", ", found.Select(f => f.ProcessName))}");
            }
            else if (cfg.GetBypassProcessList().Count == 0)
            {
                Log($"Warning: localhost upstream :{upPort} has no active listener detected (ensure the upstream app is running).");
            }
        }

        var (bypassNames, bypassPaths) = LocalPortInspector.SplitBypassEntries(cfg.GetBypassProcessList(), autoDetected);

        if (cfg.EnableDnsLeakGuard)
        {
            ReportProgress(85, "Applying DNS leak firewall guard...");
            Log("Applying DNS leak firewall guard...");
            ApplyLeakGuard(ActiveTunInterfaceName);
            HookNetworkChange(true);
        }
        else
        {
            _leakGuardActive = false;
            _leakGuardNeedsRestore = false;
        }

        if (_activeSingBox != null)
        {
            SetTunClashApiInfo(0, "");
            _supervisor.StopProcess(_activeSingBox);
            _activeSingBox = null;
        }

        Process primaryCarrier = cfg.Mode switch
        {
            CoreMode.TorThenPsiphon or CoreMode.ConfigThenPsiphon => _activeAether!,
            CoreMode.ConfigOnly or CoreMode.TorThenConfig => _activeConfigProxy!,
            _ => _activeTor ?? _activeAether ?? _activeConfigProxy!
        };

        var (tunName, sbProc, apiPort, apiSecret) = await StartSingBoxWithTunFallbackAsync(
            cfg, primaryCarrier, finalSocksPort, isTcpOnly, bypassNames, bypassPaths, ct);

        ActiveTunInterfaceName = tunName;
        _activeSingBox = sbProc;
        SetTunClashApiInfo(apiPort, apiSecret);

        if (cfg.EnableDnsLeakGuard && !string.Equals(tunName, SingBoxConfigBuilder.TunInterfaceName, StringComparison.OrdinalIgnoreCase))
            ApplyLeakGuard(tunName);
    }

    private void ApplyLeakGuard(string tunName)
    {
        bool ok = _leakGuard.EnableDnsLeakBlock(tunName, Log);
        _leakGuardActive = ok;
        _leakGuardNeedsRestore = !ok;
    }

    private async Task<int> StartAndVerifyAetherAsync(
        Q99Settings cfg, int minProgress, int maxProgress, string? upstreamOverride, int excludedPort, CancellationToken ct)
    {
        int aetherPort = ResolveAvailablePort(Q99Settings.SanitizePort(cfg.AetherSocksPort, 1819), excludedPort);
        int psiphonPort = ResolveAvailablePort(Q99Settings.SanitizePort(cfg.PsiphonSocksPort, 10808), excludedPort, aetherPort);

        ReportProgress(minProgress, "Starting Aether core...");
        var (aetherProc, targetSocksPort) = AetherRunner.Start(_supervisor, cfg, aetherPort, psiphonPort, OnAetherOutput, upstreamOverride);
        _activeAether = aetherProc;

        var timeout = cfg.Mode == CoreMode.ChainedAetherFirst
            ? TimeSpan.FromSeconds(75)
            : TimeSpan.FromSeconds(Math.Max(50, cfg.MasqueStartupSecs + 25));

        ReportProgress(minProgress + 6, "Waiting for Aether SOCKS5 listener...");
        await WaitForPortAsync(aetherProc, targetSocksPort, TimeSpan.FromSeconds(25), ct);

        ReportProgress(minProgress + 12, "Verifying Aether tunnel connectivity...");
        await VerifySocksConnectivityAsync(aetherProc, targetSocksPort, timeout, minProgress + 12, maxProgress, ct);

        return targetSocksPort;
    }

    private async Task<int> StartAndVerifyPsiphonWithUpstreamAsync(
        Q99Settings cfg, int upstreamPort, string upstreamLabel, int minProgress, int maxProgress, CancellationToken ct)
    {
        string upstream = $"socks5://127.0.0.1:{upstreamPort}";
        var firstTimeout = cfg.PsiphonTransportMode == PsiphonMode.Auto
            ? TimeSpan.FromSeconds(40)
            : TimeSpan.FromSeconds(75);

        try
        {
            return await LaunchPsiphonWithUpstreamOnceAsync(
                cfg, upstream, upstreamLabel, null, firstTimeout, upstreamPort, minProgress, maxProgress, ct);
        }
        catch (Exception ex) when (cfg.PsiphonTransportMode == PsiphonMode.Auto && !ct.IsCancellationRequested && !_userStopping)
        {
            Log($"Psiphon Auto over {upstreamLabel} failed ({ex.Message}). Retrying via CDN fronting...");
            if (_activeAether != null)
            {
                _supervisor.StopProcess(_activeAether);
                _activeAether = null;
            }
            await Task.Delay(500, ct);
            return await LaunchPsiphonWithUpstreamOnceAsync(
                cfg, upstream, upstreamLabel, PsiphonMode.Cdn, TimeSpan.FromSeconds(70), upstreamPort, minProgress, maxProgress, ct);
        }
    }

    private async Task<int> LaunchPsiphonWithUpstreamOnceAsync(
        Q99Settings cfg,
        string upstream,
        string upstreamLabel,
        PsiphonMode? modeOverride,
        TimeSpan timeout,
        int upstreamPort,
        int minProgress,
        int maxProgress,
        CancellationToken ct)
    {
        int psPort = ResolveAvailablePort(Q99Settings.SanitizePort(cfg.PsiphonSocksPort, 10808), upstreamPort);
        int aePort = ResolveAvailablePort(Q99Settings.SanitizePort(cfg.AetherSocksPort, 1819), upstreamPort, psPort);

        ReportProgress(minProgress, modeOverride == PsiphonMode.Cdn
            ? $"Retrying Psiphon via CDN over {upstreamLabel}..."
            : $"Starting Psiphon over {upstreamLabel}...");

        var (psProc, finalPort) = AetherRunner.Start(_supervisor, cfg, aePort, psPort, OnAetherOutput, upstream, modeOverride);
        _activeAether = psProc;

        await WaitForPortAsync(psProc, finalPort, TimeSpan.FromSeconds(25), ct);
        await VerifySocksConnectivityAsync(psProc, finalPort, timeout, minProgress + 6, maxProgress, ct);
        return finalPort;
    }

    private async Task<int> StartAndVerifyTorAsync(
        Q99Settings cfg, int? upstreamSocksPort, int excludedPort, int baseProgress, int maxProgress, CancellationToken ct)
    {
        _torBootstrapped = false;
        int torPort = ResolveAvailablePort(Q99Settings.SanitizePort(cfg.TorSocksPort, 9050), upstreamSocksPort ?? -1, excludedPort);

        ReportProgress(baseProgress, "Starting official Tor core...");
        var (torProc, torSocksPort) = TorRunner.Start(_supervisor, cfg, torPort, upstreamSocksPort, m => OnTorOutput(m, baseProgress, maxProgress - 3));
        _activeTor = torProc;

        await WaitForPortAsync(torProc, torSocksPort, TimeSpan.FromSeconds(25), ct);

        var bootstrapTimeout = cfg.TorBridgeMode == TorBridgeType.Direct
            ? TimeSpan.FromSeconds(95)
            : TimeSpan.FromSeconds(150);

        var deadline = DateTime.UtcNow + bootstrapTimeout;
        while (!_torBootstrapped && DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            ThrowIfExited(torProc, "Tor");
            if (_activeAether != null) ThrowIfExited(_activeAether, "Aether");
            if (_activeConfigProxy != null) ThrowIfExited(_activeConfigProxy, "sing-box config");
            await Task.Delay(150, ct);
        }

        if (!_torBootstrapped)
        {
            string exitHint = cfg.Mode != CoreMode.TorThenPsiphon && !string.IsNullOrWhiteSpace(cfg.TorExitCountry)
                ? $" (Exit country '{cfg.TorExitCountry.ToUpperInvariant()}' may have no reachable exit relays; try 'Auto')"
                : "";
            throw new TimeoutException($"Tor did not finish bootstrapping within {bootstrapTimeout.TotalSeconds:0}s.{exitHint}{FormatLastLineHint()}");
        }

        ReportProgress(maxProgress - 2, "Verifying internet through Tor...");
        await VerifySocksConnectivityAsync(torProc, torSocksPort, TimeSpan.FromSeconds(30), maxProgress - 2, maxProgress, ct);
        return torSocksPort;
    }

    private async Task<(string TunName, Process SingBoxProc, int ClashApiPort, string ClashApiSecret)> StartSingBoxWithTunFallbackAsync(
        Q99Settings cfg,
        Process carrierProc,
        int targetSocksPort,
        bool isTcpOnly,
        IReadOnlyCollection<string> bypassNames,
        IReadOnlyCollection<string> bypassPaths,
        CancellationToken ct)
    {
        WintunCleanup.RemoveStaleQ99Adapters(Log);

        string[] candidates =
        {
            SingBoxConfigBuilder.TunInterfaceName,
            $"{SingBoxConfigBuilder.TunInterfaceName}2",
            $"{SingBoxConfigBuilder.TunInterfaceName}_{Environment.TickCount64 % 900 + 100}"
        };

        Exception? lastEx = null;
        string sbPath = Path.Combine(AppPaths.RuntimeDir, "sing-box.json");
        int clashApiPort = GetFreeLoopbackPort();
        string clashApiSecret = Guid.NewGuid().ToString("N");

        for (int i = 0; i < candidates.Length; i++)
        {
            ct.ThrowIfCancellationRequested();
            string iface = candidates[i];

            ReportProgress(90 + i * 2, i == 0
                ? "Starting sing-box TUN interface..."
                : $"Retrying TUN with '{iface}'...");

            string sbJson = SingBoxConfigBuilder.BuildJson(
                cfg, targetSocksPort, isTcpOnly, iface, bypassNames, bypassPaths, clashApiPort, clashApiSecret);
            await File.WriteAllTextAsync(sbPath, sbJson, ct);

            var sbProc = _supervisor.StartManaged(
                Path.Combine(AppPaths.CoresDir, "sing-box.exe"),
                new[] { "run", "-c", sbPath },
                AppPaths.CoresDir,
                m => Log($"[sing-box] {m}"));

            try
            {
                string actualName = await WaitForTunAdapterAsync(carrierProc, sbProc, iface, TimeSpan.FromSeconds(25), ct);
                return (actualName, sbProc, clashApiPort, clashApiSecret);
            }
            catch (Exception ex) when (i < candidates.Length - 1 && !ct.IsCancellationRequested && IsProcessRunning(carrierProc))
            {
                lastEx = ex;
                Log($"TUN attempt '{iface}' failed, cleaning up and trying fallback...");
                _supervisor.StopProcess(sbProc);
                WintunCleanup.RemoveStaleQ99Adapters(Log);
                clashApiPort = GetFreeLoopbackPort();
                await Task.Delay(500, ct);
            }
        }

        throw lastEx ?? new InvalidOperationException("Failed to start sing-box TUN adapter.");
    }

    private static int GetFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static int ResolveAvailablePort(int preferred, params int[] excluded)
    {
        bool IsExcluded(int p) => excluded.Contains(p);

        if (preferred is >= 1024 and <= 65535 && !IsExcluded(preferred) && IsPortFree(preferred))
            return preferred;

        for (int attempt = 0; attempt < 8; attempt++)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int free = ((IPEndPoint)listener.LocalEndpoint).Port;
            if (!IsExcluded(free))
                return free;
        }
        return preferred;
    }

    private static bool IsPortFree(int port)
    {
        try
        {
            using var listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start();
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void StartWatchdog()
    {
        StopWatchdog();
        long gen = Interlocked.Increment(ref _watchdogGeneration);
        var cts = new CancellationTokenSource();
        _watchdogCts = cts;
        _ = WatchdogLoopAsync(gen, cts.Token);
    }

    private void StopWatchdog()
    {
        Interlocked.Increment(ref _watchdogGeneration);
        var old = Interlocked.Exchange(ref _watchdogCts, null);
        if (old != null)
        {
            try { old.Cancel(); } catch { }
            old.Dispose();
        }
    }

    private (bool IsAnyDead, string Who) CheckDeadProcesses(Q99Settings cfg)
    {
        var (needAether, needTor, needConfig) = GetCoreRequirements(cfg);
        bool needSingBox = cfg.TunnelMode == TunnelMode.Vpn && !_isPaused;

        bool aetherDead = needAether && (_activeAether == null || !IsProcessRunning(_activeAether));
        bool torDead = needTor && (_activeTor == null || !IsProcessRunning(_activeTor));
        bool configDead = needConfig && (_activeConfigProxy == null || !IsProcessRunning(_activeConfigProxy));
        bool sbDead = needSingBox && (_activeSingBox == null || !IsProcessRunning(_activeSingBox));

        if (!(aetherDead || torDead || configDead || sbDead))
            return (false, "");

        string who = aetherDead
            ? (cfg.Mode is CoreMode.TorThenPsiphon or CoreMode.ConfigThenPsiphon ? "Psiphon core" : "Aether core")
            : torDead ? "Tor core"
            : configDead ? "sing-box config"
            : "sing-box TUN";

        return (true, who);
    }

    private async Task WatchdogLoopAsync(long generation, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
        try
        {
            while (await timer.WaitForNextTickAsync(ct))
            {
                if (ct.IsCancellationRequested ||
                    _userStopping ||
                    _disposed ||
                    _activeCfg == null ||
                    Volatile.Read(ref _watchdogGeneration) != generation)
                {
                    return;
                }

                var (isDead, who) = CheckDeadProcesses(_activeCfg);
                if (isDead)
                {
                    if (ct.IsCancellationRequested || Volatile.Read(ref _watchdogGeneration) != generation)
                        return;

                    Log($"{who} exited unexpectedly. Attempting reconnect...");
                    _ = HandleUnexpectedDropAsync(generation);
                    return;
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task HandleUnexpectedDropAsync(long triggerGeneration)
    {
        if (_userStopping || _disposed || _activeCfg == null ||
            Volatile.Read(ref _watchdogGeneration) != triggerGeneration)
        {
            return;
        }

        CancellationToken reconnectCt;
        lock (_ctsLock)
        {
            if (_userStopping || _disposed || Volatile.Read(ref _watchdogGeneration) != triggerGeneration)
                return;
            _opCts?.Dispose();
            _opCts = new CancellationTokenSource();
            reconnectCt = _opCts.Token;
        }

        bool reconnected = false;
        try
        {
            await _opLock.WaitAsync(reconnectCt);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        _isAutoReconnecting = true;
        try
        {
            if (_userStopping || _disposed || _activeCfg == null ||
                reconnectCt.IsCancellationRequested ||
                Volatile.Read(ref _watchdogGeneration) != triggerGeneration)
            {
                return;
            }

            if (_isPaused && IsSingleProcessTun)
                return;

            var (stillDead, _) = CheckDeadProcesses(_activeCfg);
            if (!stillDead)
                return;

            SetState(ConnectionState.Reconnecting);
            ReportProgress(35, "Connection lost, reconnecting...");

            for (int attempt = 1; attempt <= 2 && !reconnectCt.IsCancellationRequested && !_userStopping && !_disposed; attempt++)
            {
                try
                {
                    if (!IsSingleProcessTun &&
                        _activeCfg.TunnelMode == TunnelMode.Vpn &&
                        !_isPaused &&
                        _activeSingBox != null &&
                        IsProcessRunning(_activeSingBox))
                    {
                        StopCarrierCoresOnly();
                    }
                    else
                    {
                        StopCoresOnly(keepLeakGuard: _activeCfg.TunnelMode == TunnelMode.Vpn && _activeCfg.EnableDnsLeakGuard && !_isPaused);
                    }

                    await Task.Delay(1500, reconnectCt);

                    bool preserveCache = attempt == 1 && _activeCfg.QuickReconnect;

                    ReportProgress(45, $"Reconnecting (attempt {attempt}/2)...");
                    await ConnectInternalAsync(_activeCfg, isAutoReconnect: true, preserveGatewayCache: preserveCache, reconnectCt);
                    reconnected = true;
                    return;
                }
                catch (OperationCanceledException) { return; }
                catch (Exception ex)
                {
                    Log($"Auto-reconnect attempt {attempt} failed: {ex.Message}");
                }
            }
        }
        finally
        {
            _isAutoReconnecting = false;
            _opLock.Release();
        }

        if (!reconnected && !_userStopping && !_disposed)
        {
            await DisconnectAsync();
            ConnectionLost?.Invoke("Tunnel connection dropped and automatic reconnect failed.");
        }
    }

    private void StopCarrierCoresOnly()
    {
        var aether = Interlocked.Exchange(ref _activeAether, null);
        var tor = Interlocked.Exchange(ref _activeTor, null);
        var cfgProxy = Interlocked.Exchange(ref _activeConfigProxy, null);
        _torBootstrapped = false;

        _supervisor.StopProcess(aether);
        _supervisor.StopProcess(tor);
        _supervisor.StopProcess(cfgProxy);
        CleanupRuntimeArtifacts(keepSingBoxConfig: true);
    }

    private void StopCoresOnly(bool keepLeakGuard)
    {
        _proxyBridge.Stop();
        SetTunClashApiInfo(0, "");

        if (!keepLeakGuard)
        {
            HookNetworkChange(false);
            _leakGuardActive = false;
            _leakGuardNeedsRestore = false;
            _geoSpoof.RestoreOriginal(Log);
            SetGeoSpoofStatus(null);
        }

        _activeAether = null;
        _activeTor = null;
        _activeConfigProxy = null;
        _activeSingBox = null;
        _torBootstrapped = false;

        _supervisor.StopAll();

        if (!keepLeakGuard)
            _leakGuard.CleanupStaleRules();

        CleanupRuntimeArtifacts(keepSingBoxConfig: false);
        WintunCleanup.RemoveStaleQ99Adapters();
    }

    [GeneratedRegex(@"Bootstrapped\s+(\d{1,3})%")]
    private static partial Regex TorBootstrapRegex();

    private void OnTorOutput(string msg, int baseProgress, int maxBootstrapProgress)
    {
        Log($"[tor] {msg}");
        if (_userStopping || _disposed) return;

        var m = TorBootstrapRegex().Match(msg);
        if (m.Success && int.TryParse(m.Groups[1].Value, out int pct))
        {
            pct = Math.Clamp(pct, 0, 100);
            if (pct >= 100)
                _torBootstrapped = true;

            if (State is ConnectionState.Connecting or ConnectionState.Reconnecting)
            {
                int span = Math.Max(10, maxBootstrapProgress - baseProgress);
                int bar = baseProgress + (pct * span / 100);
                ReportProgress(bar, $"Tor bootstrapping ({pct}%)...");
            }
        }
    }

    private void OnAetherOutput(string msg)
    {
        Log($"[aether] {msg}");
        if (_userStopping || _isPaused || _disposed) return;

        if (!_isAutoReconnecting &&
            State == ConnectionState.Connected &&
            (msg.Contains("reconnecting", StringComparison.OrdinalIgnoreCase) ||
             msg.Contains("connection lost", StringComparison.OrdinalIgnoreCase)))
        {
            SetState(ConnectionState.Reconnecting);
            ReportProgress(60, "Core reconnecting...");
        }
        else if (!_isAutoReconnecting &&
                 State == ConnectionState.Reconnecting &&
                 (msg.Contains("reconnected", StringComparison.OrdinalIgnoreCase) ||
                  msg.Contains("tunnel ready", StringComparison.OrdinalIgnoreCase) ||
                  msg.Contains("socks5 listening", StringComparison.OrdinalIgnoreCase)))
        {
            SetState(ConnectionState.Connected);
            ReportProgress(100, "Connected");
        }
    }

    private void HookNetworkChange(bool subscribe)
    {
        if (subscribe && !_networkHooked)
        {
            NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
            _networkHooked = true;
        }
        else if (!subscribe && _networkHooked)
        {
            NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
            _networkHooked = false;
        }
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        if (_disposed || _userStopping || _isPaused || _activeCfg?.TunnelMode != TunnelMode.Vpn || _activeCfg?.EnableDnsLeakGuard != true)
            return;

        if (State == ConnectionState.Disconnected)
            return;

        long now = Environment.TickCount64;
        long prev = Interlocked.Read(ref _lastNetworkRefreshTick);
        bool mustRestore = _leakGuardNeedsRestore;
        if (!mustRestore && now - prev < 1500)
            return;

        Interlocked.Exchange(ref _lastNetworkRefreshTick, now);
        try
        {
            ApplyLeakGuard(ActiveTunInterfaceName);
            if (_leakGuardNeedsRestore)
            {
                _ = Task.Run(async () =>
                {
                    await Task.Delay(1500);
                    if (_disposed || _userStopping || _isPaused || State == ConnectionState.Disconnected) return;
                    if (_activeCfg?.EnableDnsLeakGuard == true)
                    {
                        try { ApplyLeakGuard(ActiveTunInterfaceName); } catch { }
                    }
                });
            }
        }
        catch { }
    }

    public async Task DisconnectAsync()
    {
        _userStopping = true;
        _isPaused = false;
        LastConnectWasFastResume = false;
        CancelOpCts();
        StopWatchdog();
        HookNetworkChange(false);

        if (_disposed)
        {
            _geoSpoof.RestoreOriginal();
            return;
        }

        try
        {
            await _opLock.WaitAsync();
        }
        catch (ObjectDisposedException)
        {
            _geoSpoof.RestoreOriginal();
            return;
        }

        try
        {
            bool preserveCache = _activeCfg?.QuickReconnect == true;
            await Task.Run(() =>
            {
                StopCoresOnly(keepLeakGuard: false);
                EnsureCacheClean(logAlways: false, preserveGatewayCache: preserveCache);
            });

            IsSingleProcessTun = false;
            ActiveTunInterfaceName = SingBoxConfigBuilder.TunInterfaceName;
            ReportProgress(0, "Disconnected");

            if (State != ConnectionState.Disconnected)
            {
                SetState(ConnectionState.Disconnected);
                Log(preserveCache ? "Disconnected." : "Disconnected (gateway cache cleared).");
            }
        }
        finally
        {
            _opLock.Release();
        }
    }

    public void Disconnect()
    {
        _userStopping = true;
        _isPaused = false;
        LastConnectWasFastResume = false;
        CancelOpCts();
        StopWatchdog();
        HookNetworkChange(false);

        bool locked = false;
        try { locked = _opLock.Wait(2000); }
        catch (ObjectDisposedException) { }

        try
        {
            bool preserveCache = _activeCfg?.QuickReconnect == true;
            StopCoresOnly(keepLeakGuard: false);
            EnsureCacheClean(logAlways: false, preserveGatewayCache: preserveCache);
            IsSingleProcessTun = false;
            ActiveTunInterfaceName = SingBoxConfigBuilder.TunInterfaceName;
            ReportProgress(0, "Disconnected");

            if (State != ConnectionState.Disconnected)
            {
                SetState(ConnectionState.Disconnected);
                Log(preserveCache ? "Disconnected." : "Disconnected (gateway cache cleared).");
            }
        }
        finally
        {
            if (locked)
            {
                try { _opLock.Release(); } catch { }
            }
        }
    }

    public int ClearGatewayCache(bool silent = false)
    {
        int removed = 0;
        if (!Directory.Exists(AppPaths.AetherDir)) return 0;

        foreach (var file in Directory.GetFiles(AppPaths.AetherDir, "*-lastconn.toml"))
        {
            try
            {
                File.Delete(file);
                removed++;
            }
            catch { }
        }

        if (!silent || removed > 0)
            Log($"Cleared {removed} cached gateway file(s).");

        return removed;
    }

    private void EnsureCacheClean(bool logAlways, bool keepSingBoxConfig = false, bool preserveGatewayCache = false)
    {
        CleanupRuntimeArtifacts(keepSingBoxConfig);
        int removed = preserveGatewayCache ? 0 : ClearGatewayCache(silent: true);
        int remaining = Directory.Exists(AppPaths.AetherDir)
            ? Directory.GetFiles(AppPaths.AetherDir, "*-lastconn.toml").Length
            : 0;

        if (logAlways || removed > 0)
            Log($"Cache check: cleared {removed}, remaining {remaining} cached gateway file(s).");
    }

    private static void CleanupRuntimeArtifacts(bool keepSingBoxConfig)
    {
        try
        {
            string[] files = keepSingBoxConfig
                ? new[] { "torrc", "psiphon-upstream.json", "sing-box-proxy.json" }
                : new[] { "sing-box.json", "sing-box-proxy.json", "torrc", "psiphon-upstream.json" };

            foreach (var name in files)
            {
                string path = Path.Combine(AppPaths.RuntimeDir, name);
                if (File.Exists(path)) File.Delete(path);
            }
        }
        catch { }
    }

    private static void ValidateRequiredBinaries(Q99Settings cfg)
    {
        bool needSingBox = cfg.TunnelMode == TunnelMode.Vpn ||
                           cfg.Mode is CoreMode.ConfigOnly or CoreMode.ConfigThenPsiphon or CoreMode.ConfigThenTor or CoreMode.TorThenConfig;
        bool needAether = cfg.Mode is CoreMode.AetherOnly or CoreMode.ChainedAetherFirst or CoreMode.WarpThenTor or CoreMode.TorThenPsiphon or CoreMode.ConfigThenPsiphon;
        bool needTor = cfg.Mode is CoreMode.TorOnly or CoreMode.WarpThenTor or CoreMode.TorThenPsiphon or CoreMode.ConfigThenTor or CoreMode.TorThenConfig;

        if (needSingBox)
            EnsureExists("sing-box.exe");

        if (cfg.TunnelMode == TunnelMode.Vpn)
            EnsureExists("wintun.dll");

        if (needAether)
            EnsureExists("aether.exe");

        if (cfg.Mode is CoreMode.ChainedAetherFirst or CoreMode.TorThenPsiphon or CoreMode.ConfigThenPsiphon)
        {
            string direct = Path.Combine(AppPaths.CoresDir, "psiphon-tunnel-core.exe");
            string pt = Path.Combine(AppPaths.CoresDir, "pt", "psiphon-tunnel-core.exe");
            if (!File.Exists(direct) && !File.Exists(pt))
            {
                throw new FileNotFoundException(
                    "Required file missing in bin-cores/ or bin-cores/pt/: psiphon-tunnel-core.exe",
                    direct);
            }
        }

        if (needTor && !File.Exists(TorRunner.TorExePath))
        {
            throw new FileNotFoundException(
                "Official Tor core missing in bin-cores/tor-bundle/tor/tor.exe",
                TorRunner.TorExePath);
        }
    }

    private static void EnsureExists(string file)
    {
        string full = Path.Combine(AppPaths.CoresDir, file);
        if (!File.Exists(full))
            throw new FileNotFoundException($"Required file missing in bin-cores/: {file}", full);
    }

    private async Task WaitForPortAsync(Process proc, int port, TimeSpan timeout, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            ThrowIfExited(proc, "Core");

            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync("127.0.0.1", port, ct);
                return;
            }
            catch (SocketException)
            {
                await Task.Delay(100, ct);
            }
        }
        throw new TimeoutException($"Core did not open local port 127.0.0.1:{port} in time.{FormatLastLineHint()}");
    }

    private async Task VerifySocksConnectivityAsync(
        Process proc, int socksPort, TimeSpan timeout, int minPct, int maxPct, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + timeout;
        int attempt = 0;

        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            ThrowIfExited(proc, "Core");
            if (_activeTor != null && proc != _activeTor) ThrowIfExited(_activeTor, "Tor");
            if (_activeAether != null && proc != _activeAether) ThrowIfExited(_activeAether, "Aether");
            if (_activeConfigProxy != null && proc != _activeConfigProxy) ThrowIfExited(_activeConfigProxy, "sing-box config");

            attempt++;
            int progress = Math.Min(maxPct, minPct + Math.Min(maxPct - minPct, attempt * 2));
            ReportProgress(progress, $"Verifying internet through tunnel (try {attempt})...");

            string host = attempt % 2 == 1 ? "cp.cloudflare.com" : "www.gstatic.com";
            if (await ProbeHttpThroughSocks5Async(socksPort, host, 80, "/generate_204", ct))
            {
                Log($"Connectivity probe succeeded via {host} (attempt {attempt}).");
                return;
            }

            await Task.Delay(1500, ct);
        }

        throw new TimeoutException(
            $"Core started but could not reach the internet within {timeout.TotalSeconds:0}s.{FormatLastLineHint()}");
    }

    private static async Task<bool> ProbeHttpThroughSocks5Async(
        int socksPort, string targetHost, int targetPort, string path, CancellationToken ct)
    {
        using var probeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        probeCts.CancelAfter(TimeSpan.FromSeconds(8));

        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync("127.0.0.1", socksPort, probeCts.Token);
            using var stream = tcp.GetStream();

            await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, probeCts.Token);
            byte[] greet = new byte[2];
            await stream.ReadExactlyAsync(greet, probeCts.Token);
            if (greet[0] != 0x05 || greet[1] != 0x00)
                return false;

            byte[] hostBytes = Encoding.ASCII.GetBytes(targetHost);
            byte[] req = new byte[4 + 1 + hostBytes.Length + 2];
            req[0] = 0x05;
            req[1] = 0x01;
            req[2] = 0x00;
            req[3] = 0x03;
            req[4] = (byte)hostBytes.Length;
            Buffer.BlockCopy(hostBytes, 0, req, 5, hostBytes.Length);
            req[^2] = (byte)(targetPort >> 8);
            req[^1] = (byte)(targetPort & 0xFF);
            await stream.WriteAsync(req, probeCts.Token);

            byte[] head = new byte[4];
            await stream.ReadExactlyAsync(head, probeCts.Token);
            if (head[0] != 0x05 || head[1] != 0x00)
                return false;

            int addrLen;
            if (head[3] == 0x01) addrLen = 4;
            else if (head[3] == 0x04) addrLen = 16;
            else if (head[3] == 0x03)
            {
                byte[] lenBuf = new byte[1];
                await stream.ReadExactlyAsync(lenBuf, probeCts.Token);
                addrLen = lenBuf[0];
            }
            else return false;

            byte[] tail = new byte[addrLen + 2];
            await stream.ReadExactlyAsync(tail, probeCts.Token);

            string httpReq = $"GET {path} HTTP/1.1\r\nHost: {targetHost}\r\nUser-Agent: Q99-Probe\r\nConnection: close\r\n\r\n";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(httpReq), probeCts.Token);

            byte[] buf = new byte[64];
            int read = await stream.ReadAsync(buf, probeCts.Token);
            if (read <= 0) return false;

            string line = Encoding.ASCII.GetString(buf, 0, read);
            return line.StartsWith("HTTP/1.", StringComparison.OrdinalIgnoreCase) &&
                   (line.Contains(" 204 ") || line.Contains(" 200 ") ||
                    line.Contains(" 301 ") || line.Contains(" 302 ") ||
                    line.Contains(" 307 ") || line.Contains(" 308 "));
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return false;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    private async Task<string> WaitForTunAdapterAsync(
        Process carrierProc, Process sbProc, string expectedIface, TimeSpan timeout, CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            if (carrierProc != sbProc) ThrowIfExited(carrierProc, "Carrier core");
            ThrowIfExited(sbProc, "sing-box");
            if (_activeAether != null) ThrowIfExited(_activeAether, "Aether");
            if (_activeTor != null) ThrowIfExited(_activeTor, "Tor");
            if (_activeConfigProxy != null) ThrowIfExited(_activeConfigProxy, "sing-box config");

            var nics = NetworkInterface.GetAllNetworkInterfaces();
            var match = nics.FirstOrDefault(n =>
                (string.Equals(n.Name, expectedIface, StringComparison.OrdinalIgnoreCase) ||
                 n.Name.StartsWith(expectedIface + " ", StringComparison.OrdinalIgnoreCase)) &&
                n.OperationalStatus == OperationalStatus.Up);

            if (match != null)
                return match.Name;

            await Task.Delay(120, ct);
        }

        throw new TimeoutException($"TUN adapter '{expectedIface}' did not come up.{FormatLastLineHint()}");
    }

    private CancellationTokenSource ResetOpCts(CancellationToken externalCt)
    {
        lock (_ctsLock)
        {
            _opCts?.Dispose();
            _opCts = CancellationTokenSource.CreateLinkedTokenSource(externalCt);
            return _opCts;
        }
    }

    private void CancelOpCts()
    {
        lock (_ctsLock)
        {
            try { _opCts?.Cancel(); } catch { }
        }
    }

    private static bool IsProcessRunning(Process proc)
    {
        try { return !proc.HasExited; }
        catch { return false; }
    }

    private void ThrowIfExited(Process proc, string name)
    {
        try
        {
            if (proc.HasExited)
            {
                proc.WaitForExit(200);
                throw new InvalidOperationException($"{name} exited (code {proc.ExitCode}).{FormatLastLineHint()}");
            }
        }
        catch (InvalidOperationException)
        {
            throw;
        }
        catch { }
    }

    private string FormatLastLineHint()
    {
        lock (_logLock)
        {
            if (_recentErrors.Count == 0) return "";
            return " Last log: " + _recentErrors.Last();
        }
    }

    private void SetState(ConnectionState state)
    {
        Interlocked.Exchange(ref _stateValue, (int)state);
        StateChanged?.Invoke(state);
    }

    private void SetGeoSpoofStatus(string? status)
    {
        ActiveGeoSpoofStatus = status;
        GeoSpoofStatusChanged?.Invoke(status);
    }

    private void ReportProgress(int percent, string stage) =>
        ProgressChanged?.Invoke(new ConnectionProgress(percent, stage));

    private void Log(string line)
    {
        if (_disposed) return;

        string entry = $"{DateTime.Now:HH:mm:ss} {line}";
        lock (_logLock)
        {
            if (_logs.Count >= MaxLogLines)
                _logs.Dequeue();
            _logs.Enqueue(entry);

            if (_recentErrors.Count >= 6)
                _recentErrors.Dequeue();
            _recentErrors.Enqueue(line);
        }
        LogsUpdated?.Invoke();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _userStopping = true;
        _isPaused = false;

        CancelOpCts();
        StopWatchdog();
        HookNetworkChange(false);

        bool locked = false;
        try { locked = _opLock.Wait(2000); }
        catch (ObjectDisposedException) { }

        try
        {
            bool preserveCache = _activeCfg?.QuickReconnect == true;
            StopCoresOnly(keepLeakGuard: false);
            EnsureCacheClean(logAlways: false, preserveGatewayCache: preserveCache);
        }
        finally
        {
            _geoSpoof.RestoreOriginal();
            _proxyBridge.Dispose();
            _supervisor.Dispose();
            lock (_ctsLock)
            {
                _opCts?.Dispose();
                _opCts = null;
            }
            if (locked)
            {
                try { _opLock.Release(); } catch { }
                _opLock.Dispose();
            }
        }
    }
}
