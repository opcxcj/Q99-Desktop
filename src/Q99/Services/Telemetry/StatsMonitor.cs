using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using Q99.Models;

namespace Q99.Services.Telemetry;

public sealed record ExitGeoInfo(string DisplayText, string? CountryCode, string? IanaTimeZone);

public sealed class StatsMonitor : IDisposable
{
    private string _tunName;
    private readonly Func<bool> _isTunnelConnected;
    private readonly Func<bool> _isGeoSpoofEnabled;
    private readonly Func<(long Tx, long Rx)> _proxyStatsProvider;
    private readonly Func<(int Port, string Secret)> _tunClashApiProvider;
    private readonly HttpClient _apiHttp;
    private readonly List<HttpClient> _retiredHttpClients = new();
    private readonly Dictionary<string, (long Up, long Down)> _directConnBytes = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (long Up, long Down)> _fallbackConnBytes = new(StringComparer.Ordinal);
    private readonly HashSet<string> _seenConnIds = new(StringComparer.Ordinal);

    private HttpClient? _http;
    private int _httpPort;
    private CancellationTokenSource? _loopCts;
    private CancellationTokenSource? _ipCts;

    private ExitGeoInfo? _lastExitGeo;
    private int _activeSocksPort = 1819;
    private volatile bool _proxyMode;
    private long _accumulatedRx;
    private long _accumulatedTx;
    private long _baseRx;
    private long _baseTx;
    private long _prevRx;
    private long _prevTx;
    private long _prevClashTotalDown;
    private long _prevClashTotalUp;
    private double _lastDownSpeed;
    private double _lastUpSpeed;
    private bool _baselineSet;
    private volatile bool _resetSpeedSample;
    private int? _lastPingMs;
    private int _pingInFlight;
    private int _sessionId;
    private volatile bool _running;
    private volatile bool _uiVisible = true;
    private bool _disposed;

    public event Action<TrafficStats>? StatsUpdated;
    public event Action<string?>? ExitAddressUpdated;
    public event Action<ExitGeoInfo?>? ExitGeoUpdated;

    public StatsMonitor(
        string tunInterfaceName,
        Func<bool>? isTunnelConnected = null,
        Func<bool>? isGeoSpoofEnabled = null,
        Func<(long Tx, long Rx)>? proxyStatsProvider = null,
        Func<(int Port, string Secret)>? tunClashApiProvider = null)
    {
        _tunName = tunInterfaceName;
        _isTunnelConnected = isTunnelConnected ?? (() => true);
        _isGeoSpoofEnabled = isGeoSpoofEnabled ?? (() => false);
        _proxyStatsProvider = proxyStatsProvider ?? (() => (0L, 0L));
        _tunClashApiProvider = tunClashApiProvider ?? (() => (0, ""));
        _apiHttp = new HttpClient(new SocketsHttpHandler { UseProxy = false })
        {
            Timeout = TimeSpan.FromSeconds(2)
        };
    }

    public void SetUiVisible(bool visible)
    {
        if (_disposed || _uiVisible == visible) return;
        _uiVisible = visible;

        // حلقه‌ی شمارش بایت‌ها در پس‌زمینه فعال می‌ماند تا هنگام مینیمایز/Tray حجم گم نشود؛
        // با باز شدن پنجره فوراً آخرین آمار را به UI می‌فرستیم.
        if (visible && _running)
        {
            StatsUpdated?.Invoke(new TrafficStats(_lastDownSpeed, _lastUpSpeed, _accumulatedRx, _accumulatedTx, _lastPingMs));
        }
    }

    public void Start(string? tunInterfaceName = null, int activeSocksPort = 1819, bool isProxyMode = false)
    {
        if (_disposed) return;
        Stop();
        StartInternal(tunInterfaceName, activeSocksPort, isProxyMode, preserveExitIp: false);
    }

    public void PauseByUser()
    {
        if (_disposed) return;

        FlushProxyModeCounters();

        _running = false;
        StopStatsLoop();
        CancelIpFetch();

        Interlocked.Increment(ref _sessionId);
        Interlocked.Exchange(ref _pingInFlight, 0);
        _directConnBytes.Clear();
        _fallbackConnBytes.Clear();
        _seenConnIds.Clear();
        _prevClashTotalDown = 0;
        _prevClashTotalUp = 0;
        _lastDownSpeed = 0;
        _lastUpSpeed = 0;
        _lastPingMs = null;
        _baselineSet = false;
        _resetSpeedSample = false;

        StatsUpdated?.Invoke(new TrafficStats(0, 0, _accumulatedRx, _accumulatedTx, null));
    }

    public void ResumeAfterPause(string? tunInterfaceName = null, int activeSocksPort = 1819, bool isProxyMode = false)
    {
        if (_disposed) return;
        StartInternal(tunInterfaceName, activeSocksPort, isProxyMode, preserveExitIp: true);
    }

    public void PauseForReconnect()
    {
        if (_disposed) return;

        FlushProxyModeCounters();

        _running = false;
        StopStatsLoop();
        CancelIpFetch();

        Interlocked.Increment(ref _sessionId);
        Interlocked.Exchange(ref _pingInFlight, 0);
        _directConnBytes.Clear();
        _fallbackConnBytes.Clear();
        _seenConnIds.Clear();
        _prevClashTotalDown = 0;
        _prevClashTotalUp = 0;
        _lastDownSpeed = 0;
        _lastUpSpeed = 0;
        _lastPingMs = null;
        _lastExitGeo = null;
        _baselineSet = false;
        _resetSpeedSample = false;

        StatsUpdated?.Invoke(new TrafficStats(0, 0, _accumulatedRx, _accumulatedTx, null));
        PublishExitGeo(null, null);
    }

    public void ResumeAfterReconnect(string? tunInterfaceName = null, int activeSocksPort = 1819, bool isProxyMode = false)
    {
        if (_disposed) return;
        StartInternal(tunInterfaceName, activeSocksPort, isProxyMode, preserveExitIp: false);
    }

    public void Stop()
    {
        _running = false;
        _proxyMode = false;
        StopStatsLoop();
        CancelIpFetch();

        Interlocked.Increment(ref _sessionId);
        Interlocked.Exchange(ref _pingInFlight, 0);
        _directConnBytes.Clear();
        _fallbackConnBytes.Clear();
        _seenConnIds.Clear();
        _lastExitGeo = null;
        _accumulatedRx = 0;
        _accumulatedTx = 0;
        _baseRx = 0;
        _baseTx = 0;
        _prevRx = 0;
        _prevTx = 0;
        _prevClashTotalDown = 0;
        _prevClashTotalUp = 0;
        _lastDownSpeed = 0;
        _lastUpSpeed = 0;
        _baselineSet = false;
        _resetSpeedSample = false;
        _lastPingMs = null;

        StatsUpdated?.Invoke(new TrafficStats(0, 0, 0, 0, null));
        PublishExitGeo(null, null);
    }

    private void FlushProxyModeCounters()
    {
        if (!_proxyMode) return;

        var (tx, rx) = _proxyStatsProvider();
        if (_baselineSet)
        {
            long finalRx = Math.Max(_prevRx, rx);
            long finalTx = Math.Max(_prevTx, tx);
            _accumulatedRx += Math.Max(0, finalRx - _baseRx);
            _accumulatedTx += Math.Max(0, finalTx - _baseTx);
            _baseRx = finalRx;
            _baseTx = finalTx;
            _prevRx = finalRx;
            _prevTx = finalTx;
        }
        else
        {
            _accumulatedRx += Math.Max(0, rx);
            _accumulatedTx += Math.Max(0, tx);
        }
    }

    private void StartInternal(string? tunInterfaceName, int activeSocksPort, bool isProxyMode, bool preserveExitIp)
    {
        StopStatsLoop();
        CancelIpFetch();

        if (!string.IsNullOrWhiteSpace(tunInterfaceName))
            _tunName = tunInterfaceName;

        _proxyMode = isProxyMode;
        _activeSocksPort = activeSocksPort;
        EnsureProxyHttpClient(activeSocksPort);

        int session = Interlocked.Increment(ref _sessionId);
        Interlocked.Exchange(ref _pingInFlight, 0);
        _directConnBytes.Clear();
        _fallbackConnBytes.Clear();
        _seenConnIds.Clear();
        _prevClashTotalDown = 0;
        _prevClashTotalUp = 0;
        _lastDownSpeed = 0;
        _lastUpSpeed = 0;
        _baselineSet = false;
        _resetSpeedSample = false;
        _lastPingMs = null;
        _running = true;

        bool hasValidExisting = preserveExitIp &&
                                _lastExitGeo != null &&
                                !string.IsNullOrWhiteSpace(_lastExitGeo.DisplayText) &&
                                _lastExitGeo.DisplayText != "Resolving IP..." &&
                                _lastExitGeo.DisplayText != "IP unavailable";

        if (hasValidExisting)
        {
            PublishExitGeo(_lastExitGeo!.DisplayText, _lastExitGeo);
        }
        else
        {
            _lastExitGeo = null;
            PublishExitGeo("Resolving IP...", null);
        }

        StartStatsLoop();

        if (!hasValidExisting)
        {
            var ipCts = new CancellationTokenSource();
            _ipCts = ipCts;
            _ = FetchExitAddressAsync(session, ipCts.Token);
        }
    }

    private void PublishExitGeo(string? text, ExitGeoInfo? geo)
    {
        ExitAddressUpdated?.Invoke(text);
        ExitGeoUpdated?.Invoke(geo);
    }

    private void CancelIpFetch()
    {
        var ipCts = Interlocked.Exchange(ref _ipCts, null);
        if (ipCts != null)
        {
            try { ipCts.Cancel(); } catch { }
            ipCts.Dispose();
        }
    }

    private void StartStatsLoop()
    {
        StopStatsLoop();
        var cts = new CancellationTokenSource();
        _loopCts = cts;
        int session = Volatile.Read(ref _sessionId);
        _ = RunLoopAsync(session, cts.Token);
    }

    private void StopStatsLoop()
    {
        var cts = Interlocked.Exchange(ref _loopCts, null);
        if (cts != null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }
    }

    private void EnsureProxyHttpClient(int socksPort)
    {
        if (_http != null && _httpPort == socksPort)
            return;

        if (_http != null)
            _retiredHttpClients.Add(_http);

        var handler = new SocketsHttpHandler
        {
            UseProxy = true,
            Proxy = new WebProxy($"socks5://127.0.0.1:{socksPort}"),
            PooledConnectionLifetime = TimeSpan.FromSeconds(25),
            MaxConnectionsPerServer = 2
        };
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(7) };
        _httpPort = socksPort;
    }

    private async Task RunLoopAsync(int session, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        var sw = Stopwatch.StartNew();
        double lastSampleSec = sw.Elapsed.TotalSeconds;
        int tick = 0;

        try
        {
            while (await timer.WaitForNextTickAsync(ct) && _running && Volatile.Read(ref _sessionId) == session)
            {
                double nowSec = sw.Elapsed.TotalSeconds;
                double dt = Math.Max(0.25, nowSec - lastSampleSec);
                lastSampleSec = nowSec;

                double downSpeed = 0;
                double upSpeed = 0;
                long totalRx = _accumulatedRx;
                long totalTx = _accumulatedTx;
                bool gotSample = false;

                if (_proxyMode)
                {
                    var (tx, rx) = _proxyStatsProvider();
                    gotSample = true;

                    if (!_baselineSet)
                    {
                        _baseRx = _prevRx = rx;
                        _baseTx = _prevTx = tx;
                        _baselineSet = true;
                        _resetSpeedSample = false;
                        totalRx = _accumulatedRx;
                        totalTx = _accumulatedTx;
                    }
                    else if (_resetSpeedSample)
                    {
                        _prevRx = rx;
                        _prevTx = tx;
                        _resetSpeedSample = false;
                        downSpeed = 0;
                        upSpeed = 0;
                        totalRx = _accumulatedRx + Math.Max(0, rx - _baseRx);
                        totalTx = _accumulatedTx + Math.Max(0, tx - _baseTx);
                    }
                    else
                    {
                        downSpeed = Math.Max(0, rx - _prevRx) / dt;
                        upSpeed = Math.Max(0, tx - _prevTx) / dt;
                        _prevRx = rx;
                        _prevTx = tx;
                        totalRx = _accumulatedRx + Math.Max(0, rx - _baseRx);
                        totalTx = _accumulatedTx + Math.Max(0, tx - _baseTx);
                    }
                }
                else
                {
                    var (port, secret) = _tunClashApiProvider();
                    if (port > 0 && !string.IsNullOrEmpty(secret))
                    {
                        var (ok, deltaUp, deltaDown) = await PollClashTrafficDeltasAsync(port, secret, ct);
                        if (ok && Volatile.Read(ref _sessionId) == session)
                        {
                            gotSample = true;
                            _accumulatedTx += deltaUp;
                            _accumulatedRx += deltaDown;
                            totalTx = _accumulatedTx;
                            totalRx = _accumulatedRx;

                            if (_resetSpeedSample)
                            {
                                _resetSpeedSample = false;
                                downSpeed = 0;
                                upSpeed = 0;
                            }
                            else
                            {
                                downSpeed = deltaDown / dt;
                                upSpeed = deltaUp / dt;
                            }
                        }
                    }
                }

                _lastDownSpeed = downSpeed;
                _lastUpSpeed = upSpeed;

                if (_uiVisible && gotSample && tick % 5 == 0 && _isTunnelConnected() && Interlocked.CompareExchange(ref _pingInFlight, 1, 0) == 0)
                    _ = UpdatePingAsync(session, ct);

                if (_uiVisible && Volatile.Read(ref _sessionId) == session)
                    StatsUpdated?.Invoke(new TrafficStats(downSpeed, upSpeed, totalRx, totalTx, _lastPingMs));
                tick++;
            }
        }
        catch (OperationCanceledException) { }
    }

    private async Task<(bool Ok, long DeltaUp, long DeltaDown)> PollClashTrafficDeltasAsync(
        int apiPort,
        string secret,
        CancellationToken ct)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{apiPort}/connections");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
            using var resp = await _apiHttp.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode)
                return (false, 0, 0);

            string json = await resp.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            bool hasTotals = root.TryGetProperty("downloadTotal", out var totalDownEl) &&
                             totalDownEl.TryGetInt64(out long clashTotalDown) &&
                             root.TryGetProperty("uploadTotal", out var totalUpEl) &&
                             totalUpEl.TryGetInt64(out long clashTotalUp);

            long deltaDirectUp = 0;
            long deltaDirectDown = 0;
            long fallbackProxyUp = 0;
            long fallbackProxyDown = 0;
            _seenConnIds.Clear();

            if (hasTotals)
            {
                if (clashTotalDown < _prevClashTotalDown || clashTotalUp < _prevClashTotalUp)
                {
                    // هسته sing-box ری‌استارت شده است
                    _prevClashTotalDown = 0;
                    _prevClashTotalUp = 0;
                    _directConnBytes.Clear();
                    _fallbackConnBytes.Clear();
                }
            }

            if (root.TryGetProperty("connections", out var conns) &&
                conns.ValueKind == JsonValueKind.Array)
            {
                foreach (var conn in conns.EnumerateArray())
                {
                    if (!conn.TryGetProperty("id", out var idEl) || idEl.ValueKind != JsonValueKind.String)
                        continue;

                    string? id = idEl.GetString();
                    if (string.IsNullOrEmpty(id))
                        continue;

                    long up = conn.TryGetProperty("upload", out var upEl) && upEl.TryGetInt64(out var u) ? Math.Max(0, u) : 0;
                    long down = conn.TryGetProperty("download", out var dnEl) && dnEl.TryGetInt64(out var d) ? Math.Max(0, d) : 0;

                    if (IsDirectOutConnection(conn))
                    {
                        _seenConnIds.Add(id);
                        if (_directConnBytes.TryGetValue(id, out var prev))
                        {
                            if (up > prev.Up) deltaDirectUp += up - prev.Up;
                            if (down > prev.Down) deltaDirectDown += down - prev.Down;
                        }
                        else
                        {
                            deltaDirectUp += up;
                            deltaDirectDown += down;
                        }
                        _directConnBytes[id] = (up, down);
                    }
                    else if (!hasTotals)
                    {
                        _seenConnIds.Add(id);
                        if (_fallbackConnBytes.TryGetValue(id, out var prev))
                        {
                            if (up > prev.Up) fallbackProxyUp += up - prev.Up;
                            if (down > prev.Down) fallbackProxyDown += down - prev.Down;
                        }
                        else
                        {
                            fallbackProxyUp += up;
                            fallbackProxyDown += down;
                        }
                        _fallbackConnBytes[id] = (up, down);
                    }
                }
            }

            PruneClosedConnections(_directConnBytes, _seenConnIds);
            if (!hasTotals)
            {
                PruneClosedConnections(_fallbackConnBytes, _seenConnIds);
                return (true, fallbackProxyUp, fallbackProxyDown);
            }

            long deltaTotalDown = Math.Max(0, clashTotalDown - _prevClashTotalDown);
            long deltaTotalUp = Math.Max(0, clashTotalUp - _prevClashTotalUp);
            _prevClashTotalDown = clashTotalDown;
            _prevClashTotalUp = clashTotalUp;

            long netDown = Math.Max(0, deltaTotalDown - deltaDirectDown);
            long netUp = Math.Max(0, deltaTotalUp - deltaDirectUp);
            return (true, netUp, netDown);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return (false, 0, 0);
        }
    }

    private static void PruneClosedConnections(Dictionary<string, (long Up, long Down)> map, HashSet<string> activeIds)
    {
        if (map.Count <= activeIds.Count) return;

        var toRemove = new List<string>(map.Count - activeIds.Count);
        foreach (var key in map.Keys)
        {
            if (!activeIds.Contains(key))
                toRemove.Add(key);
        }
        foreach (var key in toRemove)
            map.Remove(key);
    }

    private static bool IsDirectOutConnection(JsonElement conn)
    {
        if (!conn.TryGetProperty("chains", out var chains) || chains.ValueKind != JsonValueKind.Array)
            return false;

        foreach (var item in chains.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.String)
            {
                string? tag = item.GetString();
                if (string.Equals(tag, "direct-out", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(tag, "__q99_direct__", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }
        return false;
    }

    private async Task FetchExitAddressAsync(int session, CancellationToken ct)
    {
        bool preferGeoDetails = _isGeoSpoofEnabled();

        for (int attempt = 0; attempt < 3 && !ct.IsCancellationRequested; attempt++)
        {
            if (Volatile.Read(ref _sessionId) != session)
                return;

            if (attempt > 0)
            {
                try { await Task.Delay(2000, ct); }
                catch (OperationCanceledException) { return; }
            }

            if (!_isTunnelConnected() || Volatile.Read(ref _sessionId) != session)
                continue;

            ExitGeoInfo? info = preferGeoDetails
                ? await TryFetchFromIpWhoIsAsync(ct)
                  ?? await TryFetchFromIpApiCoAsync(ct)
                  ?? await TryFetchFromCloudflareTraceAsync(ct)
                  ?? await TryFetchFromIpifyAsync(ct)
                : await TryFetchFromCloudflareTraceAsync(ct)
                  ?? await TryFetchFromIpWhoIsAsync(ct)
                  ?? await TryFetchFromIpifyAsync(ct);

            if (info != null)
            {
                if (!ct.IsCancellationRequested && _isTunnelConnected() && Volatile.Read(ref _sessionId) == session)
                {
                    _lastExitGeo = info;
                    PublishExitGeo(info.DisplayText, info);
                }
                return;
            }
        }

        if (!ct.IsCancellationRequested && _isTunnelConnected() && Volatile.Read(ref _sessionId) == session)
