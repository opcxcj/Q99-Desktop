using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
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

    private HttpClient? _http;
    private int _httpPort;
    private CancellationTokenSource? _loopCts;
    private CancellationTokenSource? _ipCts;

    private NetworkInterface? _cachedNic;
    private ExitGeoInfo? _lastExitGeo;
    private int _activeSocksPort = 1819;
    private volatile bool _proxyMode;
    private long _accumulatedRx;
    private long _accumulatedTx;
    private long _baseRx;
    private long _baseTx;
    private long _prevRx;
    private long _prevTx;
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
        Func<(long Tx, long Rx)>? proxyStatsProvider = null)
    {
        _tunName = tunInterfaceName;
        _isTunnelConnected = isTunnelConnected ?? (() => true);
        _isGeoSpoofEnabled = isGeoSpoofEnabled ?? (() => false);
        _proxyStatsProvider = proxyStatsProvider ?? (() => (0L, 0L));
    }

    public void SetUiVisible(bool visible)
    {
        if (_disposed || _uiVisible == visible) return;
        _uiVisible = visible;

        if (!_running) return;

        if (visible)
        {
            if (_loopCts == null)
            {
                _resetSpeedSample = true;
                StartStatsLoop();
            }
        }
        else
        {
            StopStatsLoop();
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

        if (_baselineSet)
        {
            _accumulatedRx += Math.Max(0, _prevRx - _baseRx);
            _accumulatedTx += Math.Max(0, _prevTx - _baseTx);
            _baseRx = _prevRx;
            _baseTx = _prevTx;
        }

        _running = false;
        StopStatsLoop();
        CancelIpFetch();

        Interlocked.Increment(ref _sessionId);
        Interlocked.Exchange(ref _pingInFlight, 0);
        _lastPingMs = null;
        _cachedNic = null;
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

        if (_baselineSet)
        {
            _accumulatedRx += Math.Max(0, _prevRx - _baseRx);
            _accumulatedTx += Math.Max(0, _prevTx - _baseTx);
            _baseRx = _prevRx;
            _baseTx = _prevTx;
        }

        _running = false;
        StopStatsLoop();
        CancelIpFetch();

        Interlocked.Increment(ref _sessionId);
        Interlocked.Exchange(ref _pingInFlight, 0);
        _lastPingMs = null;
        _cachedNic = null;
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
        _cachedNic = null;
        _lastExitGeo = null;
        _accumulatedRx = 0;
        _accumulatedTx = 0;
        _baseRx = 0;
        _baseTx = 0;
        _prevRx = 0;
        _prevTx = 0;
        _baselineSet = false;
        _resetSpeedSample = false;
        _lastPingMs = null;

        StatsUpdated?.Invoke(new TrafficStats(0, 0, 0, 0, null));
        PublishExitGeo(null, null);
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
        _cachedNic = null;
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

        if (_uiVisible)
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

        var old = _http;
        var handler = new SocketsHttpHandler
        {
            UseProxy = true,
            Proxy = new WebProxy($"socks5://127.0.0.1:{socksPort}"),
            PooledConnectionLifetime = TimeSpan.FromSeconds(25),
            MaxConnectionsPerServer = 2
        };
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(7) };
        _httpPort = socksPort;
        old?.Dispose();
    }

    private async Task RunLoopAsync(int session, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        int tick = 0;

        try
        {
            while (await timer.WaitForNextTickAsync(ct) && _running && _uiVisible && Volatile.Read(ref _sessionId) == session)
            {
                double downSpeed = 0;
                double upSpeed = 0;
                long totalRx = _accumulatedRx;
                long totalTx = _accumulatedTx;
                bool gotSample = false;
                long rx = 0;
                long tx = 0;

                if (_proxyMode)
                {
                    (tx, rx) = _proxyStatsProvider();
                    gotSample = true;
                }
                else
                {
                    var nic = ResolveTunInterface();
                    if (nic != null)
                    {
                        try
                        {
                            var stats = nic.GetIPStatistics();
                            rx = stats.BytesReceived;
                            tx = stats.BytesSent;
                            gotSample = true;
                        }
                        catch
                        {
                            _cachedNic = null;
                        }
                    }
                }

                if (gotSample)
                {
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
                        downSpeed = Math.Max(0, rx - _prevRx);
                        upSpeed = Math.Max(0, tx - _prevTx);
                        _prevRx = rx;
                        _prevTx = tx;
                        totalRx = _accumulatedRx + Math.Max(0, rx - _baseRx);
                        totalTx = _accumulatedTx + Math.Max(0, tx - _baseTx);
                    }

                    if (tick % 5 == 0 && _isTunnelConnected() && Interlocked.CompareExchange(ref _pingInFlight, 1, 0) == 0)
                        _ = UpdatePingAsync(session, ct);
                }

                StatsUpdated?.Invoke(new TrafficStats(downSpeed, upSpeed, totalRx, totalTx, _lastPingMs));
                tick++;
            }
        }
        catch (OperationCanceledException) { }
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
            PublishExitGeo("IP unavailable", null);
    }

    private async Task<ExitGeoInfo?> TryFetchFromCloudflareTraceAsync(CancellationToken ct)
    {
        var http = _http;
        if (http == null || !_isTunnelConnected()) return null;
        try
        {
            string body = await http.GetStringAsync("https://1.1.1.1/cdn-cgi/trace", ct);
            string? ip = null;
            string? loc = null;

            foreach (var rawLine in body.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                string line = rawLine.Trim();
                if (line.StartsWith("ip=", StringComparison.Ordinal))
                    ip = line[3..].Trim();
                else if (line.StartsWith("loc=", StringComparison.Ordinal))
                    loc = line[4..].Trim();
            }

            if (IPAddress.TryParse(ip, out _))
            {
                string? cc = string.IsNullOrWhiteSpace(loc) ? null : loc.ToUpperInvariant();
                string display = cc == null ? ip : $"{ip} · {cc}";
                return new ExitGeoInfo(display, cc, null);
            }
        }
        catch { }

        return null;
    }

    private async Task<ExitGeoInfo?> TryFetchFromIpWhoIsAsync(CancellationToken ct)
    {
        var http = _http;
        if (http == null || !_isTunnelConnected()) return null;
        try
        {
            string json = await http.GetStringAsync("https://ipwho.is/", ct);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            if (root.TryGetProperty("success", out var ok) && !ok.GetBoolean())
                return null;

            string? ip = root.TryGetProperty("ip", out var ipEl) ? ipEl.GetString() : null;
            string? cc = root.TryGetProperty("country_code", out var ccEl) ? ccEl.GetString() : null;
            string? tz = null;
            if (root.TryGetProperty("timezone", out var tzObj) &&
                tzObj.ValueKind == JsonValueKind.Object &&
                tzObj.TryGetProperty("id", out var tzIdEl))
            {
                tz = tzIdEl.GetString();
            }

            if (IPAddress.TryParse(ip, out _))
            {
                string? cleanCc = string.IsNullOrWhiteSpace(cc) ? null : cc.ToUpperInvariant();
                string display = cleanCc == null ? ip : $"{ip} · {cleanCc}";
                return new ExitGeoInfo(display, cleanCc, string.IsNullOrWhiteSpace(tz) ? null : tz.Trim());
            }
        }
        catch { }

        return null;
    }

    private async Task<ExitGeoInfo?> TryFetchFromIpApiCoAsync(CancellationToken ct)
    {
        var http = _http;
        if (http == null || !_isTunnelConnected()) return null;
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, "https://ipapi.co/json/");
            req.Headers.UserAgent.ParseAdd("Q99-Client/1.3");
            using var resp = await http.SendAsync(req, ct);
            if (!resp.IsSuccessStatusCode) return null;

            string json = await resp.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            string? ip = root.TryGetProperty("ip", out var ipEl) ? ipEl.GetString() : null;
            string? cc = root.TryGetProperty("country_code", out var ccEl) ? ccEl.GetString() : null;
            string? tz = root.TryGetProperty("timezone", out var tzEl) ? tzEl.GetString() : null;

            if (IPAddress.TryParse(ip, out _))
            {
                string? cleanCc = string.IsNullOrWhiteSpace(cc) ? null : cc.ToUpperInvariant();
                string display = cleanCc == null ? ip : $"{ip} · {cleanCc}";
                return new ExitGeoInfo(display, cleanCc, string.IsNullOrWhiteSpace(tz) ? null : tz.Trim());
            }
        }
        catch { }

        return null;
    }

    private async Task<ExitGeoInfo?> TryFetchFromIpifyAsync(CancellationToken ct)
    {
        var http = _http;
        if (http == null || !_isTunnelConnected()) return null;
        try
        {
            string ip = (await http.GetStringAsync("https://api.ipify.org", ct)).Trim();
            if (IPAddress.TryParse(ip, out _))
                return new ExitGeoInfo(ip, null, null);
        }
        catch { }

        return null;
    }

    private NetworkInterface? ResolveTunInterface()
    {
        if (_cachedNic != null)
            return _cachedNic;

        try
        {
            _cachedNic = NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n =>
                    string.Equals(n.Name, _tunName, StringComparison.OrdinalIgnoreCase) &&
                    n.OperationalStatus == OperationalStatus.Up);
            return _cachedNic;
        }
        catch
        {
            return null;
        }
    }

    public static string FormatSpeed(double bytesPerSec) => $"{FormatBytes((long)bytesPerSec)}/s";

    public static string FormatBytes(long bytes)
    {
        string[] units = { "B", "KB", "MB", "GB", "TB" };
        double val = bytes;
        int idx = 0;
        while (val >= 1024 && idx < units.Length - 1)
        {
            val /= 1024;
            idx++;
        }
        return idx == 0 ? $"{val:0} {units[idx]}" : $"{val:0.0} {units[idx]}";
    }

    private async Task UpdatePingAsync(int session, CancellationToken ct)
    {
        try
        {
            var http = _http;
            if (http == null || !_isTunnelConnected() || !_uiVisible || Volatile.Read(ref _sessionId) != session)
            {
                if (Volatile.Read(ref _sessionId) == session)
                    _lastPingMs = null;
                return;
            }

            var sw = Stopwatch.StartNew();
            using var resp = await http.GetAsync("https://cp.cloudflare.com/generate_204", HttpCompletionOption.ResponseHeadersRead, ct);
            sw.Stop();

            if (Volatile.Read(ref _sessionId) == session)
                _lastPingMs = resp.IsSuccessStatusCode ? (int)sw.ElapsedMilliseconds : null;
        }
        catch
        {
            if (Volatile.Read(ref _sessionId) == session)
                _lastPingMs = null;
        }
        finally
        {
            if (Volatile.Read(ref _sessionId) == session)
                Interlocked.Exchange(ref _pingInFlight, 0);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
        _http?.Dispose();
        _http = null;
    }
}
