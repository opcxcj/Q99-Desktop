using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Q99.Models;
using Q99.Services.Cores;
using Q99.Services.Telemetry;

namespace Q99.UI.Views;

public partial class HomeView : UserControl
{
    private readonly Q99Settings _settings;
    private readonly TunnelOrchestrator _orchestrator;
    private readonly StatsMonitor _stats;
    private readonly Action _openSettingsLogs;
    private CancellationTokenSource? _connectCts;
    private DateTime? _resumedAtUtc;
    private TimeSpan _accumulatedElapsed = TimeSpan.Zero;
    private string? _lastExitAddressText;
    private int _currentPercent;
    private bool _wasReconnecting;
    private bool _wasPaused;
    private bool _isDisconnecting;
    private bool _isPausingOrResuming;
    private bool _userCancelled;

    public HomeView(Q99Settings settings, TunnelOrchestrator orchestrator, StatsMonitor stats, Action openSettingsLogs)
    {
        InitializeComponent();
        _settings = settings;
        _orchestrator = orchestrator;
        _stats = stats;
        _openSettingsLogs = openSettingsLogs;

        _orchestrator.StateChanged += OnStateChanged;
        _orchestrator.ProgressChanged += OnProgressChanged;
        _orchestrator.ConnectionLost += OnConnectionLost;
        _orchestrator.GeoSpoofStatusChanged += OnGeoSpoofStatusChanged;
        _stats.StatsUpdated += OnStatsUpdated;
        _stats.ExitGeoUpdated += OnExitGeoUpdated;

        Loaded += (_, _) =>
        {
            RefreshProfileTitle();
            ApplyState(_orchestrator.State);
        };
    }

    public void DisconnectOrConnectFromTray()
    {
        if (_orchestrator.State == ConnectionState.Paused)
            BtnPauseAction_Click(this, new RoutedEventArgs());
        else
            BtnConnect_Click(this, new RoutedEventArgs());
    }

    public void TogglePauseFromTray()
    {
        if (_orchestrator.State == ConnectionState.Connected)
            BtnPauseAction_Click(this, new RoutedEventArgs());
        else if (_orchestrator.State == ConnectionState.Paused)
            BtnConnect_Click(this, new RoutedEventArgs());
    }

    public void Cleanup()
    {
        try { _connectCts?.Cancel(); } catch { }
        DisposeConnectCts();
    }

    private void OnStateChanged(ConnectionState state)
    {
        if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
        Dispatcher.BeginInvoke(() =>
        {
            if (state == ConnectionState.Paused)
            {
                _wasPaused = true;
                if (_resumedAtUtc.HasValue)
                {
                    _accumulatedElapsed += DateTime.UtcNow - _resumedAtUtc.Value;
                    _resumedAtUtc = null;
                }
                _stats.PauseByUser();
            }
            else if (state == ConnectionState.Reconnecting)
            {
                _wasReconnecting = true;
                _lastExitAddressText = null;
                if (_resumedAtUtc.HasValue)
                {
                    _accumulatedElapsed += DateTime.UtcNow - _resumedAtUtc.Value;
                    _resumedAtUtc = null;
                }
                _stats.PauseForReconnect();
            }
            else if (state == ConnectionState.Connected)
            {
                _resumedAtUtc ??= DateTime.UtcNow;
                bool isProxy = _orchestrator.ActiveTunnelMode == TunnelMode.ProxyOnly;
                bool useTunStats = _orchestrator.IsSingleProcessTun;
                if (_wasPaused)
                {
                    _wasPaused = false;
                    TxtTunBadge.Text = $"TUN: {_orchestrator.ActiveTunInterfaceName}";
                    if (_orchestrator.LastConnectWasFastResume)
                        _stats.ResumeAfterPause(_orchestrator.ActiveTunInterfaceName, _orchestrator.ActiveSocksPort, isProxy, useTunStats);
                    else
                        _stats.ResumeAfterReconnect(_orchestrator.ActiveTunInterfaceName, _orchestrator.ActiveSocksPort, isProxy, useTunStats);
                }
                else if (_wasReconnecting)
                {
                    _wasReconnecting = false;
                    TxtTunBadge.Text = $"TUN: {_orchestrator.ActiveTunInterfaceName}";
                    _stats.ResumeAfterReconnect(_orchestrator.ActiveTunInterfaceName, _orchestrator.ActiveSocksPort, isProxy, useTunStats);
                }
            }
            else if (state == ConnectionState.Disconnected)
            {
                _wasReconnecting = false;
                _wasPaused = false;
                _resumedAtUtc = null;
                _accumulatedElapsed = TimeSpan.Zero;
                _lastExitAddressText = null;
                _stats.Stop();
            }

            ApplyState(state);
        });
    }

    private void OnConnectionLost(string message)
    {
        if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
        Dispatcher.BeginInvoke(() =>
        {
            _resumedAtUtc = null;
            _accumulatedElapsed = TimeSpan.Zero;
            _lastExitAddressText = null;
            _userCancelled = false;
            TxtErrorMessage.Text = message;
            ErrorBanner.Visibility = Visibility.Visible;
            TxtStage.Text = "Connection lost";
            UpdateProgressArc(0);
            PrgConnect.Value = 0;
        });
    }

    private void OnProgressChanged(ConnectionProgress progress)
    {
        if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
        Dispatcher.BeginInvoke(() =>
        {
            _currentPercent = progress.Percent;
            PrgConnect.Value = progress.Percent;
            if (!(_userCancelled && _orchestrator.State == ConnectionState.Disconnected))
                TxtStage.Text = progress.Stage;
            UpdateProgressArc(progress.Percent);
        });
    }

    private void OnStatsUpdated(TrafficStats stats)
    {
        if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
        Dispatcher.BeginInvoke(() => UpdateStats(stats));
    }

    private void OnExitGeoUpdated(ExitGeoInfo? geo)
    {
        if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;

        if (geo != null &&
            _settings.EnableGeoSpoof &&
            _orchestrator.State == ConnectionState.Connected &&
            (!string.IsNullOrWhiteSpace(geo.IanaTimeZone) || !string.IsNullOrWhiteSpace(geo.CountryCode)))
        {
            _ = Task.Run(() => _orchestrator.ApplyGeoSpoof(geo.IanaTimeZone, geo.CountryCode));
        }

        Dispatcher.BeginInvoke(() =>
        {
            bool showExit = _orchestrator.State is ConnectionState.Connected or ConnectionState.Paused;
            if (geo == null || string.IsNullOrWhiteSpace(geo.DisplayText) || !showExit)
            {
                _lastExitAddressText = null;
                ExitIpBadge.Visibility = Visibility.Collapsed;
                TxtExitIp.Text = "";
                UpdateGeoSpoofBadge();
            }
            else
            {
                _lastExitAddressText = geo.DisplayText;
                TxtExitIp.Text = geo.DisplayText;
                ExitIpBadge.Visibility = Visibility.Visible;
                UpdateGeoSpoofBadge();
            }
        });
    }

    private void OnGeoSpoofStatusChanged(string? status)
    {
        if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
        Dispatcher.BeginInvoke(UpdateGeoSpoofBadge);
    }

    private void UpdateGeoSpoofBadge()
    {
        if (!_settings.EnableGeoSpoof || _orchestrator.State != ConnectionState.Connected)
        {
            GeoSpoofBadge.Visibility = Visibility.Collapsed;
            return;
        }

        string? status = _orchestrator.ActiveGeoSpoofStatus;
        if (string.IsNullOrWhiteSpace(status))
        {
            TxtGeoSpoofStatus.Text = _lastExitAddressText == "IP unavailable"
                ? "GeoSpoof: Timezone unavailable"
                : "GeoSpoof: Syncing timezone...";
        }
        else
        {
            TxtGeoSpoofStatus.Text = $"GeoSpoof: {status}";
        }

        GeoSpoofBadge.Visibility = Visibility.Visible;
    }

    public void RefreshProfileTitle()
    {
        TxtProfileName.Text = _settings.GetActiveProfileTitle();

        var effectiveMode = _orchestrator.State == ConnectionState.Disconnected
            ? _settings.TunnelMode
            : _orchestrator.ActiveTunnelMode;

        if (effectiveMode == TunnelMode.ProxyOnly)
        {
            int port = _orchestrator.State == ConnectionState.Disconnected
                ? Q99Settings.SanitizePort(_settings.LocalProxyPort, 9940)
                : _orchestrator.ActiveProxyListenPort;
            bool allowLan = _orchestrator.State == ConnectionState.Disconnected
                ? _settings.ProxyAllowLan
                : _orchestrator.ActiveProxyBindHost == "0.0.0.0";

            TunBadge.Visibility = Visibility.Collapsed;
            GuardBadge.Visibility = Visibility.Collapsed;
            ProxyPortBadge.Visibility = Visibility.Visible;
            TxtProxyPortBadge.Text = $"SOCKS/HTTP :{port}";
            ProxyLanBadge.Visibility = allowLan ? Visibility.Visible : Visibility.Collapsed;
        }
        else
        {
            ProxyPortBadge.Visibility = Visibility.Collapsed;
            ProxyLanBadge.Visibility = Visibility.Collapsed;
            TunBadge.Visibility = Visibility.Visible;
            GuardBadge.Visibility = Visibility.Visible;
            TxtTunBadge.Text = $"TUN: {_orchestrator.ActiveTunInterfaceName}";
            UpdateGuardBadge(_orchestrator.State);
        }

        string normUpstream = _settings.GetNormalizedUpstream();
        if (string.IsNullOrWhiteSpace(normUpstream))
        {
            TxtUpstreamSummary.Visibility = Visibility.Collapsed;
        }
        else
        {
            TxtUpstreamSummary.Text = $"Upstream: {normUpstream}";
            TxtUpstreamSummary.Visibility = Visibility.Visible;
        }
    }

    public void RefreshVisualState() => ApplyState(_orchestrator.State);

    private void UpdateGuardBadge(ConnectionState state)
    {
        var res = Application.Current.Resources;
        if (!_settings.EnableDnsLeakGuard)
        {
            TxtGuardBadge.Text = "Guard: OFF";
            TxtGuardBadge.Foreground = (Brush)res["TextSecondaryBrush"];
            return;
        }

        if (state == ConnectionState.Connected &&
            _orchestrator.ActiveTunnelMode == TunnelMode.Vpn &&
            !_orchestrator.IsLeakGuardApplied)
        {
            TxtGuardBadge.Text = "Guard: WARN";
            TxtGuardBadge.Foreground = (Brush)res["WarningBrush"];
            return;
        }

        TxtGuardBadge.Text = "Guard: ON";
        TxtGuardBadge.Foreground = (Brush)res["TextSecondaryBrush"];
    }

    private async void BtnConnect_Click(object sender, RoutedEventArgs e)
    {
        if (_isDisconnecting) return;

        if (_orchestrator.State == ConnectionState.Disconnected)
        {
            if (_isPausingOrResuming) return;
            _userCancelled = false;
            _lastExitAddressText = null;
            _accumulatedElapsed = TimeSpan.Zero;
            _resumedAtUtc = null;
            ErrorBanner.Visibility = Visibility.Collapsed;
            DisposeConnectCts();
            _connectCts = new CancellationTokenSource();
            try
            {
                await _orchestrator.ConnectAsync(_settings, _connectCts.Token);
                if (_orchestrator.State == ConnectionState.Connected)
                {
                    _resumedAtUtc = DateTime.UtcNow;
                    RefreshProfileTitle();
                    bool isProxy = _orchestrator.ActiveTunnelMode == TunnelMode.ProxyOnly;
                    _stats.Start(_orchestrator.ActiveTunInterfaceName, _orchestrator.ActiveSocksPort, isProxy, _orchestrator.IsSingleProcessTun);
                }
            }
            catch (OperationCanceledException)
            {
                _resumedAtUtc = null;
                _accumulatedElapsed = TimeSpan.Zero;
                _lastExitAddressText = null;
                _userCancelled = true;
                TxtStage.Text = "Connection cancelled.";
            }
            catch (Exception ex)
            {
                _resumedAtUtc = null;
                _accumulatedElapsed = TimeSpan.Zero;
                _lastExitAddressText = null;
                _userCancelled = false;
                TxtErrorMessage.Text = ex.Message;
                ErrorBanner.Visibility = Visibility.Visible;
                TxtStage.Text = "Failed to connect";
                UpdateProgressArc(0);
                PrgConnect.Value = 0;
            }
        }
        else if (_orchestrator.State == ConnectionState.Paused)
        {
            if (_isPausingOrResuming) return;
            _isPausingOrResuming = true;
            _userCancelled = false;
            ErrorBanner.Visibility = Visibility.Collapsed;
            DisposeConnectCts();
            _connectCts = new CancellationTokenSource();
            try
            {
                await _orchestrator.ResumeAsync(_connectCts.Token);
            }
            catch (OperationCanceledException)
            {
                _resumedAtUtc = null;
                _accumulatedElapsed = TimeSpan.Zero;
                _lastExitAddressText = null;
                _userCancelled = true;
                TxtStage.Text = "Connection cancelled.";
            }
            catch (Exception ex)
            {
                _resumedAtUtc = null;
                _accumulatedElapsed = TimeSpan.Zero;
                _lastExitAddressText = null;
                _userCancelled = false;
                TxtErrorMessage.Text = ex.Message;
                ErrorBanner.Visibility = Visibility.Visible;
                TxtStage.Text = "Failed to resume";
                UpdateProgressArc(0);
                PrgConnect.Value = 0;
            }
            finally
            {
                _isPausingOrResuming = false;
            }
        }
        else
        {
            await PerformDisconnectAsync();
        }
    }

    private async void BtnPauseAction_Click(object sender, RoutedEventArgs e)
    {
        if (_isDisconnecting) return;

        if (_orchestrator.State == ConnectionState.Connected)
        {
            if (_isPausingOrResuming) return;
            _isPausingOrResuming = true;
            try
            {
                await _orchestrator.PauseAsync();
            }
            finally
            {
                _isPausingOrResuming = false;
            }
        }
        else if (_orchestrator.State == ConnectionState.Paused)
        {
            await PerformDisconnectAsync();
        }
    }

    private async Task PerformDisconnectAsync()
    {
        if (_isDisconnecting) return;
        _isDisconnecting = true;
        try
        {
            bool wasConnecting = _orchestrator.State is ConnectionState.Connecting or ConnectionState.Reconnecting;
            _userCancelled = wasConnecting;

            try { _connectCts?.Cancel(); } catch { }
            DisposeConnectCts();
            _resumedAtUtc = null;
            _accumulatedElapsed = TimeSpan.Zero;
            _lastExitAddressText = null;
            _stats.Stop();
            await _orchestrator.DisconnectAsync();

            if (wasConnecting)
                TxtStage.Text = "Connection cancelled.";
        }
        finally
        {
            _isDisconnecting = false;
        }
    }

    private void BtnViewLogs_Click(object sender, RoutedEventArgs e) => _openSettingsLogs();
    private void BtnDismissError_Click(object sender, RoutedEventArgs e) => ErrorBanner.Visibility = Visibility.Collapsed;

    private void DisposeConnectCts()
    {
        var old = _connectCts;
        _connectCts = null;
        old?.Dispose();
    }

    private void ApplyState(ConnectionState state)
    {
        RefreshProfileTitle();
        UpdateGeoSpoofBadge();

        var circle = BtnConnect.Template.FindName("CircleBorder", BtnConnect) as Border;
        var label = BtnConnect.Template.FindName("TxtCircleLabel", BtnConnect) as TextBlock;
        var sub = BtnConnect.Template.FindName("TxtCircleSub", BtnConnect) as TextBlock;
        if (circle == null || label == null || sub == null) return;

        var res = Application.Current.Resources;
        switch (state)
        {
            case ConnectionState.Disconnected:
                circle.Background = (Brush)res["SurfaceBrush"];
                circle.BorderBrush = (Brush)res["BorderBrush"];
                label.Text = "CONNECT";
                label.Foreground = (Brush)res["TextPrimaryBrush"];
                sub.Text = _settings.TunnelMode == TunnelMode.ProxyOnly ? "Tap to start proxy" : "Tap to start";
                sub.Foreground = (Brush)res["TextSecondaryBrush"];
                ProgressArc.Stroke = (Brush)res["AccentBrush"];
                PrgConnect.Foreground = (Brush)res["AccentBrush"];
                PauseControlsPanel.Visibility = Visibility.Collapsed;
                TxtDuration.Visibility = Visibility.Collapsed;
                TxtDuration.Text = "00:00:00";
                ExitIpBadge.Visibility = Visibility.Collapsed;
                GeoSpoofBadge.Visibility = Visibility.Collapsed;
                _currentPercent = 0;
                PrgConnect.Value = 0;
                UpdateProgressArc(0);
                if (ErrorBanner.Visibility != Visibility.Visible && !_userCancelled && TxtStage.Text != "Connection cancelled.")
                    TxtStage.Text = "Ready";
                break;

            case ConnectionState.Connecting:
                circle.Background = (Brush)res["WarningSoftBrush"];
                circle.BorderBrush = (Brush)res["WarningBrush"];
                label.Text = "CANCEL";
                label.Foreground = (Brush)res["WarningBrush"];
                sub.Text = _wasPaused ? "Resuming..." : "Connecting...";
                sub.Foreground = (Brush)res["TextSecondaryBrush"];
                ProgressArc.Stroke = (Brush)res["WarningBrush"];
                PrgConnect.Foreground = (Brush)res["WarningBrush"];
                PauseControlsPanel.Visibility = Visibility.Collapsed;
                TxtDuration.Visibility = Visibility.Collapsed;
                ExitIpBadge.Visibility = Visibility.Collapsed;
                GeoSpoofBadge.Visibility = Visibility.Collapsed;
                UpdateProgressArc(_currentPercent);
                break;

            case ConnectionState.Paused:
                circle.Background = (Brush)res["WarningSoftBrush"];
                circle.BorderBrush = (Brush)res["WarningBrush"];
                label.Text = "RESUME";
                label.Foreground = (Brush)res["WarningBrush"];
                sub.Text = _orchestrator.IsSingleProcessTun ? "Standby · Tap" : "IP Preserved · Tap";
                sub.Foreground = (Brush)res["TextSecondaryBrush"];
                ProgressArc.Stroke = (Brush)res["WarningBrush"];
                PrgConnect.Foreground = (Brush)res["WarningBrush"];
                BtnPauseAction.Content = "Disconnect";
                BtnPauseAction.Foreground = (Brush)res["DangerBrush"];
                BtnPauseAction.BorderBrush = (Brush)res["DangerBrush"];
                BtnPauseAction.Background = (Brush)res["DangerSoftBrush"];
                PauseControlsPanel.Visibility = Visibility.Visible;
                _currentPercent = 100;
                PrgConnect.Value = 100;
                UpdateProgressArc(100);
                TxtStage.Text = _orchestrator.IsSingleProcessTun ? "Paused · TUN Standby" : "Paused · Core Standby";
                TxtDuration.Visibility = Visibility.Visible;
                TxtDuration.Foreground = (Brush)res["WarningBrush"];
                UpdateDurationDisplay(isPaused: true);
                break;

            case ConnectionState.Reconnecting:
                circle.Background = (Brush)res["ReconnectingSoftBrush"];
                circle.BorderBrush = (Brush)res["ReconnectingBrush"];
                label.Text = "CANCEL";
                label.Foreground = (Brush)res["ReconnectingBrush"];
                sub.Text = "Reconnecting...";
                sub.Foreground = (Brush)res["TextSecondaryBrush"];
                ProgressArc.Stroke = (Brush)res["ReconnectingBrush"];
                PrgConnect.Foreground = (Brush)res["ReconnectingBrush"];
                PauseControlsPanel.Visibility = Visibility.Collapsed;
                TxtDuration.Visibility = Visibility.Collapsed;
                ExitIpBadge.Visibility = Visibility.Collapsed;
                GeoSpoofBadge.Visibility = Visibility.Collapsed;
                UpdateProgressArc(_currentPercent);
                break;

            case ConnectionState.Connected:
                circle.Background = (Brush)res["ConnectedButtonBgBrush"];
                circle.BorderBrush = (Brush)res["ConnectedProgressBrush"];
                label.Text = "ON";
                label.Foreground = (Brush)res["ConnectedButtonFgBrush"];
                sub.Text = "Tap to disconnect";
                sub.Foreground = (Brush)res["ConnectedButtonSubFgBrush"];
                ProgressArc.Stroke = (Brush)res["ConnectedProgressBrush"];
                PrgConnect.Foreground = (Brush)res["ConnectedProgressBrush"];
                BtnPauseAction.Content = "Pause (Keep IP)";
                BtnPauseAction.Foreground = (Brush)res["TextPrimaryBrush"];
                BtnPauseAction.BorderBrush = (Brush)res["BorderBrush"];
                BtnPauseAction.Background = (Brush)res["SurfaceAltBrush"];
                PauseControlsPanel.Visibility = Visibility.Visible;
                _currentPercent = 100;
                PrgConnect.Value = 100;
                UpdateProgressArc(100);
                TxtStage.Text = _orchestrator.ActiveTunnelMode == TunnelMode.ProxyOnly
                    ? $"Proxy Active · {_orchestrator.ActiveProxyBindHost}:{_orchestrator.ActiveProxyListenPort}"
                    : "Verified & Protected";
                TxtDuration.Visibility = Visibility.Visible;
                TxtDuration.Foreground = (Brush)res["TextPrimaryBrush"];
                UpdateDurationDisplay(isPaused: false);
                break;
        }
    }

    private void UpdateDurationDisplay(bool isPaused)
    {
        var elapsed = _accumulatedElapsed;
        if (!isPaused && _resumedAtUtc.HasValue)
            elapsed += DateTime.UtcNow - _resumedAtUtc.Value;

        if (elapsed < TimeSpan.Zero) elapsed = TimeSpan.Zero;
        string baseTime = $"{(int)elapsed.TotalHours:00}:{elapsed.Minutes:00}:{elapsed.Seconds:00}";
        TxtDuration.Text = isPaused ? $"{baseTime}  (PAUSED)" : baseTime;
    }

    private void UpdateProgressArc(double percent)
    {
        if (percent <= 0)
        {
            ProgressArc.Data = Geometry.Empty;
            return;
        }

        const double cx = 89.0;
        const double cy = 89.0;
        const double radius = 87.0;

        if (percent >= 100)
        {
            var full = new EllipseGeometry(new Point(cx, cy), radius, radius);
            full.Freeze();
            ProgressArc.Data = full;
            return;
        }

        double angle = Math.Clamp(percent, 0, 99.9) * 3.6;
        double rad = (angle - 90.0) * Math.PI / 180.0;
        double endX = cx + radius * Math.Cos(rad);
        double endY = cy + radius * Math.Sin(rad);
        bool isLargeArc = angle > 180.0;

        var fig = new PathFigure
        {
            StartPoint = new Point(cx, cy - radius),
            IsClosed = false
        };
        fig.Segments.Add(new ArcSegment(
            new Point(endX, endY),
            new Size(radius, radius),
            0,
            isLargeArc,
            SweepDirection.Clockwise,
            true));

        var geo = new PathGeometry();
        geo.Figures.Add(fig);
        geo.Freeze();
        ProgressArc.Data = geo;
    }

    private void UpdateStats(TrafficStats s)
    {
        TxtDownSpeed.Text = $"↓ {StatsMonitor.FormatSpeed(s.DownloadBytesPerSec)}";
        TxtUpSpeed.Text = $"↑ {StatsMonitor.FormatSpeed(s.UploadBytesPerSec)}";
        TxtTotalData.Text = StatsMonitor.FormatBytes(s.TotalReceivedBytes + s.TotalSentBytes);
        TxtPing.Text = s.PingMs.HasValue ? $"{s.PingMs} ms" : "-- ms";
        if (_orchestrator.State == ConnectionState.Connected)
            UpdateDurationDisplay(isPaused: false);
    }

    private async void ProxyPortBadge_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        int port = _orchestrator.State == ConnectionState.Disconnected
            ? Q99Settings.SanitizePort(_settings.LocalProxyPort, 9940)
            : _orchestrator.ActiveProxyListenPort;
        string addr = $"127.0.0.1:{port}";
        try
        {
            Clipboard.SetText(addr);
            string copied = $"Copied {addr}";
            TxtProxyPortBadge.Text = copied;
            await Task.Delay(1200);
            if (TxtProxyPortBadge.Text == copied)
                RefreshProfileTitle();
        }
        catch { }
    }

    private async void ExitIpBadge_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        string? source = _lastExitAddressText;
        if (string.IsNullOrWhiteSpace(source) || source == "Resolving IP..." || source == "IP unavailable")
            return;

        int dotIdx = source.IndexOf(" ·", StringComparison.Ordinal);
        string cleanIp = (dotIdx > 0 ? source[..dotIdx] : source).Trim();
        try
        {
            Clipboard.SetText(cleanIp);
            string copiedText = $"Copied: {cleanIp}";
            TxtExitIp.Text = copiedText;
            await Task.Delay(1400);
            if ((_orchestrator.State == ConnectionState.Connected || _orchestrator.State == ConnectionState.Paused) &&
                TxtExitIp.Text == copiedText &&
                _lastExitAddressText == source)
            {
                TxtExitIp.Text = source;
            }
        }
        catch { }
    }
}
