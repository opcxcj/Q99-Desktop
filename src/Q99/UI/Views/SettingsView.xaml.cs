using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using System.Windows.Threading;
using Q99.Models;
using Q99.Services.Config;
using Q99.Services.Cores;
using Q99.Services.Security;
using Q99.UI.Themes;

namespace Q99.UI.Views;

public partial class SettingsView : UserControl
{
    private sealed record ProtoOption(AetherProtocol Value, string Label)
    {
        public override string ToString() => Label;
    }

    private sealed record CountryOption(string Code, string Label)
    {
        public override string ToString() => Label;
    }

    private sealed record ThemeTileRefs(
        AppThemePreset Preset,
        Brush AccentBrush,
        Brush PrimaryBrush,
        Border Frame,
        TextBlock TitleLabel);

    private static readonly ProtoOption[] AetherProtoOptions =
    {
        new(AetherProtocol.MasqueH3, "MASQUE (HTTP/3)"),
        new(AetherProtocol.MasqueH2, "MASQUE (HTTP/2)"),
        new(AetherProtocol.WireGuard, "WireGuard"),
        new(AetherProtocol.Gool, "Gool — WARP on WARP (H3)"),
        new(AetherProtocol.GoolH2, "Gool — WARP on WARP (H2)"),
        new(AetherProtocol.GoolClassic, "Gool Classic — WARP in WARP (WG in WG)"),
        new(AetherProtocol.NestedMasque, "Nested MASQUE (MIM H3)"),
        new(AetherProtocol.NestedMasqueH2, "Nested MASQUE (MIM H2)")
    };

    private static readonly CountryOption[] GoolNat64Countries =
    {
        new("", "Auto (NL / GB / FI / US)"),
        new("NL", "NL — Netherlands"),
        new("GB", "GB — United Kingdom"),
        new("FI", "FI — Finland"),
        new("US", "US — United States"),
        new("off", "Off (Disable NAT64)")
    };

    private static readonly CountryOption[] PsiphonCountries =
    {
        new("", "Auto (Best)"),
        new("DE", "DE — Germany"),
        new("US", "US — United States"),
        new("NL", "NL — Netherlands"),
        new("GB", "GB — United Kingdom"),
        new("CH", "CH — Switzerland"),
        new("SE", "SE — Sweden"),
        new("FI", "FI — Finland"),
        new("NO", "NO — Norway"),
        new("FR", "FR — France"),
        new("CA", "CA — Canada"),
        new("SG", "SG — Singapore"),
        new("JP", "JP — Japan"),
        new("AU", "AU — Australia"),
        new("AT", "AT — Austria"),
        new("BE", "BE — Belgium"),
        new("BG", "BG — Bulgaria"),
        new("BR", "BR — Brazil"),
        new("CZ", "CZ — Czechia"),
        new("DK", "DK — Denmark"),
        new("EE", "EE — Estonia"),
        new("ES", "ES — Spain"),
        new("HK", "HK — Hong Kong"),
        new("HR", "HR — Croatia"),
        new("HU", "HU — Hungary"),
        new("ID", "ID — Indonesia"),
        new("IE", "IE — Ireland"),
        new("IN", "IN — India"),
        new("IT", "IT — Italy"),
        new("KR", "KR — South Korea"),
        new("LV", "LV — Latvia"),
        new("PL", "PL — Poland"),
        new("PT", "PT — Portugal"),
        new("RO", "RO — Romania"),
        new("RS", "RS — Serbia"),
        new("SK", "SK — Slovakia"),
        new("TR", "TR — Turkey"),
        new("AE", "AE — UAE"),
        new("UA", "UA — Ukraine")
    };

    private static readonly CountryOption[] TorExitCountries =
    {
        new("", "Auto (Any)"),
        new("DE", "DE — Germany"),
        new("NL", "NL — Netherlands"),
        new("CH", "CH — Switzerland"),
        new("SE", "SE — Sweden"),
        new("FI", "FI — Finland"),
        new("NO", "NO — Norway"),
        new("FR", "FR — France"),
        new("GB", "GB — United Kingdom"),
        new("US", "US — United States"),
        new("CA", "CA — Canada"),
        new("AT", "AT — Austria"),
        new("LU", "LU — Luxembourg"),
        new("IS", "IS — Iceland"),
        new("PL", "PL — Poland"),
        new("RO", "RO — Romania"),
        new("CZ", "CZ — Czechia"),
        new("BG", "BG — Bulgaria"),
        new("ES", "ES — Spain"),
        new("IT", "IT — Italy"),
        new("JP", "JP — Japan"),
        new("SG", "SG — Singapore"),
        new("AU", "AU — Australia"),
        new("MD", "MD — Moldova"),
        new("UA", "UA — Ukraine")
    };

    private static readonly string[] ScanModes = { "turbo", "balanced", "thorough", "stealth", "ironclad" };
    private static readonly string[] NoizeProfiles = { "auto", "firewall", "gfw", "light", "balanced", "aggressive", "off" };
    private static readonly string[] EchModes = { "off", "auto", "custom" };
    private static readonly string[] AlpsModes = { "", "new", "old" };
    private static readonly string[] PerfProfiles = { "low", "medium", "high" };
    private static readonly string[] LogLevels = { "error", "warn", "info", "debug" };

    private readonly Q99Settings _settings;
    private readonly TunnelOrchestrator _orchestrator;
    private readonly Action _onChanged;
    private readonly Action _onThemeChanged;
    private readonly DispatcherTimer _logTimer;
    private readonly DispatcherTimer _saveDebounceTimer;
    private readonly DispatcherTimer _toastTimer;
    private readonly List<ThemeTileRefs> _themeTiles = new();

    private CancellationTokenSource? _nodePingCts;
    private ConfigStoreData _configData = new();
    private bool _loading = true;
    private bool _loadingConfigs;
    private bool _isUpdatingSub;
    private bool _isPingingNode;
    private bool _logsDirty = true;
    private volatile bool _uiVisible;
    private int _logDispatchQueued;
    private int _upstreamProbeSeq;
    private bool _settingsDirty;
    private bool _liveVersionsLoaded;

    public SettingsView(
        Q99Settings settings,
        TunnelOrchestrator orchestrator,
        Action onChanged,
        Action onThemeChanged)
    {
        InitializeComponent();
        _settings = settings;
        _orchestrator = orchestrator;
        _onChanged = onChanged;
        _onThemeChanged = onThemeChanged;

        CmbAetherProto.ItemsSource = AetherProtoOptions;
        CmbGoolNat64.ItemsSource = GoolNat64Countries;
        CmbPsiphonRegion.ItemsSource = PsiphonCountries;
        CmbTorExitCountry.ItemsSource = TorExitCountries;

        BuildThemeTiles();

        _logTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher)
        {
            Interval = TimeSpan.FromMilliseconds(300)
        };
        _logTimer.Tick += (_, _) =>
        {
            _logTimer.Stop();
            if (IsVisible && _logsDirty)
                RefreshLogs();
        };

        _saveDebounceTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher)
        {
            Interval = TimeSpan.FromMilliseconds(500)
        };
        _saveDebounceTimer.Tick += (_, _) => FlushSave();

        _toastTimer = new DispatcherTimer(DispatcherPriority.Background, Dispatcher);
        _toastTimer.Tick += (_, _) =>
        {
            _toastTimer.Stop();
            FadeOutToast();
        };

        _orchestrator.LogsUpdated += OnLogsUpdated;
        _orchestrator.StateChanged += OnStateChanged;

        IsVisibleChanged += (_, _) =>
        {
            _uiVisible = IsVisible;
            if (IsVisible)
            {
                if (_logsDirty) RefreshLogs();
                if (!_liveVersionsLoaded)
                {
                    _liveVersionsLoaded = true;
                    _ = LoadLiveAboutVersionsAsync();
                }
                _ = RefreshUpstreamStatusAsync();
            }
            else
            {
                _logTimer.Stop();
                FlushSave();
            }
        };

        Unloaded += (_, _) =>
        {
            _uiVisible = false;
            _logTimer.Stop();
            try { _nodePingCts?.Cancel(); } catch { }
            FlushSave();
        };

        LoadFromSettings();
        UpdateSettingsLockState(_orchestrator.State);
        ApplyVersionSnapshot(CoreVersionReader.GetBuildDefaults());
    }

    public void FlushPendingSave() => FlushSave();

    public void RefreshThemeSelection()
    {
        HighlightSelectedThemeTile();
        _ = RefreshUpstreamStatusAsync();
    }

    private void ShowToast(string message, bool isError)
    {
        var res = Application.Current.Resources;
        _toastTimer.Stop();
        ToastBorder.BeginAnimation(OpacityProperty, null);

        ToastBorder.Background = (Brush)res[isError ? "DangerSoftBrush" : "SuccessSoftBrush"];
        ToastBorder.BorderBrush = (Brush)res[isError ? "DangerBrush" : "SuccessBrush"];
        TxtToastMessage.Foreground = (Brush)res[isError ? "DangerBrush" : "SuccessBrush"];
        TxtToastMessage.Text = message;
        ToastBorder.Visibility = Visibility.Visible;
        ToastBorder.IsHitTestVisible = true;

        var fadeIn = new DoubleAnimation(0.0, 1.0, TimeSpan.FromMilliseconds(160));
        ToastBorder.BeginAnimation(OpacityProperty, fadeIn);

        _toastTimer.Interval = TimeSpan.FromSeconds(isError ? 5.0 : 3.2);
        _toastTimer.Start();
    }

    private void FadeOutToast()
    {
        ToastBorder.IsHitTestVisible = false;
        var fadeOut = new DoubleAnimation(ToastBorder.Opacity, 0.0, TimeSpan.FromMilliseconds(320));
        fadeOut.Completed += (_, _) =>
        {
            if (!_toastTimer.IsEnabled)
                ToastBorder.Visibility = Visibility.Collapsed;
        };
        ToastBorder.BeginAnimation(OpacityProperty, fadeOut);
    }

    private void ToastBorder_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        _toastTimer.Stop();
        FadeOutToast();
    }

    private void ReloadConfigsUI(bool syncSettings)
    {
        _loadingConfigs = true;
        try
        {
            _configData = ConfigStore.Load();

            CmbConfigProfile.ItemsSource = null;
            CmbConfigProfile.ItemsSource = _configData.Profiles;

            ConfigSubscriptionProfile? selectedProfile = null;
            if (!string.IsNullOrWhiteSpace(_settings.SelectedConfigProfileId))
                selectedProfile = _configData.Profiles.FirstOrDefault(p => string.Equals(p.Id, _settings.SelectedConfigProfileId, StringComparison.Ordinal));
            selectedProfile ??= _configData.Profiles.FirstOrDefault(p => p.Nodes.Count > 0) ?? _configData.Profiles.FirstOrDefault();

            CmbConfigProfile.SelectedItem = selectedProfile;
            BindNodesForProfile(selectedProfile, _settings.SelectedConfigNodeId, _settings.SelectedConfigNodeTag, syncSettings);
            UpdateConfigMeta(selectedProfile);
            UpdatePingBadge(CmbConfigNode.SelectedItem as ConfigNodeItem);
            UpdateConfigActionButtons(_orchestrator.State);
        }
        finally
        {
            _loadingConfigs = false;
        }

        UpdateConfigWarning();
    }

    private void UpdateConfigMeta(ConfigSubscriptionProfile? profile)
    {
        if (profile == null)
        {
            TxtConfigCountBadge.Text = "0 nodes";
            TxtConfigMeta.Text = "No profile loaded yet. Click 'Manage / Import' to add a subscription.";
            return;
        }

        string countText = profile.Nodes.Count == 1 ? "1 node" : $"{profile.Nodes.Count} nodes";
        TxtConfigCountBadge.Text = countText;

        string updated = profile.LastUpdatedUtc.HasValue
            ? $"Updated {profile.LastUpdatedUtc.Value.ToLocalTime():g}"
            : "Never updated";
        TxtConfigMeta.Text = profile.IsSubscription
            ? $"Subscription · {countText} · {updated}"
            : $"Manual profile · {countText} · {updated}";
    }

    private void UpdatePingBadge(ConfigNodeItem? node)
    {
        if (node == null || !node.HasPingBadge)
        {
            BadgeConfigPing.Visibility = Visibility.Collapsed;
            return;
        }

        var res = Application.Current.Resources;
        TxtConfigPingBadge.Text = node.PingBadgeText;

        switch (node.PingLevel)
        {
            case "good":
                BadgeConfigPing.Background = (Brush)res["SuccessSoftBrush"];
                BadgeConfigPing.BorderBrush = (Brush)res["SuccessBrush"];
                TxtConfigPingBadge.Foreground = (Brush)res["SuccessBrush"];
                break;
            case "medium":
                BadgeConfigPing.Background = (Brush)res["WarningSoftBrush"];
                BadgeConfigPing.BorderBrush = (Brush)res["WarningBrush"];
                TxtConfigPingBadge.Foreground = (Brush)res["WarningBrush"];
                break;
            case "bad":
                BadgeConfigPing.Background = (Brush)res["DangerSoftBrush"];
                BadgeConfigPing.BorderBrush = (Brush)res["DangerBrush"];
                TxtConfigPingBadge.Foreground = (Brush)res["DangerBrush"];
                break;
            default:
                BadgeConfigPing.Background = (Brush)res["SurfaceAltBrush"];
                BadgeConfigPing.BorderBrush = (Brush)res["BorderBrush"];
                TxtConfigPingBadge.Foreground = (Brush)res["TextSecondaryBrush"];
                break;
        }

        BadgeConfigPing.Visibility = Visibility.Visible;
    }

    private void BindNodesForProfile(
        ConfigSubscriptionProfile? profile,
        string? targetNodeId,
        string? targetNodeTag,
        bool syncSettings)
    {
        CmbConfigNode.ItemsSource = null;
        if (profile == null || profile.Nodes.Count == 0)
        {
            if (syncSettings)
            {
                _settings.SelectedConfigProfileId = profile?.Id ?? "";
                _settings.SelectedConfigNodeId = "";
                _settings.SelectedConfigNodeTag = "";
                _settings.SelectedConfigNodeProtocol = "";
            }
            return;
        }

        CmbConfigNode.ItemsSource = profile.Nodes;

        ConfigNodeItem? selectedNode = null;
        if (!string.IsNullOrWhiteSpace(targetNodeId))
            selectedNode = profile.Nodes.FirstOrDefault(n => string.Equals(n.Id, targetNodeId, StringComparison.Ordinal));
        if (selectedNode == null && !string.IsNullOrWhiteSpace(targetNodeTag))
            selectedNode = profile.Nodes.FirstOrDefault(n => string.Equals(n.Tag, targetNodeTag, StringComparison.OrdinalIgnoreCase));
        selectedNode ??= profile.Nodes[0];

        CmbConfigNode.SelectedItem = selectedNode;

        if (syncSettings)
        {
            _settings.SelectedConfigProfileId = profile.Id;
            _settings.SelectedConfigNodeId = selectedNode.Id;
            _settings.SelectedConfigNodeTag = selectedNode.Tag;
            _settings.SelectedConfigNodeProtocol = selectedNode.Protocol;
        }
    }

    private void CmbConfigProfile_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _loadingConfigs) return;
        _loadingConfigs = true;
        try
        {
            var profile = CmbConfigProfile.SelectedItem as ConfigSubscriptionProfile;
            BindNodesForProfile(profile, null, null, syncSettings: true);
            UpdateConfigMeta(profile);
            UpdatePingBadge(CmbConfigNode.SelectedItem as ConfigNodeItem);
            UpdateConfigActionButtons(_orchestrator.State);
        }
        finally
        {
            _loadingConfigs = false;
        }

        UpdateConfigWarning();
        _settingsDirty = true;
        FlushSave();
    }

    private void CmbConfigNode_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_loading || _loadingConfigs) return;
        var profile = CmbConfigProfile.SelectedItem as ConfigSubscriptionProfile;
        var node = CmbConfigNode.SelectedItem as ConfigNodeItem;

        _settings.SelectedConfigProfileId = profile?.Id ?? "";
        _settings.SelectedConfigNodeId = node?.Id ?? "";
        _settings.SelectedConfigNodeTag = node?.Tag ?? "";
        _settings.SelectedConfigNodeProtocol = node?.Protocol ?? "";

        UpdatePingBadge(node);
        UpdateConfigActionButtons(_orchestrator.State);
        UpdateConfigWarning();
        _settingsDirty = true;
        FlushSave();
    }

    private void BtnManageConfigs_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new ConfigsManagerDialog(
            _settings,
            _settings.SelectedConfigProfileId,
            _settings.SelectedConfigNodeId,
            _settings.GetNormalizedUpstream(),
            _settings.ThemePreset.IsDark())
        {
            Owner = Window.GetWindow(this)
        };

        if (dlg.ShowDialog() == true || dlg.HasChanges)
        {
            if (!string.IsNullOrWhiteSpace(dlg.SelectedNodeId))
            {
                _settings.SelectedConfigProfileId = dlg.SelectedProfileId;
                _settings.SelectedConfigNodeId = dlg.SelectedNodeId;
                _settings.SelectedConfigNodeTag = dlg.SelectedNodeTag;
                _settings.SelectedConfigNodeProtocol = dlg.SelectedNodeProtocol;
            }

            ReloadConfigsUI(syncSettings: true);
            _settingsDirty = true;
            FlushSave();
        }
    }

    private async void BtnPingSelectedNode_Click(object sender, RoutedEventArgs e)
    {
        if (_isPingingNode)
        {
            try { _nodePingCts?.Cancel(); } catch { }
            return;
        }

        var node = CmbConfigNode.SelectedItem as ConfigNodeItem;
        if (node == null) return;

        _isPingingNode = true;
        BtnPingSelectedNode.Content = "...";
        node.PingMs = null;
        node.IsPinging = true;
        UpdatePingBadge(node);

        _nodePingCts?.Dispose();
        _nodePingCts = new CancellationTokenSource();
        var ct = _nodePingCts.Token;

        try
        {
            int ms = await ConfigPingService.PingSingleNodeAsync(node, _settings, ct);
            node.IsPinging = false;
            node.PingMs = ms;
            UpdatePingBadge(node);

            if (ms >= 0)
                ShowToast($"'{node.Tag}': {ms} ms", isError: false);
            else
                ShowToast($"'{node.Tag}': Timeout", isError: true);
        }
        catch (OperationCanceledException)
        {
            node.IsPinging = false;
            UpdatePingBadge(node);
        }
        catch (Exception ex)
        {
            node.IsPinging = false;
            node.PingMs = -1;
            UpdatePingBadge(node);
            ShowToast($"Ping failed: {ex.Message}", isError: true);
        }
        finally
        {
            _isPingingNode = false;
            BtnPingSelectedNode.Content = "Ping";
            UpdateConfigActionButtons(_orchestrator.State);
        }
    }

    private async void BtnUpdateActiveSub_Click(object sender, RoutedEventArgs e)
    {
        if (_isUpdatingSub) return;
        if (CmbConfigProfile.SelectedItem is not ConfigSubscriptionProfile profile || !profile.IsSubscription)
            return;

        string prevTag = _settings.SelectedConfigNodeTag;
        bool isConnected = _orchestrator.State == ConnectionState.Connected;

        string? fetchProxy = isConnected && _orchestrator.ActiveTunnelMode == TunnelMode.ProxyOnly
            ? $"socks5://127.0.0.1:{_orchestrator.ActiveSocksPort}"
            : null;

        _isUpdatingSub = true;
        BtnUpdateActiveSub.IsEnabled = false;
        BtnUpdateActiveSub.Content = "Updating...";

        try
        {
            var nodes = await ConfigSubscriptionService.FetchSubscriptionAsync(profile.Url, fetchProxy);
            var data = ConfigStore.Load();
            var stored = data.Profiles.FirstOrDefault(p => string.Equals(p.Id, profile.Id, StringComparison.Ordinal));
            if (stored != null)
            {
                stored.Nodes = nodes;
                stored.LastUpdatedUtc = DateTime.UtcNow;
                stored.LastError = null;
                ConfigStore.Save(data);
            }

            var matched = !string.IsNullOrWhiteSpace(prevTag)
                ? nodes.FirstOrDefault(n => string.Equals(n.Tag, prevTag, StringComparison.OrdinalIgnoreCase))
                : null;

            var nextNode = matched ?? nodes[0];
            _settings.SelectedConfigProfileId = profile.Id;
            _settings.SelectedConfigNodeId = nextNode.Id;
            _settings.SelectedConfigNodeTag = nextNode.Tag;
            _settings.SelectedConfigNodeProtocol = nextNode.Protocol;

            ReloadConfigsUI(syncSettings: true);
            _settingsDirty = true;
            FlushSave();

            if (isConnected)
            {
                string note = matched != null
                    ? $"Updated '{profile.Name}' ({nodes.Count} nodes). Current session remains active."
                    : $"Updated '{profile.Name}' ({nodes.Count} nodes). Next connect will use '{nextNode.Tag}'.";
                ShowToast(note, isError: false);
            }
            else
            {
                ShowToast($"Updated '{profile.Name}': {nodes.Count} node(s).", isError: false);
            }
        }
        catch (Exception ex)
        {
            ShowToast($"Update failed: {ex.Message}", isError: true);
        }
        finally
        {
            _isUpdatingSub = false;
            BtnUpdateActiveSub.Content = "Update Sub";
            UpdateConfigActionButtons(_orchestrator.State);
        }
    }

    private void UpdateConfigActionButtons(ConnectionState state)
    {
        bool hasNode = CmbConfigNode.SelectedItem is ConfigNodeItem;
        bool isSub = (CmbConfigProfile.SelectedItem as ConfigSubscriptionProfile)?.IsSubscription == true;
        bool allowedLive = state is ConnectionState.Disconnected or ConnectionState.Connected;

        BtnPingSelectedNode.IsEnabled = hasNode && allowedLive;
        BtnUpdateActiveSub.IsEnabled = !_isUpdatingSub && isSub && allowedLive;
    }

    private void UpdateConfigWarning()
    {
        bool usesConfig = _settings.Mode is CoreMode.ConfigOnly or CoreMode.ConfigThenPsiphon or CoreMode.ConfigThenTor or CoreMode.TorThenConfig;
        if (!usesConfig)
        {
            BorderConfigWarning.Visibility = Visibility.Collapsed;
            return;
        }

        var node = CmbConfigNode.SelectedItem as ConfigNodeItem;
        if (node == null)
        {
            TxtConfigWarning.Text = "No config selected. Click 'Manage / Import' to add a subscription or import configs.";
            BorderConfigWarning.Visibility = Visibility.Visible;
            return;
        }

        if (_settings.Mode == CoreMode.TorThenConfig && node.IsUdpOnlyForTor)
        {
            TxtConfigWarning.Text = $"Warning: Tor only carries TCP. '{node.Tag}' ({node.Protocol.ToUpperInvariant()}) uses UDP/QUIC and cannot run over Tor. Select a VLESS/VMess/Trojan/SS/SOCKS/HTTP config.";
            BorderConfigWarning.Visibility = Visibility.Visible;
            return;
        }

        BorderConfigWarning.Visibility = Visibility.Collapsed;
    }

    private void BuildThemeTiles()
    {
        ThemeTilesGrid.Children.Clear();
        _themeTiles.Clear();

        foreach (AppThemePreset preset in Enum.GetValues<AppThemePreset>())
        {
            var palette = ThemeManager.GetPalette(preset);
            var surfaceBrush = ThemeManager.CreateFrozenBrush(palette.Surface);
            var secondaryBrush = ThemeManager.CreateFrozenBrush(palette.TextSecondary);
            var accentBrush = ThemeManager.CreateFrozenBrush(palette.Accent);
            var primaryBrush = ThemeManager.CreateFrozenBrush(palette.TextPrimary);

            var frame = new Border
            {
                Height = 66,
                Margin = new Thickness(4),
                CornerRadius = new CornerRadius(10),
                Cursor = Cursors.Hand
            };

            var rootGrid = new Grid();

            var bgGrad = new Border
            {
                Background = ThemeManager.BuildGradientBrush(palette),
                CornerRadius = new CornerRadius(8.5)
            };
            var bgTex = new Rectangle
            {
                Fill = ThemeManager.BuildTextureBrush(palette),
                IsHitTestVisible = false,
                RadiusX = 8.5,
                RadiusY = 8.5
            };

            var badge = new Border
            {
                Background = surfaceBrush,
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(5, 1, 5, 1),
                Margin = new Thickness(5),
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Top,
                Child = new TextBlock
                {
                    Text = preset.IsDark() ? "Dark" : "Light",
                    FontSize = 8,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = secondaryBrush
                }
            };

            var titleLabel = new TextBlock
            {
                Text = preset.GetTitle(),
                FontSize = 9.5,
                TextTrimming = TextTrimming.CharacterEllipsis
            };

            var footer = new Border
            {
                Background = surfaceBrush,
                CornerRadius = new CornerRadius(0, 0, 8.5, 8.5),
                Padding = new Thickness(6, 4, 6, 4),
                VerticalAlignment = VerticalAlignment.Bottom,
                Child = titleLabel
            };

            rootGrid.Children.Add(bgGrad);
            rootGrid.Children.Add(bgTex);
            rootGrid.Children.Add(badge);
            rootGrid.Children.Add(footer);

            frame.Child = rootGrid;
            frame.MouseLeftButtonUp += (_, _) => OnThemeTileClicked(preset);

            _themeTiles.Add(new ThemeTileRefs(preset, accentBrush, primaryBrush, frame, titleLabel));
            ThemeTilesGrid.Children.Add(frame);
        }

        HighlightSelectedThemeTile();
    }

    private void OnThemeTileClicked(AppThemePreset preset)
    {
        _settings.ThemePreset = preset;
        if (preset.IsDark())
            _settings.LastDarkTheme = preset;
        else
            _settings.LastLightTheme = preset;

        _onThemeChanged();
    }

    private void HighlightSelectedThemeTile()
    {
        var res = Application.Current.Resources;
        var activeAccent = (Brush)res["AccentBrush"];
        var activeBorder = (Brush)res["BorderBrush"];

        foreach (var tile in _themeTiles)
        {
            bool selected = tile.Preset == _settings.ThemePreset;
            tile.Frame.BorderBrush = selected ? activeAccent : activeBorder;
            tile.Frame.BorderThickness = new Thickness(selected ? 2 : 1);
            tile.TitleLabel.FontWeight = selected ? FontWeights.Bold : FontWeights.SemiBold;
            tile.TitleLabel.Foreground = selected ? tile.AccentBrush : tile.PrimaryBrush;
        }
    }

    private async Task LoadLiveAboutVersionsAsync()
    {
        try
        {
            var snap = await CoreVersionReader.GetLiveSnapshotAsync();
            if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
            _ = Dispatcher.BeginInvoke(() => ApplyVersionSnapshot(snap));
        }
        catch { }
    }

    private void ApplyVersionSnapshot(CoreVersionSnapshot snap)
    {
        TxtAboutVersion.Text = $"v{snap.AppVersion} · GPL-3.0";
        TxtVerAether.Text = snap.AetherVersion;
        TxtVerTor.Text = snap.TorVersion;
        TxtVerTorBundle.Text = snap.TorBundleVersion;
        TxtVerPsiphon.Text = $"via {snap.AetherVersion}";
        TxtVerSingBox.Text = snap.SingBoxVersion;
        TxtVerWintun.Text = snap.WintunVersion;
    }

    private void BtnAboutLink_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string url && Uri.IsWellFormedUriString(url, UriKind.Absolute))
        {
            try
            {
                Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            }
            catch { }
        }
    }

    public void ScrollToLogs()
    {
        RefreshLogs();
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () => SettingsScroll.ScrollToEnd());
    }

    private void OnStateChanged(ConnectionState state)
    {
        if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
        Dispatcher.BeginInvoke(() => UpdateSettingsLockState(state));
    }

    private void UpdateSettingsLockState(ConnectionState state)
    {
        bool unlocked = state == ConnectionState.Disconnected;
        CoreSettingsGroup.IsEnabled = unlocked;
        CoreSettingsGroup.Opacity = unlocked ? 1.0 : 0.58;
        PanelConfigPickers.IsEnabled = unlocked;
        PanelConfigPickers.Opacity = unlocked ? 1.0 : 0.58;
        BtnManageConfigs.IsEnabled = unlocked;
        UpdateConfigActionButtons(state);

        BtnClearCache.IsEnabled = unlocked;
        BtnResetTor.IsEnabled = unlocked;
        ConnectedLockBanner.Visibility = unlocked ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OnLogsUpdated()
    {
        _logsDirty = true;
        if (!_uiVisible || Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished)
            return;

        if (Interlocked.CompareExchange(ref _logDispatchQueued, 1, 0) != 0)
            return;

        Dispatcher.BeginInvoke(() =>
        {
            Interlocked.Exchange(ref _logDispatchQueued, 0);
            if (_uiVisible && _logsDirty && !_logTimer.IsEnabled)
                _logTimer.Start();
        }, DispatcherPriority.Background);
    }

    private void LoadFromSettings()
    {
        _loading = true;

        HighlightSelectedThemeTile();

        CmbCoreMode.SelectedIndex = Math.Clamp((int)_settings.Mode, 0, CmbCoreMode.Items.Count - 1);
        CmbTunnelMode.SelectedIndex = Math.Clamp((int)_settings.TunnelMode, 0, CmbTunnelMode.Items.Count - 1);
        TxtLocalProxyPort.Text = Q99Settings.SanitizePort(_settings.LocalProxyPort, 9940).ToString(CultureInfo.InvariantCulture);
        ChkProxyAllowLan.IsChecked = _settings.ProxyAllowLan;

        CmbAetherProto.SelectedIndex = FindProtoIndex(_settings.AetherProto);
        CmbScanMode.SelectedIndex = IndexOfOrDefault(ScanModes, _settings.ScanMode, 1);
        CmbIpMode.SelectedIndex = Math.Clamp((int)_settings.IpMode, 0, CmbIpMode.Items.Count - 1);
        CmbNoizeProfile.SelectedIndex = IndexOfOrDefault(NoizeProfiles, _settings.NoizeProfile, 0);
        CmbGoolNat64.SelectedIndex = FindCountryIndex(GoolNat64Countries, _settings.GoolNat64);
        ChkQuickReconnect.IsChecked = _settings.QuickReconnect;

        ChkFragment.IsChecked = _settings.EnableFirewallNoize;
        TxtFragmentSize.Text = _settings.FragmentSize;
        TxtFragmentDelay.Text = _settings.FragmentDelay;
        ChkDisableQuicV2.IsChecked = _settings.DisableQuicV2;
        ChkNoDataCheck.IsChecked = _settings.NoDataCheck;

        TxtPeer.Text = _settings.PeerOverride;
        TxtH2Peer.Text = _settings.H2PeerOverride;
        TxtGoolPeer.Text = _settings.GoolInnerPeer;
        TxtWiwOuter.Text = _settings.WiwOuterPeer;
        TxtWiwInner.Text = _settings.WiwInnerPeer;
        TxtMimOuter.Text = _settings.MimOuterPeer;
        TxtMimInner.Text = _settings.MimInnerPeer;
        TxtKeepalive.Text = _settings.WgKeepaliveSecs.ToString(CultureInfo.InvariantCulture);
        TxtStartupSecs.Text = _settings.MasqueStartupSecs.ToString(CultureInfo.InvariantCulture);
        TxtValidateSecs.Text = _settings.ValidateSecs.ToString(CultureInfo.InvariantCulture);
        TxtReconnectSecs.Text = _settings.ReconnectSecs.ToString(CultureInfo.InvariantCulture);

        TxtMasqueSni.Text = _settings.MasqueSni;
        CmbEchMode.SelectedIndex = IndexOfOrDefault(EchModes, _settings.EchMode, 0);
        TxtEchCustom.Text = _settings.EchCustomConfig;
        TxtEchDns.Text = _settings.EchDns;
        TxtEchDomain.Text = _settings.EchDomain;
        ChkTlsVerify.IsChecked = _settings.TlsVerify;

        TxtApiAddress.Text = _settings.ApiAddress;
        TxtApiHost.Text = _settings.ApiHost;
        TxtApiSni.Text = _settings.ApiSni;
        TxtTlsGroups.Text = _settings.TlsGroups;
        TxtTlsKeyShares.Text = _settings.TlsKeyShares;
        TxtTlsCiphers.Text = _settings.TlsCiphers;
        TxtTls13Ciphers.Text = _settings.Tls13Ciphers;
        TxtTlsSigAlgs.Text = _settings.TlsSigAlgs;
        TxtTlsCertComp.Text = _settings.TlsCertCompression;
        CmbTlsAlps.SelectedIndex = IndexOfOrDefault(AlpsModes, _settings.TlsAlps, 0);
        TxtTlsPadding.Text = _settings.TlsServerPadding;
        ChkDisableGrease.IsChecked = _settings.DisableGrease;
        ChkEnableGreaseSigalgs.IsChecked = _settings.EnableGreaseSigalgs;
        ChkEnableEchGrease.IsChecked = _settings.EnableEchGrease;
        ChkDisableOcsp.IsChecked = _settings.DisableOcspStapling;
        ChkDisableSct.IsChecked = _settings.DisableSct;
        ChkDisableSessionTicket.IsChecked = _settings.DisableSessionTicket;
        ChkDisableExtPerm.IsChecked = _settings.DisableExtensionPermutation;

        TxtExitLoc.Text = _settings.ExitLocation;
        TxtTunnelDns.Text = _settings.TunnelDns;
        TxtUpstream.Text = _settings.UpstreamProxy;
        TxtRouteDirect.Text = _settings.RouteDirect;
        TxtRouteBlock.Text = _settings.RouteBlock;

        TxtTeamName.Text = _settings.TeamName;
        TxtAccessToken.Text = _settings.AccessToken;
        TxtAccessId.Text = _settings.AccessClientId;
        TxtAccessSecret.Text = _settings.AccessClientSecret;
        ChkTeamGateway.IsChecked = _settings.UseTeamGateway;
        CmbPerfProfile.SelectedIndex = IndexOfOrDefault(PerfProfiles, _settings.PerfProfile, 1);
        CmbAetherLogLevel.SelectedIndex = IndexOfOrDefault(LogLevels, _settings.AetherLogLevel, 2);
        ChkAutoReprovision.IsChecked = _settings.AutoReprovision;

        TxtAetherPort.Text = Q99Settings.SanitizePort(_settings.AetherSocksPort, 1819).ToString(CultureInfo.InvariantCulture);
        TxtPsiphonPort.Text = Q99Settings.SanitizePort(_settings.PsiphonSocksPort, 10808).ToString(CultureInfo.InvariantCulture);
        TxtTorPort.Text = Q99Settings.SanitizePort(_settings.TorSocksPort, 9050).ToString(CultureInfo.InvariantCulture);
        TxtConfigPort.Text = Q99Settings.SanitizePort(_settings.ConfigSocksPort, 10810).ToString(CultureInfo.InvariantCulture);

        CmbPsiphonRegion.SelectedIndex = FindCountryIndex(PsiphonCountries, _settings.PsiphonRegion);
        CmbPsiphonMode.SelectedIndex = Math.Clamp((int)_settings.PsiphonTransportMode, 0, CmbPsiphonMode.Items.Count - 1);

        CmbTorExitCountry.SelectedIndex = FindCountryIndex(TorExitCountries, _settings.TorExitCountry);
        CmbTorBridge.SelectedIndex = Math.Clamp((int)_settings.TorBridgeMode, 0, CmbTorBridge.Items.Count - 1);
        TxtTorBridges.Text = _settings.TorCustomBridges;

        ChkDnsGuard.IsChecked = _settings.EnableDnsLeakGuard;
        ChkBlockIpv6.IsChecked = _settings.BlockIpv6Traffic;
        ChkBypassLan.IsChecked = _settings.BypassLan;
        ChkGeoSpoof.IsChecked = _settings.EnableGeoSpoof;

        ReloadConfigsUI(syncSettings: true);
        UpdateDynamicPanels();
        _loading = false;
        _ = RefreshUpstreamStatusAsync();
    }

    private void UpdateDynamicPanels()
    {
        bool isProxy = _settings.TunnelMode == TunnelMode.ProxyOnly;
        PanelProxySettings.Visibility = isProxy ? Visibility.Visible : Visibility.Collapsed;
        PanelBypassProcesses.Visibility = isProxy ? Visibility.Collapsed : Visibility.Visible;
        TxtSecurityProxyNote.Visibility = isProxy ? Visibility.Visible : Visibility.Collapsed;

        int proxyPort = Q99Settings.SanitizePort(_settings.LocalProxyPort, 9940);
        string? lanIp = _settings.ProxyAllowLan ? GetDeviceLanIpv4() : null;
        TxtProxyHint.Text = lanIp == null
            ? $"Use 127.0.0.1:{proxyPort} (SOCKS5 or HTTP) in browsers or other apps."
            : $"Use 127.0.0.1:{proxyPort} (SOCKS5 or HTTP). LAN: {lanIp}:{proxyPort}";

        var bypassList = _settings.GetBypassProcessList();
        TxtBypassTitle.Text = $"Bypass VPN Processes ({bypassList.Count})";
        TxtBypassSummary.Text = bypassList.Count == 0
            ? "Auto-detects localhost upstream apps; you can also exclude extra apps from Q99Tun."
            : string.Join(", ", bypassList.Select(System.IO.Path.GetFileName));

        PanelCustomBridges.Visibility = CmbTorBridge.SelectedIndex == (int)TorBridgeType.Custom
            ? Visibility.Visible
            : Visibility.Collapsed;

        bool usesAether = _settings.Mode is CoreMode.AetherOnly or CoreMode.ChainedAetherFirst or CoreMode.WarpThenTor;
        bool isGool = _settings.AetherProto is AetherProtocol.Gool or AetherProtocol.GoolH2;
        PanelGoolNat64.Visibility = usesAether && isGool
            ? Visibility.Visible
            : Visibility.Collapsed;

        UpdateConfigWarning();
    }

    private async Task RefreshUpstreamStatusAsync()
    {
        int seq = Interlocked.Increment(ref _upstreamProbeSeq);
        string norm = _settings.GetNormalizedUpstream();

        if (_settings.TunnelMode != TunnelMode.Vpn ||
            !LocalPortInspector.TryParseLocalUpstreamPort(norm, out int port))
        {
            BorderUpstreamStatus.Visibility = Visibility.Collapsed;
            return;
        }

        var listeners = await Task.Run(() => LocalPortInspector.FindListenersOnPort(port));
        if (seq != Volatile.Read(ref _upstreamProbeSeq) || Dispatcher.HasShutdownStarted)
            return;

        var res = Application.Current.Resources;
        if (listeners.Count > 0)
        {
            string names = string.Join(", ", listeners.Select(l => $"{l.ProcessName} (PID {l.Pid})"));
            BorderUpstreamStatus.Background = (Brush)res["SuccessSoftBrush"];
            BorderUpstreamStatus.BorderBrush = (Brush)res["SuccessBrush"];
            TxtUpstreamStatus.Foreground = (Brush)res["SuccessBrush"];
            TxtUpstreamStatus.Text = $"Auto-bypass ready for :{port} → {names}";
        }
        else if (_settings.GetBypassProcessList().Count == 0)
        {
            BorderUpstreamStatus.Background = (Brush)res["WarningSoftBrush"];
            BorderUpstreamStatus.BorderBrush = (Brush)res["WarningBrush"];
            TxtUpstreamStatus.Foreground = (Brush)res["WarningBrush"];
            TxtUpstreamStatus.Text = $"Nothing is currently listening on 127.0.0.1:{port}. Start your upstream app or select it via 'Choose Apps' to prevent a VPN loop.";
        }
        else
        {
            BorderUpstreamStatus.Visibility = Visibility.Collapsed;
            return;
        }

        BorderUpstreamStatus.Visibility = Visibility.Visible;
    }

    private void OnAnyChanged(object sender, RoutedEventArgs e)
    {
        if (_loading) return;

        var oldMode = _settings.Mode;
        var oldProto = _settings.AetherProto;
        var oldIp = _settings.IpMode;

        _settings.Mode = (CoreMode)Math.Max(0, CmbCoreMode.SelectedIndex);
        _settings.TunnelMode = (TunnelMode)Math.Max(0, CmbTunnelMode.SelectedIndex);
        _settings.LocalProxyPort = ParsePort(TxtLocalProxyPort.Text, _settings.LocalProxyPort, 9940);
        _settings.ProxyAllowLan = ChkProxyAllowLan.IsChecked == true;

        _settings.AetherProto = (CmbAetherProto.SelectedItem as ProtoOption)?.Value ?? AetherProtocol.MasqueH3;
        _settings.ScanMode = ValueAt(ScanModes, CmbScanMode.SelectedIndex, "balanced");
        _settings.IpMode = (IpScanMode)Math.Max(0, CmbIpMode.SelectedIndex);
        _settings.NoizeProfile = ValueAt(NoizeProfiles, CmbNoizeProfile.SelectedIndex, "auto");
        _settings.GoolNat64 = (CmbGoolNat64.SelectedItem as CountryOption)?.Code ?? "";
        _settings.QuickReconnect = ChkQuickReconnect.IsChecked == true;

        _settings.EnableFirewallNoize = ChkFragment.IsChecked == true;
        _settings.FragmentSize = TxtFragmentSize.Text.Trim();
        _settings.FragmentDelay = TxtFragmentDelay.Text.Trim();
        _settings.DisableQuicV2 = ChkDisableQuicV2.IsChecked == true;
        _settings.NoDataCheck = ChkNoDataCheck.IsChecked == true;

        _settings.PeerOverride = TxtPeer.Text.Trim();
        _settings.H2PeerOverride = TxtH2Peer.Text.Trim();
        _settings.GoolInnerPeer = TxtGoolPeer.Text.Trim();
        _settings.WiwOuterPeer = TxtWiwOuter.Text.Trim();
        _settings.WiwInnerPeer = TxtWiwInner.Text.Trim();
        _settings.MimOuterPeer = TxtMimOuter.Text.Trim();
        _settings.MimInnerPeer = TxtMimInner.Text.Trim();
        _settings.WgKeepaliveSecs = ParsePositiveInt(TxtKeepalive.Text, 5);
        _settings.MasqueStartupSecs = ParsePositiveInt(TxtStartupSecs.Text, 30);
        _settings.ValidateSecs = ParsePositiveInt(TxtValidateSecs.Text, 10);
        _settings.ReconnectSecs = ParsePositiveInt(TxtReconnectSecs.Text, 2);

        _settings.MasqueSni = TxtMasqueSni.Text.Trim();
        _settings.EchMode = ValueAt(EchModes, CmbEchMode.SelectedIndex, "off");
        _settings.EchCustomConfig = TxtEchCustom.Text.Trim();
        _settings.EchDns = TxtEchDns.Text.Trim();
        _settings.EchDomain = TxtEchDomain.Text.Trim();
        _settings.TlsVerify = ChkTlsVerify.IsChecked == true;

        _settings.ApiAddress = TxtApiAddress.Text.Trim();
        _settings.ApiHost = TxtApiHost.Text.Trim();
        _settings.ApiSni = TxtApiSni.Text.Trim();
        _settings.TlsGroups = TxtTlsGroups.Text.Trim();
        _settings.TlsKeyShares = TxtTlsKeyShares.Text.Trim();
        _settings.TlsCiphers = TxtTlsCiphers.Text.Trim();
        _settings.Tls13Ciphers = TxtTls13Ciphers.Text.Trim();
        _settings.TlsSigAlgs = TxtTlsSigAlgs.Text.Trim();
        _settings.TlsCertCompression = TxtTlsCertComp.Text.Trim();
        _settings.TlsAlps = ValueAt(AlpsModes, CmbTlsAlps.SelectedIndex, "");
        _settings.TlsServerPadding = TxtTlsPadding.Text.Trim();
        _settings.DisableGrease = ChkDisableGrease.IsChecked == true;
        _settings.EnableGreaseSigalgs = ChkEnableGreaseSigalgs.IsChecked == true;
        _settings.EnableEchGrease = ChkEnableEchGrease.IsChecked == true;
        _settings.DisableOcspStapling = ChkDisableOcsp.IsChecked == true;
        _settings.DisableSct = ChkDisableSct.IsChecked == true;
        _settings.DisableSessionTicket = ChkDisableSessionTicket.IsChecked == true;
        _settings.DisableExtensionPermutation = ChkDisableExtPerm.IsChecked == true;

        _settings.ExitLocation = TxtExitLoc.Text.Trim();
        _settings.TunnelDns = TxtTunnelDns.Text.Trim();
        _settings.UpstreamProxy = TxtUpstream.Text.Trim();
        _settings.RouteDirect = TxtRouteDirect.Text.Trim();
        _settings.RouteBlock = TxtRouteBlock.Text.Trim();

        _settings.TeamName = TxtTeamName.Text.Trim();
        _settings.AccessToken = TxtAccessToken.Text.Trim();
        _settings.AccessClientId = TxtAccessId.Text.Trim();
        _settings.AccessClientSecret = TxtAccessSecret.Text.Trim();
        _settings.UseTeamGateway = ChkTeamGateway.IsChecked == true;
        _settings.PerfProfile = ValueAt(PerfProfiles, CmbPerfProfile.SelectedIndex, "medium");
        _settings.AetherLogLevel = ValueAt(LogLevels, CmbAetherLogLevel.SelectedIndex, "info");
        _settings.AutoReprovision = ChkAutoReprovision.IsChecked == true;

        _settings.AetherSocksPort = ParsePort(TxtAetherPort.Text, _settings.AetherSocksPort, 1819);
        _settings.PsiphonSocksPort = ParsePort(TxtPsiphonPort.Text, _settings.PsiphonSocksPort, 10808);
        _settings.TorSocksPort = ParsePort(TxtTorPort.Text, _settings.TorSocksPort, 9050);
        _settings.ConfigSocksPort = ParsePort(TxtConfigPort.Text, _settings.ConfigSocksPort, 10810);

        _settings.PsiphonRegion = (CmbPsiphonRegion.SelectedItem as CountryOption)?.Code ?? "";
        _settings.PsiphonTransportMode = (PsiphonMode)Math.Max(0, CmbPsiphonMode.SelectedIndex);

        _settings.TorExitCountry = (CmbTorExitCountry.SelectedItem as CountryOption)?.Code ?? "";
        _settings.TorBridgeMode = (TorBridgeType)Math.Max(0, CmbTorBridge.SelectedIndex);
        _settings.TorCustomBridges = TxtTorBridges.Text;

        _settings.EnableDnsLeakGuard = ChkDnsGuard.IsChecked == true;
        _settings.BlockIpv6Traffic = ChkBlockIpv6.IsChecked == true;
        _settings.BypassLan = ChkBypassLan.IsChecked == true;
        _settings.EnableGeoSpoof = ChkGeoSpoof.IsChecked == true;

        UpdateDynamicPanels();
        _ = RefreshUpstreamStatusAsync();

        if (oldMode != _settings.Mode || oldProto != _settings.AetherProto || oldIp != _settings.IpMode)
            _orchestrator.ClearGatewayCache(silent: true);

        _settingsDirty = true;
        _saveDebounceTimer.Stop();
        _saveDebounceTimer.Start();
    }

    private void BtnCopyProxyAddress_Click(object sender, RoutedEventArgs e)
    {
        int port = Q99Settings.SanitizePort(_settings.LocalProxyPort, 9940);
        string addr = $"127.0.0.1:{port}";
        try
        {
            Clipboard.SetText(addr);
            ShowToast($"Copied proxy address: {addr}", isError: false);
        }
        catch { }
    }

    private void BtnChooseBypassProcesses_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new BypassProcessesDialog(_settings.GetBypassProcessList(), _settings.ThemePreset.IsDark())
        {
            Owner = Window.GetWindow(this)
        };
        if (dlg.ShowDialog() == true)
        {
            _settings.BypassProcesses = string.Join(", ", dlg.SelectedEntries);
            UpdateDynamicPanels();
            _ = RefreshUpstreamStatusAsync();
            _settingsDirty = true;
            FlushSave();
        }
    }

    private void FlushSave()
    {
        _saveDebounceTimer.Stop();
        if (_settingsDirty)
        {
            _settingsDirty = false;
            _onChanged();
        }
    }

    private void RefreshLogs()
    {
        _logsDirty = false;
        string snap = _orchestrator.GetLogsSnapshot();
        TxtLogs.Text = string.IsNullOrEmpty(snap) ? "No logs yet." : snap;
        TxtLogs.ScrollToEnd();
    }

    private void BtnOpenCores_Click(object sender, RoutedEventArgs e)
    {
        Directory.CreateDirectory(AppPaths.CoresDir);
        Process.Start(new ProcessStartInfo("explorer.exe", AppPaths.CoresDir) { UseShellExecute = true });
    }

    private void BtnClearCache_Click(object sender, RoutedEventArgs e)
    {
        int count = _orchestrator.ClearGatewayCache();
        ShowToast($"Cleared {count} cached gateway file(s).", isError: false);
    }

    private void BtnResetTor_Click(object sender, RoutedEventArgs e)
    {
        bool cleared = TorRunner.ClearStateDirectory();
        ShowToast(cleared ? "Tor state cache cleared." : "Tor state cache is already empty.", isError: false);
    }

    private void BtnClearLogs_Click(object sender, RoutedEventArgs e)
    {
        _orchestrator.ClearLogs();
        RefreshLogs();
    }

    private void BtnCopyLogs_Click(object sender, RoutedEventArgs e)
    {
        string snap = _orchestrator.GetLogsSnapshot();
        if (string.IsNullOrEmpty(snap)) return;
        try
        {
            Clipboard.SetText(snap);
            ShowToast("Logs copied to clipboard.", isError: false);
        }
        catch { }
    }

    private static string? GetDeviceLanIpv4()
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    nic.Name.StartsWith("Q99Tun", StringComparison.OrdinalIgnoreCase))
                    continue;

                foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork &&
                        !System.Net.IPAddress.IsLoopback(ua.Address))
                    {
                        return ua.Address.ToString();
                    }
                }
            }
        }
        catch { }
        return null;
    }

    private static int FindProtoIndex(AetherProtocol proto)
    {
        int idx = Array.FindIndex(AetherProtoOptions, p => p.Value == proto);
        return idx >= 0 ? idx : 0;
    }

    private static int FindCountryIndex(CountryOption[] list, string? code)
    {
        if (string.IsNullOrWhiteSpace(code)) return 0;
        int idx = Array.FindIndex(list, c => string.Equals(c.Code, code.Trim(), StringComparison.OrdinalIgnoreCase));
        return idx >= 0 ? idx : 0;
    }

    private static int IndexOfOrDefault(string[] arr, string? val, int fallback)
    {
        if (string.IsNullOrWhiteSpace(val)) return fallback;
        int idx = Array.FindIndex(arr, x => string.Equals(x, val, StringComparison.OrdinalIgnoreCase));
        return idx >= 0 ? idx : fallback;
    }

    private static string ValueAt(string[] arr, int index, string fallback) =>
        index >= 0 && index < arr.Length ? arr[index] : fallback;

    private static int ParsePositiveInt(string? text, int fallback) =>
        int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int n) && n > 0 ? n : fallback;

    private static int ParsePort(string? text, int currentValid, int fallback) =>
        int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int n) && n is >= 1024 and <= 65535
            ? n
            : Q99Settings.SanitizePort(currentValid, fallback);
}
