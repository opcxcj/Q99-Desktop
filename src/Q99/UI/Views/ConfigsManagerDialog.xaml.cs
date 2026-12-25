using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using Q99.Models;
using Q99.Services.Config;
using Q99.Services.Cores;

namespace Q99.UI.Views;

public partial class ConfigsManagerDialog : Window
{
    private readonly ConfigStoreData _data;
    private readonly Q99Settings _settings;
    private readonly string _upstreamProxy;
    private readonly bool _isDark;
    private CancellationTokenSource? _pingCts;
    private bool _isPinging;
    private bool _suppressSelection;

    public string SelectedProfileId { get; private set; }
    public string SelectedNodeId { get; private set; }
    public string SelectedNodeTag { get; private set; }
    public string SelectedNodeProtocol { get; private set; }
    public bool HasChanges { get; private set; }

    public ConfigsManagerDialog(
        Q99Settings settings,
        string currentProfileId,
        string currentNodeId,
        string upstreamProxy,
        bool isDark)
    {
        InitializeComponent();
        _settings = settings;
        _data = ConfigStore.Load();
        _upstreamProxy = upstreamProxy;
        _isDark = isDark;

        SelectedProfileId = currentProfileId;
        SelectedNodeId = currentNodeId;
        SelectedNodeTag = "";
        SelectedNodeProtocol = "";

        ChkFetchViaUpstream.IsEnabled = !string.IsNullOrWhiteSpace(_upstreamProxy);

        if (_data.Profiles.Count == 0)
            ExpAddSub.IsExpanded = true;

        SourceInitialized += (_, _) => ApplyTitleBarTheme();
        Closing += (_, _) => CancelPing();
        RefreshProfilesDropdown(currentProfileId, currentNodeId);
    }

    private void CancelPing()
    {
        try { _pingCts?.Cancel(); } catch { }
    }

    private void RefreshProfilesDropdown(string? targetProfileId, string? targetNodeId)
    {
        _suppressSelection = true;
        CmbProfiles.ItemsSource = null;
        CmbProfiles.ItemsSource = _data.Profiles;

        ConfigSubscriptionProfile? selected = null;
        if (!string.IsNullOrWhiteSpace(targetProfileId))
            selected = _data.Profiles.FirstOrDefault(p => string.Equals(p.Id, targetProfileId, StringComparison.Ordinal));
        selected ??= _data.Profiles.FirstOrDefault();

        CmbProfiles.SelectedItem = selected;
        _suppressSelection = false;

        UpdateProfileButtonsAndMeta(selected);
        RefreshNodesList(selected, targetNodeId);
    }

    private void UpdateProfileButtonsAndMeta(ConfigSubscriptionProfile? profile)
    {
        BtnUpdateSub.IsEnabled = profile?.IsSubscription == true;
        BtnDeleteProfile.IsEnabled = profile != null;
        BtnRemoveNode.IsEnabled = profile != null && profile.Nodes.Count > 0;
        if (!_isPinging)
            BtnPingAll.IsEnabled = profile != null && profile.Nodes.Count > 0;

        if (profile != null && (profile.IsSubscription || !string.IsNullOrWhiteSpace(profile.LastError)))
        {
            TxtProfileUrl.Text = profile.IsSubscription ? profile.Url : "Manual profile";
            TxtProfileUrl.ToolTip = profile.IsSubscription ? profile.Url : null;

            if (!string.IsNullOrWhiteSpace(profile.LastError))
            {
                TxtProfileError.Text = $"Last error: {profile.LastError}";
                TxtProfileError.Visibility = Visibility.Visible;
            }
            else
            {
                TxtProfileError.Visibility = Visibility.Collapsed;
            }

            BorderProfileInfo.Visibility = Visibility.Visible;
        }
        else
        {
            BorderProfileInfo.Visibility = Visibility.Collapsed;
        }
    }

    private void RefreshNodesList(ConfigSubscriptionProfile? profile, string? targetNodeId = null)
    {
        if (profile == null)
        {
            LstNodes.ItemsSource = null;
            TxtFilterCount.Text = "0";
            SetStatus("No profiles yet. Add a subscription URL or import configs above.", isError: false);
            return;
        }

        string q = TxtNodeSearch.Text.Trim();
        var filtered = profile.Nodes
            .Where(n => string.IsNullOrEmpty(q) ||
                        n.Tag.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                        n.Protocol.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                        n.Server.Contains(q, StringComparison.OrdinalIgnoreCase))
            .ToList();

        LstNodes.ItemsSource = filtered;
        TxtFilterCount.Text = string.IsNullOrEmpty(q)
            ? $"{profile.Nodes.Count}"
            : $"{filtered.Count}/{profile.Nodes.Count}";

        ConfigNodeItem? selectNode = null;
        if (!string.IsNullOrWhiteSpace(targetNodeId))
            selectNode = filtered.FirstOrDefault(n => string.Equals(n.Id, targetNodeId, StringComparison.Ordinal));
        selectNode ??= filtered.FirstOrDefault();
        LstNodes.SelectedItem = selectNode;

        string updated = profile.LastUpdatedUtc.HasValue
            ? $" · Updated {profile.LastUpdatedUtc.Value.ToLocalTime():g}"
            : "";
        SetStatus($"{profile.Nodes.Count} node(s){updated} · Double-click a node to select", isError: false);
    }

    private void CmbProfiles_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressSelection) return;
        CancelPing();
        var profile = CmbProfiles.SelectedItem as ConfigSubscriptionProfile;
        UpdateProfileButtonsAndMeta(profile);
        RefreshNodesList(profile);
    }

    private void TxtNodeSearch_TextChanged(object sender, TextChangedEventArgs e)
    {
        var profile = CmbProfiles.SelectedItem as ConfigSubscriptionProfile;
        var currentId = (LstNodes.SelectedItem as ConfigNodeItem)?.Id;
        RefreshNodesList(profile, currentId);
    }

    private async void BtnPingAll_Click(object sender, RoutedEventArgs e)
    {
        if (_isPinging)
        {
            CancelPing();
            return;
        }

        var visibleNodes = (LstNodes.ItemsSource as IEnumerable<ConfigNodeItem>)?.ToList();
        if (visibleNodes == null || visibleNodes.Count == 0)
            return;

        _isPinging = true;
        BtnPingAll.Content = "Stop";
        _pingCts?.Dispose();
        _pingCts = new CancellationTokenSource();
        var ct = _pingCts.Token;

        foreach (var node in visibleNodes)
        {
            node.PingMs = null;
            node.IsPinging = true;
        }

        SetStatus($"Testing ping for {visibleNodes.Count} node(s)...", isError: false);
        int done = 0;
        int ok = 0;
        int? best = null;

        try
        {
            await ConfigPingService.PingNodesAsync(
                visibleNodes,
                _settings,
                (node, ms) =>
                {
                    if (Dispatcher.HasShutdownStarted || Dispatcher.HasShutdownFinished) return;
                    Dispatcher.BeginInvoke(() =>
                    {
                        node.IsPinging = false;
                        node.PingMs = ms;
                        done++;
                        if (ms >= 0)
                        {
                            ok++;
                            if (!best.HasValue || ms < best.Value) best = ms;
                        }
                        SetStatus($"Pinging... {done}/{visibleNodes.Count} ({ok} reachable)", isError: false);
                    });
                },
                ct);

            string bestText = best.HasValue ? $", best {best.Value} ms" : "";
            SetStatus($"Ping complete: {ok}/{visibleNodes.Count} reachable{bestText}.", isError: ok == 0, isSuccess: ok > 0);
        }
        catch (OperationCanceledException)
        {
            foreach (var n in visibleNodes)
                n.IsPinging = false;
            SetStatus($"Ping cancelled ({done}/{visibleNodes.Count} completed).", isError: false);
        }
        catch (Exception ex)
        {
            foreach (var n in visibleNodes)
                n.IsPinging = false;
            SetStatus($"Ping failed: {ex.Message}", isError: true);
        }
        finally
        {
            _isPinging = false;
            BtnPingAll.Content = "Ping All";
            var profile = CmbProfiles.SelectedItem as ConfigSubscriptionProfile;
            BtnPingAll.IsEnabled = profile != null && profile.Nodes.Count > 0;
        }
    }

    private void TxtSubUrl_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && BtnAddSub.IsEnabled)
            BtnAddSub_Click(sender, new RoutedEventArgs());
    }

    private async void BtnAddSub_Click(object sender, RoutedEventArgs e)
    {
        string url = TxtSubUrl.Text.Trim();
        if (string.IsNullOrWhiteSpace(url))
        {
            SetStatus("Please enter a subscription URL.", isError: true);
            return;
        }

        string name = TxtSubName.Text.Trim();
        if (string.IsNullOrWhiteSpace(name))
            name = Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.Host : "Subscription";

        BtnAddSub.IsEnabled = false;
        SetStatus("Fetching subscription...", isError: false);
        try
        {
            string? proxy = ChkFetchViaUpstream.IsChecked == true ? _upstreamProxy : null;
            var nodes = await ConfigSubscriptionService.FetchSubscriptionAsync(url, proxy);

            var profile = new ConfigSubscriptionProfile
            {
                Name = name,
                Url = url,
                LastUpdatedUtc = DateTime.UtcNow,
                Nodes = nodes
            };

            _data.Profiles.Add(profile);
            ConfigStore.Save(_data);
            HasChanges = true;

            TxtSubName.Text = "";
            TxtSubUrl.Text = "";
            ExpAddSub.IsExpanded = false;
            RefreshProfilesDropdown(profile.Id, nodes.FirstOrDefault()?.Id);
            SetStatus($"Added '{name}' with {nodes.Count} node(s).", isError: false, isSuccess: true);
        }
        catch (Exception ex)
        {
            SetStatus($"Fetch failed: {ex.Message}", isError: true);
        }
        finally
        {
            BtnAddSub.IsEnabled = true;
        }
    }

    private async void BtnUpdateSub_Click(object sender, RoutedEventArgs e)
    {
        if (CmbProfiles.SelectedItem is not ConfigSubscriptionProfile profile || !profile.IsSubscription)
            return;

        CancelPing();
        string? prevTag = (LstNodes.SelectedItem as ConfigNodeItem)?.Tag;
        BtnUpdateSub.IsEnabled = false;
        SetStatus($"Updating '{profile.Name}'...", isError: false);
        try
        {
            string? proxy = ChkFetchViaUpstream.IsChecked == true ? _upstreamProxy : null;
            var nodes = await ConfigSubscriptionService.FetchSubscriptionAsync(profile.Url, proxy);

            profile.Nodes = nodes;
            profile.LastUpdatedUtc = DateTime.UtcNow;
            profile.LastError = null;
            ConfigStore.Save(_data);
            HasChanges = true;

            string? matchedId = !string.IsNullOrWhiteSpace(prevTag)
                ? nodes.FirstOrDefault(n => string.Equals(n.Tag, prevTag, StringComparison.OrdinalIgnoreCase))?.Id
                : null;

            RefreshProfilesDropdown(profile.Id, matchedId);
            SetStatus($"Updated '{profile.Name}': {nodes.Count} node(s).", isError: false, isSuccess: true);
        }
        catch (Exception ex)
        {
            profile.LastError = ex.Message;
            ConfigStore.Save(_data);
            UpdateProfileButtonsAndMeta(profile);
            SetStatus($"Update failed: {ex.Message}", isError: true);
        }
        finally
        {
            BtnUpdateSub.IsEnabled = true;
        }
    }

    private void BtnPasteImport_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            if (Clipboard.ContainsText())
                TxtImportPayload.Text = Clipboard.GetText();
        }
        catch { }
    }

    private void BtnLoadFile_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Load sing-box JSON or Config List",
            Filter = "Config files (*.json;*.txt)|*.json;*.txt|All files (*.*)|*.*",
            CheckFileExists = true
        };
        if (dlg.ShowDialog(this) == true)
        {
            try
            {
                TxtImportPayload.Text = File.ReadAllText(dlg.FileName);
                if (string.IsNullOrWhiteSpace(TxtImportName.Text))
                    TxtImportName.Text = Path.GetFileNameWithoutExtension(dlg.FileName);
            }
            catch (Exception ex)
            {
                SetStatus($"Failed to read file: {ex.Message}", isError: true);
            }
        }
    }

    private void BtnImportConfigs_Click(object sender, RoutedEventArgs e)
    {
        string raw = TxtImportPayload.Text.Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            SetStatus("Please paste at least one config link, Base64 text or sing-box JSON.", isError: true);
            return;
        }

        var nodes = ConfigSubscriptionService.ParseContent(raw);
        if (nodes.Count == 0)
        {
            SetStatus("No valid configs were recognized in the pasted text.", isError: true);
            return;
        }

        string name = TxtImportName.Text.Trim();
        if (string.IsNullOrWhiteSpace(name))
            name = "Manual Configs";

        var existing = _data.Profiles.FirstOrDefault(p => !p.IsSubscription &&
            string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase));

        ConfigSubscriptionProfile target;
        if (existing != null)
        {
            existing.Nodes.AddRange(nodes);
            existing.LastUpdatedUtc = DateTime.UtcNow;
            target = existing;
        }
        else
        {
            target = new ConfigSubscriptionProfile
            {
                Name = name,
                LastUpdatedUtc = DateTime.UtcNow,
                Nodes = nodes
            };
            _data.Profiles.Add(target);
        }

        ConfigStore.Save(_data);
        HasChanges = true;
        TxtImportPayload.Text = "";
        ExpImport.IsExpanded = false;
        RefreshProfilesDropdown(target.Id, nodes[0].Id);
        SetStatus($"Imported {nodes.Count} config(s) into '{target.Name}'.", isError: false, isSuccess: true);
    }

    private void BtnDeleteProfile_Click(object sender, RoutedEventArgs e)
    {
        if (CmbProfiles.SelectedItem is not ConfigSubscriptionProfile profile)
            return;

        if (MessageBox.Show($"Delete profile '{profile.Name}' ({profile.Nodes.Count} nodes)?",
                "Q99", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            return;

        CancelPing();
        _data.Profiles.Remove(profile);
        ConfigStore.Save(_data);
        HasChanges = true;
        RefreshProfilesDropdown(null, null);
    }

    private void BtnRemoveNode_Click(object sender, RoutedEventArgs e)
    {
        if (CmbProfiles.SelectedItem is not ConfigSubscriptionProfile profile ||
            LstNodes.SelectedItem is not ConfigNodeItem node)
            return;

        CancelPing();
        profile.Nodes.Remove(node);
        ConfigStore.Save(_data);
        HasChanges = true;
        RefreshProfilesDropdown(profile.Id, null);
    }

    private void LstNodes_MouseDoubleClick(object sender, MouseButtonEventArgs e) => CommitSelection();

    private void BtnUseSelected_Click(object sender, RoutedEventArgs e) => CommitSelection();

    private void CommitSelection()
    {
        CancelPing();
        if (CmbProfiles.SelectedItem is ConfigSubscriptionProfile profile &&
            LstNodes.SelectedItem is ConfigNodeItem node)
        {
            SelectedProfileId = profile.Id;
            SelectedNodeId = node.Id;
            SelectedNodeTag = node.Tag;
            SelectedNodeProtocol = node.Protocol;
            HasChanges = true;
            DialogResult = true;
            Close();
            return;
        }

        DialogResult = HasChanges;
        Close();
    }

    private void BtnClose_Click(object sender, RoutedEventArgs e)
    {
        CancelPing();
        DialogResult = HasChanges;
        Close();
    }

    private void SetStatus(string text, bool isError, bool isSuccess = false)
    {
        var res = Application.Current.Resources;
        TxtStatus.Text = text;
        TxtStatus.Foreground = isError
            ? (Brush)res["DangerBrush"]
            : isSuccess
                ? (Brush)res["SuccessBrush"]
                : (Brush)res["TextSecondaryBrush"];
    }

    private void ApplyTitleBarTheme()
    {
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd == IntPtr.Zero) return;
            int useDark = _isDark ? 1 : 0;
            if (DwmSetWindowAttribute(hwnd, 20, ref useDark, sizeof(int)) != 0)
                DwmSetWindowAttribute(hwnd, 19, ref useDark, sizeof(int));
        }
        catch { }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
}
