using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using Q99.Services.Security;

namespace Q99.UI.Views;

public partial class BypassProcessesDialog : Window
{
    public sealed class ProcessItem
    {
        public string EntryValue { get; init; } = "";
        public string DisplayName { get; init; } = "";
        public string Subtitle { get; init; } = "";
        public bool IsSelected { get; set; }
    }

    private readonly HashSet<string> _selectedEntries;
    private List<ProcessItem> _allItems = new();
    private bool _isDark;

    public List<string> SelectedEntries { get; private set; } = new();

    public BypassProcessesDialog(IEnumerable<string> initialEntries, bool isDark)
    {
        InitializeComponent();
        _isDark = isDark;
        _selectedEntries = new HashSet<string>(
            initialEntries.Select(NormalizeEntry).Where(x => !string.IsNullOrWhiteSpace(x)),
            StringComparer.OrdinalIgnoreCase);

        SourceInitialized += (_, _) => ApplyTitleBarTheme();
        Loaded += async (_, _) => await LoadProcessesAsync();
    }

    private async Task LoadProcessesAsync()
    {
        var running = await Task.Run(LocalPortInspector.GetRunningUserProcesses);

        var items = new List<ProcessItem>();
        var covered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // ورودی‌های دستی قبلی که الان در حال اجرا نیستند را هم در بالا نشان می‌دهیم
        foreach (string saved in _selectedEntries)
        {
            var match = running.FirstOrDefault(r =>
                string.Equals(r.FullPath, saved, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(r.ProcessName, saved, StringComparison.OrdinalIgnoreCase));

            if (match == null)
            {
                items.Add(new ProcessItem
                {
                    EntryValue = saved,
                    DisplayName = Path.GetFileName(saved),
                    Subtitle = saved.Contains('\\') || saved.Contains('/') ? saved : "Manual executable rule",
                    IsSelected = true
                });
                covered.Add(saved);
            }
        }

        foreach (var proc in running)
        {
            string entry = !string.IsNullOrWhiteSpace(proc.FullPath) ? proc.FullPath! : proc.ProcessName;
            bool isSel = _selectedEntries.Contains(entry) || _selectedEntries.Contains(proc.ProcessName);
            if (isSel)
            {
                _selectedEntries.Remove(proc.ProcessName);
                _selectedEntries.Add(entry);
            }

            if (!covered.Add(entry)) continue;

            items.Add(new ProcessItem
            {
                EntryValue = entry,
                DisplayName = proc.ProcessName,
                Subtitle = proc.FullPath ?? $"PID {proc.Pid}",
                IsSelected = isSel
            });
        }

        _allItems = items;
        ApplyFilter();
        UpdateClearCount();
    }

    private void ApplyFilter()
    {
        string q = TxtSearch.Text.Trim();
        var filtered = _allItems
            .Where(i => string.IsNullOrEmpty(q) ||
                        i.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                        i.Subtitle.Contains(q, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(i => i.IsSelected)
            .ThenBy(i => i.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        LstProcesses.ItemsSource = filtered;
    }

    private void UpdateClearCount() => BtnClear.Content = $"Clear ({_selectedEntries.Count})";

    private void TxtSearch_TextChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void OnItemCheckChanged(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox cb && cb.DataContext is ProcessItem item)
        {
            if (item.IsSelected)
                _selectedEntries.Add(item.EntryValue);
            else
                _selectedEntries.Remove(item.EntryValue);

            UpdateClearCount();
        }
    }

    private void BtnAddManual_Click(object sender, RoutedEventArgs e)
    {
        string entry = NormalizeEntry(TxtManual.Text);
        if (string.IsNullOrWhiteSpace(entry)) return;
        AddOrSelectEntry(entry);
        TxtManual.Text = "";
    }

    private void BtnBrowseExe_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select Executable to Bypass VPN",
            Filter = "Executable files (*.exe)|*.exe|All files (*.*)|*.*",
            CheckFileExists = true
        };
        if (dlg.ShowDialog(this) == true)
        {
            AddOrSelectEntry(NormalizeEntry(dlg.FileName));
        }
    }

    private void AddOrSelectEntry(string entry)
    {
        _selectedEntries.Add(entry);
        var existing = _allItems.FirstOrDefault(i => string.Equals(i.EntryValue, entry, StringComparison.OrdinalIgnoreCase));
        if (existing != null)
        {
            existing.IsSelected = true;
        }
        else
        {
            _allItems.Insert(0, new ProcessItem
            {
                EntryValue = entry,
                DisplayName = Path.GetFileName(entry),
                Subtitle = entry.Contains('\\') || entry.Contains('/') ? entry : "Manual executable rule",
                IsSelected = true
            });
        }

        ApplyFilter();
        UpdateClearCount();
    }

    private void BtnClear_Click(object sender, RoutedEventArgs e)
    {
        _selectedEntries.Clear();
        foreach (var item in _allItems)
            item.IsSelected = false;
        ApplyFilter();
        UpdateClearCount();
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void BtnSave_Click(object sender, RoutedEventArgs e)
    {
        SelectedEntries = _selectedEntries.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        DialogResult = true;
        Close();
    }

    private static string NormalizeEntry(string raw)
    {
        string cleaned = (raw ?? "").Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(cleaned)) return "";
        if (cleaned.Contains('\\') || cleaned.Contains('/')) return cleaned;
        return cleaned.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? cleaned : $"{cleaned}.exe";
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
