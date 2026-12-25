using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text.Json.Serialization;

namespace Q99.Models;

public sealed class ConfigNodeItem : INotifyPropertyChanged
{
    private int? _pingMs;
    private bool _isPinging;

    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Tag { get; set; } = "";
    public string Protocol { get; set; } = "";
    public string Server { get; set; } = "";
    public string RawOutboundJson { get; set; } = "";
    public bool IsEndpoint { get; set; }
    public List<string> ExtraOutboundsJson { get; set; } = new();
    public List<string> ExtraEndpointsJson { get; set; } = new();

    /// <summary>null = تست نشده، -1 = Timeout/خطا، >= 0 = پینگ به میلی‌ثانیه</summary>
    [JsonIgnore]
    public int? PingMs
    {
        get => _pingMs;
        set
        {
            if (_pingMs == value) return;
            _pingMs = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(PingBadgeText));
            OnPropertyChanged(nameof(PingLevel));
            OnPropertyChanged(nameof(HasPingBadge));
        }
    }

    [JsonIgnore]
    public bool IsPinging
    {
        get => _isPinging;
        set
        {
            if (_isPinging == value) return;
            _isPinging = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(PingBadgeText));
            OnPropertyChanged(nameof(PingLevel));
            OnPropertyChanged(nameof(HasPingBadge));
        }
    }

    [JsonIgnore]
    public bool HasPingBadge => _isPinging || _pingMs.HasValue;

    [JsonIgnore]
    public string PingBadgeText
    {
        get
        {
            if (_isPinging) return "...";
            if (!_pingMs.HasValue) return "";
            return _pingMs.Value < 0 ? "Timeout" : $"{_pingMs.Value} ms";
        }
    }

    [JsonIgnore]
    public string PingLevel
    {
        get
        {
            if (_isPinging) return "testing";
            if (!_pingMs.HasValue) return "none";
            if (_pingMs.Value < 0) return "bad";
            if (_pingMs.Value < 300) return "good";
            if (_pingMs.Value <= 800) return "medium";
            return "bad";
        }
    }

    public string DisplayTitle =>
        string.IsNullOrWhiteSpace(Protocol)
            ? Tag
            : $"{Tag} · {Protocol.ToUpperInvariant()}";

    public bool IsUdpOnlyForTor =>
        Protocol.Equals("hysteria2", StringComparison.OrdinalIgnoreCase) ||
        Protocol.Equals("hysteria", StringComparison.OrdinalIgnoreCase) ||
        Protocol.Equals("tuic", StringComparison.OrdinalIgnoreCase) ||
        Protocol.Equals("wireguard", StringComparison.OrdinalIgnoreCase);

    public bool IsHttpOnly =>
        Protocol.Equals("http", StringComparison.OrdinalIgnoreCase);

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? prop = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(prop));

    public override string ToString() => DisplayTitle;
}

public sealed class ConfigSubscriptionProfile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = "Configs";
    public string Url { get; set; } = "";
    public DateTime? LastUpdatedUtc { get; set; }
    public string? LastError { get; set; }
    public List<ConfigNodeItem> Nodes { get; set; } = new();

    public bool IsSubscription => !string.IsNullOrWhiteSpace(Url);

    public string DisplayTitle => IsSubscription
        ? $"{Name} ({Nodes.Count} · Sub)"
        : $"{Name} ({Nodes.Count})";

    public override string ToString() => DisplayTitle;
}

public sealed class ConfigStoreData
{
    public List<ConfigSubscriptionProfile> Profiles { get; set; } = new();
}
