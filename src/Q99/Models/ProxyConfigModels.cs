namespace Q99.Models;

public sealed class ConfigNodeItem
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Tag { get; set; } = "";
    public string Protocol { get; set; } = "";
    public string Server { get; set; } = "";
    public string RawOutboundJson { get; set; } = "";
    public bool IsEndpoint { get; set; }
    public List<string> ExtraOutboundsJson { get; set; } = new();
    public List<string> ExtraEndpointsJson { get; set; } = new();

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
