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

2. src/Q99/Services/Config/ConfigStore.cs

using System.IO;
using System.Text.Json;
using Q99.Models;

namespace Q99.Services.Config;

public static class ConfigStore
{
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };
    private static readonly object Sync = new();

    public static ConfigStoreData Load()
    {
        lock (Sync)
        {
            try
            {
                if (!File.Exists(AppPaths.ConfigsFile))
                    return new ConfigStoreData();

                string json = File.ReadAllText(AppPaths.ConfigsFile);
                var data = JsonSerializer.Deserialize<ConfigStoreData>(json) ?? new ConfigStoreData();
                data.Profiles ??= new List<ConfigSubscriptionProfile>();
                return data;
            }
            catch
            {
                return new ConfigStoreData();
            }
        }
    }

    public static void Save(ConfigStoreData data)
    {
        lock (Sync)
        {
            string tempPath = AppPaths.ConfigsFile + ".tmp";
            string json = JsonSerializer.Serialize(data, JsonOpts);
            File.WriteAllText(tempPath, json);
            File.Move(tempPath, AppPaths.ConfigsFile, overwrite: true);
        }
    }

    public static (ConfigSubscriptionProfile? Profile, ConfigNodeItem? Node) FindSelected(Q99Settings cfg)
    {
        var data = Load();
        if (data.Profiles.Count == 0)
            return (null, null);

        var profile = !string.IsNullOrWhiteSpace(cfg.SelectedConfigProfileId)
            ? data.Profiles.FirstOrDefault(p => string.Equals(p.Id, cfg.SelectedConfigProfileId, StringComparison.Ordinal))
            : null;

        profile ??= data.Profiles.FirstOrDefault(p => p.Nodes.Count > 0) ?? data.Profiles[0];
        if (profile.Nodes.Count == 0)
            return (profile, null);

        ConfigNodeItem? node = null;
        if (!string.IsNullOrWhiteSpace(cfg.SelectedConfigNodeId))
            node = profile.Nodes.FirstOrDefault(n => string.Equals(n.Id, cfg.SelectedConfigNodeId, StringComparison.Ordinal));

        if (node == null && !string.IsNullOrWhiteSpace(cfg.SelectedConfigNodeTag))
            node = profile.Nodes.FirstOrDefault(n => string.Equals(n.Tag, cfg.SelectedConfigNodeTag, StringComparison.OrdinalIgnoreCase));

        node ??= profile.Nodes[0];
        return (profile, node);
    }
}
