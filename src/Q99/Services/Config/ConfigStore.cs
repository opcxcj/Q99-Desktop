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
