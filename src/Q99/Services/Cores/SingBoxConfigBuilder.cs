using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Q99.Models;
using Q99.Services.Config;

namespace Q99.Services.Cores;

public static class SingBoxConfigBuilder
{
    public const string TunInterfaceName = "Q99Tun";

    private const string TunInTag = "__q99_tun_in__";
    private const string SocksInTag = "__q99_socks_in__";
    private const string DirectOutTag = "__q99_direct_out__";
    private const string TunnelDnsTag = "__q99_tunnel_dns__";
    private const string BootstrapDnsTag = "__q99_bootstrap_dns__";

    private static readonly HashSet<string> KnownDohServers = new(StringComparer.Ordinal)
    {
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "223.5.5.5", "223.6.6.6"
    };

    private static readonly HashSet<string> GroupTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "selector", "urltest"
    };

    public static string BuildJson(
        Q99Settings cfg,
        int socksPort,
        bool isTcpOnlyCore,
        string? tunInterfaceName = null,
        IReadOnlyCollection<string>? bypassProcessNames = null,
        IReadOnlyCollection<string>? bypassProcessPaths = null,
        int clashApiPort = 0,
        string? clashApiSecret = null)
    {
        string ifaceName = string.IsNullOrWhiteSpace(tunInterfaceName) ? TunInterfaceName : tunInterfaceName;
        var tunAddresses = new[] { "172.19.0.1/30", "fdfe:dcba:9876::1/126" };

        bool isConfigMode = cfg.Mode is CoreMode.ConfigOnly
                                     or CoreMode.ConfigThenPsiphon
                                     or CoreMode.ConfigThenTor
                                     or CoreMode.TorThenConfig;

        string defaultDns = isConfigMode ? "8.8.8.8" : "1.1.1.1";
        bool ipv4OnlyDns = cfg.BlockIpv6Traffic || (!isConfigMode && cfg.Mode != CoreMode.TorOnly && cfg.IpMode == IpScanMode.IPv4);
        string dnsServer = ResolveDnsServerIp(cfg.TunnelDns, defaultDns, ipv4OnlyDns);

        string dnsType;
        if (cfg.Mode == CoreMode.ConfigOnly)
            dnsType = KnownDohServers.Contains(dnsServer) ? "https" : "tcp";
        else if (isTcpOnlyCore)
            dnsType = "tcp";
        else
            dnsType = "udp";

        var (coreProcesses, resolvedPaths) = CollectBypassRules(bypassProcessNames, bypassProcessPaths);

        var routeRules = new List<object>
        {
            new { action = "sniff" },
            new
            {
                process_name = coreProcesses.ToArray(),
                outbound = "direct-out"
            }
        };

        if (resolvedPaths.Count > 0)
        {
            routeRules.Add(new
            {
                process_path = resolvedPaths.ToArray(),
                outbound = "direct-out"
            });
        }

        routeRules.Add(new { protocol = "dns", action = "hijack-dns" });

        if (cfg.BlockIpv6Traffic)
            routeRules.Add(new { ip_version = 6, action = "reject" });

        if (cfg.BypassLan)
            routeRules.Add(new { ip_is_private = true, outbound = "direct-out" });
        else
            routeRules.Add(new { ip_cidr = new[] { "127.0.0.0/8", "::1/128" }, outbound = "direct-out" });

        if (isTcpOnlyCore)
            routeRules.Add(new { network = "udp", action = "reject" });

        var configDict = new Dictionary<string, object>
        {
            ["log"] = new { level = "info", timestamp = true },
            ["dns"] = new
            {
                servers = new object[]
                {
                    new
                    {
                        tag = "tunnel-dns",
                        type = dnsType,
                        server = dnsServer,
                        detour = "proxy-out"
                    }
                },
                final = "tunnel-dns",
                strategy = ipv4OnlyDns ? "ipv4_only" : "prefer_ipv4"
            },
            ["inbounds"] = new object[]
            {
                new
                {
                    type = "tun",
                    tag = "tun-in",
                    interface_name = ifaceName,
                    address = tunAddresses,
                    mtu = 1400,
                    auto_route = true,
                    strict_route = true,
                    stack = "gvisor"
                }
            },
            ["outbounds"] = new object[]
            {
                new
                {
                    type = "socks",
                    tag = "proxy-out",
                    server = "127.0.0.1",
                    server_port = socksPort,
                    version = "5"
                },
                new
                {
                    type = "direct",
                    tag = "direct-out"
                }
            },
            ["route"] = new
            {
                auto_detect_interface = true,
                rules = routeRules,
                final = "proxy-out"
            }
        };

        if (clashApiPort > 0 && !string.IsNullOrWhiteSpace(clashApiSecret))
        {
            configDict["experimental"] = new
            {
                clash_api = new
                {
                    external_controller = $"127.0.0.1:{clashApiPort}",
                    secret = clashApiSecret
                }
            };
        }

        return JsonSerializer.Serialize(configDict, new JsonSerializerOptions { WriteIndented = true });
    }

    /// <summary>
    /// ساخت کانفیگ تک‌پروسه‌ای sing-box برای حالت ConfigOnly در مد VPN (بدون هاپ SOCKS5 میانی)،
    /// تا ترافیک رمزنگاری‌شده مستقیماً از کارت شبکه فیزیکی خارج شود و حجم Q99Tun دو برابر نشود.
    /// </summary>
    public static string BuildConfigVpnJson(
        ConfigNodeItem node,
        Q99Settings cfg,
        int socksPort,
        string? tunInterfaceName = null,
        IReadOnlyCollection<string>? bypassProcessNames = null,
        IReadOnlyCollection<string>? bypassProcessPaths = null,
        int clashApiPort = 0,
        string? clashApiSecret = null)
    {
        if (string.IsNullOrWhiteSpace(node.RawOutboundJson))
            throw new InvalidOperationException($"Selected config '{node.Tag}' contains invalid data.");

        string ifaceName = string.IsNullOrWhiteSpace(tunInterfaceName) ? TunInterfaceName : tunInterfaceName;

        var outboundsMap = new Dictionary<string, JsonObject>(StringComparer.OrdinalIgnoreCase);
        var endpointsMap = new Dictionary<string, JsonObject>(StringComparer.OrdinalIgnoreCase);

        JsonObject mainObj = ParseObject(node.RawOutboundJson, node.Tag);
        string mainTag = GetString(mainObj, "tag");
        if (string.IsNullOrWhiteSpace(mainTag))
        {
            mainTag = node.Tag;
            mainObj["tag"] = mainTag;
        }
        mainObj.Remove("domain_resolver");

        if (node.IsEndpoint) endpointsMap[mainTag] = mainObj;
        else outboundsMap[mainTag] = mainObj;

        foreach (string raw in node.ExtraOutboundsJson)
        {
            var dep = ParseObject(raw, "dependency");
            string depTag = GetString(dep, "tag");
            if (string.IsNullOrWhiteSpace(depTag)) continue;
            dep.Remove("domain_resolver");
            outboundsMap.TryAdd(depTag, dep);
        }

        foreach (string raw in node.ExtraEndpointsJson)
        {
            var dep = ParseObject(raw, "endpoint-dependency");
            string depTag = GetString(dep, "tag");
            if (string.IsNullOrWhiteSpace(depTag)) continue;
            dep.Remove("domain_resolver");
            endpointsMap.TryAdd(depTag, dep);
        }

        var includedTags = new HashSet<string>(outboundsMap.Keys, StringComparer.OrdinalIgnoreCase);
        foreach (string epTag in endpointsMap.Keys)
            includedTags.Add(epTag);

        foreach (var obj in outboundsMap.Values)
        {
            string type = GetString(obj, "type").ToLowerInvariant();
            if (GroupTypes.Contains(type)) continue;

            string existingDetour = GetString(obj, "detour");
            if (!string.IsNullOrWhiteSpace(existingDetour) && !includedTags.Contains(existingDetour))
                obj.Remove("detour");
        }

        foreach (var ep in endpointsMap.Values)
        {
            string existingDetour = GetString(ep, "detour");
            if (!string.IsNullOrWhiteSpace(existingDetour) && !includedTags.Contains(existingDetour))
                ep.Remove("detour");
        }

        string dnsServer = ResolveDnsServerIp(cfg.TunnelDns, "8.8.8.8", cfg.BlockIpv6Traffic);
        string tunnelDnsType = KnownDohServers.Contains(dnsServer) ? "https" : "tcp";

        var outboundsArray = new JsonArray();
        foreach (var obj in outboundsMap.Values)
            outboundsArray.Add(obj);
        outboundsArray.Add(new JsonObject
        {
            ["type"] = "direct",
            ["tag"] = DirectOutTag
        });

        var (coreProcesses, resolvedPaths) = CollectBypassRules(bypassProcessNames, bypassProcessPaths);

        var routeRules = new JsonArray
        {
            new JsonObject { ["action"] = "sniff" },
            new JsonObject
            {
                ["process_name"] = new JsonArray(coreProcesses.Select(p => (JsonNode)p).ToArray()),
                ["outbound"] = DirectOutTag
            }
        };

        if (resolvedPaths.Count > 0)
        {
            routeRules.Add(new JsonObject
            {
                ["process_path"] = new JsonArray(resolvedPaths.Select(p => (JsonNode)p).ToArray()),
                ["outbound"] = DirectOutTag
            });
        }

        routeRules.Add(new JsonObject { ["protocol"] = "dns", ["action"] = "hijack-dns" });

        if (cfg.BlockIpv6Traffic)
            routeRules.Add(new JsonObject { ["ip_version"] = 6, ["action"] = "reject" });

        if (cfg.BypassLan)
        {
            routeRules.Add(new JsonObject { ["ip_is_private"] = true, ["outbound"] = DirectOutTag });
        }
        else
        {
            routeRules.Add(new JsonObject
            {
                ["ip_cidr"] = new JsonArray("127.0.0.0/8", "::1/128"),
                ["outbound"] = DirectOutTag
            });
        }

        if (node.IsHttpOnly)
            routeRules.Add(new JsonObject { ["network"] = "udp", ["action"] = "reject" });

        var inboundsArray = new JsonArray
        {
            new JsonObject
            {
                ["type"] = "tun",
                ["tag"] = TunInTag,
                ["interface_name"] = ifaceName,
                ["address"] = new JsonArray("172.19.0.1/30", "fdfe:dcba:9876::1/126"),
                ["mtu"] = 1400,
                ["auto_route"] = true,
                ["strict_route"] = true,
                ["stack"] = "gvisor"
            },
            new JsonObject
            {
                ["type"] = "socks",
                ["tag"] = SocksInTag,
                ["listen"] = "127.0.0.1",
                ["listen_port"] = socksPort
            }
        };

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "info", ["timestamp"] = true },
            ["dns"] = new JsonObject
            {
                ["servers"] = new JsonArray(
                    new JsonObject
                    {
                        ["tag"] = TunnelDnsTag,
                        ["type"] = tunnelDnsType,
                        ["server"] = dnsServer,
                        ["detour"] = mainTag
                    },
                    new JsonObject
                    {
                        ["tag"] = BootstrapDnsTag,
                        ["type"] = "https",
                        ["server"] = dnsServer
                    }),
                ["final"] = TunnelDnsTag,
                ["strategy"] = cfg.BlockIpv6Traffic ? "ipv4_only" : "prefer_ipv4"
            },
            ["inbounds"] = inboundsArray,
            ["outbounds"] = outboundsArray,
            ["route"] = new JsonObject
            {
                ["auto_detect_interface"] = true,
                ["default_domain_resolver"] = BootstrapDnsTag,
                ["rules"] = routeRules,
                ["final"] = mainTag
            }
        };

        if (endpointsMap.Count > 0)
        {
            var epArray = new JsonArray();
            foreach (var ep in endpointsMap.Values)
                epArray.Add(ep);
            root["endpoints"] = epArray;
        }

        if (clashApiPort > 0 && !string.IsNullOrWhiteSpace(clashApiSecret))
        {
            root["experimental"] = new JsonObject
            {
                ["clash_api"] = new JsonObject
                {
                    ["external_controller"] = $"127.0.0.1:{clashApiPort}",
                    ["secret"] = clashApiSecret
                }
            };
        }

        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            root.WriteTo(writer);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static string ResolveDnsServerIp(string? tunnelDns, string defaultDns, bool ipv4Only)
    {
        string candidate = string.IsNullOrWhiteSpace(tunnelDns)
            ? defaultDns
            : tunnelDns.Split(',')[0].Trim();

        return IPAddress.TryParse(candidate, out var parsed) &&
               (!ipv4Only || parsed.AddressFamily == AddressFamily.InterNetwork)
            ? parsed.ToString()
            : defaultDns;
    }

    private static (HashSet<string> CoreProcesses, HashSet<string> ResolvedPaths) CollectBypassRules(
        IReadOnlyCollection<string>? bypassProcessNames,
        IReadOnlyCollection<string>? bypassProcessPaths)
    {
        var coreProcesses = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "aether.exe",
            "psiphon-tunnel-core.exe",
            "tor.exe",
            "lyrebird.exe",
            "obfs4proxy.exe",
            "snowflake-client.exe",
            "webtunnel-client.exe",
            "conjure-client.exe"
        };

        if (bypassProcessNames != null)
        {
            foreach (var name in bypassProcessNames)
            {
                if (!string.IsNullOrWhiteSpace(name))
                    coreProcesses.Add(name.Trim());
            }
        }

        var resolvedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string ownSingBox = Path.GetFullPath(Path.Combine(AppPaths.CoresDir, "sing-box.exe"));
        if (File.Exists(ownSingBox))
            resolvedPaths.Add(ownSingBox);

        if (bypassProcessPaths != null)
        {
            foreach (var p in bypassProcessPaths)
            {
                if (!string.IsNullOrWhiteSpace(p))
                    resolvedPaths.Add(p.Trim());
            }
        }

        return (coreProcesses, resolvedPaths);
    }

    private static JsonObject ParseObject(string rawJson, string label)
    {
        var node = JsonNode.Parse(rawJson);
        return node as JsonObject
            ?? throw new InvalidOperationException($"Invalid JSON object for config '{label}'.");
    }

    private static string GetString(JsonObject obj, string key) =>
        obj[key] is JsonValue val && val.TryGetValue<string>(out var s) ? s.Trim() : "";
}
