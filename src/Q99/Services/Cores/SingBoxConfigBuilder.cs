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

    private static readonly HashSet<string> KnownDohServers = new(StringComparer.Ordinal)
    {
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "223.5.5.5", "223.6.6.6"
    };

    public static string BuildJson(
        Q99Settings cfg,
        int socksPort,
        bool isTcpOnly,
        string? tunInterfaceName = null,
        IReadOnlyCollection<string>? bypassProcessNames = null,
        IReadOnlyCollection<string>? bypassProcessPaths = null,
        int clashApiPort = 0,
        string? clashApiSecret = null)
    {
        string ifaceName = string.IsNullOrWhiteSpace(tunInterfaceName) ? TunInterfaceName : tunInterfaceName;

        // آدرس ULA IPv6 همیشه روی TUN ست می‌شود تا در صورت فعال بودن BlockIpv6Traffic
        // روت‌های IPv6 سیستم به داخل TUN هدایت شده و مسدود شوند
        var tunAddresses = new[] { "172.19.0.1/30", "fdfe:dcba:9876::1/126" };

        bool isConfigMode = cfg.Mode is CoreMode.ConfigOnly
                                     or CoreMode.ConfigThenPsiphon
                                     or CoreMode.ConfigThenTor
                                     or CoreMode.TorThenConfig;

        string defaultDns = isConfigMode ? "8.8.8.8" : "1.1.1.1";

        string candidateDns = string.IsNullOrWhiteSpace(cfg.TunnelDns)
            ? defaultDns
            : cfg.TunnelDns.Split(',')[0].Trim();

        bool ipv4OnlyDns = cfg.BlockIpv6Traffic || (!isConfigMode && cfg.Mode != CoreMode.TorOnly && cfg.IpMode == IpScanMode.IPv4);
        string dnsServer = IPAddress.TryParse(candidateDns, out var parsedDns) &&
                           (!ipv4OnlyDns || parsedDns.AddressFamily == AddressFamily.InterNetwork)
            ? parsedDns.ToString()
            : defaultDns;

        // در حالت‌های Config به‌جای UDP پورت 53 از DoH (TCP 443) داخل تونل استفاده می‌کنیم
        string dnsType;
        if (cfg.Mode == CoreMode.ConfigOnly)
            dnsType = KnownDohServers.Contains(dnsServer) ? "https" : "tcp";
        else if (isTcpOnly)
            dnsType = "tcp";
        else
            dnsType = "udp";

        var (coreProcesses, resolvedPaths) = CollectBypassSets(bypassProcessNames, bypassProcessPaths);

        var routeRules = new List<object>
        {
            new { action = "sniff" },
            // هسته‌های تونل و پروسه‌های Upstream باید قبل از hijack-dns و مسدودسازی IPv6 بایپس شوند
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

        // مسدودسازی IPv6 قبل از ip_is_private تا حتی IPv6 لوکال هم از تونل نشت نکند
        if (cfg.BlockIpv6Traffic)
            routeRules.Add(new { ip_version = 6, action = "reject" });

        if (cfg.BypassLan)
            routeRules.Add(new { ip_is_private = true, outbound = "direct-out" });
        else
            routeRules.Add(new { ip_cidr = new[] { "127.0.0.0/8", "::1/128" }, outbound = "direct-out" });

        if (isTcpOnly)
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
                strategy = cfg.BlockIpv6Traffic ? "ipv4_only" : "prefer_ipv4"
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
    /// ساخت کانفیگ یکپارچه‌ی sing-box برای حالت ConfigOnly + VPN:
    /// ترافیک رمزنگاری‌شده مستقیماً با auto_detect_interface از کارت شبکه فیزیکی خارج می‌شود
    /// تا دو بار از Q99Tun عبور نکند و حجم Q99Tun با حجم واقعی دانلود و اپ یکسان باشد.
    /// </summary>
    public static string BuildConfigVpnJson(
        ConfigNodeItem node,
        Q99Settings cfg,
        int localSocksPort,
        string? externalUpstream,
        string? tunInterfaceName = null,
        IReadOnlyCollection<string>? bypassProcessNames = null,
        IReadOnlyCollection<string>? bypassProcessPaths = null,
        int clashApiPort = 0,
        string? clashApiSecret = null)
    {
        const string tunTag = "__q99_tun_in__";
        const string socksTag = "__q99_socks_in__";
        const string directTag = "__q99_direct__";
        const string tunnelDnsTag = "__q99_tunnel_dns__";
        const string bootstrapDnsTag = "__q99_bootstrap_dns__";

        string ifaceName = string.IsNullOrWhiteSpace(tunInterfaceName) ? TunInterfaceName : tunInterfaceName;
        var prepared = SingBoxProxyConfigBuilder.PrepareConfigNodes(node, torUpstreamPort: null, externalUpstream: externalUpstream);

        string candidateDns = string.IsNullOrWhiteSpace(cfg.TunnelDns)
            ? "8.8.8.8"
            : cfg.TunnelDns.Split(',')[0].Trim();

        string tunnelDnsServer = IPAddress.TryParse(candidateDns, out var parsedDns) &&
                                 (!cfg.BlockIpv6Traffic || parsedDns.AddressFamily == AddressFamily.InterNetwork)
            ? parsedDns.ToString()
            : "8.8.8.8";

        string tunnelDnsType = KnownDohServers.Contains(tunnelDnsServer) ? "https" : "tcp";
        string bootstrapDnsServer = SingBoxProxyConfigBuilder.ResolveBootstrapDnsIp(cfg.TunnelDns);

        var dnsServers = new JsonArray
        {
            new JsonObject
            {
                ["tag"] = tunnelDnsTag,
                ["type"] = tunnelDnsType,
                ["server"] = tunnelDnsServer,
                ["detour"] = prepared.MainTag
            }
        };

        if (prepared.UpstreamTag != null && string.Equals(prepared.UpstreamKind, "socks", StringComparison.OrdinalIgnoreCase))
        {
            dnsServers.Add(new JsonObject
            {
                ["tag"] = bootstrapDnsTag,
                ["type"] = "tcp",
                ["server"] = bootstrapDnsServer,
                ["detour"] = prepared.UpstreamTag
            });
        }
        else if (prepared.UpstreamTag != null)
        {
            dnsServers.Add(new JsonObject
            {
                ["tag"] = bootstrapDnsTag,
                ["type"] = "https",
                ["server"] = bootstrapDnsServer,
                ["detour"] = prepared.UpstreamTag
            });
        }
        else
        {
            dnsServers.Add(new JsonObject
            {
                ["tag"] = bootstrapDnsTag,
                ["type"] = "https",
                ["server"] = bootstrapDnsServer
            });
        }

        var (coreProcesses, resolvedPaths) = CollectBypassSets(bypassProcessNames, bypassProcessPaths);

        var outbounds = new JsonArray();
        foreach (var item in prepared.Outbounds)
        {
            if (item != null)
                outbounds.Add(item.DeepClone());
        }
        outbounds.Add(new JsonObject
        {
            ["type"] = "direct",
            ["tag"] = directTag
        });

        var routeRules = new JsonArray
        {
            new JsonObject { ["action"] = "sniff" },
            new JsonObject
            {
                ["process_name"] = new JsonArray(coreProcesses.Select(x => (JsonNode)x).ToArray()),
                ["outbound"] = directTag
            }
        };

        if (resolvedPaths.Count > 0)
        {
            routeRules.Add(new JsonObject
            {
                ["process_path"] = new JsonArray(resolvedPaths.Select(x => (JsonNode)x).ToArray()),
                ["outbound"] = directTag
            });
        }

        routeRules.Add(new JsonObject { ["protocol"] = "dns", ["action"] = "hijack-dns" });

        if (cfg.BlockIpv6Traffic)
            routeRules.Add(new JsonObject { ["ip_version"] = 6, ["action"] = "reject" });

        if (cfg.BypassLan)
        {
            routeRules.Add(new JsonObject { ["ip_is_private"] = true, ["outbound"] = directTag });
        }
        else
        {
            routeRules.Add(new JsonObject
            {
                ["ip_cidr"] = new JsonArray("127.0.0.0/8", "::1/128"),
                ["outbound"] = directTag
            });
        }

        if (prepared.IsTcpOnly)
            routeRules.Add(new JsonObject { ["network"] = "udp", ["action"] = "reject" });

        var inbounds = new JsonArray
        {
            new JsonObject
            {
                ["type"] = "tun",
                ["tag"] = tunTag,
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
                ["tag"] = socksTag,
                ["listen"] = "127.0.0.1",
                ["listen_port"] = localSocksPort
            }
        };

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "info", ["timestamp"] = true },
            ["dns"] = new JsonObject
            {
                ["servers"] = dnsServers,
                ["final"] = tunnelDnsTag,
                ["strategy"] = cfg.BlockIpv6Traffic ? "ipv4_only" : "prefer_ipv4"
            },
            ["inbounds"] = inbounds,
            ["outbounds"] = outbounds,
            ["route"] = new JsonObject
            {
                ["auto_detect_interface"] = true,
                ["default_domain_resolver"] = bootstrapDnsTag,
                ["rules"] = routeRules,
                ["final"] = prepared.MainTag
            }
        };

        if (prepared.Endpoints is { Count: > 0 })
        {
            var eps = new JsonArray();
            foreach (var ep in prepared.Endpoints)
            {
                if (ep != null)
                    eps.Add(ep.DeepClone());
            }
            root["endpoints"] = eps;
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

    private static (HashSet<string> CoreProcesses, HashSet<string> ResolvedPaths) CollectBypassSets(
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

        // هسته sing-box خود Q99 با مسیر دقیق بایپس می‌شود تا با sing-box برنامه‌های دیگر تداخل نداشته باشد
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
}
