using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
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
        bool isTcpOnlyCore,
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

        // در ConfigOnly به‌جای UDP پورت 53 از DoH (TCP 443) داخل تونل استفاده می‌کنیم
        // تا روی کانفیگ‌های WS/CDN/BPB که UDP یا پورت 53 را عبور نمی‌دهند تمام سایت‌ها باز شوند
        string dnsType;
        if (cfg.Mode == CoreMode.ConfigOnly)
            dnsType = KnownDohServers.Contains(dnsServer) ? "https" : "tcp";
        else if (isTcpOnlyCore)
            dnsType = "tcp";
        else
            dnsType = "udp";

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
        // و همزمان از افتادن sing-box-proxy.exe در حلقه TUN جلوگیری شود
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
}
