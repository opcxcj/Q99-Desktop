using System.IO;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Q99.Models;

namespace Q99.Services.Cores;

public sealed record PreparedConfigNodes(
    string MainTag,
    JsonArray Outbounds,
    JsonArray? Endpoints,
    string? UpstreamTag,
    string? UpstreamKind,
    bool IsTcpOnly);

public static class SingBoxProxyConfigBuilder
{
    private const string TorUpstreamTag = "__q99_tor_upstream__";
    private const string ExtUpstreamTag = "__q99_ext_upstream__";

    private static readonly HashSet<string> GroupTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "selector", "urltest"
    };

    private static readonly HashSet<string> TorIncompatibleTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "hysteria2", "hysteria", "tuic", "wireguard"
    };

    private static readonly HashSet<string> KnownDohServers = new(StringComparer.Ordinal)
    {
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "223.5.5.5", "223.6.6.6"
    };

    public static PreparedConfigNodes PrepareConfigNodes(
        ConfigNodeItem node,
        int? torUpstreamPort,
        string? externalUpstream)
    {
        if (string.IsNullOrWhiteSpace(node.RawOutboundJson))
            throw new InvalidOperationException($"Selected config '{node.Tag}' contains invalid data.");

        bool isOverTor = torUpstreamPort.HasValue;

        if (isOverTor && node.IsUdpOnlyForTor)
        {
            throw new InvalidOperationException(
                $"Tor only supports TCP traffic, but '{node.Tag}' uses {node.Protocol.ToUpperInvariant()} (UDP/QUIC). " +
                "Please select a TCP config such as VLESS, VMess, Trojan, Shadowsocks, SOCKS or HTTP.");
        }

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

        if (isOverTor)
            StripTorIncompatibleFromGroups(mainTag, outboundsMap, endpointsMap);

        string? upstreamTag = null;
        string? upstreamKind = null;
        JsonObject? upstreamOutbound = null;

        if (isOverTor)
        {
            upstreamTag = TorUpstreamTag;
            upstreamKind = "socks";
            upstreamOutbound = new JsonObject
            {
                ["type"] = "socks",
                ["tag"] = TorUpstreamTag,
                ["server"] = "127.0.0.1",
                ["server_port"] = torUpstreamPort!.Value,
                ["version"] = "5"
            };
        }
        else if (!string.IsNullOrWhiteSpace(externalUpstream))
        {
            upstreamOutbound = BuildExternalUpstreamOutbound(externalUpstream, out upstreamKind);
            if (upstreamOutbound != null)
                upstreamTag = ExtUpstreamTag;
        }

        var includedTags = new HashSet<string>(outboundsMap.Keys, StringComparer.OrdinalIgnoreCase);
        foreach (string epTag in endpointsMap.Keys)
            includedTags.Add(epTag);

        int leafCount = 0;
        foreach (var obj in outboundsMap.Values)
        {
            string type = GetString(obj, "type").ToLowerInvariant();
            if (GroupTypes.Contains(type)) continue;

            string existingDetour = GetString(obj, "detour");
            bool hasInternalDetour = !string.IsNullOrWhiteSpace(existingDetour) && includedTags.Contains(existingDetour);

            if (!hasInternalDetour)
            {
                if (upstreamTag != null)
                    obj["detour"] = upstreamTag;
                else if (!string.IsNullOrWhiteSpace(existingDetour))
                    obj.Remove("detour");
                leafCount++;
            }
        }

        foreach (var ep in endpointsMap.Values)
        {
            string existingDetour = GetString(ep, "detour");
            bool hasInternalDetour = !string.IsNullOrWhiteSpace(existingDetour) && includedTags.Contains(existingDetour);

            if (!hasInternalDetour)
            {
                if (upstreamTag != null)
                    ep["detour"] = upstreamTag;
                else if (!string.IsNullOrWhiteSpace(existingDetour))
                    ep.Remove("detour");
                leafCount++;
            }
        }

        if (leafCount == 0 && upstreamTag != null)
            throw new InvalidOperationException($"Selected config '{node.Tag}' contains a detour cycle and cannot be chained.");

        var outboundsArray = new JsonArray();
        if (upstreamOutbound != null)
            outboundsArray.Add(upstreamOutbound);
        foreach (var obj in outboundsMap.Values)
            outboundsArray.Add(obj);

        JsonArray? endpointsArray = null;
        if (endpointsMap.Count > 0)
        {
            endpointsArray = new JsonArray();
            foreach (var ep in endpointsMap.Values)
                endpointsArray.Add(ep);
        }

        bool isTcpOnly = isOverTor || node.IsHttpOnly;
        return new PreparedConfigNodes(mainTag, outboundsArray, endpointsArray, upstreamTag, upstreamKind, isTcpOnly);
    }

    public static (string Json, bool IsTcpOnly) BuildProxyJson(
        ConfigNodeItem node,
        Q99Settings cfg,
        int listenPort,
        int? torUpstreamPort,
        string? externalUpstream)
    {
        bool isOverTor = torUpstreamPort.HasValue;
        var prepared = PrepareConfigNodes(node, torUpstreamPort, externalUpstream);

        string dnsTag = isOverTor ? "tor-dns" : "bootstrap-dns";
        string bootstrapIp = ResolveBootstrapDnsIp(cfg.TunnelDns);

        JsonObject dnsServer;
        if (prepared.UpstreamTag != null && string.Equals(prepared.UpstreamKind, "socks", StringComparison.OrdinalIgnoreCase))
        {
            dnsServer = new JsonObject
            {
                ["tag"] = dnsTag,
                ["type"] = "tcp",
                ["server"] = bootstrapIp,
                ["detour"] = prepared.UpstreamTag
            };
        }
        else if (prepared.UpstreamTag != null)
        {
            dnsServer = new JsonObject
            {
                ["tag"] = dnsTag,
                ["type"] = "https",
                ["server"] = bootstrapIp,
                ["detour"] = prepared.UpstreamTag
            };
        }
        else
        {
            dnsServer = new JsonObject
            {
                ["tag"] = dnsTag,
                ["type"] = "https",
                ["server"] = bootstrapIp
            };
        }

        var routeRules = new JsonArray();
        if (isOverTor)
            routeRules.Add(new JsonObject { ["network"] = "udp", ["action"] = "reject" });

        var routeObj = new JsonObject
        {
            ["default_domain_resolver"] = dnsTag,
            ["final"] = prepared.MainTag
        };
        if (routeRules.Count > 0)
            routeObj["rules"] = routeRules;

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "info", ["timestamp"] = true },
            ["dns"] = new JsonObject
            {
                ["servers"] = new JsonArray(dnsServer),
                ["final"] = dnsTag,
                ["strategy"] = cfg.BlockIpv6Traffic ? "ipv4_only" : "prefer_ipv4"
            },
            ["inbounds"] = new JsonArray(new JsonObject
            {
                ["type"] = "socks",
                ["tag"] = "socks-in",
                ["listen"] = "127.0.0.1",
                ["listen_port"] = listenPort
            }),
            ["outbounds"] = prepared.Outbounds,
            ["route"] = routeObj
        };

        if (prepared.Endpoints is { Count: > 0 })
            root["endpoints"] = prepared.Endpoints;

        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = true }))
        {
            root.WriteTo(writer);
        }

        return (Encoding.UTF8.GetString(ms.ToArray()), prepared.IsTcpOnly);
    }

    internal static string ResolveBootstrapDnsIp(string? tunnelDns)
    {
        if (!string.IsNullOrWhiteSpace(tunnelDns))
        {
            string candidate = tunnelDns.Split(',')[0].Trim();
            if (IPAddress.TryParse(candidate, out var ip) && KnownDohServers.Contains(ip.ToString()))
                return ip.ToString();
        }
        return "8.8.8.8";
    }

    private static void StripTorIncompatibleFromGroups(
        string mainTag,
        Dictionary<string, JsonObject> outboundsMap,
        Dictionary<string, JsonObject> endpointsMap)
    {
        var removedTags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (tag, obj) in outboundsMap.ToList())
        {
            string type = GetString(obj, "type").ToLowerInvariant();
            if (TorIncompatibleTypes.Contains(type))
            {
                removedTags.Add(tag);
                outboundsMap.Remove(tag);
            }
        }

        foreach (var (tag, ep) in endpointsMap.ToList())
        {
            string type = GetString(ep, "type").ToLowerInvariant();
            if (TorIncompatibleTypes.Contains(type))
            {
                removedTags.Add(tag);
                endpointsMap.Remove(tag);
            }
        }

        if (removedTags.Count == 0) return;

        foreach (var obj in outboundsMap.Values)
        {
            string type = GetString(obj, "type").ToLowerInvariant();
            if (!GroupTypes.Contains(type)) continue;

            if (obj["outbounds"] is JsonArray arr)
            {
                var kept = new JsonArray();
                foreach (var item in arr)
                {
                    if (item is JsonValue val && val.TryGetValue<string>(out var child) &&
                        !string.IsNullOrWhiteSpace(child) && !removedTags.Contains(child))
                    {
                        kept.Add(child);
                    }
                }

                obj["outbounds"] = kept;
                string def = GetString(obj, "default");
                if (!string.IsNullOrWhiteSpace(def) && removedTags.Contains(def))
                    obj.Remove("default");
            }
        }

        if (outboundsMap.TryGetValue(mainTag, out var mainObj))
        {
            string mainType = GetString(mainObj, "type").ToLowerInvariant();
            if (GroupTypes.Contains(mainType) && (mainObj["outbounds"] is not JsonArray arr || arr.Count == 0))
            {
                throw new InvalidOperationException(
                    $"Selected group '{mainTag}' has no TCP-compatible nodes for Tor → Config mode.");
            }
        }
        else if (!endpointsMap.ContainsKey(mainTag))
        {
            throw new InvalidOperationException(
                $"Selected config '{mainTag}' is not compatible with Tor → Config (TCP only).");
        }
    }

    private static JsonObject? BuildExternalUpstreamOutbound(string normalizedUpstream, out string? kind)
    {
        kind = null;
        if (!Uri.TryCreate(normalizedUpstream.Trim(), UriKind.Absolute, out var uri))
            return null;

        string host = uri.Host.Trim('[', ']');
        int port = uri.Port;
        if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535)
            return null;

        string scheme = uri.Scheme.ToLowerInvariant();
        JsonObject obj;
        if (scheme is "http" or "https")
        {
            kind = "http";
            obj = new JsonObject
            {
                ["type"] = "http",
                ["tag"] = ExtUpstreamTag,
                ["server"] = host,
                ["server_port"] = port
            };
            if (scheme == "https")
                obj["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = host };
        }
        else
        {
            kind = "socks";
            obj = new JsonObject
            {
                ["type"] = "socks",
                ["tag"] = ExtUpstreamTag,
                ["server"] = host,
                ["server_port"] = port,
                ["version"] = "5"
            };
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            int idx = uri.UserInfo.IndexOf(':');
            string user = Uri.UnescapeDataString(idx >= 0 ? uri.UserInfo[..idx] : uri.UserInfo);
            string pass = Uri.UnescapeDataString(idx >= 0 ? uri.UserInfo[(idx + 1)..] : "");
            if (!string.IsNullOrEmpty(user)) obj["username"] = user;
            if (!string.IsNullOrEmpty(pass)) obj["password"] = pass;
        }

        return obj;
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
