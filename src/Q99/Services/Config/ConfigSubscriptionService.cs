using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Q99.Models;

namespace Q99.Services.Config;

public static class ConfigSubscriptionService
{
    private static readonly HashSet<string> DisallowedTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "direct", "block", "dns"
    };

    private static readonly HashSet<string> GroupTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "selector", "urltest"
    };

    private static readonly JsonDocumentOptions LenientJsonDoc = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    public static async Task<List<ConfigNodeItem>> FetchSubscriptionAsync(
        string url,
        string? upstreamProxy = null,
        CancellationToken ct = default)
    {
        string cleanUrl = (url ?? "").Trim();
        if (!Uri.TryCreate(cleanUrl, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new InvalidOperationException("Subscription URL must start with http:// or https://");
        }

        var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = true,
            PooledConnectionLifetime = TimeSpan.FromSeconds(30)
        };

        if (!string.IsNullOrWhiteSpace(upstreamProxy))
        {
            string norm = upstreamProxy.Contains("://", StringComparison.Ordinal)
                ? upstreamProxy.Trim()
                : $"socks5://{upstreamProxy.Trim()}";
            handler.UseProxy = true;
            handler.Proxy = new WebProxy(norm);
        }

        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(25) };
        http.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "sing-box/1.14.10 Q99/1.3");
        http.DefaultRequestHeaders.TryAddWithoutValidation("Accept", "application/json, text/plain, */*");

        using var resp = await http.GetAsync(uri, ct);
        string body = await resp.Content.ReadAsStringAsync(ct);

        if (!resp.IsSuccessStatusCode)
        {
            string snippet = TruncatePreview(body);
            throw new InvalidOperationException(
                string.IsNullOrEmpty(snippet)
                    ? $"Server returned HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase})."
                    : $"Server returned HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}): {snippet}");
        }

        var nodes = ParseContent(body);
        if (nodes.Count == 0)
        {
            string snippet = TruncatePreview(body);
            throw new InvalidOperationException(
                string.IsNullOrEmpty(snippet)
                    ? "Subscription returned an empty response."
                    : $"No valid sing-box configs or share links found. Response preview: {snippet}");
        }

        return nodes;
    }

    public static List<ConfigNodeItem> ParseContent(string rawContent)
    {
        if (string.IsNullOrWhiteSpace(rawContent))
            return new List<ConfigNodeItem>();

        string trimmed = rawContent.Trim().TrimStart('\uFEFF');

        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            var jsonNodes = TryParseSingBoxJson(trimmed);
            if (jsonNodes.Count > 0)
                return DeduplicateTags(jsonNodes);
        }

        var lineNodes = ParseShareLinks(trimmed);
        if (lineNodes.Count > 0)
            return DeduplicateTags(lineNodes);

        string? decoded = TryDecodeBase64Utf8(trimmed);
        if (!string.IsNullOrWhiteSpace(decoded))
        {
            string dTrim = decoded.Trim().TrimStart('\uFEFF');
            if (dTrim.StartsWith('{') || dTrim.StartsWith('['))
            {
                var jsonNodes = TryParseSingBoxJson(dTrim);
                if (jsonNodes.Count > 0)
                    return DeduplicateTags(jsonNodes);
            }

            var b64Links = ParseShareLinks(dTrim);
            if (b64Links.Count > 0)
                return DeduplicateTags(b64Links);
        }

        return new List<ConfigNodeItem>();
    }

    private static string TruncatePreview(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return "";
        string singleLine = string.Join(" ", text.Trim().Split(new[] { '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries));
        return singleLine.Length > 120 ? singleLine[..120] + "..." : singleLine;
    }

    private static List<ConfigNodeItem> TryParseSingBoxJson(string json)
    {
        var result = new List<ConfigNodeItem>();
        JsonNode? root;
        try
        {
            root = JsonNode.Parse(json, nodeOptions: null, documentOptions: LenientJsonDoc);
        }
        catch
        {
            return result;
        }

        var allOutbounds = new Dictionary<string, JsonObject>(StringComparer.OrdinalIgnoreCase);
        var orderedOutboundTags = new List<string>();
        var allEndpoints = new Dictionary<string, JsonObject>(StringComparer.OrdinalIgnoreCase);
        var orderedEndpointTags = new List<string>();

        if (root is JsonObject rootObj)
        {
            if (rootObj["outbounds"] is JsonArray outArr)
                CollectObjects(outArr, allOutbounds, orderedOutboundTags, "out");
            else if (rootObj["type"] is JsonValue)
                CollectSingleObject(rootObj, allOutbounds, orderedOutboundTags, "node");

            if (rootObj["endpoints"] is JsonArray epArr)
                CollectObjects(epArr, allEndpoints, orderedEndpointTags, "ep");
        }
        else if (root is JsonArray rootArr)
        {
            CollectObjects(rootArr, allOutbounds, orderedOutboundTags, "out");
        }

        foreach (string tag in orderedOutboundTags)
        {
            var obj = allOutbounds[tag];
            string type = GetString(obj, "type").ToLowerInvariant();
            if (string.IsNullOrEmpty(type) || DisallowedTypes.Contains(type) || GroupTypes.Contains(type))
                continue;

            var node = BuildNodeFromObject(obj, tag, type, isEndpoint: false, allOutbounds, allEndpoints);
            if (node != null)
                result.Add(node);
        }

        foreach (string tag in orderedEndpointTags)
        {
            var obj = allEndpoints[tag];
            string type = GetString(obj, "type").ToLowerInvariant();
            if (string.IsNullOrEmpty(type) || DisallowedTypes.Contains(type))
                continue;

            var node = BuildNodeFromObject(obj, tag, type, isEndpoint: true, allOutbounds, allEndpoints);
            if (node != null)
                result.Add(node);
        }

        foreach (string tag in orderedOutboundTags)
        {
            var obj = allOutbounds[tag];
            string type = GetString(obj, "type").ToLowerInvariant();
            if (!GroupTypes.Contains(type))
                continue;

            var node = BuildNodeFromObject(obj, tag, type, isEndpoint: false, allOutbounds, allEndpoints);
            if (node != null)
                result.Add(node);
        }

        return result;
    }

    private static void CollectObjects(
        JsonArray arr,
        Dictionary<string, JsonObject> map,
        List<string> order,
        string fallbackPrefix)
    {
        int idx = 1;
        foreach (var item in arr)
        {
            if (item is JsonObject obj)
                CollectSingleObject(obj, map, order, $"{fallbackPrefix}-{idx++}");
        }
    }

    private static void CollectSingleObject(
        JsonObject source,
        Dictionary<string, JsonObject> map,
        List<string> order,
        string fallbackTag)
    {
        var copy = (JsonObject)source.DeepClone();
        string tag = GetString(copy, "tag");
        if (string.IsNullOrWhiteSpace(tag))
        {
            tag = fallbackTag;
            copy["tag"] = tag;
        }

        copy.Remove("domain_resolver");

        if (!map.ContainsKey(tag))
        {
            map[tag] = copy;
            order.Add(tag);
        }
        else
        {
            int suffix = 2;
            string unique;
            do { unique = $"{tag} ({suffix++})"; }
            while (map.ContainsKey(unique));
            copy["tag"] = unique;
            map[unique] = copy;
            order.Add(unique);
        }
    }

    private static ConfigNodeItem? BuildNodeFromObject(
        JsonObject rootObj,
        string rootTag,
        string type,
        bool isEndpoint,
        Dictionary<string, JsonObject> allOutbounds,
        Dictionary<string, JsonObject> allEndpoints)
    {
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var extraOutbounds = new List<string>();
        var extraEndpoints = new List<string>();

        var mainClone = (JsonObject)rootObj.DeepClone();
        mainClone["tag"] = rootTag;
        mainClone.Remove("domain_resolver");
        visited.Add(rootTag);

        if (GroupTypes.Contains(type))
        {
            var filteredChildren = new JsonArray();
            if (mainClone["outbounds"] is JsonArray childArr)
            {
                foreach (var childNode in childArr)
                {
                    if (!TryGetStringValue(childNode, out string childTag) || string.IsNullOrWhiteSpace(childTag))
                        continue;

                    if (TryCollectDependency(childTag, allOutbounds, allEndpoints, visited, extraOutbounds, extraEndpoints))
                        filteredChildren.Add(childTag);
                }
            }

            if (filteredChildren.Count == 0)
                return null;

            mainClone["outbounds"] = filteredChildren;

            string defTag = GetString(mainClone, "default");
            if (!string.IsNullOrWhiteSpace(defTag) &&
                !filteredChildren.Any(x => TryGetStringValue(x, out var s) && string.Equals(s, defTag, StringComparison.OrdinalIgnoreCase)))
            {
                mainClone.Remove("default");
            }
        }
        else
        {
            string detourTag = GetString(mainClone, "detour");
            if (!string.IsNullOrWhiteSpace(detourTag))
            {
                if (!TryCollectDependency(detourTag, allOutbounds, allEndpoints, visited, extraOutbounds, extraEndpoints))
                    mainClone.Remove("detour");
            }
        }

        string server = FormatServerDisplay(mainClone, type);
        return new ConfigNodeItem
        {
            Tag = rootTag,
            Protocol = type,
            Server = server,
            RawOutboundJson = mainClone.ToJsonString(),
            IsEndpoint = isEndpoint,
            ExtraOutboundsJson = extraOutbounds,
            ExtraEndpointsJson = extraEndpoints
        };
    }

    private static bool TryCollectDependency(
        string tag,
        Dictionary<string, JsonObject> allOutbounds,
        Dictionary<string, JsonObject> allEndpoints,
        HashSet<string> visited,
        List<string> extraOutbounds,
        List<string> extraEndpoints)
    {
        bool isEp = false;
        JsonObject? depObj;
        if (allOutbounds.TryGetValue(tag, out var outObj))
        {
            depObj = outObj;
        }
        else if (allEndpoints.TryGetValue(tag, out var epObj))
        {
            depObj = epObj;
            isEp = true;
        }
        else
        {
            return false;
        }

        string depType = GetString(depObj, "type").ToLowerInvariant();
        if (string.IsNullOrEmpty(depType) || DisallowedTypes.Contains(depType))
            return false;

        if (!visited.Add(tag))
            return true;

        var copy = (JsonObject)depObj.DeepClone();
        copy.Remove("domain_resolver");

        if (GroupTypes.Contains(depType))
        {
            var filtered = new JsonArray();
            if (copy["outbounds"] is JsonArray childArr)
            {
                foreach (var c in childArr)
                {
                    if (TryGetStringValue(c, out string ct) && !string.IsNullOrWhiteSpace(ct) &&
                        TryCollectDependency(ct, allOutbounds, allEndpoints, visited, extraOutbounds, extraEndpoints))
                    {
                        filtered.Add(ct);
                    }
                }
            }

            if (filtered.Count == 0)
                return false;

            copy["outbounds"] = filtered;
            string defTag = GetString(copy, "default");
            if (!string.IsNullOrWhiteSpace(defTag) &&
                !filtered.Any(x => TryGetStringValue(x, out var s) && string.Equals(s, defTag, StringComparison.OrdinalIgnoreCase)))
            {
                copy.Remove("default");
            }
        }
        else
        {
            string detour = GetString(copy, "detour");
            if (!string.IsNullOrWhiteSpace(detour) &&
                !TryCollectDependency(detour, allOutbounds, allEndpoints, visited, extraOutbounds, extraEndpoints))
            {
                copy.Remove("detour");
            }
        }

        string serialized = copy.ToJsonString();
        if (isEp) extraEndpoints.Add(serialized);
        else extraOutbounds.Add(serialized);
        return true;
    }

    private static string FormatServerDisplay(JsonObject obj, string type)
    {
        if (GroupTypes.Contains(type))
        {
            int count = obj["outbounds"] is JsonArray arr ? arr.Count : 0;
            return $"{count} node(s)";
        }

        string server = GetString(obj, "server");
        if (!string.IsNullOrWhiteSpace(server))
        {
            int port = GetFlexibleInt(obj, "server_port", 0);
            if (port > 0) return $"{server}:{port}";
            if (obj["server_ports"] is JsonArray sp && sp.Count > 0) return $"{server}:{sp[0]}";
            return server;
        }

        if (obj["peers"] is JsonArray peers && peers.Count > 0 && peers[0] is JsonObject peer)
        {
            string addr = GetString(peer, "address");
            int port = GetFlexibleInt(peer, "port", 0);
            if (!string.IsNullOrWhiteSpace(addr))
                return port > 0 ? $"{addr}:{port}" : addr;
        }

        return "";
    }

    private static List<ConfigNodeItem> ParseShareLinks(string text)
    {
        var list = new List<ConfigNodeItem>();
        var lines = text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        foreach (string rawLine in lines)
        {
            if (rawLine.StartsWith('#')) continue;
            var node = TryParseSingleUri(rawLine);
            if (node != null)
                list.Add(node);
        }

        return list;
    }

    private static ConfigNodeItem? TryParseSingleUri(string rawLine)
    {
        string line = rawLine.Trim();
        try
        {
            if (line.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
                return ParseVlessUri(line);
            if (line.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
                return ParseVmessUri(line);
            if (line.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase))
                return ParseTrojanUri(line);
            if (line.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
                return ParseShadowsocksUri(line);
            if (line.StartsWith("hysteria2://", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("hy2://", StringComparison.OrdinalIgnoreCase))
                return ParseHysteria2Uri(line);
            if (line.StartsWith("tuic://", StringComparison.OrdinalIgnoreCase))
                return ParseTuicUri(line);
            if (line.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("socks://", StringComparison.OrdinalIgnoreCase))
                return ParseSocksUri(line);
            if (line.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                return ParseHttpUri(line);
        }
        catch { }

        return null;
    }

    private static ConfigNodeItem? ParseVlessUri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out var uri)) return null;
        string host = uri.Host.Trim('[', ']');
        var q = ParseQuery(uri.Query);
        string security = GetQuery(q, "security").ToLowerInvariant();
        int port = uri.Port is >= 1 and <= 65535
            ? uri.Port
            : (security is "tls" or "reality" ? 443 : 80);

        string uuid = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535 || string.IsNullOrWhiteSpace(uuid))
            return null;

        string tag = DecodeFragment(uri.Fragment, $"VLESS {host}:{port}");
        string flow = GetQuery(q, "flow");

        var obj = new JsonObject
        {
            ["type"] = "vless",
            ["tag"] = tag,
            ["server"] = host,
            ["server_port"] = port,
            ["uuid"] = uuid,
            ["packet_encoding"] = "xudp"
        };

        if (!string.IsNullOrWhiteSpace(flow))
            obj["flow"] = flow;

        if (security is "tls" or "reality")
            obj["tls"] = BuildTlsFromQuery(q, host, isReality: security == "reality");

        var transport = BuildTransportFromQuery(q);
        if (transport != null)
            obj["transport"] = transport;

        return CreateUriNode(tag, "vless", host, port, obj);
    }

    private static ConfigNodeItem? ParseVmessUri(string line)
    {
        string payload = line["vmess://".Length..].Trim();
        int hashIdx = payload.IndexOf('#');
        if (hashIdx >= 0) payload = payload[..hashIdx];

        string? json = TryDecodeBase64Utf8(payload);
        if (string.IsNullOrWhiteSpace(json)) return null;

        if (JsonNode.Parse(json, nodeOptions: null, documentOptions: LenientJsonDoc) is not JsonObject v) return null;

        string host = GetString(v, "add");
        int port = GetFlexibleInt(v, "port", 0);
        string uuid = GetString(v, "id");
        if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535 || string.IsNullOrWhiteSpace(uuid))
            return null;

        string tag = GetString(v, "ps");
        if (string.IsNullOrWhiteSpace(tag)) tag = $"VMess {host}:{port}";

        string security = GetString(v, "scy");
        if (string.IsNullOrWhiteSpace(security)) security = "auto";
        int alterId = GetFlexibleInt(v, "aid", 0);

        var obj = new JsonObject
        {
            ["type"] = "vmess",
            ["tag"] = tag,
            ["server"] = host,
            ["server_port"] = port,
            ["uuid"] = uuid,
            ["security"] = security,
            ["alter_id"] = alterId
        };

        string tlsFlag = GetString(v, "tls");
        if (string.Equals(tlsFlag, "tls", StringComparison.OrdinalIgnoreCase))
        {
            var tls = new JsonObject { ["enabled"] = true };
            string sni = GetString(v, "sni");
            if (string.IsNullOrWhiteSpace(sni)) sni = GetString(v, "host");
            if (!string.IsNullOrWhiteSpace(sni)) tls["server_name"] = sni;

            if (GetFlexibleBool(v, "allowInsecure") ||
                GetFlexibleBool(v, "allow_insecure") ||
                GetFlexibleBool(v, "insecure") ||
                GetFlexibleBool(v, "skip-cert-verify"))
            {
                tls["insecure"] = true;
            }

            string alpn = GetString(v, "alpn");
            var alpnArr = ParseAlpnArray(alpn);
            if (alpnArr != null) tls["alpn"] = alpnArr;

            string fp = GetString(v, "fp");
            if (!string.IsNullOrWhiteSpace(fp))
                tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fp };

            obj["tls"] = tls;
        }

        string net = GetString(v, "net").ToLowerInvariant();
        string tHost = GetString(v, "host");
        string tPath = GetString(v, "path");
        var transport = BuildTransport(net, tHost, tPath, tPath);
        if (transport != null)
            obj["transport"] = transport;

        return CreateUriNode(tag, "vmess", host, port, obj);
    }

    private static ConfigNodeItem? ParseTrojanUri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out var uri)) return null;
        string host = uri.Host.Trim('[', ']');
        var q = ParseQuery(uri.Query);
        string security = GetQuery(q, "security").ToLowerInvariant();
        int port = uri.Port is >= 1 and <= 65535
            ? uri.Port
            : (security == "none" ? 80 : 443);

        string password = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535 || string.IsNullOrWhiteSpace(password))
            return null;

        string tag = DecodeFragment(uri.Fragment, $"Trojan {host}:{port}");

        var obj = new JsonObject
        {
            ["type"] = "trojan",
            ["tag"] = tag,
            ["server"] = host,
            ["server_port"] = port,
            ["password"] = password
        };

        if (security != "none")
            obj["tls"] = BuildTlsFromQuery(q, host, isReality: security == "reality");

        var transport = BuildTransportFromQuery(q);
        if (transport != null)
            obj["transport"] = transport;

        return CreateUriNode(tag, "trojan", host, port, obj);
    }

    private static ConfigNodeItem? ParseShadowsocksUri(string line)
    {
        string body = line["ss://".Length..].Trim();
        string tag = "";
        int hashIdx = body.IndexOf('#');
        if (hashIdx >= 0)
        {
            tag = Uri.UnescapeDataString(body[(hashIdx + 1)..]);
            body = body[..hashIdx];
        }

        int qIdx = body.IndexOf('?');
        if (qIdx >= 0)
            body = body[..qIdx];

        string method = "";
        string password = "";
        string host = "";
        int port = 0;

        int atIdx = body.LastIndexOf('@');
        if (atIdx >= 0)
        {
            string userPart = body[..atIdx];
            string hostPort = body[(atIdx + 1)..];

            if (!TrySplitHostPort(hostPort, out host, out port))
                return null;

            string decodedUser = TryDecodeBase64Utf8(userPart) ?? Uri.UnescapeDataString(userPart);
            int colon = decodedUser.IndexOf(':');
            if (colon <= 0) return null;
            method = decodedUser[..colon];
            password = decodedUser[(colon + 1)..];
        }
        else
        {
            string? decoded = TryDecodeBase64Utf8(body);
            if (string.IsNullOrWhiteSpace(decoded)) return null;
            int innerAt = decoded.LastIndexOf('@');
            if (innerAt <= 0) return null;
            string creds = decoded[..innerAt];
            string hostPort = decoded[(innerAt + 1)..];

            if (!TrySplitHostPort(hostPort, out host, out port))
                return null;

            int colon = creds.IndexOf(':');
            if (colon <= 0) return null;
            method = creds[..colon];
            password = creds[(colon + 1)..];
        }

        if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535 || string.IsNullOrWhiteSpace(method))
            return null;

        if (string.IsNullOrWhiteSpace(tag))
            tag = $"SS {host}:{port}";

        var obj = new JsonObject
        {
            ["type"] = "shadowsocks",
            ["tag"] = tag,
            ["server"] = host,
            ["server_port"] = port,
            ["method"] = method,
            ["password"] = password
        };

        return CreateUriNode(tag, "shadowsocks", host, port, obj);
    }

    private static ConfigNodeItem? ParseHysteria2Uri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out var uri)) return null;
        string host = uri.Host.Trim('[', ']');
        int port = uri.Port is >= 1 and <= 65535 ? uri.Port : 443;
        string password = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(host)) return null;

        var q = ParseQuery(uri.Query);
        string tag = DecodeFragment(uri.Fragment, $"HY2 {host}:{port}");

        var obj = new JsonObject
        {
            ["type"] = "hysteria2",
            ["tag"] = tag,
            ["server"] = host,
            ["password"] = password
        };

        string mport = GetQuery(q, "mport");
        if (!string.IsNullOrWhiteSpace(mport))
        {
            var ports = new JsonArray();
            foreach (string part in mport.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string range = part.Replace('-', ':');
                if (!range.Contains(':') && int.TryParse(range, out int singlePort) && singlePort is >= 1 and <= 65535)
                    range = $"{singlePort}:{singlePort}";
                ports.Add(range);
            }

            if (ports.Count > 0) obj["server_ports"] = ports;
            else obj["server_port"] = port;
        }
        else
        {
            obj["server_port"] = port;
        }

        string obfs = GetQuery(q, "obfs");
        string obfsPass = GetQuery(q, "obfs-password");
        if (!string.IsNullOrWhiteSpace(obfs) && !obfs.Equals("none", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(obfsPass))
        {
            obj["obfs"] = new JsonObject
            {
                ["type"] = obfs,
                ["password"] = obfsPass
            };
        }

        obj["tls"] = BuildTlsFromQuery(q, host, isReality: false);
        return CreateUriNode(tag, "hysteria2", host, port, obj);
    }

    private static ConfigNodeItem? ParseTuicUri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out var uri)) return null;
        string host = uri.Host.Trim('[', ']');
        int port = uri.Port;
        if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535) return null;

        int colon = uri.UserInfo.IndexOf(':');
        if (colon <= 0) return null;
        string uuid = Uri.UnescapeDataString(uri.UserInfo[..colon]);
        string password = Uri.UnescapeDataString(uri.UserInfo[(colon + 1)..]);

        var q = ParseQuery(uri.Query);
        string tag = DecodeFragment(uri.Fragment, $"TUIC {host}:{port}");
        string cc = GetQuery(q, "congestion_control");
        string udpMode = GetQuery(q, "udp_relay_mode");

        var tls = BuildTlsFromQuery(q, host, isReality: false);
        if (IsTruthy(GetQuery(q, "disable_sni")))
            tls["disable_sni"] = true;

        var obj = new JsonObject
        {
            ["type"] = "tuic",
            ["tag"] = tag,
            ["server"] = host,
            ["server_port"] = port,
            ["uuid"] = uuid,
            ["password"] = password,
            ["congestion_control"] = string.IsNullOrWhiteSpace(cc) ? "bbr" : cc,
            ["udp_relay_mode"] = string.IsNullOrWhiteSpace(udpMode) ? "native" : udpMode,
            ["tls"] = tls
        };

        return CreateUriNode(tag, "tuic", host, port, obj);
    }

    private static ConfigNodeItem? ParseSocksUri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out var uri)) return null;
        string host = uri.Host.Trim('[', ']');
        int port = uri.Port;
        if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535) return null;

        string tag = DecodeFragment(uri.Fragment, $"SOCKS5 {host}:{port}");
        var obj = new JsonObject
        {
            ["type"] = "socks",
            ["tag"] = tag,
            ["server"] = host,
            ["server_port"] = port,
            ["version"] = "5"
        };

        ApplyUserPass(uri.UserInfo, obj);
        return CreateUriNode(tag, "socks", host, port, obj);
    }

    private static ConfigNodeItem? ParseHttpUri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out var uri)) return null;
        string host = uri.Host.Trim('[', ']');
        bool isHttps = uri.Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
        int port = uri.Port is >= 1 and <= 65535 ? uri.Port : (isHttps ? 443 : 80);
        if (string.IsNullOrWhiteSpace(host)) return null;

        string tag = DecodeFragment(uri.Fragment, $"{(isHttps ? "HTTPS" : "HTTP")} {host}:{port}");
        var obj = new JsonObject
        {
            ["type"] = "http",
            ["tag"] = tag,
            ["server"] = host,
            ["server_port"] = port
        };

        if (isHttps)
            obj["tls"] = new JsonObject { ["enabled"] = true, ["server_name"] = host };

        ApplyUserPass(uri.UserInfo, obj);
        return CreateUriNode(tag, "http", host, port, obj);
    }

    private static void ApplyUserPass(string userInfo, JsonObject obj)
    {
        if (string.IsNullOrEmpty(userInfo)) return;
        int colon = userInfo.IndexOf(':');
        if (colon > 0)
        {
            obj["username"] = Uri.UnescapeDataString(userInfo[..colon]);
            obj["password"] = Uri.UnescapeDataString(userInfo[(colon + 1)..]);
        }
        else
        {
            string? decoded = TryDecodeBase64Utf8(userInfo);
            if (decoded != null && decoded.Contains(':'))
            {
                int idx = decoded.IndexOf(':');
                obj["username"] = decoded[..idx];
                obj["password"] = decoded[(idx + 1)..];
            }
            else
            {
                obj["username"] = Uri.UnescapeDataString(userInfo);
            }
        }
    }

    private static JsonObject BuildTlsFromQuery(Dictionary<string, string> q, string fallbackHost, bool isReality)
    {
        var tls = new JsonObject { ["enabled"] = true };

        string sni = GetQuery(q, "sni");
        if (string.IsNullOrWhiteSpace(sni)) sni = GetQuery(q, "peer");
        if (string.IsNullOrWhiteSpace(sni))
        {
            string qHost = GetQuery(q, "host");
            if (!string.IsNullOrWhiteSpace(qHost))
                sni = qHost.Split(',')[0].Trim();
        }
        if (string.IsNullOrWhiteSpace(sni)) sni = fallbackHost;
        if (!string.IsNullOrWhiteSpace(sni))
            tls["server_name"] = sni;

        if (IsTruthy(GetQuery(q, "allowInsecure")) ||
            IsTruthy(GetQuery(q, "allow_insecure")) ||
            IsTruthy(GetQuery(q, "insecure")))
        {
            tls["insecure"] = true;
        }

        if (!isReality)
        {
            var alpn = ParseAlpnArray(GetQuery(q, "alpn"));
            if (alpn != null)
                tls["alpn"] = alpn;
        }

        string fp = GetQuery(q, "fp");
        if (isReality)
        {
            tls["utls"] = new JsonObject
            {
                ["enabled"] = true,
                ["fingerprint"] = string.IsNullOrWhiteSpace(fp) ? "chrome" : fp
            };

            var reality = new JsonObject { ["enabled"] = true };
            string pbk = GetQuery(q, "pbk");
            string sid = GetQuery(q, "sid");
            if (!string.IsNullOrWhiteSpace(pbk)) reality["public_key"] = pbk;
            if (!string.IsNullOrWhiteSpace(sid)) reality["short_id"] = sid;
            tls["reality"] = reality;
        }
        else if (!string.IsNullOrWhiteSpace(fp))
        {
            tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fp };
        }

        return tls;
    }

    private static JsonObject? BuildTransportFromQuery(Dictionary<string, string> q)
    {
        string type = GetQuery(q, "type").ToLowerInvariant();
        string host = GetQuery(q, "host");
        string path = GetQuery(q, "path");
        string serviceName = GetQuery(q, "serviceName");
        if (string.IsNullOrWhiteSpace(serviceName)) serviceName = GetQuery(q, "service_name");
        return BuildTransport(type, host, path, serviceName);
    }

    private static JsonObject? BuildTransport(string type, string host, string path, string serviceName)
    {
        switch (type)
        {
            case "ws":
            {
                var ws = new JsonObject { ["type"] = "ws" };
                if (!string.IsNullOrWhiteSpace(path)) ws["path"] = path;
                if (!string.IsNullOrWhiteSpace(host))
                    ws["headers"] = new JsonObject { ["Host"] = host };
                return ws;
            }
            case "grpc":
            {
                var grpc = new JsonObject { ["type"] = "grpc" };
                if (!string.IsNullOrWhiteSpace(serviceName))
                    grpc["service_name"] = serviceName;
                return grpc;
            }
            case "httpupgrade":
            {
                var hu = new JsonObject { ["type"] = "httpupgrade" };
                if (!string.IsNullOrWhiteSpace(host)) hu["host"] = host;
                if (!string.IsNullOrWhiteSpace(path)) hu["path"] = path;
                return hu;
            }
            case "http":
            case "h2":
            {
                var h = new JsonObject { ["type"] = "http" };
                if (!string.IsNullOrWhiteSpace(host))
                    h["host"] = new JsonArray(host.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        .Select(x => (JsonNode)x).ToArray());
                if (!string.IsNullOrWhiteSpace(path)) h["path"] = path;
                return h;
            }
            default:
                return null;
        }
    }

    private static ConfigNodeItem CreateUriNode(string tag, string proto, string host, int port, JsonObject obj) => new()
    {
        Tag = tag,
        Protocol = proto,
        Server = $"{host}:{port}",
        RawOutboundJson = obj.ToJsonString()
    };

    private static List<ConfigNodeItem> DeduplicateTags(List<ConfigNodeItem> nodes)
    {
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var node in nodes)
        {
            string baseTag = string.IsNullOrWhiteSpace(node.Tag) ? node.Protocol.ToUpperInvariant() : node.Tag.Trim();
            string tag = baseTag;
            int idx = 2;
            while (!used.Add(tag))
                tag = $"{baseTag} ({idx++})";

            if (!string.Equals(tag, node.Tag, StringComparison.Ordinal))
            {
                node.Tag = tag;
                try
                {
                    if (JsonNode.Parse(node.RawOutboundJson, nodeOptions: null, documentOptions: LenientJsonDoc) is JsonObject obj)
                    {
                        obj["tag"] = tag;
                        node.RawOutboundJson = obj.ToJsonString();
                    }
                }
                catch { }
            }
        }
        return nodes;
    }

    private static JsonArray? ParseAlpnArray(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var items = raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (items.Length == 0) return null;
        return new JsonArray(items.Select(x => (JsonNode)x).ToArray());
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string q = query.TrimStart('?');
        if (string.IsNullOrEmpty(q)) return dict;

        foreach (string part in q.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq > 0)
            {
                string key = Uri.UnescapeDataString(part[..eq]);
                string val = Uri.UnescapeDataString(part[(eq + 1)..]);
                dict[key] = val;
            }
        }
        return dict;
    }

    private static string GetQuery(Dictionary<string, string> q, string key) =>
        q.TryGetValue(key, out var val) ? val.Trim() : "";

    private static string DecodeFragment(string fragment, string fallback)
    {
        string raw = fragment.TrimStart('#');
        if (string.IsNullOrWhiteSpace(raw)) return fallback;
        try { return Uri.UnescapeDataString(raw).Trim(); }
        catch { return raw.Trim(); }
    }

    private static bool TrySplitHostPort(string input, out string host, out int port)
    {
        host = "";
        port = 0;
        string s = input.Trim();
        if (s.StartsWith('['))
        {
            int end = s.IndexOf(']');
            if (end <= 1) return false;
            host = s[1..end];
            string rest = s[(end + 1)..];
            return rest.StartsWith(':') && int.TryParse(rest[1..], out port) && port is >= 1 and <= 65535;
        }

        int colon = s.LastIndexOf(':');
        if (colon <= 0) return false;
        host = s[..colon];
        return int.TryParse(s[(colon + 1)..], out port) && port is >= 1 and <= 65535;
    }

    private static string? TryDecodeBase64Utf8(string input)
    {
        string cleaned = new string(input.Where(c => !char.IsWhiteSpace(c)).ToArray())
            .Replace('-', '+')
            .Replace('_', '/');

        if (cleaned.Length < 8) return null;

        int mod = cleaned.Length % 4;
        if (mod == 1) return null;
        if (mod == 2) cleaned += "==";
        else if (mod == 3) cleaned += "=";

        try
        {
            byte[] bytes = Convert.FromBase64String(cleaned);
            return Encoding.UTF8.GetString(bytes);
        }
        catch
        {
            return null;
        }
    }

    private static bool IsTruthy(string v) =>
        v is "1" || v.Equals("true", StringComparison.OrdinalIgnoreCase) || v.Equals("yes", StringComparison.OrdinalIgnoreCase);

    private static bool TryGetStringValue(JsonNode? node, out string value)
    {
        value = "";
        if (node is JsonValue val && val.TryGetValue<string>(out var s))
        {
            value = s.Trim();
            return true;
        }
        return false;
    }

    private static string GetString(JsonObject obj, string key) =>
        obj[key] is JsonValue val && val.TryGetValue<string>(out var s) ? s.Trim() : "";

    private static int GetFlexibleInt(JsonObject obj, string key, int fallback)
    {
        if (obj[key] is not JsonValue val) return fallback;
        if (val.TryGetValue<int>(out var i)) return i;
        if (val.TryGetValue<string>(out var s) && int.TryParse(s, out var parsed)) return parsed;
        return fallback;
    }

    private static bool GetFlexibleBool(JsonObject obj, string key)
    {
        if (obj[key] is not JsonValue val) return false;
        if (val.TryGetValue<bool>(out var b)) return b;
        if (val.TryGetValue<int>(out var i)) return i != 0;
        if (val.TryGetValue<string>(out var s)) return IsTruthy(s.Trim());
        return false;
    }
}
