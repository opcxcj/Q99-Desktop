using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Q99.Models;
using Q99.Services.Config;
using Q99.Services.Security;

namespace Q99.Services.Cores;

public static class ConfigPingService
{
    private const string ProbeUrl = "http://www.gstatic.com/generate_204";
    private const int DefaultTimeoutMs = 5000;

    private static readonly HashSet<string> GroupTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "selector", "urltest"
    };

    private static readonly HashSet<string> KnownDohServers = new(StringComparer.Ordinal)
    {
        "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "223.5.5.5", "223.6.6.6"
    };

    public static async Task<int> PingSingleNodeAsync(
        ConfigNodeItem node,
        Q99Settings cfg,
        CancellationToken ct = default,
        int timeoutMs = DefaultTimeoutMs)
    {
        int result = -1;
        await PingNodesAsync(new[] { node }, cfg, (_, ms) => result = ms, ct, timeoutMs);
        return result;
    }

    public static async Task PingNodesAsync(
        IReadOnlyList<ConfigNodeItem> nodes,
        Q99Settings cfg,
        Action<ConfigNodeItem, int> onNodeResult,
        CancellationToken ct = default,
        int timeoutMs = DefaultTimeoutMs,
        int maxConcurrency = 4)
    {
        if (nodes.Count == 0)
            return;

        string sbExe = Path.Combine(AppPaths.CoresDir, "sing-box.exe");
        if (!File.Exists(sbExe))
            throw new FileNotFoundException("sing-box.exe not found in bin-cores/.", sbExe);

        int apiPort = GetFreeLoopbackPort();
        string secret = Guid.NewGuid().ToString("N");
        string tempCfgPath = Path.Combine(AppPaths.RuntimeDir, $"sing-box-ping-{Guid.NewGuid():N}.json");

        var (json, validNodes) = BuildPingConfigJson(nodes, cfg, apiPort, secret);
        if (validNodes.Count == 0)
        {
            foreach (var n in nodes)
                onNodeResult(n, -1);
            return;
        }

        foreach (var n in nodes)
        {
            if (!validNodes.Contains(n))
                onNodeResult(n, -1);
        }

        await File.WriteAllTextAsync(tempCfgPath, json, ct);

        using var supervisor = new ProcessSupervisor();
        var recentLogs = new Queue<string>(6);
        object logLock = new();

        try
        {
            var proc = supervisor.StartManaged(
                sbExe,
                new[] { "run", "-c", tempCfgPath },
                AppPaths.CoresDir,
                msg =>
                {
                    lock (logLock)
                    {
                        if (recentLogs.Count >= 6) recentLogs.Dequeue();
                        recentLogs.Enqueue(msg);
                    }
                });

            await WaitForPortAsync(proc, apiPort, TimeSpan.FromSeconds(7), recentLogs, logLock, ct);

            using var http = new HttpClient
            {
                Timeout = TimeSpan.FromMilliseconds(timeoutMs + 2500)
            };
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", secret);

            // ابتدا نودهای واقعی، سپس گروه‌های selector/urltest
            var ordered = validNodes
                .OrderBy(n => GroupTypes.Contains(n.Protocol) ? 1 : 0)
                .ToList();

            using var sem = new SemaphoreSlim(Math.Clamp(maxConcurrency, 1, 8));
            string encodedProbe = Uri.EscapeDataString(ProbeUrl);

            var tasks = ordered.Select(async node =>
            {
                await sem.WaitAsync(ct);
                try
                {
                    int ms = await QueryDelayAsync(http, apiPort, node.Tag, encodedProbe, timeoutMs, ct);
                    onNodeResult(node, ms);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    onNodeResult(node, -1);
                }
                finally
                {
                    sem.Release();
                }
            }).ToArray();

            await Task.WhenAll(tasks);
        }
        finally
        {
            try { supervisor.StopAll(); } catch { }
            try { if (File.Exists(tempCfgPath)) File.Delete(tempCfgPath); } catch { }
        }
    }

    private static async Task<int> QueryDelayAsync(
        HttpClient http,
        int apiPort,
        string tag,
        string encodedProbe,
        int timeoutMs,
        CancellationToken ct)
    {
        string encodedTag = Uri.EscapeDataString(tag);
        string url = $"http://127.0.0.1:{apiPort}/proxies/{encodedTag}/delay?timeout={timeoutMs}&url={encodedProbe}";

        using var resp = await http.GetAsync(url, ct);
        if (!resp.IsSuccessStatusCode)
            return -1;

        string body = await resp.Content.ReadAsStringAsync(ct);
        using var doc = JsonDocument.Parse(body);
        if (doc.RootElement.TryGetProperty("delay", out var delayEl) && delayEl.TryGetInt32(out int delay) && delay >= 0)
            return delay;

        return -1;
    }

    private static (string Json, HashSet<ConfigNodeItem> ValidNodes) BuildPingConfigJson(
        IReadOnlyList<ConfigNodeItem> nodes,
        Q99Settings cfg,
        int apiPort,
        string secret)
    {
        var outboundsMap = new Dictionary<string, JsonObject>(StringComparer.OrdinalIgnoreCase);
        var endpointsMap = new Dictionary<string, JsonObject>(StringComparer.OrdinalIgnoreCase);
        var validNodes = new HashSet<ConfigNodeItem>();
        string? firstTag = null;

        foreach (var node in nodes)
        {
            if (string.IsNullOrWhiteSpace(node.RawOutboundJson))
                continue;

            try
            {
                if (JsonNode.Parse(node.RawOutboundJson) is not JsonObject mainObj)
                    continue;

                string tag = GetString(mainObj, "tag");
                if (string.IsNullOrWhiteSpace(tag))
                {
                    tag = node.Tag;
                    mainObj["tag"] = tag;
                }
                mainObj.Remove("domain_resolver");

                if (node.IsEndpoint)
                    endpointsMap.TryAdd(tag, mainObj);
                else
                    outboundsMap.TryAdd(tag, mainObj);

                foreach (string rawDep in node.ExtraOutboundsJson)
                {
                    if (JsonNode.Parse(rawDep) is JsonObject dep)
                    {
                        string depTag = GetString(dep, "tag");
                        if (!string.IsNullOrWhiteSpace(depTag))
                        {
                            dep.Remove("domain_resolver");
                            outboundsMap.TryAdd(depTag, dep);
                        }
                    }
                }

                foreach (string rawEp in node.ExtraEndpointsJson)
                {
                    if (JsonNode.Parse(rawEp) is JsonObject ep)
                    {
                        string epTag = GetString(ep, "tag");
                        if (!string.IsNullOrWhiteSpace(epTag))
                        {
                            ep.Remove("domain_resolver");
                            endpointsMap.TryAdd(epTag, ep);
                        }
                    }
                }

                firstTag ??= tag;
                validNodes.Add(node);
            }
            catch
            {
                // نود معیوب باعث از کار افتادن بقیه نودها نمی‌شود
            }
        }

        // حذف detour نامعتبر که به tag موجود اشاره نمی‌کند
        var allTags = new HashSet<string>(outboundsMap.Keys, StringComparer.OrdinalIgnoreCase);
        foreach (string epTag in endpointsMap.Keys)
            allTags.Add(epTag);

        foreach (var obj in outboundsMap.Values)
        {
            string detour = GetString(obj, "detour");
            if (!string.IsNullOrWhiteSpace(detour) && !allTags.Contains(detour))
                obj.Remove("detour");
        }
        foreach (var ep in endpointsMap.Values)
        {
            string detour = GetString(ep, "detour");
            if (!string.IsNullOrWhiteSpace(detour) && !allTags.Contains(detour))
                ep.Remove("detour");
        }

        string bootstrapIp = ResolveBootstrapDnsIp(cfg.TunnelDns);

        var outboundsArray = new JsonArray();
        foreach (var obj in outboundsMap.Values)
            outboundsArray.Add(obj);

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "error" },
            ["dns"] = new JsonObject
            {
                ["servers"] = new JsonArray(new JsonObject
                {
                    ["tag"] = "ping-dns",
                    ["type"] = "https",
                    ["server"] = bootstrapIp
                }),
                ["final"] = "ping-dns",
                ["strategy"] = cfg.BlockIpv6Traffic ? "ipv4_only" : "prefer_ipv4"
            },
            ["outbounds"] = outboundsArray,
            ["route"] = new JsonObject
            {
                ["default_domain_resolver"] = "ping-dns",
                ["final"] = firstTag ?? ""
            },
            ["experimental"] = new JsonObject
            {
                ["clash_api"] = new JsonObject
                {
                    ["external_controller"] = $"127.0.0.1:{apiPort}",
                    ["secret"] = secret
                }
            }
        };

        if (endpointsMap.Count > 0)
        {
            var epArray = new JsonArray();
            foreach (var ep in endpointsMap.Values)
                epArray.Add(ep);
            root["endpoints"] = epArray;
        }

        using var ms = new MemoryStream();
        using (var writer = new Utf8JsonWriter(ms, new JsonWriterOptions { Indented = false }))
        {
            root.WriteTo(writer);
        }

        return (Encoding.UTF8.GetString(ms.ToArray()), validNodes);
    }

    private static async Task WaitForPortAsync(
        System.Diagnostics.Process proc,
        int port,
        TimeSpan timeout,
        Queue<string> recentLogs,
        object logLock,
        CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            if (proc.HasExited)
            {
                string hint;
                lock (logLock) hint = recentLogs.Count > 0 ? $" Last log: {recentLogs.Last()}" : "";
                throw new InvalidOperationException($"Ping core exited (code {proc.ExitCode}).{hint}");
            }

            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync("127.0.0.1", port, ct);
                await Task.Delay(80, ct);
                return;
            }
            catch (SocketException)
            {
                await Task.Delay(60, ct);
            }
        }

        throw new TimeoutException("Timed out waiting for temporary sing-box ping API.");
    }

    private static int GetFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static string ResolveBootstrapDnsIp(string? tunnelDns)
    {
        if (!string.IsNullOrWhiteSpace(tunnelDns))
        {
            string candidate = tunnelDns.Split(',')[0].Trim();
            if (IPAddress.TryParse(candidate, out var ip) && KnownDohServers.Contains(ip.ToString()))
                return ip.ToString();
        }
        return "8.8.8.8";
    }

    private static string GetString(JsonObject obj, string key) =>
        obj[key] is JsonValue val && val.TryGetValue<string>(out var s) ? s.Trim() : "";
}
