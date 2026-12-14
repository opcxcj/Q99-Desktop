using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Q99.Models;
using Q99.Services.Config;
using Q99.Services.Security;

namespace Q99.Services.Cores;

public static class TorRunner
{
    public static string TorExePath => Path.Combine(AppPaths.TorBundleDir, "tor", "tor.exe");
    public static string PluggableTransportsDir => Path.Combine(AppPaths.TorBundleDir, "tor", "pluggable_transports");
    public static string PtConfigPath => Path.Combine(PluggableTransportsDir, "pt_config.json");
    public static string GeoIpPath => Path.Combine(AppPaths.TorBundleDir, "data", "geoip");
    public static string GeoIp6Path => Path.Combine(AppPaths.TorBundleDir, "data", "geoip6");

    public static (Process Process, int TorSocksPort) Start(
        ProcessSupervisor supervisor,
        Q99Settings cfg,
        int torPort,
        int? upstreamSocksPort,
        Action<string> log)
    {
        if (!File.Exists(TorExePath))
            throw new FileNotFoundException("Official Tor core missing in bin-cores/tor-bundle/tor/tor.exe", TorExePath);

        string torrcPath = Path.Combine(AppPaths.RuntimeDir, "torrc");

        var sb = new StringBuilder();
        sb.AppendLine($"SocksPort 127.0.0.1:{torPort}");
        sb.AppendLine($"DataDirectory {FormatTorSafePath(AppPaths.TorDataDir)}");
        sb.AppendLine("Log notice stdout");

        // مسیرهای نسبی به پوشه WorkingDirectory (tor-bundle/tor) بدون نیاز به کوتیشن حتی در Program Files
        if (File.Exists(GeoIpPath))
            sb.AppendLine("GeoIPFile ../data/geoip");
        if (File.Exists(GeoIp6Path))
            sb.AppendLine("GeoIPv6File ../data/geoip6");

        if (upstreamSocksPort.HasValue)
            sb.AppendLine($"Socks5Proxy 127.0.0.1:{upstreamSocksPort.Value}");
        else
            AppendExternalUpstream(sb, cfg.GetNormalizedUpstream(), log);

        if (cfg.Mode != CoreMode.TorThenPsiphon && !string.IsNullOrWhiteSpace(cfg.TorExitCountry))
        {
            string cc = new string(cfg.TorExitCountry.Trim().Where(char.IsLetter).Take(2).ToArray()).ToLowerInvariant();
            if (cc.Length == 2)
            {
                sb.AppendLine($"ExitNodes {{{cc}}}");
                sb.AppendLine("StrictNodes 1");
            }
        }

        AppendBridgeConfig(sb, cfg, log);

        File.WriteAllText(torrcPath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        log("Starting official Tor core...");
        var proc = supervisor.StartManaged(
            TorExePath,
            new[] { "-f", torrcPath },
            Path.GetDirectoryName(TorExePath)!,
            log);

        return (proc, torPort);
    }

    private static void AppendExternalUpstream(StringBuilder sb, string upstream, Action<string> log)
    {
        if (string.IsNullOrWhiteSpace(upstream)) return;

        try
        {
            if (!Uri.TryCreate(upstream, UriKind.Absolute, out var uri))
            {
                log($"Warning: invalid upstream proxy '{upstream}'.");
                return;
            }

            string host = uri.Host.Trim('[', ']');
            int port = uri.Port;
            if (string.IsNullOrWhiteSpace(host) || port is < 1 or > 65535)
                return;

            string formattedHost = host.Contains(':') ? $"[{host}]" : host;
            string scheme = uri.Scheme.ToLowerInvariant();

            if (scheme is "http" or "https")
            {
                sb.AppendLine($"HTTPSProxy {formattedHost}:{port}");
                if (!string.IsNullOrEmpty(uri.UserInfo))
                    sb.AppendLine($"HTTPSProxyAuthenticator {Uri.UnescapeDataString(uri.UserInfo)}");
                log($"Tor configured with HTTP upstream ({formattedHost}:{port}).");
            }
            else
            {
                sb.AppendLine($"Socks5Proxy {formattedHost}:{port}");
                if (!string.IsNullOrEmpty(uri.UserInfo))
                {
                    int idx = uri.UserInfo.IndexOf(':');
                    string user = Uri.UnescapeDataString(idx >= 0 ? uri.UserInfo[..idx] : uri.UserInfo);
                    string pass = Uri.UnescapeDataString(idx >= 0 ? uri.UserInfo[(idx + 1)..] : "");
                    if (!string.IsNullOrEmpty(user)) sb.AppendLine($"Socks5ProxyUsername {user}");
                    if (!string.IsNullOrEmpty(pass)) sb.AppendLine($"Socks5ProxyPassword {pass}");
                }
                log($"Tor configured with SOCKS5 upstream ({formattedHost}:{port}).");
            }
        }
        catch (Exception ex)
        {
            log($"Warning: invalid upstream proxy '{upstream}' ({ex.Message}).");
        }
    }

    public static bool ClearStateDirectory()
    {
        if (!Directory.Exists(AppPaths.TorDataDir))
            return false;

        bool clearedAny = false;
        foreach (var entry in Directory.GetFileSystemEntries(AppPaths.TorDataDir))
        {
            try
            {
                if (Directory.Exists(entry))
                    Directory.Delete(entry, recursive: true);
                else
                    File.Delete(entry);
                clearedAny = true;
            }
            catch { }
        }
        return clearedAny;
    }

    private static void AppendBridgeConfig(StringBuilder sb, Q99Settings cfg, Action<string> log)
    {
        if (cfg.TorBridgeMode == TorBridgeType.Direct)
            return;

        var bridgeLines = new List<string>();
        if (cfg.TorBridgeMode == TorBridgeType.BuiltInSnowflake)
        {
            bridgeLines.AddRange(ReadBuiltInBridges("snowflake"));
            if (bridgeLines.Count == 0)
                throw new InvalidOperationException("No built-in Snowflake bridges found in pt_config.json.");
        }
        else if (cfg.TorBridgeMode == TorBridgeType.BuiltInObfs4)
        {
            bridgeLines.AddRange(ReadBuiltInBridges("obfs4"));
            if (bridgeLines.Count == 0)
                throw new InvalidOperationException("No built-in obfs4 bridges found in pt_config.json.");
        }
        else if (cfg.TorBridgeMode == TorBridgeType.Custom)
        {
            var rawLines = (cfg.TorCustomBridges ?? "")
                .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            foreach (var raw in rawLines)
            {
                if (raw.StartsWith('#')) continue;
                string line = raw.StartsWith("Bridge ", StringComparison.OrdinalIgnoreCase)
                    ? raw[7..].Trim()
                    : raw;
                if (!string.IsNullOrWhiteSpace(line))
                    bridgeLines.Add(line);
            }

            if (bridgeLines.Count == 0)
                throw new InvalidOperationException("Custom Tor bridge mode selected, but no bridge lines were provided.");
        }

        var ptLines = BuildClientTransportLines(log);
        if (ptLines.Count == 0)
            throw new FileNotFoundException("No Tor pluggable transport binaries (lyrebird.exe) found in tor-bundle/tor/pluggable_transports/.");

        sb.AppendLine("UseBridges 1");
        foreach (var pt in ptLines)
            sb.AppendLine(pt);

        foreach (var bridge in bridgeLines)
            sb.AppendLine($"Bridge {bridge}");

        log($"Tor configured with {bridgeLines.Count} bridge(s) ({cfg.TorBridgeMode}).");
    }

    private static List<string> ReadBuiltInBridges(string transportName)
    {
        var result = new List<string>();
        if (!File.Exists(PtConfigPath)) return result;

        try
        {
            string json = File.ReadAllText(PtConfigPath);
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("bridges", out var bridgesObj) ||
                bridgesObj.ValueKind != JsonValueKind.Object)
                return result;

            if (bridgesObj.TryGetProperty(transportName, out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in arr.EnumerateArray())
                {
                    string? raw = item.GetString()?.Trim();
                    if (string.IsNullOrWhiteSpace(raw)) continue;
                    string cleaned = raw.StartsWith("Bridge ", StringComparison.OrdinalIgnoreCase)
                        ? raw[7..].Trim()
                        : raw;
                    result.Add(cleaned);
                }
            }
        }
        catch { }

        return result;
    }

    private static List<string> BuildClientTransportLines(Action<string> log)
    {
        var lines = new List<string>();

        if (File.Exists(PtConfigPath))
        {
            try
            {
                string json = File.ReadAllText(PtConfigPath);
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.TryGetProperty("pluggableTransports", out var pts) &&
                    pts.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in pts.EnumerateObject())
                    {
                        string? raw = prop.Value.GetString();
                        if (string.IsNullOrWhiteSpace(raw)) continue;

                        if (TryResolveRelativePtLine(raw, out string resolvedLine))
                            lines.Add(resolvedLine);
                    }
                }
            }
            catch (Exception ex)
            {
                log($"Warning: failed reading pt_config.json ({ex.Message}); using direct PT fallback.");
            }
        }

        if (lines.Count > 0)
            return lines;

        string lyrebird = Path.Combine(PluggableTransportsDir, "lyrebird.exe");
        string snowflake = Path.Combine(PluggableTransportsDir, "snowflake-client.exe");
        string conjure = Path.Combine(PluggableTransportsDir, "conjure-client.exe");

        if (File.Exists(lyrebird))
        {
            lines.Add("ClientTransportPlugin meek_lite,obfs2,obfs3,obfs4,scramblesuit,webtunnel exec pluggable_transports/lyrebird.exe");
            lines.Add(File.Exists(snowflake)
                ? "ClientTransportPlugin snowflake exec pluggable_transports/snowflake-client.exe"
                : "ClientTransportPlugin snowflake exec pluggable_transports/lyrebird.exe");
        }
        else if (File.Exists(snowflake))
        {
            lines.Add("ClientTransportPlugin snowflake exec pluggable_transports/snowflake-client.exe");
        }

        if (File.Exists(conjure))
            lines.Add("ClientTransportPlugin conjure exec pluggable_transports/conjure-client.exe -registerURL https://registration.refraction.network/api");

        return lines;
    }

    private static bool TryResolveRelativePtLine(string rawLine, out string result)
    {
        result = "";
        int execIdx = rawLine.IndexOf(" exec ", StringComparison.OrdinalIgnoreCase);
        if (execIdx < 0) return false;

        string prefix = rawLine[..execIdx].Trim();
        string afterExec = rawLine[(execIdx + 6)..].Trim();

        int firstSpace = afterExec.IndexOf(' ');
        string rawExe = firstSpace < 0 ? afterExec : afterExec[..firstSpace];
        string extraArgs = firstSpace < 0 ? "" : afterExec[firstSpace..];

        string fileName = rawExe
            .Replace("${pt_path}", "", StringComparison.Ordinal)
            .Replace("${pt_extension}", ".exe", StringComparison.Ordinal)
            .Trim('"', '/', '\\');

        string fullPath = Path.Combine(PluggableTransportsDir, fileName.Replace('/', Path.DirectorySeparatorChar));
        if (!File.Exists(fullPath))
            return false;

        string torRelPath = fileName.Replace('\\', '/');
        result = $"{prefix} exec pluggable_transports/{torRelPath}{extraArgs}";
        return true;
    }

    private static string FormatTorSafePath(string path)
    {
        if (path.Contains(' '))
        {
            var shortBuf = new StringBuilder(260);
            uint len = GetShortPathNameW(path, shortBuf, (uint)shortBuf.Capacity);
            if (len > 0 && len < shortBuf.Capacity)
                path = shortBuf.ToString();
        }

        string forward = path.Replace('\\', '/');
        return forward.Contains(' ') ? $"\"{forward}\"" : forward;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathNameW(string lpszLongPath, StringBuilder lpszShortPath, uint cchBuffer);
}
