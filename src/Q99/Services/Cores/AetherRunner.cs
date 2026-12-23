using System.Diagnostics;
using System.IO;
using System.Text.Json;
using Q99.Models;
using Q99.Services.Config;
using Q99.Services.Security;

namespace Q99.Services.Cores;

public static class AetherRunner
{
    public static (Process Process, int TargetSocksPort) Start(
        ProcessSupervisor supervisor,
        Q99Settings cfg,
        int aetherPort,
        int psiphonPort,
        Action<string> log,
        string? upstreamOverride = null,
        PsiphonMode? psiphonModeOverride = null)
    {
        string exePath = Path.Combine(AppPaths.CoresDir, "aether.exe");
        string configFile = Path.Combine(AppPaths.AetherDir, "aether.toml");

        var args = new List<string>
        {
            "--config", configFile
        };

        var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["AETHER_PERF_PROFILE"] = string.IsNullOrWhiteSpace(cfg.PerfProfile) ? "medium" : cfg.PerfProfile,
            ["AETHER_LOG_LEVEL"] = string.IsNullOrWhiteSpace(cfg.AetherLogLevel) ? "info" : cfg.AetherLogLevel,
            ["AETHER_REPROVISION"] = cfg.AutoReprovision ? "1" : "0"
        };

        // در حالت‌های TorThenPsiphon و ConfigThenPsiphon فقط Psiphon داخلی Aether روی Upstream اجرا می‌شود (بدون WARP)
        bool isPsiphonOnlyMode = cfg.Mode is CoreMode.TorThenPsiphon or CoreMode.ConfigThenPsiphon;
        bool isWarpActive = !isPsiphonOnlyMode;

        if (isWarpActive)
        {
            args.Add(cfg.QuickReconnect ? "--quick-reconnect" : "--no-quick-reconnect");
            args.Add("--scan");
            args.Add(string.IsNullOrWhiteSpace(cfg.ScanMode) ? "balanced" : cfg.ScanMode);

            args.Add(cfg.IpMode switch
            {
                IpScanMode.IPv6 => "-6",
                IpScanMode.Dual => "--dual",
                _ => "-4"
            });

            if (!string.Equals(cfg.NoizeProfile, "auto", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(cfg.NoizeProfile))
            {
                args.Add("--noize");
                args.Add(cfg.NoizeProfile);
            }

            switch (cfg.AetherProto)
            {
                case AetherProtocol.MasqueH3:
                    args.Add("--masque");
                    break;
                case AetherProtocol.MasqueH2:
                    args.Add("--masque");
                    args.Add("--h2");
                    break;
                case AetherProtocol.WireGuard:
                    args.Add("--wg");
                    break;
                case AetherProtocol.Gool:
                    args.Add("--gool");
                    if (!string.IsNullOrWhiteSpace(cfg.GoolNat64))
                    {
                        args.Add("--nat64");
                        args.Add(cfg.GoolNat64.Trim());
                    }
                    break;
                case AetherProtocol.GoolH2:
                    args.Add("--gool");
                    args.Add("--h2");
                    if (!string.IsNullOrWhiteSpace(cfg.GoolNat64))
                    {
                        args.Add("--nat64");
                        args.Add(cfg.GoolNat64.Trim());
                    }
                    break;
                case AetherProtocol.GoolClassic:
                    args.Add("--gool-classic");
                    break;
                case AetherProtocol.NestedMasque:
                    args.Add("--mim");
                    break;
                case AetherProtocol.NestedMasqueH2:
                    args.Add("--mim");
                    args.Add("--h2");
                    break;
            }

            if (cfg.EnableFirewallNoize)
            {
                args.Add("--fragment");
                AddOpt(args, "--fragment-size", cfg.FragmentSize);
                AddOpt(args, "--fragment-delay", cfg.FragmentDelay);
            }
            if (cfg.DisableQuicV2) args.Add("--no-quic-v2");
            if (cfg.NoDataCheck) args.Add("--no-data-check");
            if (cfg.TlsVerify) args.Add("--tls-verify");

            AddOpt(args, "--peer", cfg.PeerOverride);
            AddOpt(args, "--h2-peer", cfg.H2PeerOverride);
            AddOpt(args, "--gool-peer", cfg.GoolInnerPeer);
            AddOpt(args, "--wiw-outer", cfg.WiwOuterPeer);
            AddOpt(args, "--wiw-inner", cfg.WiwInnerPeer);
            AddOpt(args, "--mim-outer", cfg.MimOuterPeer);
            AddOpt(args, "--mim-inner", cfg.MimInnerPeer);

            if (cfg.WgKeepaliveSecs > 0) { args.Add("--keepalive"); args.Add(cfg.WgKeepaliveSecs.ToString()); }
            if (cfg.MasqueStartupSecs > 0) { args.Add("--startup-secs"); args.Add(cfg.MasqueStartupSecs.ToString()); }
            if (cfg.ValidateSecs > 0) { args.Add("--validate-secs"); args.Add(cfg.ValidateSecs.ToString()); }
            if (cfg.ReconnectSecs > 0) { args.Add("--reconnect-secs"); args.Add(cfg.ReconnectSecs.ToString()); }

            AddOpt(args, "--masque-sni", cfg.MasqueSni);

            if (cfg.EchMode == "auto")
            {
                args.Add("--ech");
                args.Add("auto");
            }
            else if (cfg.EchMode == "custom" && !string.IsNullOrWhiteSpace(cfg.EchCustomConfig))
            {
                args.Add("--ech");
                args.Add(cfg.EchCustomConfig.Trim());
            }
            AddOpt(args, "--ech-dns", cfg.EchDns);
            AddOpt(args, "--ech-domain", cfg.EchDomain);

            AddOpt(args, "--api-address", cfg.ApiAddress);
            AddOpt(args, "--api-host", cfg.ApiHost);
            AddOpt(args, "--api-sni", cfg.ApiSni);

            AddOpt(args, "--tls-groups", cfg.TlsGroups);
            AddOpt(args, "--tls-key-shares", cfg.TlsKeyShares);
            AddOpt(args, "--tls-ciphers", cfg.TlsCiphers);
            AddOpt(args, "--tls13-ciphers", cfg.Tls13Ciphers);
            AddOpt(args, "--tls-sigalgs", cfg.TlsSigAlgs);
            AddOpt(args, "--tls-cert-compression", cfg.TlsCertCompression);
            AddOpt(args, "--tls-alps", cfg.TlsAlps);
            AddOpt(args, "--tls-server-padding", cfg.TlsServerPadding);

            if (cfg.DisableGrease) args.Add("--disable-grease");
            if (cfg.EnableGreaseSigalgs) args.Add("--enable-grease-sigalgs");
            if (cfg.EnableEchGrease) args.Add("--enable-ech-grease");
            if (cfg.DisableOcspStapling) args.Add("--disable-ocsp-stapling");
            if (cfg.DisableSct) args.Add("--disable-sct");
            if (cfg.DisableSessionTicket) args.Add("--disable-session-ticket");
            if (cfg.DisableExtensionPermutation) args.Add("--disable-extension-permutation");

            AddOpt(args, "--exit-loc", cfg.ExitLocation);
            AddOpt(args, "--dns", cfg.TunnelDns);

            if (!string.IsNullOrWhiteSpace(cfg.TeamName))
            {
                args.Add("--team");
                args.Add(cfg.TeamName.Trim());
                AddOpt(args, "--access-token", cfg.AccessToken);
                AddOpt(args, "--access-id", cfg.AccessClientId);
                AddOpt(args, "--access-secret", cfg.AccessClientSecret);
                if (cfg.UseTeamGateway) args.Add("--gateway");
            }
        }

        string upstreamFlag = string.IsNullOrWhiteSpace(cfg.AetherUpstreamFlag) ? "--upstream" : cfg.AetherUpstreamFlag.Trim();
        string effectiveUpstream = !string.IsNullOrWhiteSpace(upstreamOverride)
            ? upstreamOverride.Trim()
            : cfg.GetNormalizedUpstream();
        AddOpt(args, upstreamFlag, effectiveUpstream);
        AddOpt(args, "--route-direct", cfg.RouteDirect);
        AddOpt(args, "--route-block", cfg.RouteBlock);

        int finalSocksPort;
        if (cfg.Mode is CoreMode.ChainedAetherFirst or CoreMode.TorThenPsiphon or CoreMode.ConfigThenPsiphon)
        {
            AddOpt(args, "--psiphon-region", cfg.PsiphonRegion);
            var effectivePsiphonMode = psiphonModeOverride ?? cfg.PsiphonTransportMode;
            if (effectivePsiphonMode == PsiphonMode.Cdn)
            {
                args.Add("--psiphon-mode");
                args.Add("cdn");
            }
            else if (effectivePsiphonMode == PsiphonMode.Direct)
            {
                args.Add("--psiphon-mode");
                args.Add("direct");
            }

            if (isPsiphonOnlyMode)
            {
                if (!string.IsNullOrWhiteSpace(effectiveUpstream))
                {
                    string psConfigPath = Path.Combine(AppPaths.RuntimeDir, "psiphon-upstream.json");
                    string psJson = JsonSerializer.Serialize(new { UpstreamProxyURL = effectiveUpstream });
                    File.WriteAllText(psConfigPath, psJson);
                    args.Add("--psiphon-config");
                    args.Add(psConfigPath);
                }

                args.Add("--psiphon-only");
                args.Add("--bind");
                args.Add($"127.0.0.1:{psiphonPort}");
            }
            else
            {
                args.Add("--psiphon");
                args.Add("--bind");
                args.Add($"127.0.0.1:{aetherPort}");
                args.Add("--psiphon-bind");
                args.Add($"127.0.0.1:{psiphonPort}");
            }
            finalSocksPort = psiphonPort;
        }
        else
        {
            args.Add("--bind");
            args.Add($"127.0.0.1:{aetherPort}");
            finalSocksPort = aetherPort;
        }

        string upstreamLabel = cfg.Mode == CoreMode.ConfigThenPsiphon ? "Config" : "Tor";
        log(isPsiphonOnlyMode
            ? $"Starting Psiphon core (upstream: {upstreamLabel})..."
            : "Starting Aether v2.5+ core...");

        var proc = supervisor.StartManaged(exePath, args, AppPaths.CoresDir, m => log($"[aether] {m}"), env);
        return (proc, finalSocksPort);
    }

    private static void AddOpt(List<string> args, string flag, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            args.Add(flag);
            args.Add(value.Trim());
        }
    }
}
