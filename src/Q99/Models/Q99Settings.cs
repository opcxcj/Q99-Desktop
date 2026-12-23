namespace Q99.Models;

public enum TunnelMode
{
    Vpn,
    ProxyOnly
}

public enum CoreMode
{
    AetherOnly,
    ChainedAetherFirst,
    TorOnly,
    WarpThenTor,
    TorThenPsiphon,
    ConfigOnly,
    ConfigThenPsiphon,
    ConfigThenTor,
    TorThenConfig
}

public enum AetherProtocol
{
    MasqueH3,
    MasqueH2,
    WireGuard,
    Gool,
    GoolClassic,
    NestedMasque,
    NestedMasqueH2,
    GoolH2
}

public enum IpScanMode
{
    IPv4,
    IPv6,
    Dual
}

public enum TorBridgeType
{
    Direct,
    BuiltInSnowflake,
    BuiltInObfs4,
    Custom
}

public enum PsiphonMode
{
    Auto,
    Cdn,
    Direct
}

public enum ThemeTexture
{
    None,
    LedMatrix,
    FlutedGlass,
    HexDots,
    Engraving,
    TriangleDots
}

public enum AppThemePreset
{
    ClassicLight,
    ClassicDark,
    AuroraField,
    KelpForest,
    SageHorizon,
    MossLight,
    YuzuGrove,
    MidnightOcean,
    CrimsonDusk
}

public static class AppThemePresetExtensions
{
    public static string GetTitle(this AppThemePreset preset) => preset switch
    {
        AppThemePreset.ClassicLight => "Classic Light",
        AppThemePreset.ClassicDark => "Classic Dark",
        AppThemePreset.AuroraField => "Aurora Field",
        AppThemePreset.KelpForest => "Kelp Forest",
        AppThemePreset.SageHorizon => "Sage Horizon",
        AppThemePreset.MossLight => "Moss Light",
        AppThemePreset.YuzuGrove => "Yuzu Grove",
        AppThemePreset.MidnightOcean => "Midnight",
        AppThemePreset.CrimsonDusk => "Crimson Dusk",
        _ => "Classic Light"
    };

    public static bool IsDark(this AppThemePreset preset) => preset switch
    {
        AppThemePreset.ClassicLight => false,
        AppThemePreset.MossLight => false,
        AppThemePreset.YuzuGrove => false,
        _ => true
    };

    public static ThemeTexture GetTexture(this AppThemePreset preset) => preset switch
    {
        AppThemePreset.AuroraField => ThemeTexture.LedMatrix,
        AppThemePreset.KelpForest => ThemeTexture.FlutedGlass,
        AppThemePreset.SageHorizon => ThemeTexture.HexDots,
        AppThemePreset.MossLight => ThemeTexture.Engraving,
        AppThemePreset.YuzuGrove => ThemeTexture.TriangleDots,
        AppThemePreset.MidnightOcean => ThemeTexture.Engraving,
        AppThemePreset.CrimsonDusk => ThemeTexture.FlutedGlass,
        _ => ThemeTexture.None
    };
}

public sealed class Q99Settings
{
    public AppThemePreset ThemePreset { get; set; } = AppThemePreset.ClassicLight;
    public AppThemePreset LastLightTheme { get; set; } = AppThemePreset.MossLight;
    public AppThemePreset LastDarkTheme { get; set; } = AppThemePreset.AuroraField;

    // Tunnel Mode (VPN vs ProxyOnly) & Local Proxy Bridge
    public TunnelMode TunnelMode { get; set; } = TunnelMode.Vpn;
    public int LocalProxyPort { get; set; } = 9940;
    public bool ProxyAllowLan { get; set; } = false;
    public string BypassProcesses { get; set; } = "";

    // Mode & Ports
    public CoreMode Mode { get; set; } = CoreMode.AetherOnly;
    public AetherProtocol AetherProto { get; set; } = AetherProtocol.MasqueH3;

    public int AetherSocksPort { get; set; } = 1819;
    public int PsiphonSocksPort { get; set; } = 10808;
    public int TorSocksPort { get; set; } = 9050;
    public int ConfigSocksPort { get; set; } = 10810;

    // sing-box Config / Subscription selection
    public string SelectedConfigProfileId { get; set; } = "";
    public string SelectedConfigNodeId { get; set; } = "";
    public string SelectedConfigNodeTag { get; set; } = "";
    public string SelectedConfigNodeProtocol { get; set; } = "";

    // Aether Scan & Connection
    public string ScanMode { get; set; } = "balanced"; // turbo | balanced | thorough | stealth | ironclad
    public IpScanMode IpMode { get; set; } = IpScanMode.IPv4;
    public string NoizeProfile { get; set; } = "auto"; // auto | firewall | gfw | light | balanced | aggressive | off
    public string GoolNat64 { get; set; } = ""; // "" (auto) | NL | GB | FI | US | off
    public bool QuickReconnect { get; set; } = true;

    // Fragmentation & QUIC / Probes
    public bool EnableFirewallNoize { get; set; } = false; // ClientHello --fragment
    public string FragmentSize { get; set; } = "8-16";
    public string FragmentDelay { get; set; } = "2-10";
    public bool DisableQuicV2 { get; set; } = false;
    public bool NoDataCheck { get; set; } = false;

    // Endpoint Overrides & Timeouts
    public string PeerOverride { get; set; } = "";
    public string H2PeerOverride { get; set; } = "";
    public string GoolInnerPeer { get; set; } = "";
    public string WiwOuterPeer { get; set; } = "";
    public string WiwInnerPeer { get; set; } = "";
    public string MimOuterPeer { get; set; } = "";
    public string MimInnerPeer { get; set; } = "";

    public int WgKeepaliveSecs { get; set; } = 5;
    public int MasqueStartupSecs { get; set; } = 30;
    public int ValidateSecs { get; set; } = 10;
    public int ReconnectSecs { get; set; } = 2;

    // TLS, SNI, ECH & WARP API
    public string MasqueSni { get; set; } = "";
    public string EchMode { get; set; } = "off"; // off | auto | custom
    public string EchCustomConfig { get; set; } = "";
    public string EchDns { get; set; } = "";
    public string EchDomain { get; set; } = "";
    public bool TlsVerify { get; set; } = false;

    public string ApiAddress { get; set; } = "";
    public string ApiHost { get; set; } = "";
    public string ApiSni { get; set; } = "";

    public string TlsGroups { get; set; } = "";
    public string TlsKeyShares { get; set; } = "";
    public string TlsCiphers { get; set; } = "";
    public string Tls13Ciphers { get; set; } = "";
    public string TlsSigAlgs { get; set; } = "";
    public string TlsCertCompression { get; set; } = "";
    public string TlsAlps { get; set; } = ""; // "" | new | old
    public string TlsServerPadding { get; set; } = "";
    public bool DisableGrease { get; set; } = false;
    public bool EnableGreaseSigalgs { get; set; } = false;
    public bool EnableEchGrease { get; set; } = false;
    public bool DisableOcspStapling { get; set; } = false;
    public bool DisableSct { get; set; } = false;
    public bool DisableSessionTicket { get; set; } = false;
    public bool DisableExtensionPermutation { get; set; } = false;

    // Routing, Exit & Upstream
    public string ExitLocation { get; set; } = "";
    public string TunnelDns { get; set; } = "";
    public string UpstreamProxy { get; set; } = "";
    public string AetherUpstreamFlag { get; set; } = "--upstream";
    public string RouteDirect { get; set; } = "";
    public string RouteBlock { get; set; } = "";

    // Zero Trust & Performance
    public string TeamName { get; set; } = "";
    public string AccessToken { get; set; } = "";
    public string AccessClientId { get; set; } = "";
    public string AccessClientSecret { get; set; } = "";
    public bool UseTeamGateway { get; set; } = false;

    public string PerfProfile { get; set; } = "medium"; // low | medium | high
    public string AetherLogLevel { get; set; } = "info"; // error | warn | info | debug
    public bool AutoReprovision { get; set; } = true;

    // Psiphon (via Aether / Tor / Config)
    public string PsiphonRegion { get; set; } = "";
    public PsiphonMode PsiphonTransportMode { get; set; } = PsiphonMode.Auto;

    // Official Tor Core
    public string TorExitCountry { get; set; } = "";
    public TorBridgeType TorBridgeMode { get; set; } = TorBridgeType.Direct;
    public string TorCustomBridges { get; set; } = "";

    // Security / TUN Leak Guard
    public bool EnableDnsLeakGuard { get; set; } = true;
    public bool BlockIpv6Traffic { get; set; } = true;
    public bool BypassLan { get; set; } = true;
    public bool EnableGeoSpoof { get; set; } = false;

    public static int SanitizePort(int port, int fallback) =>
        port is >= 1024 and <= 65535 ? port : fallback;

    public string GetNormalizedUpstream()
    {
        string raw = (UpstreamProxy ?? "").Trim();
        if (string.IsNullOrEmpty(raw)) return "";
        return raw.Contains("://", StringComparison.Ordinal) ? raw : $"socks5://{raw}";
    }

    public string GetProxyBindAddress() => ProxyAllowLan ? "0.0.0.0" : "127.0.0.1";

    public List<string> GetBypassProcessList()
    {
        if (string.IsNullOrWhiteSpace(BypassProcesses))
            return new List<string>();

        return BypassProcesses
            .Split(new[] { ',', '\n', '\r', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(x => x.Trim().Trim('"'))
            .Where(x => !string.IsNullOrWhiteSpace(x))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public string GetActiveProfileTitle()
    {
        string nodeLabel = string.IsNullOrWhiteSpace(SelectedConfigNodeTag)
            ? "No Config Selected"
            : SelectedConfigNodeTag.Trim();

        string baseTitle = Mode switch
        {
            CoreMode.AetherOnly => GetAetherProtoLabel(),
            CoreMode.ChainedAetherFirst => string.IsNullOrWhiteSpace(PsiphonRegion)
                ? "Chained (Aether → Psiphon)"
                : $"Aether → Psiphon ({PsiphonRegion.Trim().ToUpperInvariant()})",
            CoreMode.TorOnly => string.IsNullOrWhiteSpace(TorExitCountry)
                ? "Tor (Official Core)"
                : $"Tor ({TorExitCountry.Trim().ToUpperInvariant()})",
            CoreMode.WarpThenTor => string.IsNullOrWhiteSpace(TorExitCountry)
                ? "Aether → Tor"
                : $"Aether → Tor ({TorExitCountry.Trim().ToUpperInvariant()})",
            CoreMode.TorThenPsiphon => string.IsNullOrWhiteSpace(PsiphonRegion)
                ? "Tor → Psiphon"
                : $"Tor → Psiphon ({PsiphonRegion.Trim().ToUpperInvariant()})",
            CoreMode.ConfigOnly => string.IsNullOrWhiteSpace(SelectedConfigNodeProtocol)
                ? $"Config ({nodeLabel})"
                : $"Config · {SelectedConfigNodeProtocol.ToUpperInvariant()} ({nodeLabel})",
            CoreMode.ConfigThenPsiphon => string.IsNullOrWhiteSpace(PsiphonRegion)
                ? $"Config → Psiphon ({nodeLabel})"
                : $"Config → Psiphon ({PsiphonRegion.Trim().ToUpperInvariant()})",
            CoreMode.ConfigThenTor => string.IsNullOrWhiteSpace(TorExitCountry)
                ? $"Config → Tor ({nodeLabel})"
                : $"Config → Tor ({TorExitCountry.Trim().ToUpperInvariant()})",
            CoreMode.TorThenConfig => $"Tor → Config ({nodeLabel})",
            _ => "Q99"
        };

        return TunnelMode == TunnelMode.ProxyOnly ? $"{baseTitle} · Proxy" : baseTitle;
    }

    private string GetAetherProtoLabel() => AetherProto switch
    {
        AetherProtocol.MasqueH3 => "Aether (MASQUE H3)",
        AetherProtocol.MasqueH2 => "Aether (MASQUE H2)",
        AetherProtocol.WireGuard => "Aether (WireGuard)",
        AetherProtocol.Gool => FormatGoolLabel("H3"),
        AetherProtocol.GoolH2 => FormatGoolLabel("H2"),
        AetherProtocol.GoolClassic => "Aether (Gool Classic)",
        AetherProtocol.NestedMasque => "Aether (MIM H3)",
        AetherProtocol.NestedMasqueH2 => "Aether (MIM H2)",
        _ => "Aether"
    };

    private string FormatGoolLabel(string transport) => string.IsNullOrWhiteSpace(GoolNat64)
        ? $"Aether (Gool {transport} · WARP on WARP)"
        : string.Equals(GoolNat64, "off", StringComparison.OrdinalIgnoreCase)
            ? $"Aether (Gool {transport} · NAT64 Off)"
            : $"Aether (Gool {transport} · {GoolNat64.Trim().ToUpperInvariant()})";
}
