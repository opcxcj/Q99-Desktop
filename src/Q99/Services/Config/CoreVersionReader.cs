using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text.RegularExpressions;
using Q99.Services.Cores;

namespace Q99.Services.Config;

public sealed record CoreVersionSnapshot(
    string AppVersion,
    string AetherVersion,
    string TorVersion,
    string TorBundleVersion,
    string SingBoxVersion,
    string WintunVersion);

public static partial class CoreVersionReader
{
    private static CoreVersionSnapshot? _cached;

    public static CoreVersionSnapshot GetBuildDefaults()
    {
        var asm = Assembly.GetExecutingAssembly();
        var ver = asm.GetName().Version;
        string appVer = ver != null ? $"{ver.Major}.{ver.Minor}.{ver.Build}" : "1.2.0";

        var meta = asm.GetCustomAttributes<AssemblyMetadataAttribute>()
            .GroupBy(a => a.Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Last().Value ?? "", StringComparer.OrdinalIgnoreCase);

        string GetMeta(string key, string fallback) =>
            meta.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val) ? val.Trim() : fallback;

        return new CoreVersionSnapshot(
            AppVersion: appVer,
            AetherVersion: GetMeta("AetherVersion", "v2.5.0"),
            TorVersion: GetMeta("TorVersion", "0.4.9.x"),
            TorBundleVersion: GetMeta("TorBundleVersion", "16.0.x"),
            SingBoxVersion: GetMeta("SingBoxVersion", "latest"),
            WintunVersion: GetMeta("WintunVersion", "0.14.1"));
    }

    public static async Task<CoreVersionSnapshot> GetLiveSnapshotAsync()
    {
        if (_cached != null)
            return _cached;

        var defaults = GetBuildDefaults();

        var aetherTask = ProbeAetherVersionAsync();
        var torTask = ProbeTorVersionAsync();
        var singBoxTask = ProbeSingBoxVersionAsync();
        var wintunTask = Task.Run(ProbeWintunVersion);

        await Task.WhenAll(aetherTask, torTask, singBoxTask, wintunTask);

        var snap = defaults with
        {
            AetherVersion = aetherTask.Result ?? defaults.AetherVersion,
            TorVersion = torTask.Result ?? defaults.TorVersion,
            SingBoxVersion = singBoxTask.Result ?? defaults.SingBoxVersion,
            WintunVersion = wintunTask.Result ?? defaults.WintunVersion
        };
        _cached = snap;
        return snap;
    }

    private static async Task<string?> ProbeAetherVersionAsync()
    {
        string exe = Path.Combine(AppPaths.CoresDir, "aether.exe");
        string? output = await RunVersionCommandAsync(exe, "--version", AppPaths.CoresDir);
        if (string.IsNullOrWhiteSpace(output)) return null;

        var m = SemVerRegex().Match(output);
        if (!m.Success) return null;
        string v = m.Groups[1].Value;
        return v.StartsWith('v') ? v : $"v{v}";
    }

    private static async Task<string?> ProbeSingBoxVersionAsync()
    {
        string exe = Path.Combine(AppPaths.CoresDir, "sing-box.exe");
        string? output = await RunVersionCommandAsync(exe, "version", AppPaths.CoresDir);
        if (string.IsNullOrWhiteSpace(output)) return null;

        var m = SemVerRegex().Match(output);
        if (!m.Success) return null;
        string v = m.Groups[1].Value;
        return v.StartsWith('v') ? v : $"v{v}";
    }

    private static async Task<string?> ProbeTorVersionAsync()
    {
        if (!File.Exists(TorRunner.TorExePath)) return null;
        string? output = await RunVersionCommandAsync(TorRunner.TorExePath, "--version", Path.GetDirectoryName(TorRunner.TorExePath)!);
        if (string.IsNullOrWhiteSpace(output)) return null;

        var m = TorVerRegex().Match(output);
        return m.Success ? m.Groups[1].Value : null;
    }

    private static string? ProbeWintunVersion()
    {
        string dll = Path.Combine(AppPaths.CoresDir, "wintun.dll");
        if (!File.Exists(dll)) return null;

        try
        {
            var info = FileVersionInfo.GetVersionInfo(dll);
            string? raw = !string.IsNullOrWhiteSpace(info.ProductVersion) ? info.ProductVersion : info.FileVersion;
            if (string.IsNullOrWhiteSpace(raw)) return null;

            raw = raw.Trim();
            if (raw.EndsWith(".0", StringComparison.Ordinal) && raw.Count(c => c == '.') == 3)
                raw = raw[..^2];

            return raw;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<string?> RunVersionCommandAsync(string exePath, string arg, string workingDir)
    {
        if (!File.Exists(exePath)) return null;
        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = exePath,
                    Arguments = arg,
                    WorkingDirectory = workingDir,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                }
            };
            if (!proc.Start()) return null;

            using var cts = new CancellationTokenSource(1500);
            var outTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
            var errTask = proc.StandardError.ReadToEndAsync(cts.Token);

            try
            {
                await proc.WaitForExitAsync(cts.Token);
                string stdout = await outTask;
                string stderr = await errTask;
                return string.IsNullOrWhiteSpace(stdout) ? stderr : stdout;
            }
            catch (OperationCanceledException)
            {
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
                return null;
            }
        }
        catch
        {
            return null;
        }
    }

    [GeneratedRegex(@"\b(v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\b")]
    private static partial Regex SemVerRegex();

    [GeneratedRegex(@"Tor version\s+(\d+\.\d+\.\d+(?:\.\d+)?)")]
    private static partial Regex TorVerRegex();
}
