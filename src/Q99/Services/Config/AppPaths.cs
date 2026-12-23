using System.IO;

namespace Q99.Services.Config;

public static class AppPaths
{
    public static string BaseDir { get; } = AppContext.BaseDirectory;
    public static string CoresDir { get; } = Path.Combine(BaseDir, "bin-cores");
    public static string TorBundleDir { get; } = Path.Combine(CoresDir, "tor-bundle");

    public static bool IsPortable =>
        File.Exists(Path.Combine(BaseDir, "portable.flag"));

    public static string DataDir { get; } = ResolveDataDir();
    public static string RuntimeDir { get; } = EnsureDir(Path.Combine(DataDir, "runtime"));
    public static string AetherDir { get; } = EnsureDir(Path.Combine(DataDir, "aether"));
    public static string TorDataDir { get; } = EnsureDir(Path.Combine(DataDir, "tor-state"));
    public static string SettingsFile { get; } = Path.Combine(DataDir, "settings.json");
    public static string ConfigsFile { get; } = Path.Combine(DataDir, "configs.json");
    public static string GeoSpoofBackupFile { get; } = Path.Combine(DataDir, "geospoof-backup.txt");

    private static string ResolveDataDir()
    {
        string path = IsPortable
            ? Path.Combine(BaseDir, "data")
            : Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Q99",
                "data");

        return EnsureDir(path);
    }

    private static string EnsureDir(string path)
    {
        Directory.CreateDirectory(path);
        return path;
    }
}
