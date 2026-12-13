using System.Diagnostics;
using System.IO;
using Q99.Services.Config;

namespace Q99.Services.Security;

public sealed class GeoSpoofService
{
    private static readonly Dictionary<string, string> CountryToIanaMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["AE"] = "Asia/Dubai",
        ["AR"] = "America/Argentina/Buenos_Aires",
        ["AT"] = "Europe/Vienna",
        ["AU"] = "Australia/Sydney",
        ["BE"] = "Europe/Brussels",
        ["BG"] = "Europe/Sofia",
        ["BR"] = "America/Sao_Paulo",
        ["CA"] = "America/Toronto",
        ["CH"] = "Europe/Zurich",
        ["CZ"] = "Europe/Prague",
        ["DE"] = "Europe/Berlin",
        ["DK"] = "Europe/Copenhagen",
        ["EE"] = "Europe/Tallinn",
        ["ES"] = "Europe/Madrid",
        ["FI"] = "Europe/Helsinki",
        ["FR"] = "Europe/Paris",
        ["GB"] = "Europe/London",
        ["GR"] = "Europe/Athens",
        ["HK"] = "Asia/Hong_Kong",
        ["HR"] = "Europe/Zagreb",
        ["HU"] = "Europe/Budapest",
        ["ID"] = "Asia/Jakarta",
        ["IE"] = "Europe/Dublin",
        ["IL"] = "Asia/Jerusalem",
        ["IN"] = "Asia/Kolkata",
        ["IR"] = "Asia/Tehran",
        ["IS"] = "Atlantic/Reykjavik",
        ["IT"] = "Europe/Rome",
        ["JP"] = "Asia/Tokyo",
        ["KR"] = "Asia/Seoul",
        ["LT"] = "Europe/Vilnius",
        ["LU"] = "Europe/Luxembourg",
        ["LV"] = "Europe/Riga",
        ["MD"] = "Europe/Chisinau",
        ["MX"] = "America/Mexico_City",
        ["MY"] = "Asia/Kuala_Lumpur",
        ["NL"] = "Europe/Amsterdam",
        ["NO"] = "Europe/Oslo",
        ["NZ"] = "Pacific/Auckland",
        ["PH"] = "Asia/Manila",
        ["PL"] = "Europe/Warsaw",
        ["PT"] = "Europe/Lisbon",
        ["RO"] = "Europe/Bucharest",
        ["RS"] = "Europe/Belgrade",
        ["RU"] = "Europe/Moscow",
        ["SE"] = "Europe/Stockholm",
        ["SG"] = "Asia/Singapore",
        ["SK"] = "Europe/Bratislava",
        ["TH"] = "Asia/Bangkok",
        ["TR"] = "Europe/Istanbul",
        ["TW"] = "Asia/Taipei",
        ["UA"] = "Europe/Kiev",
        ["UK"] = "Europe/London",
        ["US"] = "America/New_York",
        ["VN"] = "Asia/Ho_Chi_Minh",
        ["ZA"] = "Africa/Johannesburg"
    };

    private static readonly Dictionary<string, string> IanaAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Europe/Kyiv"] = "Europe/Kiev",
        ["Asia/Calcutta"] = "Asia/Kolkata",
        ["Asia/Saigon"] = "Asia/Ho_Chi_Minh"
    };

    private static readonly object Sync = new();

    public static void RestoreIfPendingBackup()
    {
        lock (Sync)
        {
            RestoreInternal(log: null);
        }
    }

    public bool ApplyForExit(string? ianaTimeZone, string? countryCode, out string statusLabel, Action<string>? log = null)
    {
        lock (Sync)
        {
            if (!TryResolveTargetTimeZone(ianaTimeZone, countryCode, out var targetTz, out string displayZone) || targetTz == null)
            {
                statusLabel = "Timezone unavailable";
                return false;
            }

            try
            {
                TimeZoneInfo.ClearCachedData();
                string currentWinTzId = TimeZoneInfo.Local.Id;

                // بکاپ‌گیری از Timezone اصلی کاربر فقط اگر قبلاً فایل بکاپ ذخیره نشده باشد
                if (!File.Exists(AppPaths.GeoSpoofBackupFile))
                {
                    File.WriteAllText(AppPaths.GeoSpoofBackupFile, currentWinTzId);
                }

                if (!string.Equals(currentWinTzId, targetTz.Id, StringComparison.Ordinal))
                {
                    if (!RunTzUtil(targetTz.Id, out string? err))
                    {
                        log?.Invoke($"[geospoof] Failed to set timezone '{targetTz.Id}': {err}");
                        statusLabel = "Timezone switch failed";
                        return false;
                    }
                    TimeZoneInfo.ClearCachedData();
                }

                string offsetText = FormatUtcOffset(targetTz.GetUtcOffset(DateTime.UtcNow));
                statusLabel = $"{displayZone} ({offsetText})";
                log?.Invoke($"[geospoof] System timezone synced to '{targetTz.Id}' ({statusLabel}).");
                return true;
            }
            catch (Exception ex)
            {
                log?.Invoke($"[geospoof] Error applying timezone: {ex.Message}");
                statusLabel = "Timezone switch failed";
                return false;
            }
        }
    }

    public void RestoreOriginal(Action<string>? log = null)
    {
        lock (Sync)
        {
            RestoreInternal(log);
        }
    }

    private static void RestoreInternal(Action<string>? log)
    {
        if (!File.Exists(AppPaths.GeoSpoofBackupFile))
            return;

        string originalId;
        try
        {
            originalId = File.ReadAllText(AppPaths.GeoSpoofBackupFile).Trim();
        }
        catch (Exception ex)
        {
            log?.Invoke($"[geospoof] Failed reading timezone backup: {ex.Message}");
            return;
        }

        if (string.IsNullOrWhiteSpace(originalId))
        {
            TryDeleteBackup();
            return;
        }

        try
        {
            TimeZoneInfo.FindSystemTimeZoneById(originalId);
        }
        catch
        {
            TryDeleteBackup();
            return;
        }

        try
        {
            TimeZoneInfo.ClearCachedData();
            if (!string.Equals(TimeZoneInfo.Local.Id, originalId, StringComparison.Ordinal))
            {
                if (!RunTzUtil(originalId, out string? err))
                {
                    log?.Invoke($"[geospoof] Failed restoring original timezone '{originalId}': {err}");
                    return;
                }
                TimeZoneInfo.ClearCachedData();
                log?.Invoke($"[geospoof] Restored original Windows timezone '{originalId}'.");
            }
            TryDeleteBackup();
        }
        catch (Exception ex)
        {
            log?.Invoke($"[geospoof] Error restoring timezone: {ex.Message}");
        }
    }

    private static void TryDeleteBackup()
    {
        try
        {
            if (File.Exists(AppPaths.GeoSpoofBackupFile))
                File.Delete(AppPaths.GeoSpoofBackupFile);
        }
        catch { }
    }

    private static bool TryResolveTargetTimeZone(
        string? ianaTimeZone,
        string? countryCode,
        out TimeZoneInfo? tzInfo,
        out string displayZone)
    {
        tzInfo = null;
        displayZone = "";

        if (!string.IsNullOrWhiteSpace(ianaTimeZone))
        {
            string candidate = ianaTimeZone.Trim();
            if (TryIanaToTimeZoneInfo(candidate, out tzInfo))
            {
                displayZone = candidate;
                return true;
            }
            if (IanaAliases.TryGetValue(candidate, out string? alias) && TryIanaToTimeZoneInfo(alias, out tzInfo))
            {
                displayZone = candidate;
                return true;
            }
        }

        if (!string.IsNullOrWhiteSpace(countryCode))
        {
            string cc = countryCode.Trim().ToUpperInvariant();
            if (CountryToIanaMap.TryGetValue(cc, out string? mappedIana) && TryIanaToTimeZoneInfo(mappedIana, out tzInfo))
            {
                displayZone = mappedIana;
                return true;
            }
        }

        return false;
    }

    private static bool TryIanaToTimeZoneInfo(string ianaId, out TimeZoneInfo? tzInfo)
    {
        tzInfo = null;
        if (TimeZoneInfo.TryConvertIanaIdToWindowsId(ianaId, out string? windowsId) && !string.IsNullOrWhiteSpace(windowsId))
        {
            try
            {
                tzInfo = TimeZoneInfo.FindSystemTimeZoneById(windowsId);
                return true;
            }
            catch { }
        }
        return false;
    }

    private static string FormatUtcOffset(TimeSpan offset)
    {
        string sign = offset < TimeSpan.Zero ? "-" : "+";
        var abs = offset.Duration();
        return $"UTC{sign}{abs.Hours:00}:{abs.Minutes:00}";
    }

    private static bool RunTzUtil(string windowsTzId, out string? error)
    {
        error = null;
        string tzutil = Path.Combine(Environment.SystemDirectory, "tzutil.exe");
        if (!File.Exists(tzutil))
        {
            error = "tzutil.exe not found";
            return false;
        }

        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = tzutil,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true,
                RedirectStandardOutput = true
            }
        };
        proc.StartInfo.ArgumentList.Add("/s");
        proc.StartInfo.ArgumentList.Add(windowsTzId);

        if (!proc.Start())
        {
            error = "Failed to start tzutil.exe";
            return false;
        }

        if (!proc.WaitForExit(4000))
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            error = "tzutil.exe timed out";
            return false;
        }

        if (proc.ExitCode != 0)
        {
            string stderr = proc.StandardError.ReadToEnd().Trim();
            string stdout = proc.StandardOutput.ReadToEnd().Trim();
            error = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
            return false;
        }

        return true;
    }
}
