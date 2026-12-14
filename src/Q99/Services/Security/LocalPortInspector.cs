using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Q99.Services.Config;

namespace Q99.Services.Security;

public sealed record ProcessBypassCandidate(string ProcessName, string? FullPath, int Pid);

public static class LocalPortInspector
{
    private static readonly HashSet<string> InternalCoreExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "q99.exe",
        "sing-box.exe",
        "aether.exe",
        "psiphon-tunnel-core.exe",
        "tor.exe",
        "lyrebird.exe",
        "obfs4proxy.exe",
        "snowflake-client.exe",
        "webtunnel-client.exe",
        "conjure-client.exe"
    };

    public static bool TryParseLocalUpstreamPort(string? normalizedUpstream, out int port)
    {
        port = 0;
        if (string.IsNullOrWhiteSpace(normalizedUpstream))
            return false;

        if (!Uri.TryCreate(normalizedUpstream.Trim(), UriKind.Absolute, out var uri))
            return false;

        if (uri.Port is < 1 or > 65535)
            return false;

        string host = uri.Host.Trim('[', ']');
        bool isLocal = string.Equals(host, "127.0.0.1", StringComparison.Ordinal) ||
                       string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(host, "::1", StringComparison.Ordinal) ||
                       string.Equals(host, "0.0.0.0", StringComparison.Ordinal);
        if (!isLocal)
            return false;

        port = uri.Port;
        return true;
    }

    public static List<ProcessBypassCandidate> FindListenersOnPort(int port)
    {
        var pids = new HashSet<int>();
        CollectListenerPids(AF_INET, port, isV6: false, pids);
        CollectListenerPids(AF_INET6, port, isV6: true, pids);

        int selfPid = Environment.ProcessId;
        var results = new List<ProcessBypassCandidate>();

        foreach (int pid in pids)
        {
            if (pid <= 4 || pid == selfPid) continue;
            string? path = TryGetProcessImagePath(pid);
            string name = !string.IsNullOrWhiteSpace(path)
                ? Path.GetFileName(path)
                : TryGetProcessName(pid);

            if (string.IsNullOrWhiteSpace(name))
                continue;

            // فقط پروسه‌های خود Q99 داخل پوشه bin-cores نادیده گرفته شوند (sing-box یا xray برنامه‌های دیگر حتماً بایپس می‌شوند)
            if (!string.IsNullOrWhiteSpace(path) &&
                path.StartsWith(AppPaths.CoresDir, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            results.Add(new ProcessBypassCandidate(name, path, pid));
        }

        return results;
    }

    public static List<ProcessBypassCandidate> GetRunningUserProcesses()
    {
        int selfPid = Environment.ProcessId;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<ProcessBypassCandidate>();

        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (proc.Id <= 4 || proc.Id == selfPid) continue;

                string? path = TryGetProcessImagePath(proc.Id);
                string exeName = !string.IsNullOrWhiteSpace(path)
                    ? Path.GetFileName(path)
                    : $"{proc.ProcessName}.exe";

                if (string.IsNullOrWhiteSpace(exeName)) continue;
                if (string.Equals(exeName, "svchost.exe", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(exeName, "conhost.exe", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(exeName, "dllhost.exe", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(exeName, "Q99.exe", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (!string.IsNullOrWhiteSpace(path) &&
                    path.StartsWith(AppPaths.CoresDir, StringComparison.OrdinalIgnoreCase))
                    continue;

                string dedupKey = !string.IsNullOrWhiteSpace(path) ? path : exeName;
                if (seen.Add(dedupKey))
                    list.Add(new ProcessBypassCandidate(exeName, path, proc.Id));
            }
            catch
            {
            }
            finally
            {
                proc.Dispose();
            }
        }

        return list
            .OrderBy(p => p.ProcessName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static (List<string> ProcessNames, List<string> ProcessPaths) SplitBypassEntries(
        IEnumerable<string> rawEntries,
        IEnumerable<ProcessBypassCandidate>? autoDetected = null)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (autoDetected != null)
        {
            foreach (var item in autoDetected)
            {
                if (!string.IsNullOrWhiteSpace(item.FullPath))
                    paths.Add(item.FullPath);
                else if (!string.IsNullOrWhiteSpace(item.ProcessName) && !InternalCoreExes.Contains(item.ProcessName))
                    names.Add(item.ProcessName);
            }
        }

        foreach (var raw in rawEntries)
        {
            string entry = raw.Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(entry)) continue;

            if (entry.Contains('\\') || entry.Contains('/'))
            {
                paths.Add(entry);
            }
            else
            {
                string fileName = entry.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? entry : $"{entry}.exe";
                if (!InternalCoreExes.Contains(fileName))
                    names.Add(fileName);
            }
        }

        return (names.ToList(), paths.ToList());
    }

    private static string TryGetProcessName(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return $"{p.ProcessName}.exe";
        }
        catch
        {
            return "";
        }
    }

    private static string? TryGetProcessImagePath(int pid)
    {
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (hProc == IntPtr.Zero) return null;

        try
        {
            var sb = new StringBuilder(1024);
            uint size = (uint)sb.Capacity;
            return QueryFullProcessImageNameW(hProc, 0, sb, ref size) ? sb.ToString(0, (int)size) : null;
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    private static void CollectListenerPids(int af, int targetPort, bool isV6, HashSet<int> pids)
    {
        int size = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (size <= 0) return;

        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_LISTENER, 0) != 0)
                return;

            int count = Marshal.ReadInt32(buf);
            IntPtr rowPtr = buf + 4;
            int rowSize = Marshal.SizeOf(isV6 ? typeof(MIB_TCP6ROW_OWNER_PID) : typeof(MIB_TCPROW_OWNER_PID));

            for (int i = 0; i < count; i++)
            {
                if (isV6)
                {
                    var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                    int port = NetworkPortToHost(row.dwLocalPort);
                    if (port == targetPort)
                        pids.Add((int)row.dwOwningPid);
                }
                else
                {
                    var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                    int port = NetworkPortToHost(row.dwLocalPort);
                    if (port == targetPort)
                        pids.Add((int)row.dwOwningPid);
                }
                rowPtr += rowSize;
            }
        }
        catch
        {
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static int NetworkPortToHost(uint netPort)
    {
        ushort raw = (ushort)(netPort & 0xFFFF);
        return ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);
    }

    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_LISTENER = 3;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucLocalAddr;
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] ucRemoteAddr;
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public uint dwOwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int dwOutBufLen,
        bool sort,
        int ipVersion,
        int tblClass,
        uint reserved);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
