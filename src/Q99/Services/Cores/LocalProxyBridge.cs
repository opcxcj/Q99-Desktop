using System.Buffers;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Q99.Services.Cores;

/// <summary>
/// پل محلی سبک که همزمان هم درخواست‌های SOCKS5/SOCKS4 و هم HTTP/HTTPS (CONNECT و HTTP عادی)
/// را روی یک پورت واحد دریافت کرده و از طریق SOCKS5 هسته فعال عبور می‌دهد.
/// </summary>
public sealed class LocalProxyBridge : IDisposable
{
    private readonly object _clientsLock = new();
    private readonly HashSet<TcpClient> _activeClients = new();
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;

    private long _txBytes;
    private long _rxBytes;
    private volatile int _targetCorePort = 1819;
    private volatile bool _running;
    private bool _disposed;

    public void Start(string bindHost, int listenPort, int coreSocksPort, Action<string> log)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        Stop();

        _targetCorePort = coreSocksPort;
        Interlocked.Exchange(ref _txBytes, 0);
        Interlocked.Exchange(ref _rxBytes, 0);

        var ip = IPAddress.TryParse(bindHost, out var parsed) ? parsed : IPAddress.Loopback;
        var listener = new TcpListener(ip, listenPort);
        listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        listener.Start(128);

        var cts = new CancellationTokenSource();
        _listener = listener;
        _cts = cts;
        _running = true;

        log($"Local SOCKS5/HTTP proxy listening on {ip}:{listenPort} → core :{coreSocksPort}");
        _ = AcceptLoopAsync(listener, cts.Token);
    }

    public void UpdateCorePort(int newPort) => _targetCorePort = newPort;

    public (long TxBytes, long RxBytes) GetStats() =>
        (Interlocked.Read(ref _txBytes), Interlocked.Read(ref _rxBytes));

    public void Stop()
    {
        _running = false;
        var cts = Interlocked.Exchange(ref _cts, null);
        if (cts != null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }

        var listener = Interlocked.Exchange(ref _listener, null);
        if (listener != null)
        {
            try { listener.Stop(); } catch { }
        }

        List<TcpClient> snapshot;
        lock (_clientsLock)
        {
            snapshot = new List<TcpClient>(_activeClients);
            _activeClients.Clear();
        }

        foreach (var client in snapshot)
        {
            try { client.Dispose(); } catch { }
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (_running && !ct.IsCancellationRequested)
        {
            try
            {
                var client = await listener.AcceptTcpClientAsync(ct);
                lock (_clientsLock)
                {
                    if (!_running)
                    {
                        client.Dispose();
                        return;
                    }
                    _activeClients.Add(client);
                }
                _ = Task.Run(() => HandleClientAsync(client, ct), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                if (!_running) break;
            }
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        TcpClient? upstream = null;
        try
        {
            client.NoDelay = true;
            using var stream = client.GetStream();

            byte[] peek = new byte[1];
            using var headerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            headerCts.CancelAfter(TimeSpan.FromSeconds(15));

            int n = await stream.ReadAsync(peek, headerCts.Token);
            if (n <= 0) return;

            if (peek[0] == 0x05 || peek[0] == 0x04)
            {
                // کلاینت SOCKS5/SOCKS4: ارسال مستقیم به پورت SOCKS5 هسته
                upstream = new TcpClient { NoDelay = true };
                await upstream.ConnectAsync("127.0.0.1", _targetCorePort, headerCts.Token);
                var upStream = upstream.GetStream();

                await upStream.WriteAsync(peek, headerCts.Token);
                Interlocked.Add(ref _txBytes, 1);

                await RelayBidirectionalAsync(stream, upStream, ct);
            }
            else
            {
                // کلاینت HTTP Proxy (CONNECT یا متدهای عادی HTTP)
                upstream = await HandleHttpProxyAsync(peek[0], stream, headerCts.Token, ct);
            }
        }
        catch
        {
        }
        finally
        {
            lock (_clientsLock) _activeClients.Remove(client);
            try { upstream?.Dispose(); } catch { }
            try { client.Dispose(); } catch { }
        }
    }

    private async Task<TcpClient?> HandleHttpProxyAsync(
        byte firstByte,
        NetworkStream clientStream,
        CancellationToken headerCt,
        CancellationToken sessionCt)
    {
        var parsedHeader = await ReadHttpHeaderBufferedAsync(firstByte, clientStream, headerCt);
        if (parsedHeader == null)
            return null;

        var (headerLines, leftover) = parsedHeader.Value;
        if (headerLines.Count == 0)
            return null;

        string[] parts = headerLines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3)
        {
            await WriteHttpErrorAsync(clientStream, 400, "Bad Request");
            return null;
        }

        string method = parts[0].ToUpperInvariant();
        string target = parts[1];
        string version = parts[2];

        var headers = new List<(string Key, string Value)>();
        for (int i = 1; i < headerLines.Count; i++)
        {
            int colon = headerLines[i].IndexOf(':');
            if (colon > 0)
                headers.Add((headerLines[i][..colon].Trim(), headerLines[i][(colon + 1)..].Trim()));
        }

        if (method == "CONNECT")
        {
            if (!TryParseHostPort(target, 443, out string host, out int port))
            {
                await WriteHttpErrorAsync(clientStream, 400, "Invalid Host");
                return null;
            }

            var upstream = await OpenSocks5SocketAsync(host, port, headerCt);
            var upStream = upstream.GetStream();

            byte[] okBytes = Encoding.ASCII.GetBytes($"{version} 200 Connection Established\r\n\r\n");
            await clientStream.WriteAsync(okBytes, headerCt);
            await clientStream.FlushAsync(headerCt);

            if (leftover.Length > 0)
            {
                await upStream.WriteAsync(leftover, headerCt);
                await upStream.FlushAsync(headerCt);
                Interlocked.Add(ref _txBytes, leftover.Length);
            }

            await RelayBidirectionalAsync(clientStream, upStream, sessionCt);
            return upstream;
        }

        Uri.TryCreate(target, UriKind.Absolute, out var uri);
        string? hostHeader = headers.FirstOrNullHostValue();
        bool hasHostHeader = TryParseHostPort(hostHeader ?? "", 80, out string hdrHost, out int hdrPort);

        string targetHost = !string.IsNullOrWhiteSpace(uri?.Host)
            ? uri.Host.Trim('[', ']')
            : (hasHostHeader ? hdrHost : "");

        if (string.IsNullOrWhiteSpace(targetHost))
        {
            await WriteHttpErrorAsync(clientStream, 400, "Missing Host");
            return null;
        }

        int targetPort = uri != null && uri.Port is >= 1 and <= 65535
            ? uri.Port
            : (hasHostHeader ? hdrPort : 80);

        string path = uri != null
            ? (string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery)
            : target;

        var httpUpstream = await OpenSocks5SocketAsync(targetHost, targetPort, headerCt);
        var httpUpStream = httpUpstream.GetStream();

        var sb = new StringBuilder();
        sb.Append($"{method} {path} {version}\r\n");
        if (string.IsNullOrWhiteSpace(hostHeader))
            sb.Append($"Host: {(targetPort == 80 ? targetHost : $"{targetHost}:{targetPort}")}\r\n");

        foreach (var (k, v) in headers)
        {
            if (k.Equals("Proxy-Connection", StringComparison.OrdinalIgnoreCase) ||
                k.Equals("Proxy-Authorization", StringComparison.OrdinalIgnoreCase) ||
                k.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                continue;
            sb.Append($"{k}: {v}\r\n");
        }
        sb.Append("Connection: close\r\n\r\n");

        byte[] reqBytes = Encoding.ASCII.GetBytes(sb.ToString());
        await httpUpStream.WriteAsync(reqBytes, headerCt);
        Interlocked.Add(ref _txBytes, reqBytes.Length);

        if (leftover.Length > 0)
        {
            await httpUpStream.WriteAsync(leftover, headerCt);
            Interlocked.Add(ref _txBytes, leftover.Length);
        }

        await httpUpStream.FlushAsync(headerCt);
        await RelayBidirectionalAsync(clientStream, httpUpStream, sessionCt);
        return httpUpstream;
    }

    private async Task<TcpClient> OpenSocks5SocketAsync(string targetHost, int targetPort, CancellationToken ct)
    {
        var tcp = new TcpClient { NoDelay = true };
        try
        {
            await tcp.ConnectAsync("127.0.0.1", _targetCorePort, ct);
            var stream = tcp.GetStream();

            await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 }, ct);
            byte[] greet = new byte[2];
            await stream.ReadExactlyAsync(greet, ct);
            if (greet[0] != 0x05 || greet[1] != 0x00)
                throw new InvalidOperationException("SOCKS5 handshake failed.");

            byte[] hostBytes = Encoding.ASCII.GetBytes(targetHost);
            byte[] req = new byte[4 + 1 + hostBytes.Length + 2];
            req[0] = 0x05;
            req[1] = 0x01;
            req[2] = 0x00;
            req[3] = 0x03;
            req[4] = (byte)hostBytes.Length;
            Buffer.BlockCopy(hostBytes, 0, req, 5, hostBytes.Length);
            req[^2] = (byte)(targetPort >> 8);
            req[^1] = (byte)(targetPort & 0xFF);
            await stream.WriteAsync(req, ct);

            byte[] head = new byte[4];
            await stream.ReadExactlyAsync(head, ct);
            if (head[0] != 0x05 || head[1] != 0x00)
                throw new InvalidOperationException("SOCKS5 connect rejected.");

            int addrLen = head[3] switch
            {
                0x01 => 4,
                0x04 => 16,
                0x03 => await ReadSingleByteAsync(stream, ct),
                _ => throw new InvalidOperationException("Unknown SOCKS5 ATYP.")
            };

            byte[] tail = new byte[addrLen + 2];
            await stream.ReadExactlyAsync(tail, ct);
            return tcp;
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    private async Task RelayBidirectionalAsync(NetworkStream clientStream, NetworkStream upStream, CancellationToken ct)
    {
        using var pairCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var upTask = PipeAsync(clientStream, upStream, isTx: true, pairCts.Token);
        var downTask = PipeAsync(upStream, clientStream, isTx: false, pairCts.Token);

        await Task.WhenAny(upTask, downTask);
        pairCts.Cancel();
        try { await Task.WhenAll(upTask, downTask); } catch { }
    }

    private async Task PipeAsync(Stream source, Stream dest, bool isTx, CancellationToken ct)
    {
        byte[] buf = ArrayPool<byte>.Shared.Rent(32 * 1024);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int read = await source.ReadAsync(buf, ct);
                if (read <= 0) break;
                await dest.WriteAsync(buf.AsMemory(0, read), ct);
                if (isTx) Interlocked.Add(ref _txBytes, read);
                else Interlocked.Add(ref _rxBytes, read);
            }
        }
        catch { }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    private static async Task<(List<string> Lines, ReadOnlyMemory<byte> Leftover)?> ReadHttpHeaderBufferedAsync(
        byte firstByte,
        Stream stream,
        CancellationToken ct)
    {
        const int maxHeaderBytes = 16384;
        byte[] buf = new byte[maxHeaderBytes];
        buf[0] = firstByte;
        int total = 1;

        while (true)
        {
            if (TryFindHeaderEnd(buf.AsSpan(0, total), out int headerEnd, out int sepLen))
            {
                string rawHeader = Encoding.ASCII.GetString(buf, 0, headerEnd - sepLen);
                var lines = rawHeader
                    .Split(new[] { "\r\n", "\n" }, StringSplitOptions.None)
                    .Where(l => l.Length > 0)
                    .ToList();

                int leftoverLen = total - headerEnd;
                ReadOnlyMemory<byte> leftover = leftoverLen > 0
                    ? buf.AsMemory(headerEnd, leftoverLen).ToArray()
                    : ReadOnlyMemory<byte>.Empty;

                return (lines, leftover);
            }

            if (total >= maxHeaderBytes)
                return null;

            int read = await stream.ReadAsync(buf.AsMemory(total, maxHeaderBytes - total), ct);
            if (read <= 0)
                return null;

            total += read;
        }
    }

    private static bool TryFindHeaderEnd(ReadOnlySpan<byte> span, out int headerEnd, out int sepLen)
    {
        for (int i = 0; i < span.Length; i++)
        {
            if (i + 3 < span.Length &&
                span[i] == '\r' && span[i + 1] == '\n' && span[i + 2] == '\r' && span[i + 3] == '\n')
            {
                headerEnd = i + 4;
                sepLen = 4;
                return true;
            }

            if (i + 1 < span.Length &&
                span[i] == '\n' && span[i + 1] == '\n')
            {
                headerEnd = i + 2;
                sepLen = 2;
                return true;
            }
        }

        headerEnd = 0;
        sepLen = 0;
        return false;
    }

    private static async Task<int> ReadSingleByteAsync(Stream s, CancellationToken ct)
    {
        byte[] b = new byte[1];
        await s.ReadExactlyAsync(b, ct);
        return b[0];
    }

    private static bool TryParseHostPort(string input, int defaultPort, out string host, out int port)
    {
        host = "";
        port = defaultPort;
        string trimmed = input.Trim();
        if (string.IsNullOrEmpty(trimmed)) return false;

        if (trimmed.StartsWith('['))
        {
            int end = trimmed.IndexOf(']');
            if (end <= 1) return false;
            host = trimmed[1..end];
            string rest = trimmed[(end + 1)..];
            if (rest.StartsWith(':') && int.TryParse(rest[1..], out int p))
                port = p;
            return port is >= 1 and <= 65535;
        }

        int colon = trimmed.LastIndexOf(':');
        if (colon > 0 && int.TryParse(trimmed[(colon + 1)..], out int parsedPort))
        {
            host = trimmed[..colon];
            port = parsedPort;
            return !string.IsNullOrWhiteSpace(host) && port is >= 1 and <= 65535;
        }

        host = trimmed;
        return true;
    }

    private static async Task WriteHttpErrorAsync(Stream stream, int code, string msg)
    {
        try
        {
            byte[] bytes = Encoding.ASCII.GetBytes($"HTTP/1.1 {code} {msg}\r\nConnection: close\r\n\r\n");
            await stream.WriteAsync(bytes);
            await stream.FlushAsync();
        }
        catch { }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
    }
}

file static class HeaderListExtensions
{
    public static string? FirstOrNullHostValue(this List<(string Key, string Value)> headers)
    {
        foreach (var (k, v) in headers)
        {
            if (k.Equals("Host", StringComparison.OrdinalIgnoreCase))
                return v;
        }
        return null;
    }
}
