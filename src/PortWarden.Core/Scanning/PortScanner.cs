using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading.Channels;
using PortWarden.Ports;

namespace PortWarden.Scanning;

public enum PortState { Open, Closed, NoAnswer }

[JsonPolymorphic(TypeDiscriminatorPropertyName = "type")]
[JsonDerivedType(typeof(ScanStarted), "started")]
[JsonDerivedType(typeof(ScanFound), "found")]
[JsonDerivedType(typeof(ScanProgress), "progress")]
[JsonDerivedType(typeof(ScanFinished), "finished")]
[JsonDerivedType(typeof(OwnPortsFinished), "ownPorts")]
public abstract record ScanEvent;
public sealed record ScanStarted(string Address, int Total) : ScanEvent;
public sealed record ScanFound(int Port, string? Name, string? What, string? Banner) : ScanEvent;
public sealed record ScanProgress(int Done) : ScanEvent;
public sealed record ScanFinished(int Open, int Closed, int NoAnswer, double Seconds) : ScanEvent;

/// <summary>
/// A TCP connect scan: try to open a normal connection to each port and see what happens.
/// Accepted means open, refused means closed, and silence usually means a firewall dropped it.
/// </summary>
public sealed class PortScanner
{
    private const int ParallelConnections = 200;
    // Windows can take 2 seconds to report a refusal (see AnswerAtOnce). Giving up earlier would mistake closed for silent.
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromMilliseconds(OperatingSystem.IsWindows() ? 3000 : 800);
    private static readonly TimeSpan BannerTimeout = TimeSpan.FromMilliseconds(900);

    /// <summary>Resolves a name once and only accepts addresses on this computer or a private network.</summary>
    public static async Task<IPAddress> ResolveTargetAsync(string? target, CancellationToken cancel = default)
    {
        target = target?.Trim();
        if (string.IsNullOrEmpty(target)) throw new AppException("Enter the address of the computer to scan.");

        IPAddress[] addresses;
        try
        {
            addresses = IPAddress.TryParse(target, out var literal) ? [literal] : await Dns.GetHostAddressesAsync(target, cancel);
        }
        catch (Exception e) when (e is SocketException or ArgumentException)
        {
            throw new AppException($"Can't find a computer called '{target}'.");
        }

        // Every address has to be private: a name that mixes both isn't clearly yours.
        if (addresses.Length == 0 || !addresses.All(NetworkScope.IsPrivate))
            throw new AppException($"'{target}' is on the internet. This app only scans your own devices and private networks, because scanning other people's computers without permission can be illegal.",
                HttpStatusCode.Forbidden);

        return addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addresses[0];
    }

    public async IAsyncEnumerable<ScanEvent> ScanAsync(IPAddress address, IReadOnlyList<int> ports,
        [EnumeratorCancellation] CancellationToken cancel = default)
    {
        var clock = Stopwatch.StartNew();
        yield return new ScanStarted(address.ToString(), ports.Count);

        // Ends the background work too if the reader stops early.
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        var events = Channel.CreateUnbounded<ScanEvent>();
        int done = 0, open = 0, closed = 0, silent = 0;
        var reportEvery = Math.Max(1, ports.Count / 100);

        var work = Task.Run(async () =>
        {
            Exception? failure = null;
            try
            {
                var options = new ParallelOptions { MaxDegreeOfParallelism = ParallelConnections, CancellationToken = stop.Token };
                await Parallel.ForEachAsync(ports, options, async (port, token) =>
                {
                    var (state, banner) = await ProbeAsync(address, port, token);
                    if (state == PortState.Open)
                    {
                        Interlocked.Increment(ref open);
                        var known = KnownPorts.Find(Protocol.Tcp, port);
                        events.Writer.TryWrite(new ScanFound(port, known?.Name, known?.What, banner));
                    }
                    else if (state == PortState.Closed) Interlocked.Increment(ref closed);
                    else Interlocked.Increment(ref silent);

                    var count = Interlocked.Increment(ref done);
                    if (count % reportEvery == 0) events.Writer.TryWrite(new ScanProgress(count));
                });
            }
            catch (Exception e) { failure = e; }
            finally { events.Writer.Complete(failure); }
        }, CancellationToken.None);

        try
        {
            await foreach (var item in events.Reader.ReadAllAsync(cancel)) yield return item;
        }
        finally
        {
            await stop.CancelAsync();
            await work;
        }

        yield return new ScanFinished(open, closed, silent, Math.Round(clock.Elapsed.TotalSeconds, 1));
    }

    private static async Task<(PortState, string? Banner)> ProbeAsync(IPAddress address, int port, CancellationToken cancel)
    {
        using var socket = new System.Net.Sockets.Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        if (OperatingSystem.IsWindows()) AnswerAtOnce(socket);
        using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel))
        {
            deadline.CancelAfter(ConnectTimeout);
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, port), deadline.Token);
            }
            catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
            {
                return (PortState.NoAnswer, null);
            }
            catch (SocketException e)
            {
                return (e.SocketErrorCode == SocketError.ConnectionRefused ? PortState.Closed : PortState.NoAnswer, null);
            }
        }

        // When scanning itself, a device can pick the very port it's trying as its own end and so connect to itself.
        if (Equals(socket.LocalEndPoint, socket.RemoteEndPoint)) return (PortState.Closed, null);

        return (PortState.Open, await ReadBannerAsync(socket, cancel));
    }

    /// <summary>When a port refuses, Windows tries again a few times before saying so. This asks it not to, so scans are quicker.</summary>
    [SupportedOSPlatform("windows")]
    private static void AnswerAtOnce(System.Net.Sockets.Socket socket)
    {
        const int initialRetransmission = unchecked((int)0x98000011); // SIO_TCP_INITIAL_RTO
        byte[] usualWaitNoRetries = [0xFF, 0xFF, 0xFE, 0];
        try
        {
            socket.IOControl(initialRetransmission, usualWaitNoRetries, null);
        }
        catch (SocketException)
        {
            // An older Windows. The scan still works, only slower.
        }
    }

    /// <summary>Many services introduce themselves. Web servers wait to be asked, so ask if nothing arrives.</summary>
    private static async Task<string?> ReadBannerAsync(System.Net.Sockets.Socket socket, CancellationToken cancel)
    {
        var buffer = new byte[1024];
        var read = socket.ReceiveAsync(buffer, SocketFlags.None, cancel).AsTask();
        try
        {
            if (await Task.WhenAny(read, Task.Delay(BannerTimeout, cancel)) != read)
            {
                await socket.SendAsync(Encoding.ASCII.GetBytes("HEAD / HTTP/1.0\r\n\r\n"), SocketFlags.None, cancel);
                if (await Task.WhenAny(read, Task.Delay(BannerTimeout, cancel)) != read)
                {
                    socket.Dispose();
                    await read.ContinueWith(static t => _ = t.Exception, TaskScheduler.Default);
                    cancel.ThrowIfCancellationRequested();
                    return null;
                }
            }

            return CleanBanner(buffer.AsSpan(0, await read));
        }
        catch (SocketException)
        {
            return null;
        }
    }

    /// <summary>Banners come from whatever is on the other end, so keep printable characters and a sensible length only.</summary>
    public static string? CleanBanner(ReadOnlySpan<byte> bytes)
    {
        var lines = Encoding.Latin1.GetString(bytes).Split('\n')
            .Select(line => new string(line.Where(c => c is >= ' ' and <= '~').ToArray()).Trim())
            .Where(line => line.Length > 0).ToList();
        if (lines.Count == 0) return null;

        // For web servers the Server header says more than the status line.
        var server = lines.FirstOrDefault(l => l.StartsWith("Server:", StringComparison.OrdinalIgnoreCase));
        var banner = lines[0].StartsWith("HTTP/") && server is not null ? $"{lines[0]}, {server}" : lines[0];
        return banner.Length > 160 ? banner[..160] + "…" : banner;
    }
}
