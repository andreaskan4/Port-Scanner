using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace PortWarden.Devices;

/// <summary>
/// For systems such as Android that hide their list of nearby devices. It tries to connect to each address
/// and looks at how that goes: an answer of any kind, even "no", means someone is there. When nobody is, the
/// system gives up after about 3 seconds. A connection still hanging after that has reached a device that keeps quiet.
/// </summary>
public sealed class ProbedNeighbours : INeighbourTable
{
    private const int Port = 443;
    private static readonly TimeSpan SilentAfter = TimeSpan.FromSeconds(5);

    private enum Presence { Unknown, Answered, Silent, Absent }

    private ConcurrentDictionary<IPAddress, Presence> _results = new();

    public void Prepare(IReadOnlyList<IPAddress> addresses)
    {
        // A fresh list for each search, so answers to an old one can't end up in it.
        var results = new ConcurrentDictionary<IPAddress, Presence>(addresses.Select(a => KeyValuePair.Create(a, Presence.Unknown)));
        _results = results;
        foreach (var address in addresses) _ = ProbeAsync(address, results);
    }

    public Task<IReadOnlyList<Neighbour>> ReadAsync(CancellationToken cancel = default)
    {
        var results = _results.ToList();
        var unfinished = results.Any(r => r.Value == Presence.Unknown);
        // Some guest networks and virtual machines swallow everything, which makes empty addresses look like
        // silent devices. When that's most of the network, silence says nothing. Wait for all of it to judge.
        var silenceCounts = !unfinished && results.Count(r => r.Value == Presence.Silent) <= results.Count / 2;
        return Task.FromResult<IReadOnlyList<Neighbour>>(results.Select(r => new Neighbour(r.Key.ToString(), "",
            r.Value == Presence.Answered || (r.Value == Presence.Silent && silenceCounts),
            r.Value == Presence.Unknown || (r.Value == Presence.Silent && unfinished))).ToList());
    }

    private static async Task ProbeAsync(IPAddress address, ConcurrentDictionary<IPAddress, Presence> results)
    {
        using var deadline = new CancellationTokenSource(SilentAfter);
        using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(new IPEndPoint(address, Port), deadline.Token);
            results[address] = Presence.Answered;
        }
        catch (OperationCanceledException)
        {
            results[address] = Presence.Silent;
        }
        catch (SocketException e)
        {
            results[address] = e.SocketErrorCode is SocketError.ConnectionRefused or SocketError.ConnectionReset ? Presence.Answered : Presence.Absent;
        }
    }
}
