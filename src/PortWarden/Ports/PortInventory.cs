using System.Net;
using PortWarden.Firewall;
using PortWarden.Platform;

namespace PortWarden.Ports;

/// <summary>Lists what is listening and who is connected, right now.</summary>
public sealed class PortInventory(ISocketSource source, FirewallService firewall)
{
    public async Task<IReadOnlyList<OpenPort>> ListOpenPortsAsync(CancellationToken cancel = default)
    {
        var sockets = await source.ReadAsync(cancel);
        return sockets
            .Where(s => s.State == SocketState.Listening)
            .GroupBy(s => (s.Protocol, s.LocalPort))
            .Select(g => Describe(g.Key.Protocol, g.Key.LocalPort, g.ToList()))
            .OrderBy(p => p.Port).ThenBy(p => p.Protocol)
            .ToList();
    }

    public async Task<IReadOnlyList<Connection>> ListConnectionsAsync(CancellationToken cancel = default)
    {
        var sockets = await source.ReadAsync(cancel);
        var listening = sockets.Where(s => s.State == SocketState.Listening).Select(s => (s.Protocol, s.LocalPort)).ToHashSet();

        return sockets
            .Where(s => s.State == SocketState.Connected)
            .Select(s =>
            {
                // We have no record of who dialled first, but a local port that is listening was almost certainly called.
                var incoming = listening.Contains((s.Protocol, s.LocalPort));
                return new Connection(s.Protocol, incoming, s.LocalAddress, s.LocalPort, s.PeerAddress, s.PeerPort,
                    IPAddress.TryParse(s.PeerAddress, out var ip) && NetworkScope.IsPrivate(ip),
                    incoming ? null : KnownPorts.Find(s.Protocol, s.PeerPort)?.Name,
                    s.Processes, s.Unit);
            })
            .OrderBy(c => c.PeerIsPrivate).ThenBy(c => c.Processes.FirstOrDefault()?.Name).ThenBy(c => c.PeerAddress)
            .ToList();
    }

    private OpenPort Describe(Protocol protocol, int port, List<Socket> sockets)
    {
        var exposure = sockets.Max(s => NetworkScope.ExposureOf(s.LocalAddress));
        var known = KnownPorts.Find(protocol, port);
        var blocked = exposure != Exposure.ThisComputer && firewall.IsBlocked(protocol, port);

        return new OpenPort(protocol, port, exposure,
            sockets.Select(s => s.LocalAddress).Distinct().Order().ToList(),
            sockets.SelectMany(s => s.Processes).DistinctBy(p => p.Pid)
                .Select(p => new ProcessInfo(p.Pid, p.Name, ProcessDetails.Describe(p.Pid), p.Pid == Environment.ProcessId)).ToList(),
            sockets.Select(s => s.Unit).FirstOrDefault(u => u is not null),
            sockets.Select(s => s.Container).FirstOrDefault(c => c is not null),
            known, RiskAssessor.Assess(exposure, known, blocked), blocked);
    }
}
