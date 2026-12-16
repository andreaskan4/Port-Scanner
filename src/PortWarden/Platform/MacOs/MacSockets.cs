using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using PortWarden.Commands;
using PortWarden.Ports;

namespace PortWarden.Platform.MacOs;

/// <summary>
/// Combines two sources: .NET lists every port on the computer but not who owns it, while lsof knows
/// the owner but, without root, only for your own programs.
/// </summary>
public sealed class MacSockets(ICommandRunner commands, LaunchdServices services) : ISocketSource
{
    public async Task<IReadOnlyList<Socket>> ReadAsync(CancellationToken cancel = default)
    {
        var network = IPGlobalProperties.GetIPGlobalProperties();
        var open = network.GetActiveTcpListeners().Select(e => (Protocol.Tcp, SocketState.Listening, Local: e, Peer: (IPEndPoint?)null))
            .Concat(network.GetActiveUdpListeners().Select(e => (Protocol.Udp, SocketState.Listening, e, (IPEndPoint?)null)))
            .Concat(network.GetActiveTcpConnections().Where(c => c.State == TcpState.Established)
                .Select(c => (Protocol.Tcp, SocketState.Connected, c.LocalEndPoint, (IPEndPoint?)c.RemoteEndPoint)))
            .ToList();

        // lsof reports an error when there's simply nothing to show, so its exit code says little.
        var lsof = await commands.RunAsync("/usr/sbin/lsof", ["-nP", "-iTCP", "-iUDP", "-FpcPn"], cancel: cancel);
        var owners = LsofParser.Parse(lsof.Output).ToLookup(o => (o.Protocol, o.LocalPort, o.PeerPort), o => o.Process);
        var units = await services.NamesByProcessAsync(cancel);

        return open.Select(o =>
        {
            var (protocol, state, local, peer) = o;
            var processes = owners[(protocol, local.Port, peer?.Port ?? 0)].DistinctBy(p => p.Pid).ToList();
            return new Socket(protocol, state, AddressText.Tidy(local.Address.ToString()), local.Port,
                peer is null ? "" : AddressText.Tidy(peer.Address.ToString()), peer?.Port ?? 0, processes,
                processes.Select(p => units.GetValueOrDefault(p.Pid)).FirstOrDefault(u => u is not null));
        }).ToList();
    }
}

/// <summary>Parses lsof's output for programs: one field per line, marked by its first letter.</summary>
public static class LsofParser
{
    public sealed record Owner(Protocol Protocol, int LocalPort, int PeerPort, ProcessRef Process);

    public static IReadOnlyList<Owner> Parse(string output)
    {
        var owners = new List<Owner>();
        int pid = 0;
        string name = "", protocol = "";
        foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var value = line[1..];
            switch (line[0])
            {
                case 'p': int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out pid); break;
                case 'c': name = value.Replace("\\x20", " "); break;
                case 'P': protocol = value; break;
                case 'n':
                    var ends = value.Split("->");
                    if (!AddressText.TryParse(ends[0], out _, out var local)) break;
                    var peer = 0;
                    if (ends.Length > 1) AddressText.TryParse(ends[1], out _, out peer);
                    owners.Add(new Owner(protocol == "UDP" ? Protocol.Udp : Protocol.Tcp, local, peer, new ProcessRef(pid, name)));
                    break;
            }
        }

        return owners;
    }
}
