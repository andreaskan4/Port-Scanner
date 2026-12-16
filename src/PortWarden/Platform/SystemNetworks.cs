using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using PortWarden.Devices;
using PortWarden.Ports;

namespace PortWarden.Platform;

public sealed class SystemNetworks : INetworkList
{
    public string OwnName => Environment.MachineName;

    public IReadOnlyList<LocalNetwork> Find() =>
        NetworkInterface.GetAllNetworkInterfaces()
            // Needing a hardware address leaves out VPNs; needing a router leaves out Docker and virtual machines.
            .Where(i => i.OperationalStatus == OperationalStatus.Up && i.GetPhysicalAddress().GetAddressBytes().Length == 6)
            .SelectMany(i =>
            {
                var properties = i.GetIPProperties();
                var router = properties.GatewayAddresses.Select(g => g.Address)
                    .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any));
                var mac = string.Join(':', i.GetPhysicalAddress().GetAddressBytes().Select(b => b.ToString("x2")));
                return properties.UnicastAddresses
                    .Where(a => router is not null && a.Address.AddressFamily == AddressFamily.InterNetwork
                                                   && a.PrefixLength is >= 8 and <= 30 && NetworkScope.IsPrivate(a.Address))
                    .Select(a => new LocalNetwork(i.Name, a.Address, a.PrefixLength, mac, router!));
            })
            .DistinctBy(n => n.Range)
            .ToList();
}
