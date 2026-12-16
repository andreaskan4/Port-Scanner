using System.Net;
using Android.Content;
using Android.Net;
using Android.OS;
using Java.Net;
using PortWarden.Devices;

namespace PortWarden.Mobile;

/// <summary>Asks Android which Wi-Fi or cable networks the phone is on. Mobile data isn't a network of your own, so it's left out.</summary>
public sealed class PhoneNetworks(Context context) : INetworkList
{
    public string OwnName => Build.Model ?? "This phone";

    public IReadOnlyList<LocalNetwork> Find()
    {
        var manager = (ConnectivityManager)context.GetSystemService(Context.ConnectivityService)!;
#pragma warning disable CA1422 // The newer way only reports changes as they happen; this asks once, which is all a search needs.
        var networks = manager.GetAllNetworks();
#pragma warning restore CA1422
        return networks.SelectMany(network => Describe(manager, network)).DistinctBy(n => n.Range).ToList();
    }

    private static IEnumerable<LocalNetwork> Describe(ConnectivityManager manager, Network network)
    {
        var abilities = manager.GetNetworkCapabilities(network);
        if (abilities is null || abilities.HasTransport(TransportType.Vpn)
            || !(abilities.HasTransport(TransportType.Wifi) || abilities.HasTransport(TransportType.Ethernet))) yield break;

        var link = manager.GetLinkProperties(network);
        if (link is null) yield break;
        var router = link.Routes.Where(r => r.IsDefaultRoute).Select(r => ToIpv4(r.Gateway)).FirstOrDefault(g => g is not null && !g.Equals(IPAddress.Any));

        foreach (var own in link.LinkAddresses)
            if (ToIpv4(own.Address) is { } address && own.PrefixLength is >= 8 and <= 30 && Ports.NetworkScope.IsPrivate(address))
                yield return new LocalNetwork(link.InterfaceName ?? "", address, own.PrefixLength, "", router ?? IPAddress.None);
    }

    private static IPAddress? ToIpv4(InetAddress? address) => address is Inet4Address && address.GetAddress() is { } bytes ? new IPAddress(bytes) : null;
}
