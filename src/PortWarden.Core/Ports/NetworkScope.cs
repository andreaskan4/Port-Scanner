using System.Net;
using System.Net.Sockets;

namespace PortWarden.Ports;

/// <summary>Answers "how far away is this address?" questions.</summary>
public static class NetworkScope
{
    public static Exposure ExposureOf(string address)
    {
        if (address is "*" or "0.0.0.0" or "::") return Exposure.AllNetworks;
        return IPAddress.TryParse(address, out var ip) && IPAddress.IsLoopback(ip)
            ? Exposure.ThisComputer
            : Exposure.OneNetwork;
    }

    /// <summary>True for loopback, private (RFC 1918), link-local and IPv6 unique-local addresses.</summary>
    public static bool IsPrivate(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address)) return true;
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return address.IsIPv6LinkLocal || address.IsIPv6UniqueLocal;

        var b = address.GetAddressBytes();
        return b[0] == 10
               || (b[0] == 172 && b[1] is >= 16 and <= 31)
               || (b[0] == 192 && b[1] == 168)
               || (b[0] == 169 && b[1] == 254);
    }
}
