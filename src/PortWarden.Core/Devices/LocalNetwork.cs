using System.Net;

namespace PortWarden.Devices;

/// <summary>A network this computer is plugged into or connected to over Wi-Fi.</summary>
public sealed record LocalNetwork(string Interface, IPAddress Address, int PrefixLength, string Mac, IPAddress Router)
{
    // 254 devices covers nearly every home. Searching a huge office network would be slow and unfriendly.
    private const int SmallestPrefix = 24;

    public bool IsLimited => PrefixLength < SmallestPrefix;

    /// <summary>The part of the network that gets searched, such as 192.168.1.0/24.</summary>
    public string Range => $"{FromNumber(First)}/{SearchPrefix}";

    private int SearchPrefix => Math.Max(PrefixLength, SmallestPrefix);
    private uint First => ToNumber(Address) & (uint.MaxValue << (32 - SearchPrefix));

    /// <summary>Every address another device could have, leaving out this computer and the two reserved ones.</summary>
    public IEnumerable<IPAddress> OtherAddresses()
    {
        var size = 1u << (32 - SearchPrefix);
        for (var offset = 1u; offset < size - 1; offset++)
        {
            var address = FromNumber(First + offset);
            if (!address.Equals(Address)) yield return address;
        }
    }

    private static uint ToNumber(IPAddress address) => System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());

    private static IPAddress FromNumber(uint number)
    {
        var bytes = new byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(bytes, number);
        return new IPAddress(bytes);
    }
}
