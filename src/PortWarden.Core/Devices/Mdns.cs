using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace PortWarden.Devices;

/// <summary>
/// The little bit of multicast DNS needed to ask a device "what's the name for your address?".
/// Phones, printers, TVs and computers often answer, even when the router doesn't know their name.
/// </summary>
public static class Mdns
{
    public const int Port = 5353;
    private const ushort TypePtr = 12, ClassInternet = 1;

    public static byte[] NameQuery(IPAddress address)
    {
        var packet = new List<byte> { 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 }; // header: one question
        foreach (var label in ReverseName(address).Split('.'))
        {
            packet.Add((byte)label.Length);
            packet.AddRange(Encoding.ASCII.GetBytes(label));
        }

        packet.AddRange([0, 0, (byte)TypePtr, 0, (byte)ClassInternet]);
        return [.. packet];
    }

    /// <summary>
    /// Reads the name out of an answer. Anything on the network can send one, so malformed packets, and
    /// devices answering for an address that isn't theirs, give null.
    /// </summary>
    public static string? ReadName(ReadOnlySpan<byte> packet, IPAddress sender)
    {
        if (packet.Length < 12 || (packet[2] & 0x80) == 0) return null;
        int questions = BinaryPrimitives.ReadUInt16BigEndian(packet[4..]), answers = BinaryPrimitives.ReadUInt16BigEndian(packet[6..]);
        var position = 12;

        for (var i = 0; i < questions; i++)
        {
            if (ReadDomain(packet, ref position) is null) return null;
            position += 4;
        }

        for (var i = 0; i < answers; i++)
        {
            var owner = ReadDomain(packet, ref position);
            if (owner is null || position + 10 > packet.Length) return null;
            var type = BinaryPrimitives.ReadUInt16BigEndian(packet[position..]);
            var length = BinaryPrimitives.ReadUInt16BigEndian(packet[(position + 8)..]);
            position += 10;
            if (position + length > packet.Length) return null;

            if (type == TypePtr && owner.Equals(ReverseName(sender), StringComparison.OrdinalIgnoreCase))
            {
                var start = position;
                return CleanName(ReadDomain(packet, ref start));
            }

            position += length;
        }

        return null;
    }

    /// <summary>Shortens "Living-Room-TV.local." to "Living-Room-TV" and drops characters that don't belong in a name.</summary>
    public static string? CleanName(string? name)
    {
        if (name is null) return null;
        name = new string(name.Where(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.' or ' ' or '\'').Take(100).ToArray()).Trim('.', ' ');
        foreach (var suffix in new[] { ".local", ".lan", ".home", ".home.arpa", ".localdomain" })
            if (name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) name = name[..^suffix.Length];
        return name.Length == 0 ? null : name;
    }

    private static string ReverseName(IPAddress address) => string.Join('.', address.GetAddressBytes().Reverse()) + ".in-addr.arpa";

    private static string? ReadDomain(ReadOnlySpan<byte> packet, ref int position)
    {
        var labels = new List<string>();
        int current = position, jumps = 0;
        while (current < packet.Length)
        {
            var length = packet[current];
            if (length == 0)
            {
                if (jumps == 0) position = current + 1;
                return string.Join('.', labels);
            }

            if ((length & 0xC0) == 0xC0)
            {
                // A pointer to a name earlier in the packet. The limit stops pointers that go round in circles.
                if (current + 1 >= packet.Length || ++jumps > 10) return null;
                if (jumps == 1) position = current + 2;
                current = ((length & 0x3F) << 8) | packet[current + 1];
                continue;
            }

            if (length > 63 || current + 1 + length > packet.Length || labels.Count > 40) return null;
            labels.Add(Encoding.UTF8.GetString(packet.Slice(current + 1, length)));
            current += 1 + length;
        }

        return null;
    }
}
