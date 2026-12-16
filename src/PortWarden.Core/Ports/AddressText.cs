using System.Globalization;

namespace PortWarden.Ports;

public static class AddressText
{
    /// <summary>Splits forms such as <c>127.0.0.53%lo:53</c>, <c>[fe80::1]%eth0:546</c> and <c>*:80</c>.</summary>
    public static bool TryParse(string text, out string address, out int port)
    {
        address = "";
        port = 0;
        var colon = text.LastIndexOf(':');
        if (colon < 0) return false;

        address = Tidy(text[..colon]);
        return int.TryParse(text.AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out port);
    }

    /// <summary>Drops brackets and the network interface, and shows IPv4 traffic on an IPv6 socket as plain IPv4.</summary>
    public static string Tidy(string address)
    {
        var zone = address.IndexOf('%');
        if (zone >= 0) address = address[..zone];
        address = address.Trim('[', ']');
        return address.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase) && address.Contains('.') ? address[7..] : address;
    }
}
