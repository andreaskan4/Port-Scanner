using System.Net;
using System.Text;
using PortWarden.Devices;
using PortWarden.Platform.Linux;

namespace PortWarden.Tests;

public class DeviceTests
{
    private static readonly IPAddress Tv = IPAddress.Parse("192.168.1.20");

    private static LocalNetwork Network(string address, int prefix) => new("eth0", IPAddress.Parse(address), prefix, "", IPAddress.None);

    [Theory]
    [InlineData("192.168.1.12", 24, "192.168.1.0/24", 253, false)]
    [InlineData("192.168.1.130", 25, "192.168.1.128/25", 125, false)]
    [InlineData("10.20.30.40", 8, "10.20.30.0/24", 253, true)]
    [InlineData("192.168.1.1", 30, "192.168.1.0/30", 1, false)]
    public void Searches_the_right_addresses(string address, int prefix, string range, int count, bool limited)
    {
        var network = Network(address, prefix);
        var others = network.OtherAddresses().ToList();
        Assert.Equal((range, count, limited), (network.Range, others.Count, network.IsLimited));
        Assert.DoesNotContain(IPAddress.Parse(address), others);
    }

    /// <summary>An answer that points back to the question for the owner's name, as real devices send.</summary>
    private static byte[] Answer(IPAddress about, string label)
    {
        var query = Mdns.NameQuery(about);
        query[2] = 0x84;
        query[7] = 1;
        byte[] name = [(byte)label.Length, .. Encoding.UTF8.GetBytes(label), 5, .. "local"u8, 0];
        return [.. query, 0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 60, 0, (byte)name.Length, .. name];
    }

    [Fact]
    public void Reads_the_name_a_device_gives() => Assert.Equal("Living-Room-TV", Mdns.ReadName(Answer(Tv, "Living-Room-TV"), Tv));

    [Fact]
    public void Strips_markup_from_names() => Assert.Equal("bTVb", Mdns.ReadName(Answer(Tv, "<b>TV</b>"), Tv));

    [Fact]
    public void Ignores_a_device_answering_for_another_address() =>
        Assert.Null(Mdns.ReadName(Answer(Tv, "Router"), IPAddress.Parse("192.168.1.66")));

    [Fact]
    public void Survives_damaged_packets()
    {
        var good = Answer(Tv, "TV");
        for (var length = 0; length < good.Length; length++) Assert.Null(Mdns.ReadName(good.AsSpan(0, length), Tv));

        var random = new Random(1);
        for (var i = 0; i < 20_000; i++)
        {
            var bad = good.ToArray();
            for (var n = 0; n < 4; n++) bad[random.Next(bad.Length)] = (byte)random.Next(256);
            Mdns.ReadName(bad, Tv); // must neither throw nor hang
        }

        byte[] circle = [0, 0, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0xC0, 12, 0, 12, 0, 1];
        Assert.Null(Mdns.ReadName(circle, Tv));
    }

    [Fact]
    public void Reads_who_answered()
    {
        var neighbours = IpNeighbours.Parse("""
            [{"dst":"192.168.1.1","lladdr":"c4:0f:a6:00:00:01","state":["REACHABLE"]},
             {"dst":"192.168.1.5","lladdr":"c4:0f:a6:00:00:02","state":["DELAY"]},
             {"dst":"192.168.1.6","state":["FAILED"]},{"dst":"192.168.1.7","state":["INCOMPLETE"]}]
            """);
        Assert.Equal([true, false, false, false], neighbours.Select(n => n.Reachable));
        Assert.Equal([false, true, false, true], neighbours.Select(n => n.Undecided));
        Assert.Empty(IpNeighbours.Parse(""));
    }

    [Theory]
    [InlineData("b8:27:eb:00:00:00", false)]
    [InlineData("da:a1:19:00:00:00", true)]
    public void Recognises_made_up_hardware_addresses(string mac, bool expected) => Assert.Equal(expected, DeviceFinder.IsRandomMac(mac));
}
