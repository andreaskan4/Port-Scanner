using System.Text;
using PortWarden.Firewall;
using PortWarden.Platform.Windows;
using PortWarden.Ports;
using PortWarden.Services;

#pragma warning disable CA1416 // These parts only build text or read bytes, which works on every system.

namespace PortWarden.Tests;

public class WindowsTests
{
    private static byte[] Table(params byte[][] rows) => [(byte)rows.Length, 0, 0, 0, .. rows.SelectMany(r => r)];

    [Fact]
    public void Reads_the_tcp_table()
    {
        byte[] listening = [2, 0, 0, 0, 0, 0, 0, 0, 0x1F, 0x90, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xD2, 4, 0, 0];
        byte[] connected = [5, 0, 0, 0, 192, 168, 1, 12, 0xC0, 0, 0, 0, 8, 8, 8, 8, 1, 0xBB, 0, 0, 7, 0, 0, 0];
        byte[] closing = [11, .. new byte[23]];

        var rows = SocketTables.ReadTcp4(Table(listening, connected, closing)).ToList();

        Assert.Equal([
            new(Protocol.Tcp, SocketState.Listening, "0.0.0.0", 8080, "", 0, 1234),
            new SocketTables.Row(Protocol.Tcp, SocketState.Connected, "192.168.1.12", 49152, "8.8.8.8", 443, 7),
        ], rows);
    }

    [Fact]
    public void Reads_the_ipv6_tables()
    {
        byte[] loopback = [.. new byte[15], 1];
        byte[] tcp = [.. loopback, 0, 0, 0, 0, 0x15, 0x38, 0, 0, .. new byte[24], 2, 0, 0, 0, 9, 0, 0, 0];
        byte[] udp = [.. new byte[16], 0, 0, 0, 0, 0x14, 0xE9, 0, 0, 5, 0, 0, 0];

        Assert.Equal(new(Protocol.Tcp, SocketState.Listening, "::1", 5432, "", 0, 9), Assert.Single(SocketTables.ReadTcp6(Table(tcp))));
        Assert.Equal(new(Protocol.Udp, SocketState.Listening, "::", 5353, "", 0, 5), Assert.Single(SocketTables.ReadUdp6(Table(udp))));
    }

    [Fact]
    public void Survives_a_table_that_is_cut_short() => Assert.Empty(SocketTables.ReadTcp4([200, 0, 0, 0, 1, 2, 3]));

    [Fact]
    public void Allowing_one_port_blocks_the_ranges_around_it()
    {
        var script = WindowsFirewall.ToScript(new FirewallRules(FirewallMode.AllowChosen, [], [new(Protocol.Tcp, 22)]));
        Assert.Contains("-Protocol TCP -LocalPort @('1-21', '23-65535')", script);
        Assert.Contains("-Protocol UDP -LocalPort @('1-67', '69-545', '547-65535')", script);
    }

    [Fact]
    public void No_rules_only_removes_the_old_ones()
    {
        var script = WindowsFirewall.ToScript(FirewallRules.None);
        Assert.DoesNotContain("New-NetFirewallRule", script);
        Assert.Contains("foreach ($rule in $old)", script);
    }

    [Theory]
    [InlineData(FirewallMode.BlockChosen)]
    [InlineData(FirewallMode.AllowChosen)]
    public void Never_removes_rules_without_naming_them(FirewallMode mode)
    {
        // Without a name, Remove-NetFirewallRule deletes every firewall rule on the computer.
        var script = WindowsFirewall.ToScript(new FirewallRules(mode, [new(Protocol.Tcp, 80)], []));
        Assert.Equal(script.Split("Remove-NetFirewallRule").Length, script.Split("Remove-NetFirewallRule -Name $rule.Name").Length);
        Assert.DoesNotContain("| Remove-NetFirewallRule", script);
    }

    [Theory]
    [InlineData("svc'; Stop-Computer #")]
    [InlineData("svc’; Stop-Computer")]
    [InlineData("*")]
    public async Task Odd_service_names_never_reach_powershell(string name)
    {
        if (!OperatingSystem.IsWindows()) Assert.Skip("Looks up real Windows services.");
        await Assert.ThrowsAsync<AppException>(() => new WindowsServices(null!).RunAsync(name, ServiceAction.Start));
    }

    [Fact]
    public void Scripts_are_encoded_the_way_powershell_expects() =>
        Assert.Contains("Start-Service", Encoding.Unicode.GetString(Convert.FromBase64String(WindowsElevation.Encode("Start-Service"))));

    [Fact]
    public void Reads_the_neighbour_table()
    {
        static byte[] Row(byte host, byte state, byte macLength) =>
            [2, 0, 0, 0, 192, 168, 1, host, .. new byte[32], 0xC4, 0x0F, 0xA6, 1, 2, 3, .. new byte[26], macLength, 0, 0, 0, state, 0, 0, 0, .. new byte[8]];

        var neighbours = WindowsNeighbours.Parse([2, 0, 0, 0, 0, 0, 0, 0, .. Row(1, 5, 6), .. Row(9, 1, 0)]);

        Assert.Equal([new("192.168.1.1", "c4:0f:a6:01:02:03", true, false), new("192.168.1.9", "", false, true)], neighbours);
    }
}
