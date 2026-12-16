using PortWarden.Platform.Linux;
using PortWarden.Ports;

namespace PortWarden.Tests;

public class SsParserTests
{
    [Fact]
    public void Reads_protocol_port_processes_and_owner()
    {
        const string output = """
            udp UNCONN 0      0      [fe80::fa7e]%enp4s0:546 [::]:* ino:21342 sk:501d cgroup:/system.slice/NetworkManager.service v6only:1 <-> cgroup:/system.slice/NetworkManager.service
            tcp LISTEN 0      511    0.0.0.0:80  0.0.0.0:* users:(("nginx",pid=12,fd=6),("nginx",pid=13,fd=6)) uid:33 ino:1 sk:1 cgroup:/system.slice/nginx.service
            """;

        var sockets = SsParser.Parse(output);

        Assert.Equal(2, sockets.Count);
        Assert.Equal((Protocol.Udp, 546, "fe80::fa7e"), (sockets[0].Protocol, sockets[0].LocalPort, sockets[0].LocalAddress));
        Assert.Empty(sockets[0].Processes);
        Assert.Equal("NetworkManager.service", sockets[0].Unit);
        Assert.Equal([12, 13], sockets[1].Processes.Select(p => p.Pid));
        Assert.Equal("nginx", sockets[1].Processes[0].Name);
    }

    [Theory]
    [InlineData("127.0.0.53%lo:53", "127.0.0.53", 53)]
    [InlineData("*:8080", "*", 8080)]
    [InlineData("[::1]:631", "::1", 631)]
    [InlineData("[ff02::c]%enp4s0:3702", "ff02::c", 3702)]
    [InlineData("[::ffff:127.0.0.1]:46061", "127.0.0.1", 46061)]
    public void Reads_every_address_style(string text, string address, int port)
    {
        Assert.True(AddressText.TryParse(text, out var actualAddress, out var actualPort));
        Assert.Equal((address, port), (actualAddress, actualPort));
    }

    [Fact]
    public void Ignores_lines_it_does_not_understand() => Assert.Empty(SsParser.Parse("\nnonsense\ntcp LISTEN 0\n"));

    [Fact]
    public void Desktop_apps_and_containers_are_not_system_services()
    {
        Assert.Null(SsParser.UnitFromCgroup("/user.slice/user-1000.slice/user@1000.service/session.slice/gvfs-daemon.service"));
        var container = "/system.slice/docker-" + new string('a', 64) + ".scope";
        Assert.Null(SsParser.UnitFromCgroup(container));
        Assert.Equal("aaaaaaaaaaaa", SsParser.ContainerFromCgroup(container));
    }
}
