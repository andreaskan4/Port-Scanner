using System.Net;
using System.Net.Sockets;
using System.Text;
using PortWarden.Devices;
using PortWarden.Ports;
using PortWarden.Scanning;

namespace PortWarden.Tests;

public class ScannerTests
{
    [Fact]
    public void Reads_lists_and_ranges() => Assert.Equal([22, 80, 81, 82], PortSpec.Parse("80-82, 22,81"));

    [Fact]
    public void Knows_the_word_all() => Assert.Equal(65535, PortSpec.Parse("all").Count);

    [Theory]
    [InlineData("0")]
    [InlineData("65536")]
    [InlineData("90-80")]
    [InlineData("1-2-3")]
    [InlineData("ssh")]
    [InlineData("-5")]
    [InlineData(",")]
    public void Rejects_bad_ports(string text) => Assert.Throws<AppException>(() => PortSpec.Parse(text));

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("2606:4700::1111")]
    [InlineData("")]
    public async Task Refuses_targets_on_the_internet(string target) =>
        await Assert.ThrowsAsync<AppException>(() => PortScanner.ResolveTargetAsync(target, TestContext.Current.CancellationToken));

    [Fact]
    public async Task Finds_an_open_port_and_reads_its_banner()
    {
        using var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        var port = ((IPEndPoint)server.LocalEndpoint).Port;
        var answer = Task.Run(async () =>
        {
            using var client = await server.AcceptTcpClientAsync(TestContext.Current.CancellationToken);
            await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes("SSH-2.0-Test?\u001b[31m\r\n"), TestContext.Current.CancellationToken);
        }, TestContext.Current.CancellationToken);
        using var unused = new TcpListener(IPAddress.Loopback, 0);
        unused.Start();
        var closedPort = ((IPEndPoint)unused.LocalEndpoint).Port;
        unused.Stop();

        var events = new List<ScanEvent>();
        await foreach (var item in new PortScanner().ScanAsync(IPAddress.Loopback, [port, closedPort], TestContext.Current.CancellationToken)) events.Add(item);
        await answer;

        var found = Assert.Single(events.OfType<ScanFound>());
        Assert.Equal((port, "SSH-2.0-Test?[31m"), (found.Port, found.Banner));
        var finished = Assert.IsType<ScanFinished>(events[^1]);
        Assert.Equal((1, 1, 0), (finished.Open, finished.Closed, finished.NoAnswer));
    }

    [Fact]
    public async Task A_silent_service_is_still_reported_as_open()
    {
        using var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        var port = ((IPEndPoint)server.LocalEndpoint).Port;

        var events = new List<ScanEvent>();
        await foreach (var item in new PortScanner().ScanAsync(IPAddress.Loopback, [port], TestContext.Current.CancellationToken)) events.Add(item);

        Assert.Null(Assert.Single(events.OfType<ScanFound>()).Banner);
    }

    [Fact]
    public async Task Own_port_scan_tells_local_ports_from_reachable_ones()
    {
        // On Linux and Windows every 127.x.x.x address is this computer, so 127.0.0.2 can play the network address.
        if (OperatingSystem.IsMacOS()) Assert.Skip("macOS only has 127.0.0.1.");
        using var local = new TcpListener(IPAddress.Loopback, 0);
        using var open = new TcpListener(IPAddress.Any, 0);
        local.Start();
        open.Start();
        int localPort = ((IPEndPoint)local.LocalEndpoint).Port, openPort = ((IPEndPoint)open.LocalEndpoint).Port;

        var events = new List<ScanEvent>();
        await foreach (var item in new OwnPortScan(new PortScanner()).RunAsync(IPAddress.Parse("127.0.0.2"), [localPort, openPort], TestContext.Current.CancellationToken)) events.Add(item);

        var ports = Assert.IsType<OwnPortsFinished>(events[^1]).Ports.ToDictionary(p => p.Port, p => p.Exposure);
        Assert.Equal((Exposure.ThisComputer, Exposure.OneNetwork), (ports[localPort], ports[openPort]));
        Assert.Equal(4, events.OfType<ScanProgress>().Max(p => p.Done));
    }

    [Fact]
    public async Task A_refused_connection_still_means_someone_is_there()
    {
        INeighbourTable table = new ProbedNeighbours();
        table.Prepare([IPAddress.Loopback]);
        for (var i = 0; i < 60 && (await table.ReadAsync(TestContext.Current.CancellationToken))[0].Undecided; i++) await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.Equal(new Neighbour("127.0.0.1", "", true, false), Assert.Single(await table.ReadAsync(TestContext.Current.CancellationToken)));
    }
}
