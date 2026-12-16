using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PortWarden.Devices;
using PortWarden.Firewall;
using PortWarden.Platform;
using PortWarden.Ports;
using PortWarden.Storage;

namespace PortWarden.Tests;

/// <summary>Uses the real system it runs on, so running these on Windows, macOS and Linux checks all three versions.</summary>
public sealed class ThisComputerTests : IDisposable
{
    private readonly AppFiles _files = new(Directory.CreateTempSubdirectory("portwarden-test").FullName);
    private readonly ServiceProvider _services;

    public ThisComputerTests() => _services = new ServiceCollection().AddLogging(l => l.ClearProviders()).AddPlatform().AddSingleton(_files)
        .AddSingleton<FirewallService>().AddSingleton<PortInventory>().BuildServiceProvider();

    public void Dispose()
    {
        _services.Dispose();
        Directory.Delete(_files.Directory, recursive: true);
    }

    [Fact]
    public async Task Sees_its_own_ports_and_connections()
    {
        using var tcp = new TcpListener(IPAddress.Loopback, 0);
        tcp.Start();
        var tcpPort = ((IPEndPoint)tcp.LocalEndpoint).Port;
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Any, 0));
        var udpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, tcpPort, TestContext.Current.CancellationToken);

        var inventory = _services.GetRequiredService<PortInventory>();
        var ports = await inventory.ListOpenPortsAsync(TestContext.Current.CancellationToken);

        var mine = ports.Single(p => p.Protocol == Protocol.Tcp && p.Port == tcpPort);
        Assert.Equal(Exposure.ThisComputer, mine.Exposure);
        Assert.True(Assert.Single(mine.Processes).IsThisApp);
        Assert.Equal(Exposure.AllNetworks, ports.Single(p => p.Protocol == Protocol.Udp && p.Port == udpPort).Exposure);

        var connections = await inventory.ListConnectionsAsync(TestContext.Current.CancellationToken);
        Assert.Contains(connections, c => !c.Incoming && c.PeerPort == tcpPort);
        Assert.Contains(connections, c => c.Incoming && c.LocalPort == tcpPort);
    }

    [Fact]
    public async Task Lists_services_and_neighbours()
    {
        // A Mac can have no added services, and a test machine no neighbours, so this only checks that reading them works.
        var services = await _services.GetRequiredService<IServiceManager>().ListAsync(TestContext.Current.CancellationToken);
        if (!OperatingSystem.IsMacOS()) Assert.Contains(services, s => s.Running);
        Assert.NotNull(await _services.GetRequiredService<INeighbourTable>().ReadAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>Changes the real firewall, so it only runs when asked to, on computers made for testing.</summary>
    [Fact]
    public async Task Loads_and_removes_real_firewall_rules()
    {
        if (Environment.GetEnvironmentVariable("PORTWARDEN_TEST_FIREWALL") != "1") Assert.Skip("Set PORTWARDEN_TEST_FIREWALL=1 and run as administrator to include this.");
        var firewall = _services.GetRequiredService<FirewallService>();
        try
        {
            await firewall.ChangeAsync(r => r.With(new PortRule(Protocol.Tcp, 49999), true).With(new PortRule(Protocol.Udp, 49999), true));
            Assert.True(firewall.IsBlocked(Protocol.Tcp, 49999));
            await firewall.ChangeAsync(r => r with { Mode = FirewallMode.AllowChosen, Allowed = [new(Protocol.Tcp, 22)] });
        }
        finally
        {
            await firewall.ChangeAsync(_ => FirewallRules.None);
        }
    }
}
