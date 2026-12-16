using System.Net;
using PortWarden.Ports;
using PortWarden.Storage;

namespace PortWarden.Tests;

public class RiskTests
{
    [Theory]
    [InlineData(Exposure.ThisComputer, 6379, false, RiskLevel.Low)]
    [InlineData(Exposure.AllNetworks, 6379, false, RiskLevel.High)]
    [InlineData(Exposure.OneNetwork, 6379, false, RiskLevel.High)]
    [InlineData(Exposure.AllNetworks, 6379, true, RiskLevel.Low)]
    [InlineData(Exposure.AllNetworks, 22, false, RiskLevel.Medium)]
    [InlineData(Exposure.AllNetworks, 40123, false, RiskLevel.Medium)]
    public void Rating_depends_on_reach_and_service(Exposure exposure, int port, bool blocked, RiskLevel expected) =>
        Assert.Equal(expected, RiskAssessor.Assess(exposure, KnownPorts.Find(Protocol.Tcp, port), blocked).Level);

    [Theory]
    [InlineData("*", Exposure.AllNetworks)]
    [InlineData("0.0.0.0", Exposure.AllNetworks)]
    [InlineData("::", Exposure.AllNetworks)]
    [InlineData("127.0.0.53", Exposure.ThisComputer)]
    [InlineData("::1", Exposure.ThisComputer)]
    [InlineData("192.168.1.12", Exposure.OneNetwork)]
    public void Exposure_follows_the_listening_address(string address, Exposure expected) =>
        Assert.Equal(expected, NetworkScope.ExposureOf(address));

    [Theory]
    [InlineData("10.1.2.3", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.32.0.1", false)]
    [InlineData("192.168.0.1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("::ffff:8.8.8.8", false)]
    [InlineData("fd00::1", true)]
    [InlineData("2606:4700::1111", false)]
    public void Knows_private_addresses(string address, bool expected) =>
        Assert.Equal(expected, NetworkScope.IsPrivate(IPAddress.Parse(address)));

    [Fact]
    public void Baseline_reports_new_gone_and_more_exposed_ports()
    {
        static BaselinePort Port(int number, Exposure exposure) => new(Protocol.Tcp, number, exposure, null);
        var baseline = new Baseline(DateTimeOffset.Now, [Port(22, Exposure.AllNetworks), Port(5432, Exposure.ThisComputer), Port(80, Exposure.AllNetworks)]);

        var changes = BaselineStore.Compare(baseline, [Port(5432, Exposure.AllNetworks), Port(80, Exposure.ThisComputer), Port(4444, Exposure.AllNetworks)]);

        Assert.Equal([4444], changes.Opened.Select(p => p.Port));
        Assert.Equal([22], changes.Closed.Select(p => p.Port));
        Assert.Equal([5432], changes.MoreExposed.Select(p => p.Port));
    }
}
