using PortWarden.Firewall;
using PortWarden.Platform.MacOs;
using PortWarden.Ports;

namespace PortWarden.Tests;

public class MacTests
{
    [Fact]
    public void Reads_lsof_output()
    {
        var owners = LsofParser.Parse("p81\ncnginx\nf6\nPTCP\nn*:8080\nf7\nPTCP\nn127.0.0.1:8080->127.0.0.1:50123\np90\ncmDNS\\x20Tool\nf3\nPUDP\nn[::1]:5353\nn*:*\n");
        Assert.Equal([
            new(Protocol.Tcp, 8080, 0, new ProcessRef(81, "nginx")),
            new(Protocol.Tcp, 8080, 50123, new ProcessRef(81, "nginx")),
            new(Protocol.Udp, 5353, 0, new ProcessRef(90, "mDNS Tool")),
        ], owners);
    }

    [Fact]
    public void Reads_the_arp_table_and_fills_in_zeros()
    {
        var neighbours = ArpNeighbours.Parse("""
            ? (192.168.1.1) at c4:f:a6:1:2:3 on en0 ifscope [ethernet]
            ? (192.168.1.7) at (incomplete) on en0 ifscope [ethernet]
            """);
        Assert.Equal([new("192.168.1.1", "c4:0f:a6:01:02:03", true, false), new("192.168.1.7", "", false, true)], neighbours);
    }

    [Fact]
    public void Strict_mode_blocks_around_allowed_ports_and_lets_answers_in()
    {
        var script = PfFirewall.ToScript(new FirewallRules(FirewallMode.AllowChosen, [], [new(Protocol.Tcp, 22)]));
        Assert.Contains("proto tcp from any to any port { 1:21, 23:65535 } flags S/SA", script);
        Assert.Contains("pass out on ! lo0 proto udp all keep state", script);
    }

    [Theory]
    [InlineData("<key>RunAtLoad</key><true/>", true)]
    [InlineData("<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>", true)]
    [InlineData("<key>RunAtLoad</key><false/>", false)]
    public void Reads_service_files(string setting, bool starts)
    {
        var job = LaunchdServices.ParseJob($"""
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict><key>Label</key><string>homebrew.mxcl.nginx</string>{setting}</dict></plist>
            """, "/x.plist", "gui/501");
        Assert.Equal(("homebrew.mxcl.nginx", starts), (job?.Label, job?.StartsItself));
    }

    [Fact]
    public void Reads_launchctl_output()
    {
        Assert.Equal(412, LaunchdServices.ParsePid("gui/501/x = {\n\tactive count = 1\n\tstate = running\n\n\tpid = 412\n}"));
        Assert.Null(LaunchdServices.ParsePid("state = not running"));
        Assert.Equal(["a.b", "c.d"], LaunchdServices.ParseDisabled("{\n\t\"a.b\" => disabled\n\t\"e.f\" => enabled\n\t\"c.d\" => true\n\t\"g.h\" => false\n}").Order());
    }

    [Fact]
    public async Task Quoting_keeps_shell_tricks_as_plain_text()
    {
        if (OperatingSystem.IsWindows()) Assert.Skip("Needs a Unix shell.");
        const string nasty = "a'b $(id) `id` \"; echo c\\\n*";
        var result = await new PortWarden.Commands.CommandRunner().RunAsync("/bin/sh", ["-c", "printf %s " + MacElevation.Quote(nasty)], cancel: TestContext.Current.CancellationToken);
        Assert.Equal(nasty, result.Output);
    }
}
