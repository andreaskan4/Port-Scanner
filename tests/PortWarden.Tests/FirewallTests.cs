using System.Diagnostics;
using PortWarden.Firewall;
using PortWarden.Platform;
using PortWarden.Platform.Linux;
using PortWarden.Ports;
using PortWarden.Storage;

namespace PortWarden.Tests;

public class FirewallTests
{
    private static PortRule Tcp(int port) => new(Protocol.Tcp, port);

    [Fact]
    public void Blocking_and_allowing_edit_the_list_for_the_current_mode()
    {
        var rules = FirewallRules.None.With(Tcp(80), block: true).With(Tcp(80), block: true);
        Assert.True(rules.Blocks(Protocol.Tcp, 80));
        Assert.False(rules.Blocks(Protocol.Udp, 80));
        Assert.Single(rules.Blocked);
        Assert.True(rules.With(Tcp(80), block: false).IsEmpty);

        var strict = rules with { Mode = FirewallMode.AllowChosen };
        Assert.True(strict.Blocks(Protocol.Tcp, 22));
        Assert.False(strict.With(Tcp(22), block: false).Blocks(Protocol.Tcp, 22));
        Assert.False(strict.Blocks(Protocol.Udp, 68));
    }

    [Fact]
    public async Task Nothing_is_remembered_when_the_firewall_refuses()
    {
        var files = new AppFiles(Directory.CreateTempSubdirectory("portwarden-test").FullName);
        var backend = new FakeBackend { Refuses = true };
        var firewall = new FirewallService(backend, files);

        await Assert.ThrowsAsync<AppException>(() => firewall.ChangeAsync(r => r.With(Tcp(80), true)));
        Assert.False(firewall.IsBlocked(Protocol.Tcp, 80));

        backend.Refuses = false;
        await firewall.ChangeAsync(r => r.With(Tcp(80), true));
        Assert.True(firewall.IsBlocked(Protocol.Tcp, 80));
        Assert.True(new FirewallService(backend, files).IsBlocked(Protocol.Tcp, 80));

        // After a restart the rules are remembered but no longer in force.
        backend.BootId = "second";
        Assert.False(new FirewallService(backend, files).IsBlocked(Protocol.Tcp, 80));
        Assert.Single(new FirewallService(backend, files).Status.Blocked);
        Directory.Delete(files.Directory, recursive: true);
    }

    /// <summary>
    /// Loads the real rules into a throwaway network namespace and connects from a second one.
    /// Needs no root and never touches this computer's own firewall.
    /// </summary>
    [Theory]
    [InlineData(FirewallMode.BlockChosen, "8001=no 8002=yes local=yes outgoing=yes udp=yes")]
    [InlineData(FirewallMode.AllowChosen, "8001=no 8002=yes local=yes outgoing=yes udp=yes")]
    public async Task Real_connections_are_blocked_and_allowed(FirewallMode mode, string expected)
    {
        if (!OperatingSystem.IsLinux()) Assert.Skip("Network namespaces only exist on Linux.");
        var rules = new FirewallRules(mode, [Tcp(8001)], [Tcp(8002)]);

        // Given as text, because inside the namespace even root may not be allowed to open the file.
        var script = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "firewall-lab.sh"), TestContext.Current.CancellationToken);
        var start = new ProcessStartInfo("unshare", ["-rn", "bash", "-c", script]) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        using var lab = Process.Start(start)!;
        try
        {
            await lab.StandardInput.WriteAsync(new NftFirewall(null!).ToScript(rules));
            lab.StandardInput.Close();
        }
        catch (IOException)
        {
            // It stopped before reading the rules. The checks below say why.
        }

        var output = await lab.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var error = await lab.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        await lab.WaitForExitAsync(TestContext.Current.CancellationToken);

        if (lab.ExitCode == 77 || error.StartsWith("unshare:")) Assert.Skip($"Can't create a test network here: {error}");
        Assert.True(lab.ExitCode == 0, error);
        Assert.Equal(expected, output.Trim());
    }

    private sealed class FakeBackend : IFirewallBackend
    {
        public bool Refuses { get; set; }
        public string? BootId { get; set; } = "first";
        public string ToScript(FirewallRules rules) => "";
        public Task LoadAsync(FirewallRules rules) => Refuses ? throw new AppException("no") : Task.CompletedTask;
    }
}
