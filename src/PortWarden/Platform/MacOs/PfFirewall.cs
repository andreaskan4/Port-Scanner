using System.Net;
using System.Text;
using PortWarden.Commands;
using PortWarden.Firewall;
using PortWarden.Ports;

namespace PortWarden.Platform.MacOs;

/// <summary>Uses pf, the packet filter built into macOS.</summary>
public sealed class PfFirewall(MacElevation elevation, ICommandRunner commands) : IFirewallBackend
{
    // Apple's /etc/pf.conf already reads every anchor below com.apple, so no system file needs changing.
    private const string Anchor = "com.apple/portwarden";

    private readonly Lazy<string> _bootId = new(() =>
        Task.Run(() => commands.RunAsync("/usr/sbin/sysctl", ["-n", "kern.bootsessionuuid"])).GetAwaiter().GetResult().Output.Trim());

    // pf forgets these rules when the computer restarts.
    public string? BootId => _bootId.Value;

    string IFirewallBackend.ToScript(FirewallRules rules) => ToScript(rules);

    public async Task LoadAsync(FirewallRules rules)
    {
        // -E turns pf on if it isn't already. It's safe to repeat.
        var result = await elevation.RunAsync(["/sbin/pfctl", "-E", "-a", Anchor, "-f", "-"], ToScript(rules));
        if (result.ExitCode != 0)
            throw new AppException($"The firewall refused the rules, so nothing was changed. pfctl said: {result.Error.Trim()}", HttpStatusCode.BadGateway);
    }

    public static string ToScript(FirewallRules rules)
    {
        if (rules.IsEmpty) return "# No rules\n";

        var script = new StringBuilder();
        // Without this, strict mode would also drop the answers to this computer's own UDP questions, such as DNS.
        if (rules.Mode == FirewallMode.AllowChosen)
            script.Append("# Let in the answers to questions this computer asked\npass out on ! lo0 proto udp all keep state\n");
        script.Append("# Blocked ports. lo0 is this computer talking to itself\n");
        foreach (var protocol in Enum.GetValues<Protocol>())
        {
            var ranges = rules.BlockedRanges(protocol);
            if (ranges.Count == 0) continue;
            var ports = string.Join(", ", ranges.Select(r => r.First == r.Last ? $"{r.First}" : $"{r.First}:{r.Last}"));
            // Only the first packet of a TCP connection, so answers to this computer's own connections get through.
            var start = protocol == Protocol.Tcp ? " flags S/SA" : "";
            script.Append($"block drop in quick on ! lo0 proto {protocol.ToString().ToLowerInvariant()} from any to any port {{ {ports} }}{start}\n");
        }

        return script.ToString();
    }
}
