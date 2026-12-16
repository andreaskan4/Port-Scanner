using System.Net;
using System.Text;
using PortWarden.Firewall;
using PortWarden.Ports;

namespace PortWarden.Platform.Linux;

public sealed class NftFirewall(LinuxElevation elevation) : IFirewallBackend
{
    private const string TableName = "portwarden";

    // nftables rules live in the kernel, so a restart clears them.
    public string? BootId { get; } = ReadBootId();

    public async Task LoadAsync(FirewallRules rules)
    {
        var result = await elevation.RunAsync("nft", ["-f", "-"], ToScript(rules));
        if (result.ExitCode != 0)
            throw new AppException($"The firewall refused the rules, so nothing was changed. nft said: {result.Error.Trim()}", HttpStatusCode.BadGateway);
    }

    /// <summary>
    /// The nftables script for these rules. It only ever touches this app's own table, and nft loads
    /// the whole script or none of it, so there's no moment where half the rules apply.
    /// </summary>
    public string ToScript(FirewallRules rules)
    {
        var script = new StringBuilder()
            .Append("# Start from a clean table (creating it first means deleting can't fail)\n")
            .Append($"add table inet {TableName}\n")
            .Append($"delete table inet {TableName}\n");
        if (rules.IsEmpty) return script.ToString();

        // prerouting, before NAT (-100): ports published by Docker are rewritten there and never reach "input".
        script.Append($$"""

            table inet {{TableName}} {
                chain inbound {
                    type filter hook prerouting priority -150; policy accept;

                    # Programs on this computer can always talk to each other
                    iifname "lo" accept
                    # Leave traffic that is only passing through, such as from containers, alone
                    fib daddr type != local accept

            """);

        if (rules.Mode == FirewallMode.BlockChosen)
        {
            script.Append("        # Blocked ports. \"original\" spares replies to connections this computer started\n");
            AppendPorts(script, rules.Blocked, "ct direction original counter drop");
        }
        else
        {
            script.Append("""
                        # Ping and the messages IPv6 needs to work
                        meta l4proto { icmp, ipv6-icmp } accept
                        # Addresses handed out by the router
                        udp dport { 68, 546 } accept
                        # Anything that isn't the start of a new connection
                        tcp flags & (fin | syn | rst | ack) != syn accept
                        meta l4proto udp ct direction reply accept
                        # Allowed ports

                """);
            AppendPorts(script, rules.Allowed, "accept");
            script.Append("        # Everything else\n        counter drop\n");
        }

        return script.Append("    }\n}\n").ToString();
    }

    private static void AppendPorts(StringBuilder script, IReadOnlyList<PortRule> rules, string verdict)
    {
        foreach (var group in rules.GroupBy(r => r.Protocol).OrderBy(g => g.Key))
        {
            var protocol = group.Key == Protocol.Tcp ? "tcp" : "udp";
            script.Append($"        {protocol} dport {{ {string.Join(", ", group.Select(r => r.Port).Order())} }} {verdict}\n");
        }
    }

    private static string ReadBootId()
    {
        try { return File.ReadAllText("/proc/sys/kernel/random/boot_id").Trim(); }
        catch (IOException) { return Guid.NewGuid().ToString(); }
    }
}
