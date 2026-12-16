using PortWarden.Ports;

namespace PortWarden.Firewall;

public enum FirewallMode
{
    /// <summary>Everything is reachable except the ports you block.</summary>
    BlockChosen,
    /// <summary>Nothing is reachable except the ports you allow.</summary>
    AllowChosen,
}

public readonly record struct PortRule(Protocol Protocol, int Port);

public sealed record FirewallRules(FirewallMode Mode, IReadOnlyList<PortRule> Blocked, IReadOnlyList<PortRule> Allowed)
{
    public static readonly FirewallRules None = new(FirewallMode.BlockChosen, [], []);

    // Replies from DHCP servers. Dropping these would eventually cost the computer its address.
    private static readonly int[] DhcpClientPorts = [68, 546];

    public bool IsEmpty => Mode == FirewallMode.BlockChosen && Blocked.Count == 0;

    public bool Blocks(Protocol protocol, int port)
    {
        var rule = new PortRule(protocol, port);
        return Mode == FirewallMode.BlockChosen
            ? Blocked.Contains(rule)
            : !Allowed.Contains(rule) && !(protocol == Protocol.Udp && DhcpClientPorts.Contains(port));
    }

    /// <summary>Opens or closes one port, whichever mode is in use.</summary>
    public FirewallRules With(PortRule rule, bool block) => Mode == FirewallMode.BlockChosen
        ? this with { Blocked = Update(Blocked, rule, include: block) }
        : this with { Allowed = Update(Allowed, rule, include: !block) };

    private static List<PortRule> Update(IReadOnlyList<PortRule> rules, PortRule rule, bool include)
    {
        var others = rules.Where(r => r != rule);
        return (include ? others.Append(rule) : others).OrderBy(r => r.Port).ThenBy(r => r.Protocol).ToList();
    }

    /// <summary>
    /// The same rules as ranges of ports to block, for firewalls where a "block" always beats an "allow".
    /// Allowing only port 22, for example, means blocking 1-21 and 23-65535.
    /// </summary>
    public IReadOnlyList<(int First, int Last)> BlockedRanges(Protocol protocol)
    {
        var ranges = new List<(int First, int Last)>();
        for (var port = 1; port <= 65535; port++)
        {
            if (!Blocks(protocol, port)) continue;
            var first = port;
            while (port < 65535 && Blocks(protocol, port + 1)) port++;
            ranges.Add((first, port));
        }

        return ranges;
    }
}
