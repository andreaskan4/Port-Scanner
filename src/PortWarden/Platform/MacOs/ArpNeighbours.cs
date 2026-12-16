using System.Text.RegularExpressions;
using PortWarden.Commands;
using PortWarden.Devices;

namespace PortWarden.Platform.MacOs;

public sealed partial class ArpNeighbours(ICommandRunner commands) : INeighbourTable
{
    public async Task<IReadOnlyList<Neighbour>> ReadAsync(CancellationToken cancel = default)
    {
        var result = await commands.RunAsync("/usr/sbin/arp", ["-an"], cancel: cancel);
        return Parse(result.Output);
    }

    /// <summary>
    /// Reads lines such as <c>? (192.168.1.1) at c4:f:a6:1:2:3 on en0 ifscope [ethernet]</c>. macOS doesn't say
    /// how fresh an entry is, so a device that left in the last few minutes can still be listed.
    /// </summary>
    public static IReadOnlyList<Neighbour> Parse(string output) => Line().Matches(output)
        .Select(m => m.Groups["mac"].Success
            // macOS leaves out leading zeros: c4:f:a6 means c4:0f:a6.
            ? new Neighbour(m.Groups["ip"].Value, string.Join(':', m.Groups["mac"].Value.Split(':').Select(p => p.PadLeft(2, '0'))), true, false)
            : new Neighbour(m.Groups["ip"].Value, "", false, true))
        .ToList();

    [GeneratedRegex(@"\((?<ip>[\d.]+)\) at (?:(?<mac>[0-9a-f]{1,2}(?::[0-9a-f]{1,2}){5})|\(incomplete\))")]
    private static partial Regex Line();
}
