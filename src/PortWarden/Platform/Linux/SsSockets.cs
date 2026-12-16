using System.Net;
using System.Globalization;
using System.Text.RegularExpressions;
using PortWarden.Commands;
using PortWarden.Ports;

namespace PortWarden.Platform.Linux;

/// <summary>Reads sockets with ss. Its control group column names the owning service even for programs of other users.</summary>
public sealed class SsSockets(ICommandRunner commands) : ISocketSource
{
    public async Task<IReadOnlyList<Socket>> ReadAsync(CancellationToken cancel = default)
    {
        var result = await commands.RunAsync("ss", ["-H", "-a", "-t", "-u", "-n", "-p", "-e", "--cgroup"], cancel: cancel);
        if (result.ExitCode != 0)
            throw new AppException($"Couldn't read the list of ports: {result.Error.Trim()}", HttpStatusCode.InternalServerError);
        return SsParser.Parse(result.Output);
    }
}

public static partial class SsParser
{
    public static IReadOnlyList<Socket> Parse(string output) =>
        output.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(ParseLine)
            .OfType<Socket>()
            .ToList();

    private static Socket? ParseLine(string line)
    {
        // netid state recv-q send-q local peer [users:(...) uid:... cgroup:...]
        var columns = line.Split(' ', 7, StringSplitOptions.RemoveEmptyEntries);
        if (columns.Length < 6) return null;

        Protocol protocol;
        if (columns[0] == "tcp") protocol = Protocol.Tcp;
        else if (columns[0] == "udp") protocol = Protocol.Udp;
        else return null;

        SocketState state;
        if (columns[1] is "LISTEN" or "UNCONN") state = SocketState.Listening;
        else if (columns[1] == "ESTAB") state = SocketState.Connected;
        else return null; // opening or closing

        if (!AddressText.TryParse(columns[4], out var localAddress, out var localPort)) return null;
        AddressText.TryParse(columns[5], out var peerAddress, out var peerPort);

        var details = columns.Length > 6 ? columns[6] : "";
        var processes = ProcessPattern().Matches(details)
            .Select(m => new ProcessRef(int.Parse(m.Groups["pid"].Value, CultureInfo.InvariantCulture), m.Groups["name"].Value))
            .DistinctBy(p => p.Pid)
            .ToList();
        var cgroup = CgroupPattern().Match(details).Groups[1].Value;

        return new Socket(protocol, state, localAddress, localPort, peerAddress, peerPort, processes,
            UnitFromCgroup(cgroup), ContainerFromCgroup(cgroup));
    }

    /// <summary>The systemd system unit that owns a cgroup, or null for desktop apps and containers.</summary>
    public static string? UnitFromCgroup(string cgroup)
    {
        if (!cgroup.StartsWith("/system.slice/", StringComparison.Ordinal)) return null;
        return cgroup.Split('/').LastOrDefault(part => part.EndsWith(".service") || part.EndsWith(".socket"));
    }

    /// <summary>The short container id when a socket belongs to a Docker or Podman container.</summary>
    public static string? ContainerFromCgroup(string cgroup)
    {
        var match = ContainerPattern().Match(cgroup);
        return match.Success ? match.Groups[1].Value[..12] : null;
    }

    [GeneratedRegex("""\("(?<name>(?:[^"\\]|\\.)*)",pid=(?<pid>\d+),fd=\d+\)""")]
    private static partial Regex ProcessPattern();

    [GeneratedRegex(@"(?:^|\s)cgroup:(\S+)")]
    private static partial Regex CgroupPattern();

    [GeneratedRegex(@"(?:docker|libpod)[-/]([0-9a-f]{64})")]
    private static partial Regex ContainerPattern();
}
