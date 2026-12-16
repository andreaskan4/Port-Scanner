using System.Net;
using System.Text.Json;
using PortWarden.Commands;
using PortWarden.Devices;

namespace PortWarden.Platform.Linux;

public sealed class IpNeighbours(ICommandRunner commands) : INeighbourTable
{
    public async Task<IReadOnlyList<Neighbour>> ReadAsync(CancellationToken cancel = default)
    {
        var result = await commands.RunAsync("ip", ["-json", "-4", "neigh"], cancel: cancel);
        if (result.ExitCode != 0)
            throw new AppException($"Couldn't read the list of nearby devices: {result.Error.Trim()}", HttpStatusCode.InternalServerError);
        return Parse(result.Output);
    }

    public static IReadOnlyList<Neighbour> Parse(string json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        using var document = JsonDocument.Parse(json);
        return document.RootElement.EnumerateArray().Select(entry =>
        {
            var states = entry.TryGetProperty("state", out var list) ? list.EnumerateArray().Select(s => s.GetString()).ToList() : [];
            var mac = entry.TryGetProperty("lladdr", out var value) ? value.GetString() ?? "" : "";
            return new Neighbour(entry.GetProperty("dst").GetString() ?? "", mac,
                mac.Length > 0 && states.Any(s => s is "REACHABLE" or "PERMANENT"),
                states.Any(s => s is "INCOMPLETE" or "DELAY" or "PROBE"));
        }).ToList();
    }
}
