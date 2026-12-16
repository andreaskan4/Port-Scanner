using System.Globalization;
using PortWarden.Ports;

namespace PortWarden.Scanning;

/// <summary>Reads port lists such as <c>22,80,8000-8100</c>, plus the words <c>common</c> and <c>all</c>.</summary>
public static class PortSpec
{
    public const int Highest = 65535;

    public static IReadOnlyList<int> Parse(string? text)
    {
        text = text?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(text) || text == "common")
            return KnownPorts.All.Where(p => p.Protocol == Protocol.Tcp).Select(p => p.Port).Distinct().Order().ToList();
        if (text == "all") return Enumerable.Range(1, Highest).ToList();

        var ports = new SortedSet<int>();
        foreach (var part in text.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            var ends = part.Split('-', StringSplitOptions.TrimEntries);
            if (ends.Length > 2) throw Invalid(part);
            var first = ParsePort(ends[0], part);
            var last = ParsePort(ends[^1], part);
            if (first > last) throw Invalid(part);
            for (var port = first; port <= last; port++) ports.Add(port);
        }

        return ports.Count > 0 ? ports.ToList() : throw Invalid(text);
    }

    private static int ParsePort(string text, string part) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is >= 1 and <= Highest
            ? port
            : throw Invalid(part);

    private static AppException Invalid(string part) =>
        new($"Can't read '{part}' as a port. Use numbers from 1 to {Highest}, like 22,80,8000-8100.");
}
