using PortWarden.Ports;

namespace PortWarden.Storage;

public sealed record BaselinePort(Protocol Protocol, int Port, Exposure Exposure, string? Program);

public sealed record Baseline(DateTimeOffset SavedAt, IReadOnlyList<BaselinePort> Ports);

public sealed record BaselineChanges(
    DateTimeOffset SavedAt,
    IReadOnlyList<BaselinePort> Opened,
    IReadOnlyList<BaselinePort> Closed,
    IReadOnlyList<BaselinePort> MoreExposed);

/// <summary>Remembers what "normal" looked like, so anything new stands out.</summary>
public sealed class BaselineStore(AppFiles files)
{
    private const string FileName = "baseline.json";
    private Baseline? _baseline = files.Read<Baseline>(FileName);

    public void Save(IEnumerable<OpenPort> ports)
    {
        var baseline = new Baseline(DateTimeOffset.Now, ports.Select(Summarise).ToList());
        files.Write(FileName, baseline);
        _baseline = baseline;
    }

    public BaselineChanges? Compare(IEnumerable<OpenPort> ports) =>
        _baseline is { } baseline ? Compare(baseline, ports.Select(Summarise).ToList()) : null;

    public static BaselineChanges Compare(Baseline baseline, IReadOnlyList<BaselinePort> now)
    {
        var before = baseline.Ports.ToDictionary(p => (p.Protocol, p.Port));
        var current = now.Select(p => (p.Protocol, p.Port)).ToHashSet();
        return new BaselineChanges(baseline.SavedAt,
            now.Where(p => !before.ContainsKey((p.Protocol, p.Port))).ToList(),
            baseline.Ports.Where(p => !current.Contains((p.Protocol, p.Port))).ToList(),
            now.Where(p => before.TryGetValue((p.Protocol, p.Port), out var old) && p.Exposure > old.Exposure).ToList());
    }

    private static BaselinePort Summarise(OpenPort p) =>
        new(p.Protocol, p.Port, p.Exposure, p.Unit ?? p.Processes.FirstOrDefault()?.Name);
}
