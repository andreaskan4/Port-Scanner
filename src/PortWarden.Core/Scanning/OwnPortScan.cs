using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using PortWarden.Ports;

namespace PortWarden.Scanning;

public sealed record OwnPort(int Port, Exposure Exposure, KnownPort? Known, string? Banner, Risk Risk);

public sealed record OwnPortsFinished(IReadOnlyList<OwnPort> Ports, bool OnNetwork, double Seconds) : ScanEvent;

/// <summary>
/// Finds this device's own open TCP ports by knocking on every one, for systems that won't list them.
/// Trying both the local address and the network address shows which ports other devices could reach.
/// </summary>
public sealed class OwnPortScan(PortScanner scanner)
{
    public IAsyncEnumerable<ScanEvent> RunAsync(IPAddress? networkAddress, CancellationToken cancel = default) =>
        RunAsync(networkAddress, PortSpec.Parse("all"), cancel);

    public async IAsyncEnumerable<ScanEvent> RunAsync(IPAddress? networkAddress, IReadOnlyList<int> ports, [EnumeratorCancellation] CancellationToken cancel = default)
    {
        var clock = Stopwatch.StartNew();
        IPAddress[] addresses = networkAddress is null ? [IPAddress.Loopback] : [IPAddress.Loopback, networkAddress];
        var found = new SortedDictionary<int, (Exposure Exposure, string? Banner)>();
        yield return new ScanStarted(addresses[^1].ToString(), ports.Count * addresses.Length);

        for (var i = 0; i < addresses.Length; i++)
        {
            var exposure = i == 0 ? Exposure.ThisComputer : Exposure.OneNetwork;
            await foreach (var item in scanner.ScanAsync(addresses[i], ports, cancel))
            {
                if (item is ScanFound open) found[open.Port] = (exposure, open.Banner ?? found.GetValueOrDefault(open.Port).Banner);
                else if (item is ScanProgress progress) yield return new ScanProgress(i * ports.Count + progress.Done);
            }
        }

        yield return new OwnPortsFinished(found.Select(f =>
        {
            var known = KnownPorts.Find(Protocol.Tcp, f.Key);
            return new OwnPort(f.Key, f.Value.Exposure, known, f.Value.Banner, RiskAssessor.Assess(f.Value.Exposure, known, blocked: false));
        }).ToList(), networkAddress is not null, Math.Round(clock.Elapsed.TotalSeconds, 1));
    }
}
