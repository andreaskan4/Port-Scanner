using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace PortWarden.Devices;

public enum DeviceKind { Other, ThisDevice, Router }

public sealed record NetworkDevice(string Address, DeviceKind Kind, string? Name, string? Mac, string? Manufacturer, bool RandomMac);

public sealed record DeviceSearch(IReadOnlyList<string> Networks, bool Limited, DateTimeOffset Finished, IReadOnlyList<NetworkDevice> Devices);

public sealed record Neighbour(string Address, string Mac, bool Reachable, bool Undecided);

/// <summary>
/// Finds devices on the local network without needing root. Before a computer can send anything to a local
/// address it has to ask "who has this address?" (ARP), and devices answer that even when they ignore pings.
/// So: send every address a small question, then read who answered from the system's neighbour table.
/// </summary>
public sealed class DeviceFinder(INetworkList networkList, INeighbourTable neighbourTable, Manufacturers manufacturers)
{
    // Systems check a device they haven't heard from lately for up to 8 seconds before giving up on it.
    private static readonly TimeSpan LongestWait = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan ShortestWait = TimeSpan.FromSeconds(3.5);
    private static readonly TimeSpan NameTimeout = TimeSpan.FromSeconds(3);

    private readonly SemaphoreSlim _lock = new(1, 1);

    public async Task<DeviceSearch> SearchAsync(CancellationToken cancel = default)
    {
        var networks = networkList.Find();
        if (networks.Count == 0)
            throw new AppException("This device isn't connected to a home or office network, so there's nothing to search. Connect to Wi-Fi or plug in a cable first.", HttpStatusCode.Conflict);

        if (!await _lock.WaitAsync(0, cancel)) throw new AppException("A search is already running. Wait for it to finish.", HttpStatusCode.Conflict);
        try
        {
            var devices = new List<NetworkDevice>();
            foreach (var network in networks) devices.AddRange(await SearchAsync(network, cancel));
            return new DeviceSearch(networks.Select(n => n.Range).ToList(), networks.Any(n => n.IsLimited), DateTimeOffset.Now, devices);
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task<IReadOnlyList<NetworkDevice>> SearchAsync(LocalNetwork network, CancellationToken cancel)
    {
        var addresses = network.OtherAddresses().ToList();
        var wanted = addresses.Select(a => a.ToString()).ToHashSet();
        var names = new ConcurrentDictionary<string, string>();
        var found = new Dictionary<string, Neighbour>();

        using var socket = new UdpClient(new IPEndPoint(network.Address, 0));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        var listening = ListenForNamesAsync(socket, names, stop.Token);
        try
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            neighbourTable.Prepare(addresses);
            await AskAsync(socket, addresses, cancel);
            var askedAgain = false;
            while (true)
            {
                await Task.Delay(400, cancel);
                // Sleeping phones often miss the first packet.
                if (!askedAgain && clock.Elapsed > ShortestWait / 2)
                {
                    askedAgain = true;
                    await AskAsync(socket, addresses.Where(a => !names.ContainsKey(a.ToString())), cancel);
                }

                var neighbours = (await neighbourTable.ReadAsync(cancel)).Where(n => wanted.Contains(n.Address)).ToList();
                // Collected as we go, because an answer only counts as fresh for a short while.
                foreach (var neighbour in neighbours.Where(n => n.Reachable)) found[neighbour.Address] = neighbour;

                var settled = !neighbours.Any(n => n.Undecided && !found.ContainsKey(n.Address));
                if ((settled && clock.Elapsed > ShortestWait) || clock.Elapsed > LongestWait) break;
            }
        }
        finally
        {
            await stop.CancelAsync();
            await listening;
        }

        var others = await Task.WhenAll(found.Values.Select(n => DescribeAsync(n.Address, n.Mac,
            n.Address == network.Router.ToString() ? DeviceKind.Router : DeviceKind.Other, names.GetValueOrDefault(n.Address), cancel)));
        var self = await DescribeAsync(network.Address.ToString(), network.Mac, DeviceKind.ThisDevice, networkList.OwnName, cancel);
        return others.Append(self).OrderBy(d => IPAddress.Parse(d.Address).GetAddressBytes()[3]).ToList();
    }

    private static async Task AskAsync(UdpClient socket, IEnumerable<IPAddress> addresses, CancellationToken cancel)
    {
        var sent = 0;
        foreach (var address in addresses)
        {
            try { await socket.SendAsync(Mdns.NameQuery(address), new IPEndPoint(address, Mdns.Port), cancel); }
            catch (SocketException) { /* Nobody at this address. */ }
            // A short breath now and then, so slow Wi-Fi doesn't drop the questions.
            if (++sent % 32 == 0) await Task.Delay(20, cancel);
        }
    }

    private static async Task ListenForNamesAsync(UdpClient socket, ConcurrentDictionary<string, string> names, CancellationToken cancel)
    {
        while (!cancel.IsCancellationRequested)
        {
            try
            {
                var answer = await socket.ReceiveAsync(cancel);
                if (answer.RemoteEndPoint.Port == Mdns.Port && Mdns.ReadName(answer.Buffer, answer.RemoteEndPoint.Address) is { } name)
                    names.TryAdd(answer.RemoteEndPoint.Address.ToString(), name);
            }
            catch (OperationCanceledException) { return; }
            catch (SocketException) { /* An address refused the question; keep listening to the rest. */ }
        }
    }

    private async Task<NetworkDevice> DescribeAsync(string address, string mac, DeviceKind kind, string? name, CancellationToken cancel)
    {
        var random = IsRandomMac(mac);
        var manufacturer = random ? null : manufacturers.Find(mac);
        return new NetworkDevice(address, kind, name ?? await AskRouterForNameAsync(address, cancel), mac.Length > 0 ? mac : null, manufacturer, random);
    }

    /// <summary>Phones and laptops make up an address for each Wi-Fi network so they can't be tracked. One bit marks those.</summary>
    public static bool IsRandomMac(string mac) =>
        mac.Length >= 2 && byte.TryParse(mac.AsSpan(0, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var first) && (first & 2) != 0;

    private static async Task<string?> AskRouterForNameAsync(string address, CancellationToken cancel)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(address, cancel).WaitAsync(NameTimeout, cancel);
            // "_gateway" is systemd's own nickname for the router, not a name the router gave.
            return entry.HostName == address || entry.HostName == "_gateway" ? null : Mdns.CleanName(entry.HostName);
        }
        catch (Exception e) when (e is SocketException or TimeoutException or ArgumentException)
        {
            return null;
        }
    }
}
