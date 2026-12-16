using System.Net;

namespace PortWarden.Devices;

/// <summary>Knows which networks this device is connected to.</summary>
public interface INetworkList
{
    /// <summary>The name this device goes by.</summary>
    string OwnName { get; }

    IReadOnlyList<LocalNetwork> Find();
}

/// <summary>Reads which devices on the local network have answered this one.</summary>
public interface INeighbourTable
{
    /// <summary>Called when a search starts, for systems that have to find this out for themselves.</summary>
    void Prepare(IReadOnlyList<IPAddress> addresses) { }

    Task<IReadOnlyList<Neighbour>> ReadAsync(CancellationToken cancel = default);
}
