namespace PortWarden.Ports;

public enum Protocol { Tcp, Udp }

/// <summary>Who could reach a port, judging by the address it listens on. Ordered from least to most exposed.</summary>
public enum Exposure { ThisComputer, OneNetwork, AllNetworks }

public enum RiskLevel { Low, Medium, High }

public sealed record ProcessRef(int Pid, string Name);

public enum SocketState { Listening, Connected }

/// <summary>One end of a network conversation, or a program waiting for one.</summary>
/// <param name="Unit">The system service that owns it, when that's known for certain.</param>
/// <param name="Container">The short id of the Docker or Podman container that owns it.</param>
public sealed record Socket(
    Protocol Protocol,
    SocketState State,
    string LocalAddress,
    int LocalPort,
    string PeerAddress,
    int PeerPort,
    IReadOnlyList<ProcessRef> Processes,
    string? Unit = null,
    string? Container = null);

public sealed record ProcessInfo(int Pid, string Name, string? CommandLine, bool IsThisApp);

public sealed record Risk(RiskLevel Level, string Reason, string Advice);

/// <summary>Everything listening on one protocol and port number.</summary>
public sealed record OpenPort(
    Protocol Protocol,
    int Port,
    Exposure Exposure,
    IReadOnlyList<string> Addresses,
    IReadOnlyList<ProcessInfo> Processes,
    string? Unit,
    string? Container,
    KnownPort? Known,
    Risk Risk,
    bool Blocked);

public sealed record Connection(
    Protocol Protocol,
    bool Incoming,
    string LocalAddress,
    int LocalPort,
    string PeerAddress,
    int PeerPort,
    bool PeerIsPrivate,
    string? PeerService,
    IReadOnlyList<ProcessRef> Processes,
    string? Unit);
