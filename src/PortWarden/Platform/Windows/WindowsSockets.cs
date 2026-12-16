using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using PortWarden.Ports;

namespace PortWarden.Platform.Windows;

/// <summary>
/// Asks Windows for its TCP and UDP tables directly. The netstat command shows the same information,
/// but translates it, so reading its output would break on a Windows that isn't in English.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class WindowsSockets(WindowsServices services) : ISocketSource
{
    private const uint Ipv4 = 2, Ipv6 = 23, InsufficientBuffer = 122;
    private const int TcpOwnerPidAll = 5, UdpOwnerPid = 1;

    public Task<IReadOnlyList<Socket>> ReadAsync(CancellationToken cancel = default) => Task.Run<IReadOnlyList<Socket>>(() =>
    {
        var rows = SocketTables.ReadTcp4(Fetch(tcp: true, Ipv4))
            .Concat(SocketTables.ReadTcp6(Fetch(tcp: true, Ipv6)))
            .Concat(SocketTables.ReadUdp4(Fetch(tcp: false, Ipv4)))
            .Concat(SocketTables.ReadUdp6(Fetch(tcp: false, Ipv6)))
            .ToList();

        var names = new Dictionary<int, string>();
        foreach (var process in Process.GetProcesses())
            using (process) names[process.Id] = process.ProcessName;
        var owners = services.NamesByProcess();

        return rows.Select(row =>
        {
            // One svchost process can run several services. Then it's unclear which one opened the port, so list them all instead.
            var units = owners.GetValueOrDefault(row.Pid, []);
            var name = names.GetValueOrDefault(row.Pid, "Unknown");
            if (units.Count > 1) name += $" ({string.Join(", ", units)})";
            return new Socket(row.Protocol, row.State, row.Local, row.LocalPort, row.Peer, row.PeerPort,
                row.Pid == 0 ? [] : [new ProcessRef(row.Pid, name)], units.Count == 1 ? units[0] : null);
        }).ToList();
    }, cancel);

    private static byte[] Fetch(bool tcp, uint family)
    {
        uint size = 0;
        // The table can grow between asking for its size and reading it, hence the retries.
        for (var attempt = 0; attempt < 10; attempt++)
        {
            var buffer = new byte[size];
            var result = tcp
                ? GetExtendedTcpTable(buffer, ref size, false, family, TcpOwnerPidAll, 0)
                : GetExtendedUdpTable(buffer, ref size, false, family, UdpOwnerPid, 0);
            if (result == 0) return buffer;
            if (result != InsufficientBuffer)
                throw new AppException($"Windows wouldn't list the open ports (error {result}).", HttpStatusCode.InternalServerError);
            size += 1024;
        }

        throw new AppException("The list of open ports kept changing while it was being read. Try again.", HttpStatusCode.ServiceUnavailable);
    }

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetExtendedTcpTable([Out] byte[] table, ref uint size, [MarshalAs(UnmanagedType.Bool)] bool order, uint family, int tableClass, uint reserved);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetExtendedUdpTable([Out] byte[] table, ref uint size, [MarshalAs(UnmanagedType.Bool)] bool order, uint family, int tableClass, uint reserved);
}

/// <summary>Reads the tables' memory layout: a count, followed by that many fixed-size rows.</summary>
public static class SocketTables
{
    public sealed record Row(Protocol Protocol, SocketState State, string Local, int LocalPort, string Peer, int PeerPort, int Pid);

    private const int Listen = 2, Established = 5;

    public static IEnumerable<Row> ReadTcp4(byte[] table) => Rows(table, 24, row =>
        Tcp(Int(row, 0), row[4..8], row[8..], row[12..16], row[16..], Int(row, 20)));

    public static IEnumerable<Row> ReadTcp6(byte[] table) => Rows(table, 56, row =>
        Tcp(Int(row, 48), row[..16], row[20..], row[24..40], row[44..], Int(row, 52)));

    public static IEnumerable<Row> ReadUdp4(byte[] table) => Rows(table, 12, row => Udp(row[..4], row[4..], Int(row, 8)));

    public static IEnumerable<Row> ReadUdp6(byte[] table) => Rows(table, 28, row => Udp(row[..16], row[20..], Int(row, 24)));

    private delegate Row? Reader(ReadOnlySpan<byte> row);

    private static List<Row> Rows(byte[] table, int size, Reader read)
    {
        var rows = new List<Row>();
        if (table.Length < 4) return rows;
        var count = Int(table, 0);
        for (var i = 0; i < count && 4 + (i + 1) * size <= table.Length; i++)
            if (read(table.AsSpan(4 + i * size, size)) is { } row) rows.Add(row);
        return rows;
    }

    private static Row? Tcp(int state, ReadOnlySpan<byte> local, ReadOnlySpan<byte> localPort, ReadOnlySpan<byte> peer, ReadOnlySpan<byte> peerPort, int pid) => state switch
    {
        Listen => new Row(Protocol.Tcp, SocketState.Listening, Address(local), Port(localPort), "", 0, pid),
        Established => new Row(Protocol.Tcp, SocketState.Connected, Address(local), Port(localPort), Address(peer), Port(peerPort), pid),
        _ => null,
    };

    private static Row Udp(ReadOnlySpan<byte> local, ReadOnlySpan<byte> port, int pid) =>
        new(Protocol.Udp, SocketState.Listening, Address(local), Port(port), "", 0, pid);

    private static int Int(ReadOnlySpan<byte> bytes, int offset) => BinaryPrimitives.ReadInt32LittleEndian(bytes[offset..]);
    private static int Port(ReadOnlySpan<byte> bytes) => BinaryPrimitives.ReadUInt16BigEndian(bytes);
    private static string Address(ReadOnlySpan<byte> bytes) => AddressText.Tidy(new IPAddress(bytes).ToString());
}
