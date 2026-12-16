using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using PortWarden.Devices;

namespace PortWarden.Platform.Windows;

[SupportedOSPlatform("windows")]
public sealed partial class WindowsNeighbours : INeighbourTable
{
    private const ushort Ipv4 = 2;
    private const int NotFound = 1168, RowSize = 88, HeaderSize = 8;

    public Task<IReadOnlyList<Neighbour>> ReadAsync(CancellationToken cancel = default)
    {
        var result = GetIpNetTable2(Ipv4, out var table);
        if (result == NotFound) return Task.FromResult<IReadOnlyList<Neighbour>>([]);
        if (result != 0) throw new AppException($"Windows wouldn't list nearby devices (error {result}).", HttpStatusCode.InternalServerError);
        try
        {
            var bytes = new byte[HeaderSize + Marshal.ReadInt32(table) * RowSize];
            Marshal.Copy(table, bytes, 0, bytes.Length);
            return Task.FromResult(Parse(bytes));
        }
        finally
        {
            FreeMibTable(table);
        }
    }

    /// <summary>Reads MIB_IPNET_TABLE2: a count, then rows of 88 bytes.</summary>
    public static IReadOnlyList<Neighbour> Parse(ReadOnlySpan<byte> table)
    {
        const int incomplete = 1, probe = 2, delay = 3, reachable = 5, permanent = 6;
        var neighbours = new List<Neighbour>();
        var count = BinaryPrimitives.ReadInt32LittleEndian(table);
        for (var i = 0; i < count; i++)
        {
            var row = table.Slice(HeaderSize + i * RowSize, RowSize);
            var macLength = BinaryPrimitives.ReadInt32LittleEndian(row[72..]);
            var state = BinaryPrimitives.ReadInt32LittleEndian(row[76..]);
            var mac = macLength == 6 ? string.Join(':', Convert.ToHexStringLower(row.Slice(40, 6)).Chunk(2).Select(c => new string(c))) : "";
            neighbours.Add(new Neighbour(new IPAddress(row.Slice(4, 4)).ToString(), mac,
                mac.Length > 0 && state is reachable or permanent && mac != "00:00:00:00:00:00", state is incomplete or probe or delay));
        }

        return neighbours;
    }

    [LibraryImport("iphlpapi.dll")]
    private static partial int GetIpNetTable2(ushort family, out nint table);

    [LibraryImport("iphlpapi.dll")]
    private static partial void FreeMibTable(nint table);
}
