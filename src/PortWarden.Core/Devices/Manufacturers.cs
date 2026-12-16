using System.Collections.Frozen;
using System.IO.Compression;

namespace PortWarden.Devices;

/// <summary>
/// The first half of a hardware address says who made the network card. The public IEEE list is
/// built into the app, so nothing about your devices is looked up online.
/// </summary>
public sealed class Manufacturers
{
    private readonly Lazy<FrozenDictionary<string, string>> _names = new(Load);

    public string? Find(string mac)
    {
        var digits = mac.Replace(":", "").ToUpperInvariant();
        return digits.Length == 12 ? _names.Value.GetValueOrDefault(digits[..6]) : null;
    }

    private static FrozenDictionary<string, string> Load()
    {
        using var file = typeof(Manufacturers).Assembly.GetManifestResourceStream("manufacturers.tsv.gz")!;
        using var reader = new StreamReader(new GZipStream(file, CompressionMode.Decompress));
        var names = new Dictionary<string, string>();
        while (reader.ReadLine() is { } line) names[line[..6]] = line[7..];
        return names.ToFrozenDictionary();
    }
}
