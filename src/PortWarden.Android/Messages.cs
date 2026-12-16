using System.Text.Json;
using System.Text.Json.Serialization;
using PortWarden.Devices;
using PortWarden.Ports;
using PortWarden.Scanning;

namespace PortWarden.Mobile;

/// <summary>From the page: a request, or <paramref name="Cancel"/> to stop an earlier one.</summary>
public sealed record PageRequest(int Id, string? Path, JsonElement? Body, bool Cancel);

/// <summary>To the page: first a status, then any number of pieces of text, then the end.</summary>
public sealed record AppAnswer(int Id, int? Status = null, string? Text = null, bool End = false);

public sealed record ScanRequest(string? Target, string? Ports);

public sealed record Problem(string Error);

/// <summary>Prepared while building, because the finished app leaves out what .NET would need to work this out on the phone.</summary>
[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, Converters =
    [typeof(CamelCase<DeviceKind>), typeof(CamelCase<Exposure>), typeof(CamelCase<RiskLevel>), typeof(CamelCase<Protocol>), typeof(CamelCase<Sensitivity>)])]
[JsonSerializable(typeof(PageRequest))]
[JsonSerializable(typeof(AppAnswer))]
[JsonSerializable(typeof(ScanRequest))]
[JsonSerializable(typeof(Problem))]
[JsonSerializable(typeof(PlatformInfo))]
[JsonSerializable(typeof(DeviceSearch))]
[JsonSerializable(typeof(ScanEvent))]
public sealed partial class AppJson : JsonSerializerContext;

public sealed class CamelCase<T>() : JsonStringEnumConverter<T>(JsonNamingPolicy.CamelCase) where T : struct, Enum;
