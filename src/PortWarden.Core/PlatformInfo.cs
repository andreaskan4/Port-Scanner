namespace PortWarden;

/// <summary>What the page needs to know to describe the system it runs on correctly.</summary>
public sealed record PlatformInfo(string Name)
{
    /// <summary>What to call this device: "computer" or "phone".</summary>
    public string Device { get; init; } = "computer";

    /// <summary>The page that shows this device's own ports.</summary>
    public string OwnPortsPage { get; init; } = "ports";

    public string ScanNote { get; init; } =
        "Scanning this computer from itself skips the firewall, so blocked ports still show as open here. To test your rules, scan this computer from another one on your network.";

    public string FirewallName { get; init; } = "";
    public string FirewallNote { get; init; } = "";
    public string PromptHint { get; init; } = "";
    public string ServicesNote { get; init; } = "";
}
