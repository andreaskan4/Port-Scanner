namespace PortWarden.Services;

public enum ServiceAction { Start, Stop, Restart, Enable, Disable }

/// <summary>Whether a service starts together with the computer.</summary>
public enum StartsAtBoot { Unknown, Yes, No, WhenNeeded, Prevented }

/// <param name="Unit">The name the system uses for it.</param>
/// <param name="Protected">True when stopping it could end your session, cut the network or break the computer.</param>
public sealed record SystemService(
    string Unit, string Description, bool Running, string State, StartsAtBoot AtBoot, bool Protected);

public sealed record ServiceActionResult(string? Note = null);
