namespace PortWarden.Ports;

/// <summary>
/// Rates a port from two facts: who can reach it, and what usually runs there.
/// It's a rule of thumb for deciding what to look at first, not a vulnerability scan.
/// </summary>
public static class RiskAssessor
{
    public static Risk Assess(Exposure exposure, KnownPort? known, bool blocked)
    {
        var advice = known?.Advice ?? "Find out which program opened it. If you don't need that program, stop it. If you do, see whether it can listen on 127.0.0.1 only.";

        if (exposure == Exposure.ThisComputer)
            return new(RiskLevel.Low, "Only programs on this device can connect.", "Nothing to do.");
        if (blocked)
            return new(RiskLevel.Low, "It listens on the network, but your firewall rule blocks other computers.", "If you don't need the program at all, stopping it is better than blocking it.");

        return known?.Sensitivity switch
        {
            Sensitivity.Dangerous => new(RiskLevel.High, $"{known.Name} accepts connections from the network, and it's rarely safe to expose.", advice),
            Sensitivity.MeantToBeShared => new(RiskLevel.Medium, $"{known.Name} accepts connections from the network. That's fine only if you meant it to.", advice),
            Sensitivity.Harmless => new(RiskLevel.Low, $"{known.Name} is normal background traffic on a network.", advice),
            _ => new(RiskLevel.Medium, "It accepts connections from the network, and the port number isn't one this app recognises.", advice),
        };
    }
}
