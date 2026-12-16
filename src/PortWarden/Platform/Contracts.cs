using PortWarden.Firewall;
using PortWarden.Ports;
using PortWarden.Services;

namespace PortWarden.Platform;

// Everything that works differently on Linux, Windows and macOS is behind one of these.

/// <summary>Lists every listening port and open connection.</summary>
public interface ISocketSource
{
    Task<IReadOnlyList<Socket>> ReadAsync(CancellationToken cancel = default);
}

/// <summary>Turns the app's rules into the system's own firewall rules.</summary>
public interface IFirewallBackend
{
    /// <summary>Changes when the computer restarts, or null if rules survive a restart.</summary>
    string? BootId { get; }

    /// <summary>The exact commands that get loaded, which the Firewall page also shows.</summary>
    string ToScript(FirewallRules rules);

    /// <summary>Replaces the app's previous rules. Throws <see cref="AppException"/> and leaves the old rules if it can't.</summary>
    Task LoadAsync(FirewallRules rules);
}

public interface IServiceManager
{
    Task<IReadOnlyList<SystemService>> ListAsync(CancellationToken cancel = default);

    Task<ServiceActionResult> RunAsync(string unit, ServiceAction action);
}

public interface IProcessEnder
{
    void End(ProcessRef process, bool force);
}
