using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using PortWarden.Commands;
using PortWarden.Services;

namespace PortWarden.Platform.Linux;

/// <summary>Lists and controls systemd services.</summary>
public sealed partial class SystemdServices(ICommandRunner commands, LinuxElevation elevation) : IServiceManager
{
    private sealed record UnitRow(string Unit, string Load, string Active, string Sub, string Description);
    private sealed record UnitFileRow(string Unit_file, string State);

    // Stopping one of these can end your session, cut the network, or leave the computer unusable until a restart.
    private static readonly string[] ProtectedPrefixes =
        ["systemd-", "dbus", "polkit", "NetworkManager", "user@", "user-runtime-dir@", "getty@", "gdm", "sddm", "lightdm", "display-manager", "greetd"];

    public static bool IsProtected(string unit) => ProtectedPrefixes.Any(p => unit.StartsWith(p, StringComparison.Ordinal));

    public async Task<IReadOnlyList<SystemService>> ListAsync(CancellationToken cancel = default)
    {
        var unitsTask = ReadAsync<UnitRow>(["list-units", "--type=service", "--all", "--output=json"], cancel);
        var filesTask = ReadAsync<UnitFileRow>(["list-unit-files", "--type=service", "--output=json"], cancel);
        var bootStates = (await filesTask).ToDictionary(f => f.Unit_file, f => f.State);
        var units = (await unitsTask).Where(u => u.Load == "loaded").ToList();
        var loaded = units.Select(u => u.Unit).ToHashSet();

        return units
            .Select(u => new SystemService(u.Unit, u.Description, u.Active == "active" && u.Sub == "running", $"{u.Active} ({u.Sub})",
                ToBoot(bootStates.GetValueOrDefault(u.Unit)), IsProtected(u.Unit)))
            // Installed services that have never been started. Names ending in "@" are templates and can't be started as they are.
            .Concat(bootStates
                .Where(f => f.Value is "enabled" or "disabled" && !loaded.Contains(f.Key) && !f.Key.Contains("@."))
                .Select(f => new SystemService(f.Key, "", false, "inactive (dead)", ToBoot(f.Value), IsProtected(f.Key))))
            .OrderByDescending(s => s.Running).ThenBy(s => s.Unit, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public async Task<ServiceActionResult> RunAsync(string unit, ServiceAction action)
    {
        if (!UnitPattern().IsMatch(unit)) throw new AppException("That isn't a valid service name.");
        if (action is ServiceAction.Stop or ServiceAction.Restart or ServiceAction.Disable && IsProtected(unit))
            throw new AppException($"{unit} keeps this computer running or connected, so the app won't {Verb(action)} it.", HttpStatusCode.Forbidden);

        var exists = await commands.RunAsync("systemctl", ["show", "--property=LoadState", "--value", "--", unit]);
        if (exists.Output.Trim() != "loaded")
            throw new AppException($"There's no service called {unit} on this computer.", HttpStatusCode.NotFound);

        var result = await elevation.RunAsync("systemctl", [Verb(action), "--", unit]);
        if (result.ExitCode != 0)
            throw new AppException($"Couldn't {Verb(action)} {unit}. systemctl said: {result.Error.Trim()}", HttpStatusCode.BadGateway);

        // A successful stop can still warn that a socket will start the service again.
        var note = result.Error.Trim();
        return new ServiceActionResult(action == ServiceAction.Stop && note.Length > 0 ? note : null);
    }

    private static StartsAtBoot ToBoot(string? state) => state switch
    {
        "enabled" => StartsAtBoot.Yes,
        "disabled" => StartsAtBoot.No,
        "masked" => StartsAtBoot.Prevented,
        "static" or "indirect" or "generated" or "alias" => StartsAtBoot.WhenNeeded,
        _ => StartsAtBoot.Unknown,
    };

    private static string Verb(ServiceAction action) => action.ToString().ToLowerInvariant();

    private async Task<List<T>> ReadAsync<T>(string[] arguments, CancellationToken cancel)
    {
        var result = await commands.RunAsync("systemctl", arguments, cancel: cancel);
        if (result.ExitCode != 0)
            throw new AppException($"Couldn't read the list of services. This app needs systemd. {result.Error.Trim()}", HttpStatusCode.NotImplemented);
        return JsonSerializer.Deserialize<List<T>>(result.Output, new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? [];
    }

    [GeneratedRegex(@"\A[A-Za-z0-9_][A-Za-z0-9:_.\\@-]{0,250}\.(service|socket)\z")]
    private static partial Regex UnitPattern();
}
