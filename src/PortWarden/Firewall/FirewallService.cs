using PortWarden.Platform;
using PortWarden.Ports;
using PortWarden.Storage;

namespace PortWarden.Firewall;

public sealed record FirewallStatus(
    FirewallMode Mode,
    IReadOnlyList<PortRule> Blocked,
    IReadOnlyList<PortRule> Allowed,
    bool Loaded,
    DateTimeOffset? LoadedAt,
    string Script);

/// <summary>
/// Loads rules into the system's firewall and remembers them. Reading them back can need administrator rights,
/// so rather than asking for a password on every refresh, the app trusts what it last loaded.
/// </summary>
public sealed class FirewallService(IFirewallBackend backend, AppFiles files)
{
    private sealed record Saved(FirewallRules Rules, string? BootId, DateTimeOffset? LoadedAt);

    private const string FileName = "firewall.json";

    private readonly SemaphoreSlim _lock = new(1, 1);
    private volatile Saved _saved = files.Read<Saved>(FileName) ?? new Saved(FirewallRules.None, null, null);

    private bool IsLoaded(Saved saved) => saved.Rules.IsEmpty || backend.BootId is null || saved.BootId == backend.BootId;

    public FirewallStatus Status
    {
        get
        {
            var saved = _saved;
            return new(saved.Rules.Mode, saved.Rules.Blocked, saved.Rules.Allowed, IsLoaded(saved), saved.LoadedAt, backend.ToScript(saved.Rules));
        }
    }

    public bool IsBlocked(Protocol protocol, int port)
    {
        var saved = _saved;
        return IsLoaded(saved) && saved.Rules.Blocks(protocol, port);
    }

    public async Task<FirewallStatus> ChangeAsync(Func<FirewallRules, FirewallRules> change)
    {
        await _lock.WaitAsync();
        try
        {
            var rules = change(_saved.Rules);
            await backend.LoadAsync(rules);

            var saved = new Saved(rules, backend.BootId, DateTimeOffset.Now);
            _saved = saved; // The firewall has the rules now, so show that even if saving fails.
            files.Write(FileName, saved);
            return Status;
        }
        finally
        {
            _lock.Release();
        }
    }
}
