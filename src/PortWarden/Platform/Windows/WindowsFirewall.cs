using System.Net;
using System.Runtime.Versioning;
using System.Security;
using System.Text;
using Microsoft.Win32;
using PortWarden.Firewall;
using PortWarden.Ports;

namespace PortWarden.Platform.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsFirewall(WindowsElevation elevation) : IFirewallBackend
{
    public string? BootId => null; // Windows keeps its rules when it restarts.

    public async Task LoadAsync(FirewallRules rules)
    {
        await elevation.RunAsync(ToScript(rules), "Windows Firewall refused the rules, so nothing was changed.");
        // Never claim a port is blocked on PowerShell's word alone.
        if (RulesExist() is { } exist && exist == rules.IsEmpty)
            throw new AppException("Windows reported success, but its firewall rules didn't change. Security software or your organisation may be managing them.", HttpStatusCode.BadGateway);
    }

    /// <summary>Looks where Windows keeps its rules, which anyone may read. Null if this computer won't let us look.</summary>
    private static bool? RulesExist()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules");
            return key is not null && key.GetValueNames().Any(name => key.GetValue(name) is string rule && rule.Contains("|Name=PortWarden: "));
        }
        catch (Exception e) when (e is SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }

    string IFirewallBackend.ToScript(FirewallRules rules) => ToScript(rules);

    /// <summary>
    /// In Windows Firewall a block rule beats every allow rule, including those that programs add when they're
    /// installed. So "only allow 22" becomes "block 1-21 and 23-65535". Replies to connections this
    /// computer started, and programs on this computer talking to each other, aren't affected.
    /// Rules are removed one by one, by name: without a name that command removes every rule on the computer.
    /// </summary>
    public static string ToScript(FirewallRules rules)
    {
        var script = new StringBuilder("# Remember the rules from last time, and remove them once the new ones work\n")
            .Append("$old = @(Get-NetFirewallRule -Group 'PortWarden' -ErrorAction SilentlyContinue)\n")
            .Append("$new = @()\ntry {\n");
        foreach (var protocol in Enum.GetValues<Protocol>())
        {
            var ranges = rules.BlockedRanges(protocol);
            if (ranges.Count == 0) continue;
            var name = protocol.ToString().ToUpperInvariant();
            var ports = string.Join(", ", ranges.Select(r => r.First == r.Last ? $"'{r.First}'" : $"'{r.First}-{r.Last}'"));
            script.Append($"    $new += New-NetFirewallRule -DisplayName 'PortWarden: blocked {name} ports' -Group 'PortWarden' ")
                .Append($"-Direction Inbound -Action Block -Profile Any -Protocol {name} -LocalPort @({ports})\n");
        }

        return script.Append("} catch {\n    foreach ($rule in $new) { Remove-NetFirewallRule -Name $rule.Name }\n    throw\n}\n")
            .Append("foreach ($rule in $old) { Remove-NetFirewallRule -Name $rule.Name }\n").ToString();
    }
}
