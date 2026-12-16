using System.Text;
using PortWarden.Firewall;
using PortWarden.Ports;

namespace PortWarden;

/// <summary>A Markdown summary of the computer's ports, for keeping or handing in. Leaves out command lines, which can contain passwords.</summary>
public static class Report
{
    public static string Create(IReadOnlyList<OpenPort> ports, FirewallStatus firewall, DateTimeOffset now)
    {
        var text = new StringBuilder();
        text.Append($"# Port report for {Escape(Environment.MachineName)}\n\nCreated {now:yyyy-MM-dd HH:mm}.\n\n");
        text.Append($"- Open to the network: {ports.Count(p => p.Exposure != Exposure.ThisComputer && !p.Blocked)}\n");
        text.Append($"- Blocked by a firewall rule: {ports.Count(p => p.Blocked)}\n");
        text.Append($"- This computer only: {ports.Count(p => p.Exposure == Exposure.ThisComputer)}\n");
        text.Append($"- Firewall: {(firewall.Mode == FirewallMode.AllowChosen ? "blocks everything except allowed ports" : "blocks chosen ports only")}{(firewall.Loaded ? "" : " (not loaded since the last restart)")}\n\n");

        text.Append("## Ports\n\n| Port | Service | Program | Reachable from | Risk | Why |\n| --- | --- | --- | --- | --- | --- |\n");
        foreach (var p in ports.OrderByDescending(p => p.Risk.Level).ThenBy(p => p.Port))
        {
            var reach = p.Blocked ? "Blocked" : p.Exposure switch
            {
                Exposure.ThisComputer => "This computer",
                Exposure.OneNetwork => "One network",
                _ => "All networks",
            };
            text.Append($"| {p.Port}/{p.Protocol.ToString().ToLowerInvariant()} | {Escape(p.Known?.Name ?? "Unknown")} | {Escape(p.Unit ?? p.Processes.FirstOrDefault()?.Name ?? "Unknown")} | {reach} | {p.Risk.Level} | {Escape(p.Risk.Reason)} |\n");
        }

        var todo = ports.Where(p => p.Risk.Level > RiskLevel.Low).OrderByDescending(p => p.Risk.Level).ToList();
        text.Append("\n## What to do\n\n");
        if (todo.Count == 0) text.Append("Nothing stands out.\n");
        foreach (var p in todo) text.Append($"- **{p.Port}/{p.Protocol.ToString().ToLowerInvariant()}** ({p.Risk.Level}): {Escape(p.Risk.Advice)}\n");

        text.Append("\nRatings are rules of thumb based on the port number and the address it listens on. Firewalls other than PortWarden's aren't taken into account.\n");
        return text.ToString();
    }

    // Process names are chosen by whoever wrote the program, so they mustn't be able to break the table.
    private static string Escape(string text) =>
        string.Concat(text.Select(c => c is '|' or '<' or '>' or '`' or '*' or '[' or ']' or '\\' ? $"\\{c}" : char.IsControl(c) ? " " : c.ToString()));
}
