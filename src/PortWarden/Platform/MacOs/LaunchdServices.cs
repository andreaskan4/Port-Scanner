using System.Net;
using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using PortWarden.Commands;
using PortWarden.Services;

namespace PortWarden.Platform.MacOs;

/// <summary>
/// Lists and controls background programs added by apps, Homebrew or you. macOS describes each one in a
/// small file. Its own services live elsewhere and can't be changed, so they're left out.
/// </summary>
public sealed partial class LaunchdServices(ICommandRunner commands, MacElevation elevation) : IServiceManager
{
    private const string LaunchCtl = "/bin/launchctl";
    private static readonly TimeSpan CacheTime = TimeSpan.FromSeconds(20);

    /// <param name="Domain">"system" for the whole computer, or "gui/501" for the person logged in.</param>
    public sealed record Job(string Label, string File, string Domain, bool StartsItself);

    private sealed record Status(Job Job, bool Loaded, int? Pid, bool Disabled);

    private (DateTime Read, IReadOnlyDictionary<int, string> Names) _cache = (DateTime.MinValue, new Dictionary<int, string>());

    public async Task<IReadOnlyList<SystemService>> ListAsync(CancellationToken cancel = default) =>
        (await ReadAsync(cancel)).Select(s => new SystemService(s.Job.Label,
                s.Job.Domain == "system" ? "Runs for the whole computer" : "Runs while you're logged in", s.Pid is not null,
                s.Pid is not null ? "Running" : s.Loaded ? "Waiting until it's needed" : "Not loaded",
                s.Disabled ? StartsAtBoot.No : s.Job.StartsItself ? StartsAtBoot.Yes : StartsAtBoot.WhenNeeded, false))
            .OrderByDescending(s => s.Running).ThenBy(s => s.Unit, StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>Which service each process belongs to. Remembered briefly, because the Ports page asks every few seconds.</summary>
    public async Task<IReadOnlyDictionary<int, string>> NamesByProcessAsync(CancellationToken cancel)
    {
        if (DateTime.UtcNow - _cache.Read > CacheTime)
        {
            var names = (await ReadAsync(cancel)).Where(s => s.Pid is not null).DistinctBy(s => s.Pid).ToDictionary(s => s.Pid!.Value, s => s.Job.Label);
            _cache = (DateTime.UtcNow, names);
        }

        return _cache.Names;
    }

    public async Task<ServiceActionResult> RunAsync(string unit, ServiceAction action)
    {
        var service = (await ReadAsync(default)).FirstOrDefault(s => s.Job.Label == unit)
                      ?? throw new AppException($"There's no service called {unit} on this computer.", HttpStatusCode.NotFound);
        var target = $"{service.Job.Domain}/{service.Job.Label}";
        string[] command = action switch
        {
            ServiceAction.Start when !service.Loaded => [LaunchCtl, "bootstrap", service.Job.Domain, service.Job.File],
            ServiceAction.Start => [LaunchCtl, "kickstart", target],
            // Only ending the process isn't enough: macOS would start most services again straight away.
            ServiceAction.Stop => [LaunchCtl, "bootout", target],
            ServiceAction.Restart => [LaunchCtl, "kickstart", "-k", target],
            ServiceAction.Enable => [LaunchCtl, "enable", target],
            ServiceAction.Disable => [LaunchCtl, "disable", target],
            _ => throw new ArgumentOutOfRangeException(nameof(action)),
        };

        // Your own background programs don't need a password.
        var result = service.Job.Domain == "system" ? await elevation.RunAsync(command) : await commands.RunAsync(command[0], command[1..]);
        _cache.Read = DateTime.MinValue;
        if (result.ExitCode != 0)
            throw new AppException($"Couldn't {action.ToString().ToLowerInvariant()} {unit}. launchctl said: {result.Error.Trim()}", HttpStatusCode.BadGateway);
        return new ServiceActionResult();
    }

    private async Task<IReadOnlyList<Status>> ReadAsync(CancellationToken cancel)
    {
        var user = $"gui/{(await commands.RunAsync("/usr/bin/id", ["-u"], cancel: cancel)).Output.Trim()}";
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var files = new[] { ("/Library/LaunchDaemons", "system"), ("/Library/LaunchAgents", user), ($"{home}/Library/LaunchAgents", user) }
            .Where(f => Directory.Exists(f.Item1))
            .SelectMany(f => Directory.EnumerateFiles(f.Item1, "*.plist").Select(file => (file, f.Item2)));

        var disabled = new Dictionary<string, IReadOnlySet<string>>();
        foreach (var domain in new[] { "system", user })
            disabled[domain] = ParseDisabled((await commands.RunAsync(LaunchCtl, ["print-disabled", domain], cancel: cancel)).Output);

        var jobs = await Task.WhenAll(files.Select(async f =>
        {
            // These files come in a text and a binary form; plutil turns both into text.
            var text = await commands.RunAsync("/usr/bin/plutil", ["-convert", "xml1", "-o", "-", "--", f.file], cancel: cancel);
            if (text.ExitCode != 0 || ParseJob(text.Output, f.file, f.Item2) is not { } job) return null;
            var status = await commands.RunAsync(LaunchCtl, ["print", $"{job.Domain}/{job.Label}"], cancel: cancel);
            return new Status(job, status.ExitCode == 0, ParsePid(status.Output), disabled[job.Domain].Contains(job.Label));
        }));
        return jobs.OfType<Status>().DistinctBy(s => s.Job.Label).ToList();
    }

    public static Job? ParseJob(string plist, string file, string domain)
    {
        try
        {
            using var reader = XmlReader.Create(new StringReader(plist), new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null });
            var items = XDocument.Load(reader).Root?.Element("dict")?.Elements("key").ToLookup(k => k.Value, k => k.ElementsAfterSelf().FirstOrDefault());
            if (items?["Label"].FirstOrDefault()?.Value is not { Length: > 0 } label) return null;
            // KeepAlive is either a yes or no, or a list of conditions for keeping it running.
            var starts = items["RunAtLoad"].Concat(items["KeepAlive"]).Any(v => v?.Name.LocalName is "true" or "dict");
            return new Job(label, file, domain, starts);
        }
        catch (XmlException)
        {
            return null;
        }
    }

    public static int? ParsePid(string output) =>
        Pid().Match(output) is { Success: true } m ? int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) : null;

    public static IReadOnlySet<string> ParseDisabled(string output) => Disabled().Matches(output).Select(m => m.Groups[1].Value).ToHashSet();

    [GeneratedRegex(@"^\s*pid = (\d+)", RegexOptions.Multiline)]
    private static partial Regex Pid();

    // "disabled" since macOS 13, "true" before that.
    [GeneratedRegex("\"([^\"]+)\" => (?:disabled|true)")]
    private static partial Regex Disabled();
}
