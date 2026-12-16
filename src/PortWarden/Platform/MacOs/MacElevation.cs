using PortWarden.Commands;

namespace PortWarden.Platform.MacOs;

/// <summary>Runs commands as root, with macOS showing its usual password window.</summary>
public sealed class MacElevation(ICommandRunner commands)
{
    private const string UserCancelled = "-128";

    /// <param name="command">The program and its arguments. Each one is quoted before it reaches the shell that macOS insists on using here.</param>
    public async Task<CommandResult> RunAsync(IEnumerable<string> command, string? input = null)
    {
        var line = string.Join(' ', command.Select(Quote));
        if (input is not null) line = $"printf %s {Quote(input)} | {line}";

        if (Environment.IsPrivilegedProcess) return await commands.RunAsync("/bin/sh", ["-c", line], timeout: TimeSpan.FromSeconds(60));

        // The command is handed over as an argument, so it's never mixed into the AppleScript itself.
        var result = await commands.RunAsync("/usr/bin/osascript",
            ["-e", "on run argv", "-e", "do shell script (item 1 of argv) with administrator privileges", "-e", "end run", line], timeout: Elevation.Timeout);
        return result.ExitCode != 0 && result.Error.Contains(UserCancelled) ? throw Elevation.Cancelled() : result;
    }

    /// <summary>Inside single quotes a shell treats everything as plain text, apart from the single quote itself.</summary>
    public static string Quote(string text) => $"'{text.Replace("'", "'\\''")}'";
}
