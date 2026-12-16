using System.Net;
using PortWarden.Commands;

namespace PortWarden.Platform.Linux;

/// <summary>Runs one command as root through polkit, which asks for the password itself.</summary>
public sealed class LinuxElevation(ICommandRunner commands)
{
    public async Task<CommandResult> RunAsync(string program, IEnumerable<string> arguments, string? input = null)
    {
        var path = FindProgram(program);
        if (Environment.IsPrivilegedProcess) return await commands.RunAsync(path, arguments, input, TimeSpan.FromSeconds(60));

        var result = await commands.RunAsync("pkexec", [path, .. arguments], input, Elevation.Timeout);
        return result.ExitCode switch
        {
            126 => throw Elevation.Cancelled(),
            127 => throw new AppException(
                "Couldn't get administrator rights, so nothing was changed. Check your password, and that a polkit " +
                "agent is running (desktop environments start one for you).", HttpStatusCode.Forbidden),
            _ => result,
        };
    }

    // pkexec should be given a fixed system path, not whatever comes first in the user's PATH.
    private static string FindProgram(string name) =>
        new[] { "/usr/bin", "/usr/sbin", "/bin", "/sbin" }
            .Select(directory => Path.Combine(directory, name))
            .FirstOrDefault(File.Exists)
        ?? throw new AppException($"The program '{name}' isn't installed on this computer.", HttpStatusCode.NotImplemented);
}
