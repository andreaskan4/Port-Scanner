using System.Net;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace PortWarden.Commands;

public sealed record CommandResult(int ExitCode, string Output, string Error);

public interface ICommandRunner
{
    Task<CommandResult> RunAsync(string program, IEnumerable<string> arguments, string? input = null,
        TimeSpan? timeout = null, CancellationToken cancel = default);
}

/// <summary>
/// Starts external programs. Arguments are always passed as a list, never through a shell,
/// so a value such as "ssh; rm -rf /" is only ever an odd-looking argument.
/// </summary>
public sealed class CommandRunner : ICommandRunner
{
    public async Task<CommandResult> RunAsync(string program, IEnumerable<string> arguments, string? input = null,
        TimeSpan? timeout = null, CancellationToken cancel = default)
    {
        var start = new ProcessStartInfo(program)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardInputEncoding = new UTF8Encoding(false),
        };
        // Stable, untranslated output for the parsers.
        start.Environment["LC_ALL"] = "C";
        foreach (var argument in arguments) start.ArgumentList.Add(argument);

        using var process = new Process { StartInfo = start };
        try
        {
            process.Start();
        }
        catch (Win32Exception)
        {
            throw new AppException($"The program '{Path.GetFileName(program)}' isn't installed on this computer.",
                HttpStatusCode.NotImplemented);
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        deadline.CancelAfter(timeout ?? TimeSpan.FromSeconds(15));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(deadline.Token);
            var error = process.StandardError.ReadToEndAsync(deadline.Token);
            try
            {
                if (input is not null) await process.StandardInput.WriteAsync(input.AsMemory(), deadline.Token);
                process.StandardInput.Close();
            }
            catch (IOException)
            {
                // The program exited without reading its input; its exit code explains why.
            }

            await process.WaitForExitAsync(deadline.Token);
            return new CommandResult(process.ExitCode, await output, await error);
        }
        catch (OperationCanceledException)
        {
            TryKill(process);
            cancel.ThrowIfCancellationRequested();
            throw new AppException($"'{Path.GetFileName(program)}' took too long and was stopped.",
                HttpStatusCode.GatewayTimeout);
        }
    }

    private static void TryKill(Process process)
    {
        try { process.Kill(entireProcessTree: true); }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception) { /* already gone, or an administrator's */ }
    }
}
