using System.Net;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;
using PortWarden.Commands;

namespace PortWarden.Platform.Windows;

/// <summary>Runs a short PowerShell script as administrator, with Windows asking for permission first.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsElevation(ICommandRunner commands)
{
    private const int Cancelled = 1223;

    // The full path, so a different powershell.exe placed earlier in the PATH can't be run as administrator.
    private static readonly string PowerShell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");

    public async Task RunAsync(string script, string failure)
    {
        // Passed on the command line rather than in a file, which another program could swap before it runs.
        string[] arguments = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", Encode(script)];

        if (Environment.IsPrivilegedProcess)
        {
            var result = await commands.RunAsync(PowerShell, arguments, timeout: TimeSpan.FromSeconds(90));
            if (result.ExitCode != 0) throw new AppException($"{failure} {result.Error.Trim()}".Trim(), HttpStatusCode.BadGateway);
            return;
        }

        // Asking for permission needs the Windows shell, which can't pass the script's messages back, only whether it worked.
        var start = new ProcessStartInfo(PowerShell) { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        using var deadline = new CancellationTokenSource(Elevation.Timeout);
        try
        {
            // Waiting for the permission window blocks, so keep it off the web server's threads.
            using var process = await Task.Run(() => Process.Start(start)) ?? throw new AppException(failure, HttpStatusCode.BadGateway);
            await process.WaitForExitAsync(deadline.Token);
            if (process.ExitCode != 0) throw new AppException($"{failure} It may be in use by something else, or protected by Windows.", HttpStatusCode.BadGateway);
        }
        catch (Win32Exception e) when (e.NativeErrorCode == Cancelled)
        {
            throw Elevation.Cancelled();
        }
        catch (Win32Exception e)
        {
            throw new AppException($"{failure} {e.Message}", HttpStatusCode.BadGateway);
        }
        catch (OperationCanceledException)
        {
            throw new AppException($"{failure} It took too long.", HttpStatusCode.GatewayTimeout);
        }
    }

    public static string Encode(string script) => Convert.ToBase64String(Encoding.Unicode.GetBytes(
        "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'\n" +
        $"try {{\n{script}\nexit 0\n}} catch {{ [Console]::Error.WriteLine($_.Exception.Message); exit 1 }}"));
}
