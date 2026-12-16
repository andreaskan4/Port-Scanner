using System.Net;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;
using PortWarden.Ports;

namespace PortWarden.Platform.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsProcessEnder : IProcessEnder
{
    // Ending most of these makes Windows stop with a blue screen.
    private static readonly HashSet<string> Essential = new(StringComparer.OrdinalIgnoreCase)
        { "System", "Registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "svchost", "dwm" };

    public void End(ProcessRef process, bool force)
    {
        try
        {
            using var target = Process.GetProcessById(process.Pid);
            if (process.Pid <= 4 || Essential.Contains(target.ProcessName))
                throw new AppException($"{target.ProcessName} is part of Windows, so this app won't end it. Block the port instead, or stop its service.", HttpStatusCode.Forbidden);

            if (force) target.Kill();
            else if (!target.CloseMainWindow())
                throw new AppException($"{process.Name} has no window to close, so it can't be asked nicely. Use \"Force to end\" if you're sure.", HttpStatusCode.Conflict);
        }
        catch (Win32Exception)
        {
            throw new AppException($"Windows won't let this app end {process.Name}. It probably belongs to Windows or another user.", HttpStatusCode.Forbidden);
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException)
        {
            throw new AppException($"{process.Name} has already ended.", HttpStatusCode.Conflict);
        }
    }
}
