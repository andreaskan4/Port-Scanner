using System.Net;
using PortWarden.Platform;
using PortWarden.Ports;

namespace PortWarden.Services;

/// <summary>Ends programs that hold a port open and aren't managed as a service.</summary>
public sealed class ProcessStopper(PortInventory inventory, IProcessEnder ender)
{
    public async Task StopAsync(int pid, Protocol protocol, int port, bool force)
    {
        if (pid == Environment.ProcessId) throw new AppException("That's this app. Press Ctrl+C in its terminal to stop it.");

        // Check again instead of trusting the page: the process may have ended and its number been reused.
        var process = (await inventory.ListOpenPortsAsync())
            .Where(p => p.Protocol == protocol && p.Port == port)
            .SelectMany(p => p.Processes)
            .FirstOrDefault(p => p.Pid == pid)
            ?? throw new AppException($"Process {pid} no longer has port {port} open.", HttpStatusCode.Conflict);

        ender.End(new ProcessRef(process.Pid, process.Name), force);
    }
}
