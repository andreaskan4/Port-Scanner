using System.Net;
using System.Runtime.InteropServices;
using PortWarden.Ports;

namespace PortWarden.Platform;

/// <summary>Ends programs on Linux and macOS by sending a signal, like the kill command.</summary>
public sealed partial class UnixProcessEnder : IProcessEnder
{
    private const int SigTerm = 15, SigKill = 9, NotPermitted = 1, NoSuchProcess = 3;

    public void End(ProcessRef process, bool force)
    {
        // Negative numbers, 0 and 1 mean "everything" or the system itself.
        if (process.Pid <= 1) throw new AppException("That's part of the system, so this app won't end it.", HttpStatusCode.Forbidden);
        if (kill(process.Pid, force ? SigKill : SigTerm) == 0) return;

        throw Marshal.GetLastPInvokeError() switch
        {
            NotPermitted => new AppException($"{process.Name} belongs to another user, so this app can't end it.", HttpStatusCode.Forbidden),
            NoSuchProcess => new AppException($"{process.Name} has already ended.", HttpStatusCode.Conflict),
            var code => new AppException($"Couldn't end {process.Name} (error {code}).", HttpStatusCode.InternalServerError),
        };
    }

    [LibraryImport("libc", SetLastError = true)]
    private static partial int kill(int pid, int signal);
}
