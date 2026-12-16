using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using PortWarden.Services;

namespace PortWarden.Platform.Windows;

[SupportedOSPlatform("windows")]
public sealed partial class WindowsServices(WindowsElevation elevation) : IServiceManager
{
    private const int StateStopped = 1, StateRunning = 4;

    // Stopping one of these can cut the network, turn off protection, or force a restart.
    private static readonly HashSet<string> Essential = new(StringComparer.OrdinalIgnoreCase)
    {
        "RpcSs", "DcomLaunch", "RpcEptMapper", "LSM", "SamSs", "KeyIso", "EventLog", "PlugPlay", "Power", "ProfSvc", "UserManager",
        "BrokerInfrastructure", "SystemEventsBroker", "CoreMessagingRegistrar", "StateRepository", "AppXSvc", "Schedule", "gpsvc", "Winmgmt",
        "BFE", "mpssvc", "WinDefend", "SecurityHealthService", "wscsvc", "CryptSvc", "TrustedInstaller", "Audiosrv", "AudioEndpointBuilder",
        "Dhcp", "Dnscache", "nsi", "NlaSvc", "netprofm", "WlanSvc", "Wcmsvc", "LanmanWorkstation",
    };

    public Task<IReadOnlyList<SystemService>> ListAsync(CancellationToken cancel = default) => Task.Run<IReadOnlyList<SystemService>>(() =>
        Enumerate().Select(s => new SystemService(s.Name, s.DisplayName, s.State == StateRunning,
                s.State switch { StateRunning => "Running", StateStopped => "Stopped", _ => "Changing" },
                ReadStart(s.Name), IsEssential(s.Name)))
            .OrderByDescending(s => s.Running).ThenBy(s => s.Description, StringComparer.OrdinalIgnoreCase).ToList(), cancel);

    /// <summary>Which services each process runs.</summary>
    public IReadOnlyDictionary<int, IReadOnlyList<string>> NamesByProcess() =>
        Enumerate().Where(s => s.Pid != 0).GroupBy(s => s.Pid)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<string>)g.Select(s => s.Name).ToList());

    public async Task<ServiceActionResult> RunAsync(string unit, ServiceAction action)
    {
        if (action is ServiceAction.Stop or ServiceAction.Restart or ServiceAction.Disable && IsEssential(unit))
            throw new AppException($"{unit} keeps this computer running, protected or connected, so the app won't {action.ToString().ToLowerInvariant()} it.", HttpStatusCode.Forbidden);

        // Only names Windows itself just listed, and none with characters that mean something to PowerShell.
        var service = Enumerate().FirstOrDefault(s => s.Name.Equals(unit, StringComparison.OrdinalIgnoreCase))
                      ?? throw new AppException($"There's no service called {unit} on this computer.", HttpStatusCode.NotFound);
        if (!SafeName().IsMatch(service.Name)) throw new AppException($"The name {service.Name} is too unusual for this app to handle safely. Use the Services app in Windows.");

        await elevation.RunAsync(ToScript(service.Name, action), $"Windows couldn't {action.ToString().ToLowerInvariant()} {service.Name}.");
        return new ServiceActionResult();
    }

    public static string ToScript(string name, ServiceAction action) => action switch
    {
        ServiceAction.Start => $"Start-Service -Name '{name}'",
        ServiceAction.Stop => $"Stop-Service -Name '{name}' -Force",
        ServiceAction.Restart => $"Restart-Service -Name '{name}' -Force",
        ServiceAction.Enable => $"Set-Service -Name '{name}' -StartupType Automatic",
        // "Manual" rather than "Disabled", so it can still be started by hand.
        ServiceAction.Disable => $"Set-Service -Name '{name}' -StartupType Manual",
        _ => throw new ArgumentOutOfRangeException(nameof(action)),
    };

    // Windows adds a suffix such as _3f2a1 to services it copies for each person who logs in.
    private static bool IsEssential(string name) => Essential.Contains(name) || Essential.Contains(UserSuffix().Replace(name, ""));

    private static StartsAtBoot ReadStart(string name)
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{name}");
        return key?.GetValue("Start") switch
        {
            0 or 1 or 2 => StartsAtBoot.Yes,
            3 => StartsAtBoot.No,
            4 => StartsAtBoot.Prevented,
            _ => StartsAtBoot.Unknown,
        };
    }

    [GeneratedRegex(@"\A[A-Za-z0-9_.$(){}&+,# -]{1,256}\z")]
    private static partial Regex SafeName();

    [GeneratedRegex(@"_[0-9a-f]{3,}\z")]
    private static partial Regex UserSuffix();

    private sealed record Entry(string Name, string DisplayName, int State, int Pid);

    private static List<Entry> Enumerate()
    {
        const uint connectAndEnumerate = 0x1 | 0x4, win32Services = 0x30, anyState = 3;
        const int moreData = 234;

        var manager = OpenSCManagerW(0, 0, connectAndEnumerate);
        if (manager == 0) throw Failure();
        var buffer = Marshal.AllocHGlobal(256 * 1024);
        try
        {
            var services = new List<Entry>();
            uint resume = 0;
            while (true)
            {
                var finished = EnumServicesStatusExW(manager, 0, win32Services, anyState, buffer, 256 * 1024, out _, out var count, ref resume, 0);
                if (!finished && Marshal.GetLastPInvokeError() != moreData) throw Failure();
                for (var i = 0; i < count; i++)
                {
                    var row = Marshal.PtrToStructure<ServiceRow>(buffer + i * Marshal.SizeOf<ServiceRow>());
                    services.Add(new Entry(Marshal.PtrToStringUni(row.Name) ?? "", Marshal.PtrToStringUni(row.DisplayName) ?? "", row.CurrentState, row.ProcessId));
                }

                if (finished) return services;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
            CloseServiceHandle(manager);
        }

        static AppException Failure() => new($"Windows wouldn't list its services (error {Marshal.GetLastPInvokeError()}).", HttpStatusCode.InternalServerError);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceRow
    {
        public nint Name, DisplayName;
        public int ServiceType, CurrentState, ControlsAccepted, ExitCode, SpecificExitCode, CheckPoint, WaitHint, ProcessId, Flags;
    }

    [LibraryImport("advapi32.dll", SetLastError = true)]
    private static partial nint OpenSCManagerW(nint machine, nint database, uint access);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EnumServicesStatusExW(nint manager, int infoLevel, uint type, uint state, nint buffer, uint size, out uint needed, out uint count, ref uint resume, nint group);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(nint handle);
}
