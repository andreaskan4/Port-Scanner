using System.Runtime.Versioning;
using PortWarden.Commands;
using PortWarden.Devices;
using PortWarden.Platform.Linux;
using PortWarden.Platform.MacOs;
using PortWarden.Platform.Windows;

namespace PortWarden.Platform;

public static class PlatformSetup
{
    public static bool IsSupported => OperatingSystem.IsLinux() || OperatingSystem.IsWindows() || OperatingSystem.IsMacOS();

    public static IServiceCollection AddPlatform(this IServiceCollection services)
    {
        services.AddSingleton<ICommandRunner, CommandRunner>().AddSingleton<INetworkList, SystemNetworks>();

        if (OperatingSystem.IsWindows()) return AddWindows(services);
        if (OperatingSystem.IsMacOS()) return AddMacOs(services);
        if (OperatingSystem.IsLinux()) return AddLinux(services);
        throw new PlatformNotSupportedException();
    }

    [SupportedOSPlatform("windows")]
    private static IServiceCollection AddWindows(IServiceCollection services) => services
            .AddSingleton(new PlatformInfo("Windows")
            {
                FirewallName = "Windows Firewall",
                FirewallNote = "Windows Firewall has rules of its own, which still apply. It often keeps other computers out already, so a port shown as open here may not be reachable.",
                PromptHint = "Look for the Windows window asking for permission.",
                ServicesNote = "Windows services. Many belong to Windows itself, so only stop ones you recognise.",
            })
            .AddSingleton<WindowsElevation>()
            .AddSingleton<WindowsServices>()
            .AddSingleton<IServiceManager>(s => s.GetRequiredService<WindowsServices>())
            .AddSingleton<ISocketSource, WindowsSockets>()
            .AddSingleton<IFirewallBackend, WindowsFirewall>()
            .AddSingleton<INeighbourTable, WindowsNeighbours>()
            .AddSingleton<IProcessEnder, WindowsProcessEnder>();

    private static IServiceCollection AddMacOs(IServiceCollection services) => services
            .AddSingleton(new PlatformInfo("macOS")
            {
                FirewallName = "pf",
                FirewallNote = "The firewall in System Settings is separate and still applies.",
                PromptHint = "Look for the macOS window asking for your password.",
                ServicesNote = "Background programs added by apps or Homebrew. The ones that belong to macOS are protected by Apple and aren't listed.",
            })
            .AddSingleton<MacElevation>()
            .AddSingleton<LaunchdServices>()
            .AddSingleton<IServiceManager>(s => s.GetRequiredService<LaunchdServices>())
            .AddSingleton<ISocketSource, MacSockets>()
            .AddSingleton<IFirewallBackend, PfFirewall>()
            .AddSingleton<INeighbourTable, ArpNeighbours>()
            .AddSingleton<IProcessEnder, UnixProcessEnder>();

    private static IServiceCollection AddLinux(IServiceCollection services) => services
            .AddSingleton(new PlatformInfo("Linux")
            {
                FirewallName = "nftables",
                FirewallNote = "If you also use ufw, firewalld or Docker, their rules still apply.",
                PromptHint = "Look for the password prompt on your desktop or in the terminal.",
                ServicesNote = "Programs that systemd runs in the background.",
            })
            .AddSingleton<LinuxElevation>()
            .AddSingleton<IServiceManager, SystemdServices>()
            .AddSingleton<ISocketSource, SsSockets>()
            .AddSingleton<IFirewallBackend, NftFirewall>()
            .AddSingleton<INeighbourTable, IpNeighbours>()
            .AddSingleton<IProcessEnder, UnixProcessEnder>();
}
