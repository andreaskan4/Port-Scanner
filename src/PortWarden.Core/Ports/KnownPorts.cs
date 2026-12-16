using static PortWarden.Ports.Protocol;

namespace PortWarden.Ports;

/// <summary>How worrying it is when this kind of service can be reached from the network.</summary>
public enum Sensitivity
{
    /// <summary>Background plumbing that is normally harmless.</summary>
    Harmless,
    /// <summary>Meant to be reachable, as long as you set it up on purpose.</summary>
    MeantToBeShared,
    /// <summary>Should almost never be reachable from other computers.</summary>
    Dangerous,
}

public sealed record KnownPort(int Port, Protocol Protocol, string Name, string What, Sensitivity Sensitivity, string Advice);

/// <summary>A short field guide to the ports a beginner is most likely to meet.</summary>
public static class KnownPorts
{
    private const string DatabaseAdvice = "Make it listen on 127.0.0.1 only, or block the port. If other computers need it, require a strong password and allow only those computers.";

    public static readonly IReadOnlyList<KnownPort> All =
    [
        new(20, Tcp, "FTP data", "Carries files for the old FTP protocol.", Sensitivity.Dangerous, "FTP sends passwords as readable text. Use SFTP, which comes with SSH, instead."),
        new(21, Tcp, "FTP", "Old file transfer protocol.", Sensitivity.Dangerous, "FTP sends passwords as readable text. Use SFTP, which comes with SSH, instead."),
        new(22, Tcp, "SSH", "Encrypted remote login to a command line.", Sensitivity.MeantToBeShared, "Log in with keys instead of passwords and turn off root login. Stop the service if you never connect to this computer remotely."),
        new(23, Tcp, "Telnet", "Remote login from before encryption was common.", Sensitivity.Dangerous, "Everything typed, passwords included, can be read on the network. Replace it with SSH."),
        new(25, Tcp, "SMTP", "Passes email between mail servers.", Sensitivity.Dangerous, "A personal computer rarely needs this. A badly set up mail server gets used to send spam."),
        new(53, Tcp, "DNS", "Translates names like example.com into addresses.", Sensitivity.MeantToBeShared, "Only expose it if this computer is meant to answer DNS for others."),
        new(53, Udp, "DNS", "Translates names like example.com into addresses.", Sensitivity.MeantToBeShared, "Only expose it if this computer is meant to answer DNS for others. Open resolvers are abused to flood other people."),
        new(67, Udp, "DHCP server", "Hands out network addresses to other devices.", Sensitivity.MeantToBeShared, "Expected on a router or a virtual machine host, and unusual anywhere else."),
        new(68, Udp, "DHCP client", "How this computer gets its network address.", Sensitivity.Harmless, "Leave it alone. Blocking it can cut your network connection."),
        new(69, Udp, "TFTP", "File transfer with no login at all.", Sensitivity.Dangerous, "Anyone who can reach it can try to read files. Stop it unless you're booting devices over the network."),
        new(80, Tcp, "HTTP", "A website without encryption.", Sensitivity.MeantToBeShared, "Fine for local testing. For anything with a login, use HTTPS."),
        new(110, Tcp, "POP3", "Downloads email without encryption.", Sensitivity.Dangerous, "Use the encrypted version on port 995."),
        new(111, Tcp, "rpcbind", "Tells other computers where NFS and similar services are.", Sensitivity.Dangerous, "Stop rpcbind unless you share folders with NFS version 3."),
        new(111, Udp, "rpcbind", "Tells other computers where NFS and similar services are.", Sensitivity.Dangerous, "Stop rpcbind unless you share folders with NFS version 3."),
        new(123, Udp, "NTP", "Keeps the clock correct.", Sensitivity.Harmless, "Usually fine. Only a time server needs to answer other computers."),
        new(139, Tcp, "NetBIOS", "Old Windows file sharing.", Sensitivity.Dangerous, "Modern Windows sharing only needs port 445. Turn NetBIOS off in Samba."),
        new(143, Tcp, "IMAP", "Reads email without encryption.", Sensitivity.Dangerous, "Use the encrypted version on port 993."),
        new(161, Udp, "SNMP", "Lets monitoring tools ask about this computer.", Sensitivity.Dangerous, "Older versions are protected by a guessable word such as 'public'. Use version 3 or stop it."),
        new(389, Tcp, "LDAP", "A directory of users and groups.", Sensitivity.Dangerous, "Use LDAPS on port 636 and don't allow anonymous searches."),
        new(443, Tcp, "HTTPS", "An encrypted website.", Sensitivity.MeantToBeShared, "Good if you meant to run a website. Keep the web server updated."),
        new(445, Tcp, "SMB", "Windows file sharing, also provided by Samba.", Sensitivity.Dangerous, "WannaCry spread through this port. Only share on networks you trust and turn off SMB version 1."),
        new(465, Tcp, "SMTPS", "Sends email with encryption.", Sensitivity.MeantToBeShared, "Only needed on a mail server."),
        new(546, Udp, "DHCPv6 client", "How this computer gets its IPv6 address.", Sensitivity.Harmless, "Leave it alone. Blocking it can cut your IPv6 connection."),
        new(554, Tcp, "RTSP", "Video from a security camera or similar device.", Sensitivity.Dangerous, "Cameras often keep their factory password. Change it, update the camera, and don't make it reachable from the internet."),
        new(587, Tcp, "Mail submission", "Where mail apps hand over outgoing email.", Sensitivity.MeantToBeShared, "Only needed on a mail server."),
        new(631, Tcp, "CUPS", "Printing.", Sensitivity.MeantToBeShared, "It only needs to be reachable if you share your printer. CUPS had serious remote flaws in 2024, so keep it updated."),
        new(873, Tcp, "rsync", "Copies and synchronises files.", Sensitivity.Dangerous, "The rsync service isn't encrypted. Run rsync through SSH instead."),
        new(993, Tcp, "IMAPS", "Reads email with encryption.", Sensitivity.MeantToBeShared, "Only needed on a mail server."),
        new(995, Tcp, "POP3S", "Downloads email with encryption.", Sensitivity.MeantToBeShared, "Only needed on a mail server."),
        new(1433, Tcp, "SQL Server", "Microsoft's database.", Sensitivity.Dangerous, DatabaseAdvice),
        new(1521, Tcp, "Oracle Database", "Oracle's database.", Sensitivity.Dangerous, DatabaseAdvice),
        new(1883, Tcp, "MQTT", "Messages between smart home devices, without encryption.", Sensitivity.Dangerous, "Require a login and use the encrypted port 8883."),
        new(1900, Udp, "SSDP", "Finds media players and other devices nearby.", Sensitivity.Harmless, "Normal at home. Consider blocking it on public Wi-Fi."),
        new(2049, Tcp, "NFS", "Shares folders between Linux computers.", Sensitivity.Dangerous, "Limit each shared folder to named computers in /etc/exports."),
        new(2375, Tcp, "Docker API", "Full control of Docker, with no login.", Sensitivity.Dangerous, "Anyone who reaches this port effectively has root on this computer. Turn it off now and use the local socket or SSH."),
        new(3000, Tcp, "Development server", "Often a web app you're working on (Node, Grafana and others).", Sensitivity.MeantToBeShared, "Development servers aren't hardened. Start them on localhost."),
        new(3306, Tcp, "MySQL or MariaDB", "A database.", Sensitivity.Dangerous, DatabaseAdvice),
        new(3389, Tcp, "Remote Desktop", "Shows and controls the desktop from elsewhere.", Sensitivity.Dangerous, "A favourite target for password guessing and ransomware. Put it behind a VPN or turn it off."),
        new(3702, Udp, "WS-Discovery", "Finds printers and shared folders nearby.", Sensitivity.Harmless, "Normal on a desktop. Consider blocking it on public Wi-Fi."),
        new(5000, Tcp, "Development server", "Often a web app you're working on (ASP.NET Core, Flask).", Sensitivity.MeantToBeShared, "Development servers aren't hardened. Start them on localhost."),
        new(5173, Tcp, "Vite", "The Vite development server.", Sensitivity.MeantToBeShared, "Development servers aren't hardened. Start them on localhost."),
        new(5353, Udp, "mDNS", "Finds devices on the local network by name.", Sensitivity.Harmless, "Normal on a desktop. Consider blocking it on public Wi-Fi."),
        new(5355, Udp, "LLMNR", "Looks up names on the local network.", Sensitivity.Harmless, "Rarely needed, and attackers can answer it falsely. Turn it off with LLMNR=no in systemd-resolved."),
        new(5432, Tcp, "PostgreSQL", "A database.", Sensitivity.Dangerous, DatabaseAdvice),
        new(5555, Tcp, "Android debugging", "Lets a computer control an Android device with adb.", Sensitivity.Dangerous, "Anyone who connects may be able to install apps and read files. Turn off wireless debugging in the device's developer options."),
        new(5672, Tcp, "RabbitMQ", "Passes messages between programs.", Sensitivity.Dangerous, "Remove the default guest account and keep it on localhost or a private network."),
        new(5900, Tcp, "VNC", "Shows and controls the desktop from elsewhere.", Sensitivity.Dangerous, "VNC has weak passwords and often no encryption. Only use it through an SSH tunnel."),
        new(6000, Tcp, "X11", "Draws windows sent by other computers.", Sensitivity.Dangerous, "Anyone who connects may be able to watch your keyboard. Start X with -nolisten tcp."),
        new(6379, Tcp, "Redis", "An in-memory database.", Sensitivity.Dangerous, "An open Redis is regularly used to take over servers. Make it listen on 127.0.0.1 and set a password."),
        new(8000, Tcp, "Development server", "Often a web app you're working on (Python, Django).", Sensitivity.MeantToBeShared, "Development servers aren't hardened. Start them on localhost."),
        new(8009, Tcp, "Google Cast", "Lets phones play video on a TV or speaker.", Sensitivity.MeantToBeShared, "Normal for a Chromecast, TV or smart speaker. Keep it off guest networks."),
        new(8080, Tcp, "HTTP, alternate", "A web server, proxy or admin page.", Sensitivity.MeantToBeShared, "Open it in a browser to see what it is. Admin pages shouldn't be reachable from the network."),
        new(8443, Tcp, "HTTPS, alternate", "An encrypted web server or admin page.", Sensitivity.MeantToBeShared, "Open it in a browser to see what it is. Admin pages shouldn't be reachable from the network."),
        new(9100, Tcp, "Printer", "Takes print jobs directly, with no login.", Sensitivity.MeantToBeShared, "Normal for a network printer, but anyone who reaches it can print. Keep the printer updated and off the internet."),
        new(9200, Tcp, "Elasticsearch", "A search database.", Sensitivity.Dangerous, DatabaseAdvice),
        new(11211, Tcp, "Memcached", "An in-memory cache with no login.", Sensitivity.Dangerous, "Make it listen on 127.0.0.1 only."),
        new(27017, Tcp, "MongoDB", "A database.", Sensitivity.Dangerous, DatabaseAdvice),
        new(32400, Tcp, "Plex", "Streams films and music from a media server.", Sensitivity.MeantToBeShared, "Fine at home if you use Plex. Require sign-in and keep it updated."),
        new(62078, Tcp, "iPhone sync", "Lets a trusted computer sync with an iPhone or iPad over Wi-Fi.", Sensitivity.Harmless, "Normal on an iPhone or iPad. Only tap Trust for computers you own."),
    ];

    private static readonly Dictionary<(Protocol, int), KnownPort> Index = All.ToDictionary(p => (p.Protocol, p.Port));

    public static KnownPort? Find(Protocol protocol, int port) => Index.GetValueOrDefault((protocol, port));
}
