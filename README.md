# PortWarden

See which ports are open on your Windows, macOS or Linux computer, what opened them and who can reach them. Then block them, or stop the service behind them. A smaller Android app scans your network and your phone.

## Run it

You need the .NET 10 SDK. On Linux you also need systemd, `ss` (iproute2), `nft` (nftables) and `pkexec` (polkit), which most desktop distributions include.

```
dotnet run --project src/PortWarden
```

Your browser opens by itself. If it doesn't, open the link printed in the terminal. In Rider, open `PortWarden.slnx` and press Run.

Start it as yourself, not with sudo or as administrator. It asks for permission when you change the firewall or a service.

| Option | Meaning |
| --- | --- |
| `--port 5200` | Use another port (normally 5199) |
| `--browser false` | Don't open the browser |
| `--data /some/folder` | Keep settings in another folder |

Options go after `--`, for example `dotnet run --project src/PortWarden -- --port 5200`.

Run the tests with `dotnet test`.

## Put it on other computers

This makes a folder that runs without installing .NET or anything else for it:

```
dotnet publish src/PortWarden -p:PublishProfile=portable -r win-x64
```

| Computer | Use | Start |
| --- | --- | --- |
| Windows | `win-x64` | Double-click `PortWarden.exe` |
| Mac with Apple silicon | `osx-arm64` | `./PortWarden` in Terminal |
| Older Mac with Intel | `osx-x64` | `./PortWarden` in Terminal |
| Linux | `linux-x64` | `./PortWarden` in a terminal |
| Raspberry Pi (64-bit) | `linux-arm64` | `./PortWarden` in a terminal |

You can make all of them on one computer. Each ends up in its own folder inside `portable`. Copy that whole folder, because `wwwroot` has to stay next to the program.

The app isn't signed by a registered developer, so the first start needs an extra step:

- **Windows** may show "Windows protected your PC". Choose *More info*, then *Run anyway*.
- **macOS** may refuse to open it. Run `xattr -dr com.apple.quarantine .` inside the folder once.

GitHub tests the project on all three systems after every change and packs these folders. To download one, sign in to GitHub, open the latest successful run on the **Actions** tab and look under *Artifacts*.

## Android

The Android app needs Android 8 or newer. Download `PortWarden-Android` from the **Actions** tab as above and unzip it, or build `portable/android/PortWarden.apk` yourself (see below).

1. Copy the file to your phone, or connect the phone by USB and run `adb install PortWarden.apk`.
2. Open it on the phone. Android asks whether to allow installing apps from this source, because it isn't from the Play Store.

It finds devices on your Wi-Fi, scans them, and checks the phone's own ports. It can't block ports or stop apps, and can't say which app opened a port: Android doesn't let apps do that.

**The best use for it is testing your computer's firewall.** Block a port on the computer, scan the computer from the phone, and see whether it's really closed.

To build it yourself, run `./build-android.sh` on Linux or macOS. You need:

- Java 21 and the Android SDK (Android Studio installs both)
- .NET with its Android tools. To keep them apart from your normal .NET:

```
curl -L https://dot.net/v1/dotnet-install.sh | bash -s -- --channel 10.0 --install-dir ~/.local/share/dotnet-android --no-path
~/.local/share/dotnet-android/dotnet workload install android
```

The app is signed with a debug key that differs on every computer, and on every GitHub build. If an update won't install, uninstall the old version first.

## What it does

- **Ports**: everything that's listening, who can reach it, a risk rating and what to do about it. Save a baseline and new ports stand out later. You can download a report.
- **Firewall**: block chosen ports, or block everything except the ports you allow. It shows the rules it creates.
- **Services**: start, stop and restart background services, and choose which ones start with the computer.
- **Devices**: everything connected to your network, with names and manufacturers, and a button to scan each one.
- **Scan**: a TCP port scanner that also reads what each service says about itself. Private networks only.
- **Connections**: which programs are talking to which computers.
- **Activity**: a record of every change made through the app.

## Things to try

1. Run `python3 -m http.server 8000` and watch port 8000 appear, open to every network.
2. Stop it and run `python3 -m http.server 8000 --bind 127.0.0.1`. Why does the rating change?
3. Run the first command again, block port 8000, then open `http://<your address>:8000` from your phone. Unblock it and try again.
4. Scan your own computer. Which services give away their version? Why would an attacker want to know that?
5. Switch the firewall to "Keep it out, unless I allowed the port" and read the rules it creates.

Only scan computers you own or have permission to test.

## Good to know

- **On Linux and macOS, firewall rules are cleared when the computer restarts.** The app tells you and offers to load them again. Windows keeps them.
- The app remembers the rules it loaded, because reading them back can need administrator rights. If another program clears them, the app won't notice.
- It doesn't read rules made by other firewalls, such as ufw, Docker or Windows Firewall itself, so a port shown as open may already be blocked. On Windows that's common.
- On macOS, the Services page only lists programs added by apps, Homebrew or you. Apple's own can't be changed.
- Scanning your computer from itself skips the firewall. Test your rules from another device.
- Devices that are asleep or on guest Wi-Fi may not show up. Manufacturers come from a list on your computer, so nothing is looked up online.
- Risk ratings are rules of thumb based on the port number and listening address. They don't check for known vulnerabilities.
- Services the computer depends on, such as networking and the login screen, are protected, so you can't lock yourself out by accident.

## How the app protects itself

An app that can stop services is a target too. These are worth reading if you're learning:

| Threat | Defence | Where |
| --- | --- | --- |
| Other computers connecting | Listens on 127.0.0.1 only | `Program.cs` |
| Other users, or websites in your browser, calling the API | A new secret each time it starts, sent in a custom header | `Security/RequestGuard.cs` |
| A website pointing its own name at 127.0.0.1 (DNS rebinding) | Checks the Host header | `Security/RequestGuard.cs` |
| Command injection | Never uses a shell, and checks names and numbers first | `Commands/CommandRunner.cs` |
| A scanned computer or device sending back `<script>` | Cleans banners and names, adds them as text only, strict Content Security Policy | `PortWarden.Core/Scanning/PortScanner.cs`, `PortWarden.Core/Devices/Mdns.cs`, `wwwroot/js/ui.js` |
| A bug giving away administrator rights | The app runs as you, and only single firewall and service commands run as administrator | `Platform/*/*Elevation.cs` |

The font is Atkinson Hyperlegible Next, under the SIL Open Font License (`wwwroot/fonts/LICENSE.txt`).

## How it works on each system

- `src/PortWarden.Core`: the scanner, device search, port guide and risk ratings, shared by every version.
- `src/PortWarden`: the app for Windows, macOS and Linux. What differs between them is in `Platform`, behind the interfaces in `Contracts.cs`.
- `src/PortWarden.Android`: the Android app. It isn't part of `PortWarden.slnx`, so the rest builds without the Android tools.

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Open ports | `ss` | IP Helper API | .NET and `lsof` |
| Firewall | nftables | Windows Firewall | pf |
| Services | systemd | Service Control Manager | launchd |
| Asking permission | polkit | User Account Control | macOS password window |

Manufacturer names come from the public IEEE list of hardware addresses.
