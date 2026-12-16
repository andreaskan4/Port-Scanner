using System.ComponentModel;
using System.Diagnostics;
using PortWarden.Storage;

namespace PortWarden;

public static class BrowserLauncher
{
    /// <summary>
    /// Opens the app's link through a small private file. Passing the link itself to the browser would put
    /// the secret in the process list, where every user of the computer can read it.
    /// </summary>
    public static void Open(string link, AppFiles files)
    {
        var path = files.WriteText("open.html", $"""
            <!doctype html><meta charset="utf-8"><title>Opening PortWarden</title>
            <meta http-equiv="refresh" content="0; url={link}"><a href="{link}">Open PortWarden</a>
            """);
        try
        {
            // Windows opens a file with whatever program it belongs to; the others have a command for that.
            var start = OperatingSystem.IsWindows()
                ? new ProcessStartInfo(path) { UseShellExecute = true }
                : new ProcessStartInfo(OperatingSystem.IsMacOS() ? "open" : "xdg-open") { ArgumentList = { path } };
            Process.Start(start)?.Dispose();
        }
        catch (Win32Exception)
        {
            // Nothing to open it with; the link is printed in the terminal.
        }
    }
}
