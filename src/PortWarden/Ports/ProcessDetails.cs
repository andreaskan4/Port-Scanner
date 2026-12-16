using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace PortWarden.Ports;

public static class ProcessDetails
{
    /// <summary>How a program was started, or where it's installed. Null when the system won't say.</summary>
    public static string? Describe(int pid)
    {
        try
        {
            string? text;
            if (OperatingSystem.IsLinux())
            {
                text = Encoding.UTF8.GetString(File.ReadAllBytes($"/proc/{pid}/cmdline")).Replace('\0', ' ').Trim();
            }
            else
            {
                using var process = Process.GetProcessById(pid);
                text = process.MainModule?.FileName;
            }

            return string.IsNullOrEmpty(text) ? null : text.Length > 300 ? text[..300] + "…" : text;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or Win32Exception or InvalidOperationException or ArgumentException or NotSupportedException)
        {
            return null; // The process ended, or belongs to someone else.
        }
    }
}
