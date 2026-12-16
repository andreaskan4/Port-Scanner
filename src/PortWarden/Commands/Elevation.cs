using System.Net;
namespace PortWarden.Commands;

/// <summary>Shared wording and limits for asking someone for administrator rights.</summary>
public static class Elevation
{
    /// <summary>Long enough to find the prompt and type a password.</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromMinutes(3);

    public static AppException Cancelled() => new("You cancelled the permission prompt, so nothing was changed.", HttpStatusCode.Forbidden);
}
