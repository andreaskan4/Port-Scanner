using System.Security.Cryptography;
using System.Text;

namespace PortWarden.Security;

/// <summary>
/// Keeps everyone but you away from the API. It can stop services, so listening on localhost isn't enough:
/// any website open in your browser, and any other user of this computer, can also send requests to localhost.
/// </summary>
public sealed class RequestGuard
{
    public const string TokenHeader = "X-PortWarden-Token";

    /// <summary>A new random secret each time the app starts. It's handed to the browser in the link's #fragment,
    /// which browsers never send to a server, so it doesn't end up in logs.</summary>
    public string Token { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    /// <summary>Stops DNS rebinding, where a website points its own name at 127.0.0.1.</summary>
    public static bool IsLocalHost(HostString host) => host.Host is "127.0.0.1" or "localhost";

    /// <summary>A custom header can't be sent from another website without permission, which also rules out CSRF.</summary>
    public bool HasValidToken(HttpRequest request) =>
        request.Headers.TryGetValue(TokenHeader, out var sent)
        && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(sent.ToString()), Encoding.UTF8.GetBytes(Token));

    public async Task InvokeAsync(HttpContext context, RequestDelegate next)
    {
        var headers = context.Response.Headers;
        headers.ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
        headers.XContentTypeOptions = "nosniff";
        headers["Referrer-Policy"] = "no-referrer";
        headers.CacheControl = "no-cache";

        if (!IsLocalHost(context.Request.Host))
        {
            await RejectAsync(context, "Open this app at http://127.0.0.1 or http://localhost.");
            return;
        }

        if (context.Request.Path.StartsWithSegments("/api") && !HasValidToken(context.Request))
        {
            await RejectAsync(context, "This page isn't linked to the running app. Open the link printed in its terminal.");
            return;
        }

        await next(context);
    }

    private static Task RejectAsync(HttpContext context, string message)
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return context.Response.WriteAsJsonAsync(new { error = message });
    }
}
