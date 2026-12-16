using System.Net;

namespace PortWarden;

/// <summary>A failure whose message is written for the person using the app and is safe to show them.</summary>
public sealed class AppException(string message, HttpStatusCode statusCode = HttpStatusCode.BadRequest) : Exception(message)
{
    public int StatusCode { get; } = (int)statusCode;
}
