using PortWarden.Security;
using PortWarden.Platform.Linux;
using PortWarden.Services;
using Microsoft.AspNetCore.Http;

namespace PortWarden.Tests;

public class ApiTests
{
    [Theory]
    [InlineData("127.0.0.1:5199", true, 200)]
    [InlineData("localhost:5199", true, 200)]
    [InlineData("evil.example:5199", true, 401)]
    [InlineData("127.0.0.1:5199", false, 401)]
    public async Task Api_needs_a_local_name_and_the_token(string host, bool sendToken, int expected)
    {
        var guard = new RequestGuard();
        var context = new DefaultHttpContext();
        context.Request.Host = new HostString(host);
        context.Request.Path = "/api/ports";
        if (sendToken) context.Request.Headers[RequestGuard.TokenHeader] = guard.Token;

        await guard.InvokeAsync(context, _ => Task.CompletedTask);

        Assert.Equal(expected, context.Response.StatusCode);
    }

    [Theory]
    [InlineData("--force.service")]
    [InlineData("nginx.service; reboot")]
    [InlineData("nginx")]
    [InlineData("../x.service\n")]
    [InlineData("systemd-journald.service")]
    [InlineData("NetworkManager.service")]
    public async Task Invalid_and_essential_services_cannot_be_stopped(string unit) =>
        await Assert.ThrowsAsync<AppException>(() => new SystemdServices(null!, null!).RunAsync(unit, ServiceAction.Stop));
}
