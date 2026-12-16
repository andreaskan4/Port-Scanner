using System.Net;
using System.Text.Json;
using PortWarden;
using PortWarden.Devices;
using PortWarden.Firewall;
using PortWarden.Platform;
using PortWarden.Ports;
using PortWarden.Scanning;
using PortWarden.Security;
using PortWarden.Services;
using PortWarden.Storage;

if (!PlatformSetup.IsSupported)
{
    Console.Error.WriteLine("PortWarden runs on Windows, macOS and Linux.");
    return 1;
}

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    // Find the web page no matter which folder the app is started from.
    ContentRootPath = AppContext.BaseDirectory,
});
var port = builder.Configuration.GetValue("port", 5199);
var openBrowser = builder.Configuration.GetValue("browser", true) && !Environment.IsPrivilegedProcess;

// Loopback only. Nothing in the configuration can widen this.
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.AddServerHeader = false;
    kestrel.Listen(IPAddress.Loopback, port);
});
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning).AddFilter("Microsoft.Hosting.Lifetime", LogLevel.Warning);
builder.Services.ConfigureHttpJsonOptions(options =>
{
    foreach (var converter in AppFiles.Json.Converters) options.SerializerOptions.Converters.Add(converter);
});
// Turn malformed requests into the same kind of error message as everything else.
builder.Services.Configure<RouteHandlerOptions>(options => options.ThrowOnBadRequest = true);
builder.Services
    .AddSingleton(new AppFiles(builder.Configuration["data"]))
    .AddPlatform()
    .AddSingleton<ActivityLog>()
    .AddSingleton<BaselineStore>()
    .AddSingleton<FirewallService>()
    .AddSingleton<PortInventory>()
    .AddSingleton<ProcessStopper>()
    .AddSingleton<PortScanner>()
    .AddSingleton<DeviceFinder>()
    .AddSingleton<Manufacturers>()
    .AddSingleton<RequestGuard>();

var app = builder.Build();
var guard = app.Services.GetRequiredService<RequestGuard>();

app.UseExceptionHandler(errors => errors.Run(context =>
    context.Response.WriteAsJsonAsync(new { error = "Something went wrong inside the app. Its terminal has the details." })));
app.Use(guard.InvokeAsync);
app.Use(async (context, next) =>
{
    // Expected failures, such as a cancelled password prompt, aren't worth a stack trace.
    try { await next(context); }
    catch (Exception e) when (e is AppException or BadHttpRequestException && !context.Response.HasStarted)
    {
        (context.Response.StatusCode, var message) = e is AppException app
            ? (app.StatusCode, app.Message)
            : (StatusCodes.Status400BadRequest, "The app didn't understand that request.");
        await context.Response.WriteAsJsonAsync(new { error = message });
    }
});
app.UseDefaultFiles();
app.UseStaticFiles();

var api = app.MapGroup("/api");

api.MapGet("/platform", (PlatformInfo platform) => platform);

api.MapGet("/ports", async (PortInventory inventory, BaselineStore baseline, FirewallService firewall, CancellationToken cancel) =>
{
    var ports = await inventory.ListOpenPortsAsync(cancel);
    return new { ports, changes = baseline.Compare(ports), firewallLoaded = firewall.Status.Loaded };
});

api.MapPost("/baseline", async (PortInventory inventory, BaselineStore baseline, ActivityLog log) =>
{
    var ports = await inventory.ListOpenPortsAsync();
    baseline.Save(ports);
    log.Add("Saved baseline", $"{ports.Count} ports", true);
    return Results.NoContent();
});

api.MapGet("/connections", (PortInventory inventory, CancellationToken cancel) => inventory.ListConnectionsAsync(cancel));

api.MapPost("/processes/{pid:int}/stop", async (int pid, StopRequest request, ProcessStopper stopper, ActivityLog log) =>
{
    await log.RecordAsync(request.Force ? "Forced process to end" : "Asked process to end", $"process {pid} on port {request.Port}",
        () => stopper.StopAsync(pid, request.Protocol, request.Port, request.Force));
    return Results.NoContent();
});

api.MapGet("/services", (IServiceManager services, CancellationToken cancel) => services.ListAsync(cancel));

api.MapPost("/services/{unit}/{action}", (string unit, string action, IServiceManager services, ActivityLog log) =>
{
    // Parsed here because route values only match enum names with the exact same capitals.
    if (!Enum.TryParse<ServiceAction>(action, ignoreCase: true, out var parsed) || !Enum.IsDefined(parsed))
        throw new AppException("That isn't something you can do to a service.");
    return log.RecordAsync($"{parsed} service", unit, () => services.RunAsync(unit, parsed));
});

api.MapGet("/firewall", (FirewallService firewall) => firewall.Status);

api.MapPost("/firewall/port", (PortChange change, FirewallService firewall, ActivityLog log) =>
{
    if (change.Port is < 1 or > PortSpec.Highest) throw new AppException($"Ports go from 1 to {PortSpec.Highest}.");
    if (!Enum.IsDefined(change.Protocol)) throw new AppException("The protocol has to be TCP or UDP.");
    return log.RecordAsync(change.Block ? "Blocked port" : "Unblocked port", $"{change.Port}/{change.Protocol.ToString().ToLowerInvariant()}",
        () => firewall.ChangeAsync(rules => rules.With(new PortRule(change.Protocol, change.Port), change.Block)));
});

api.MapPost("/firewall/mode", (ModeChange change, FirewallService firewall, ActivityLog log) =>
{
    if (!Enum.IsDefined(change.Mode)) throw new AppException("That isn't a firewall mode.");
    return log.RecordAsync("Changed firewall mode", change.Mode == FirewallMode.AllowChosen ? "block everything except allowed ports" : "block chosen ports only",
        () => firewall.ChangeAsync(rules => rules with { Mode = change.Mode }));
});

api.MapPost("/firewall/reload", (FirewallService firewall, ActivityLog log) =>
    log.RecordAsync("Loaded firewall rules", "saved rules", () => firewall.ChangeAsync(rules => rules)));

api.MapPost("/firewall/clear", (FirewallService firewall, ActivityLog log) =>
    log.RecordAsync("Removed firewall rules", "all rules", () => firewall.ChangeAsync(_ => FirewallRules.None)));

// POST because it sends packets to the whole network, even though it changes nothing.
api.MapPost("/devices/search", async (DeviceFinder finder, ActivityLog log, CancellationToken cancel) =>
{
    var search = await finder.SearchAsync(cancel);
    log.Add("Searched for devices", $"{string.Join(", ", search.Networks)}, {search.Devices.Count} found", true);
    return search;
});

// One JSON object per line, sent as results arrive.
api.MapPost("/scan", async (ScanRequest request, HttpContext context, PortScanner scanner, ActivityLog log) =>
{
    var cancel = context.RequestAborted;
    var ports = PortSpec.Parse(request.Ports);
    var address = await PortScanner.ResolveTargetAsync(request.Target, cancel);
    log.Add("Scanned computer", $"{address}, {ports.Count} ports", true);

    context.Response.ContentType = "application/x-ndjson";
    try
    {
        await foreach (var item in scanner.ScanAsync(address, ports, cancel))
        {
            await context.Response.WriteAsync(JsonSerializer.Serialize(item, AppFiles.Json) + "\n", cancel);
            await context.Response.Body.FlushAsync(cancel);
        }
    }
    catch (OperationCanceledException) when (cancel.IsCancellationRequested)
    {
        // The person pressed Stop or closed the page.
    }
});

api.MapGet("/activity", (ActivityLog log) => log.Recent(200));

api.MapGet("/report", async (PortInventory inventory, FirewallService firewall, CancellationToken cancel) =>
    Results.Text(Report.Create(await inventory.ListOpenPortsAsync(cancel), firewall.Status, DateTimeOffset.Now), "text/markdown"));

try
{
    await app.StartAsync();
}
catch (IOException)
{
    Console.Error.WriteLine($"Port {port} is already in use, perhaps by another copy of PortWarden. Close that one, or start this one with: --port 5200");
    if (OperatingSystem.IsWindows() && !Console.IsInputRedirected)
    {
        // Started by double-clicking, the window would close before anyone could read this.
        Console.Error.WriteLine("Press Enter to close this window.");
        Console.ReadLine();
    }

    return 1;
}

var link = $"http://127.0.0.1:{port}/#token={guard.Token}";
Console.WriteLine($"PortWarden is running. Open this link, and keep it to yourself:\n\n  {link}\n\nPress Ctrl+C to stop.");
if (Environment.IsPrivilegedProcess)
    Console.WriteLine("\nYou started it as administrator. It doesn't need that: run it as yourself and it will ask for permission when needed.");
if (openBrowser) BrowserLauncher.Open(link, app.Services.GetRequiredService<AppFiles>());

await app.WaitForShutdownAsync();
return 0;

internal sealed record StopRequest(Protocol Protocol, int Port, bool Force);
internal sealed record PortChange(Protocol Protocol, int Port, bool Block);
internal sealed record ModeChange(FirewallMode Mode);
internal sealed record ScanRequest(string? Target, string? Ports);
