using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Android.OS;
using Android.Webkit;
using PortWarden.Devices;
using PortWarden.Scanning;

namespace PortWarden.Mobile;

/// <summary>
/// Answers the page's requests. They arrive over a private channel that only this app's own page is
/// given, and there are just four things it can ask for.
/// </summary>
public sealed class PageBridge(INetworkList networks) : WebMessagePort.WebMessageCallback
{
    private static readonly PlatformInfo Phone = new("Android")
    {
        Device = "phone",
        OwnPortsPage = "phone",
        ScanNote = "Want to test your computer's firewall? Block a port in PortWarden there, then scan the computer from here. The port should no longer show up as open.",
    };

    private readonly DeviceFinder _finder = new(networks, new ProbedNeighbours(), new Manufacturers());
    private readonly PortScanner _scanner = new();
    private readonly ConcurrentDictionary<int, CancellationTokenSource> _running = new();
    private readonly Handler _mainThread = new(Looper.MainLooper!);

    public override void OnMessage(WebMessagePort? port, WebMessage? message)
    {
        if (port is null || message?.Data is null || JsonSerializer.Deserialize(message.Data, AppJson.Default.PageRequest) is not { } request) return;
        if (request.Cancel)
        {
            if (_running.TryGetValue(request.Id, out var running)) running.Cancel();
            return;
        }

        var stop = new CancellationTokenSource();
        _running[request.Id] = stop;
        _ = Task.Run(() => AnswerAsync(port, request, stop));
    }

    /// <summary>Stops everything, for when the page is gone.</summary>
    public void StopAll()
    {
        foreach (var running in _running.Values) running.Cancel();
    }

    private async Task AnswerAsync(WebMessagePort port, PageRequest request, CancellationTokenSource stop)
    {
        var started = false;
        void Send(AppAnswer answer) => _mainThread.Post(() =>
        {
            try { port.PostMessage(new WebMessage(JsonSerializer.Serialize(answer, AppJson.Default.AppAnswer))); }
            catch (Java.Lang.IllegalStateException) { /* The page has been closed. */ }
        });
        void SendPiece<T>(T value, JsonTypeInfo<T> type)
        {
            if (!started) Send(new AppAnswer(request.Id, Status: 200));
            started = true;
            Send(new AppAnswer(request.Id, Text: JsonSerializer.Serialize(value, type) + "\n"));
        }

        try
        {
            switch (request.Path)
            {
                case "platform":
                    SendPiece(Phone, AppJson.Default.PlatformInfo);
                    break;
                case "devices/search":
                    SendPiece(await _finder.SearchAsync(stop.Token), AppJson.Default.DeviceSearch);
                    break;
                case "scan":
                    var wanted = request.Body?.Deserialize(AppJson.Default.ScanRequest) ?? throw new AppException("The app didn't understand that request.");
                    var ports = PortSpec.Parse(wanted.Ports);
                    var address = await PortScanner.ResolveTargetAsync(wanted.Target, stop.Token);
                    await foreach (var item in _scanner.ScanAsync(address, ports, stop.Token)) SendPiece(item, AppJson.Default.ScanEvent);
                    break;
                case "own-ports":
                    await foreach (var item in new OwnPortScan(_scanner).RunAsync(networks.Find().FirstOrDefault()?.Address, stop.Token)) SendPiece(item, AppJson.Default.ScanEvent);
                    break;
                default:
                    throw new AppException("The app didn't understand that request.");
            }
        }
        catch (System.OperationCanceledException) when (stop.IsCancellationRequested)
        {
            // The person pressed Stop or left the page.
        }
        catch (Exception e)
        {
            if (e is not AppException) Android.Util.Log.Error("PortWarden", e.ToString());
            var problem = new Problem(e is AppException ? e.Message : "Something went wrong inside the app. Close it and try again.");
            if (!started) Send(new AppAnswer(request.Id, (e as AppException)?.StatusCode ?? 500, JsonSerializer.Serialize(problem, AppJson.Default.Problem)));
        }
        finally
        {
            Send(new AppAnswer(request.Id, End: true));
            _running.TryRemove(request.Id, out _);
        }
    }
}
