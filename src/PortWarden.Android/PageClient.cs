using Android.Content.Res;
using Android.Webkit;

namespace PortWarden.Mobile;

/// <summary>Serves the page from inside the app. Nothing is ever loaded from the internet, and links can't lead out.</summary>
public sealed class PageClient(AssetManager assets, Action<WebView> loaded) : WebViewClient
{
    // A name Google keeps reserved for pages inside apps, so it can't belong to a real website.
    private const string Host = "appassets.androidplatform.net";
    public const string Start = $"https://{Host}/index.html";

    private static readonly Dictionary<string, string> Headers = new()
    {
        ["Content-Security-Policy"] = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'",
        ["X-Content-Type-Options"] = "nosniff",
    };

    public override bool ShouldOverrideUrlLoading(WebView? view, IWebResourceRequest? request) => request?.Url?.Host != Host;

    public override WebResourceResponse ShouldInterceptRequest(WebView? view, IWebResourceRequest? request)
    {
        var path = request?.Url?.Path ?? "";
        if (request?.Url?.Host == Host)
        {
            try
            {
                var type = Path.GetExtension(path) switch
                {
                    ".html" => "text/html", ".css" => "text/css", ".js" => "text/javascript", ".svg" => "image/svg+xml", ".woff2" => "font/woff2", _ => "text/plain",
                };
                return new WebResourceResponse(type, "utf-8", 200, "OK", Headers, assets.Open("web" + path));
            }
            catch (Java.IO.IOException)
            {
                // No such file; answered below.
            }
        }

        return new WebResourceResponse("text/plain", "utf-8", 404, "Not found", Headers, new MemoryStream());
    }

    public override void OnPageFinished(WebView? view, string? url)
    {
        if (view is not null && url?.StartsWith($"https://{Host}/", StringComparison.Ordinal) == true) loaded(view);
    }
}
