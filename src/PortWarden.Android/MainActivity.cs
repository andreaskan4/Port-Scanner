using Android.Content.PM;
using Android.OS;
using Android.Views;
using Android.Webkit;

namespace PortWarden.Mobile;

[Activity(MainLauncher = true, Exported = true, Theme = "@style/AppTheme", LaunchMode = LaunchMode.SingleTask,
    // Keeps a scan going when the phone is turned sideways.
    ConfigurationChanges = ConfigChanges.Orientation | ConfigChanges.ScreenSize | ConfigChanges.SmallestScreenSize | ConfigChanges.ScreenLayout | ConfigChanges.Keyboard | ConfigChanges.KeyboardHidden)]
public sealed class MainActivity : Activity
{
    private WebView? _page;
    private PageBridge? _bridge;

    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
#if DEBUG
        WebView.SetWebContentsDebuggingEnabled(true);
#endif
        _page = new WebView(this);
        _page.SetBackgroundColor(Android.Graphics.Color.Transparent);
        _page.Settings.JavaScriptEnabled = true;
        _page.Settings.AllowFileAccess = false;
        _page.Settings.AllowContentAccess = false;
        _page.SetWebViewClient(new PageClient(Assets!, Connect));

        // New Android versions draw apps behind the status bar, so keep the page clear of it and of the keyboard.
        var frame = new FrameLayout(this);
        frame.AddView(_page);
        if (OperatingSystem.IsAndroidVersionAtLeast(30)) frame.SetOnApplyWindowInsetsListener(new KeepClear());
        SetContentView(frame);
        _page.LoadUrl(PageClient.Start);
    }

    /// <summary>Hands the page its private line to the app.</summary>
    private void Connect(WebView view)
    {
        _bridge?.StopAll();
        _bridge = new PageBridge(new PhoneNetworks(this));
        var line = view.CreateWebMessageChannel();
        line[0].SetWebMessageCallback(_bridge);
        view.PostWebMessage(new WebMessage("connect", [line[1]]), Android.Net.Uri.Parse(PageClient.Start)!);
    }

#pragma warning disable CA1422, CS0672, CS0618 // Still the way that works on every Android version this app supports.
    public override void OnBackPressed()
    {
        if (_page?.CanGoBack() == true) _page.GoBack();
        else base.OnBackPressed();
    }
#pragma warning restore CA1422, CS0672, CS0618

    protected override void OnDestroy()
    {
        _bridge?.StopAll();
        _page?.Destroy();
        base.OnDestroy();
    }

    [System.Runtime.Versioning.SupportedOSPlatform("android30.0")]
    private sealed class KeepClear : Java.Lang.Object, View.IOnApplyWindowInsetsListener
    {
        public WindowInsets OnApplyWindowInsets(View view, WindowInsets insets)
        {
            var used = insets.GetInsets(WindowInsets.Type.SystemBars() | WindowInsets.Type.DisplayCutout() | WindowInsets.Type.Ime());
            view.SetPadding(used.Left, used.Top, used.Right, used.Bottom);
            return WindowInsets.Consumed;
        }
    }
}
