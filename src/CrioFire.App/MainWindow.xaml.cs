using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Shapes;
using System.Windows.Threading;
using CrioFire.App.Pages;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.App;

/// <summary>A screen of the app.</summary>
internal interface IPage
{
    string Title { get; }

    string Subtitle { get; }

    /// <summary>Optional controls shown in the header, next to the theme switch.</summary>
    FrameworkElement? Actions { get; }

    /// <summary>How often to refresh while the page is open; null = only when something changes.</summary>
    TimeSpan? AutoRefresh { get; }

    /// <summary>
    /// Reads what the page shows (service calls, the connection table, the service list) off the
    /// UI thread, so the window can show a progress indicator meanwhile. <see cref="Refresh"/>
    /// then uses what was read, or reads it itself when it is called on its own.
    /// </summary>
    Task LoadAsync() => Task.CompletedTask;

    void Refresh();

    /// <summary>Puts the keyboard focus in the page's search box (Ctrl+F); false when it has none.</summary>
    bool FocusSearch() => false;
}

/// <summary>
/// The CrioFire app window: sidebar, page header with the theme switch, and the pages. Everything
/// goes through the criofire service, so the app runs as a normal user. In Ask mode it also
/// raises an alert for each program the catch-all block stops.
/// </summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001:Types that own disposable fields should be disposable",
    Justification = "A WPF window is not disposed; the tray icon is disposed when the window closes.")]
public partial class MainWindow : Window
{
    private readonly AppModel _model = new();
    private readonly AlertTracker _tracker = new();
    private readonly Dictionary<string, AlertWindow> _alerts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, IPage> _pages = [];
    private readonly DispatcherTimer _poll = new() { Interval = TimeSpan.FromSeconds(2) };
    private readonly DispatcherTimer _pageTimer = new();
    private readonly DispatcherTimer _messageTimer = new() { Interval = TimeSpan.FromSeconds(6) };
    private IPage? _current;
    private bool _toldVersion;
    private bool _polling;
    private int _changedSeen;
    private int _integritySeen;
    private string? _stopSeen;
    private string _panicSaid = "off";  // the panic state screen readers were last told about
    private int _navigation;          // bumped on every page switch, so a slow load cannot show a page you left
    private bool _refreshing;
    private bool _refreshAgain;
    private readonly int[] _busy = new int[2];   // [0] covering the page, [1] the small Updating note
    private TrayIcon? _tray;
    private bool _exiting;

    public MainWindow()
    {
        InitializeComponent();
        TitleBar.Attach(this);

        _model.Changed += (_, _) => RefreshPage();
        _model.Progress = text => Busy(text, immediately: true, cover: false);
        _model.Message += (_, text) => ShowMessage(text);
        PreviewKeyDown += OnShortcut;

        // The welcome tour, once, the first time the window shows (also when it first opens from the
        // tray). Not for someone who already used the app before it had a tour.
        ContentRendered += (_, _) =>
        {
            if (!Checking && !Prefs.Current.WelcomeShown && !Prefs.Current.TrayHintShown)
            {
                Dispatcher.BeginInvoke(() => _model.ShowWelcome(this), DispatcherPriority.ApplicationIdle);
            }
        };
        _model.NavigateRequested += (_, page) => GoTo(page);
        _model.PendingResolved += (_, app) => CloseAlert(app);
        ThemeManager.Changed += (_, _) =>
        {
            UpdateThemeButton();
            RefreshPage();   // rows that picked theme brushes in code
        };
        UpdateThemeButton();

        _poll.Tick += async (_, _) => await PollAsync();
        _pageTimer.Tick += (_, _) => _ = ReloadAsync(busy: false);
        _messageTimer.Tick += (_, _) =>
        {
            _messageTimer.Stop();
            MessageBar.Visibility = Visibility.Collapsed;
        };

        Closing += OnClosing;
        Closed += (_, _) =>
        {
            _poll.Stop();
            _pageTimer.Stop();
            foreach (var alert in _alerts.Values.ToList())
            {
                alert.Close();
            }

            _tray?.Dispose();
            _tray = null;
        };
    }

    /// <summary>Set by <see cref="PageCheck"/>: a page that cannot be opened is an error to report, not to live with.</summary>
    internal bool Checking { get; init; }

    /// <summary>Opens every page as a click in the sidebar does, and builds the row templates that have no rows here.</summary>
    internal async Task CheckPagesAsync()
    {
        var opened = new HashSet<Type>();
        foreach (var nav in new[] { NavDashboard, NavActivity, NavRules, NavConnections, NavAddresses, NavMap, NavReports, NavSettings })
        {
            var name = PageOf(nav);
            nav.IsChecked = true;
            var waited = Stopwatch.StartNew();
            while (!_shownPages.Contains(name))
            {
                if (waited.Elapsed > TimeSpan.FromSeconds(60))
                {
                    throw new TimeoutException($"The {name} page did not open within 60 seconds.");
                }

                await Task.Delay(50);
            }

            if (!opened.Add(_pages[name].GetType()))
            {
                throw new InvalidOperationException($"{name} opened a page that another button opens.");
            }

            if (_pages[name] is DashboardPage dashboard)
            {
                dashboard.ShowSampleIncidents();
            }

            if (_pages[name] is AddressesPage addresses)
            {
                addresses.CheckMenu();
            }

            if (_pages[name] is MapPage map)
            {
                map.CheckDrawing();
            }

            PageCheck.BuildTemplates((DependencyObject)_pages[name]);
            foreach (var glow in new[] { "off", "on", "auto" })
            {
                Prefs.Current.Glow = glow;   // not saved
                ThemeManager.ApplyGlow();
                UpdateLayout();
                await Task.Delay(100);   // drawn, with whatever that raises
            }
        }
    }

    /// <summary>Starts polling and the tray icon; shows the window unless starting in the tray.</summary>
    internal void Start(bool showWindow)
    {
        _tray = new TrayIcon();
        _tray.OpenRequested += (_, _) => ShowFromTray();
        _tray.ModeRequested += async (_, mode) =>
        {
            ShowFromTray();
            await _model.SetModeAsync(this, mode);
        };
        _tray.AutostartToggled += (_, _) =>
        {
            var enable = !Autostart.IsEnabled;
            ShowMessage(Autostart.Set(enable)
                ? (enable ? L.T("CrioFire will start when you sign in to Windows.") : L.T("CrioFire won't start with Windows any more."))
                : L.T("Could not change the Windows startup setting."));
            RefreshPage();
        };
        _tray.ExitRequested += (_, _) => ExitApp();
        _tray.ResumeRequested += (_, _) => _model.Resume();

        _model.RefreshCore();
        UpdateService();
        NavDashboard.IsChecked = true;
        _poll.Start();
        if (showWindow)
        {
            Show();
        }
        else
        {
            _pageTimer.Stop();
        }
    }

    /// <summary>Opens the window from the tray (or when the app is started a second time).</summary>
    internal void ShowFromTray()
    {
        if (!IsVisible)
        {
            Show();
        }

        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Activate();
        RefreshPage();
        if (_current?.AutoRefresh is { } every)
        {
            _pageTimer.Interval = every;
            _pageTimer.Start();
        }
    }

    /// <summary>Windows is ending the session (or an installer asks the app to close): don't hide in the tray.</summary>
    internal void PrepareToExit() => _exiting = true;

    /// <summary>Closes the app for good. The service keeps filtering.</summary>
    internal void ExitApp()
    {
        _exiting = true;
        Close();
        Application.Current.Shutdown();
    }

    /// <summary>Closing the window keeps CrioFire running in the tray, unless the user turned that off.</summary>
    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_exiting || !Prefs.Current.CloseToTray)
        {
            _exiting = true;
            Dispatcher.BeginInvoke(() => Application.Current.Shutdown());
            return;
        }

        e.Cancel = true;
        Hide();
        _pageTimer.Stop();
        if (!Prefs.Current.TrayHintShown)
        {
            Prefs.Current.TrayHintShown = true;
            Prefs.Save();
            _tray?.ShowHint(
                L.T("CrioFire is still protecting you"),
                L.T("It keeps running here, next to the clock. Click the icon to open it; right-click for options."));
        }
    }

    private void OnNav(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton nav)
        {
            Show(PageOf(nav), nav.Content as string);
        }
    }

    /// <summary>
    /// Ctrl+1 to Ctrl+8 open the pages in sidebar order, F5 reloads the open page, Ctrl+F goes to
    /// its search box (Activity, Rules).
    /// </summary>
    private void OnShortcut(object sender, KeyEventArgs e)
    {
        var key = e.Key == Key.System ? e.SystemKey : e.Key;
        var modifiers = Keyboard.Modifiers;
        if (modifiers == ModifierKeys.Control && key is >= Key.D1 and <= Key.D8 or >= Key.NumPad1 and <= Key.NumPad8)
        {
            var index = key >= Key.NumPad1 ? key - Key.NumPad1 : key - Key.D1;
            var target = new[] { NavDashboard, NavActivity, NavRules, NavConnections, NavAddresses, NavMap, NavReports, NavSettings }[index];
            target.IsChecked = true;
            target.Focus();
            e.Handled = true;
        }
        else if (modifiers == ModifierKeys.None && key == Key.F5)
        {
            RefreshPage();
            e.Handled = true;
        }
        else if (modifiers == ModifierKeys.Control && key == Key.F && _current is not null)
        {
            e.Handled = _current.FocusSearch();
        }
    }

    /// <summary>The page a sidebar button opens. Not by its text: that is translated.</summary>
    private string PageOf(RadioButton nav) =>
        nav == NavActivity ? "Activity" : nav == NavRules ? "Rules" : nav == NavConnections ? "Connections"
        : nav == NavAddresses ? "Blocked addresses" : nav == NavMap ? "Map" : nav == NavReports ? "Reports" : nav == NavSettings ? "Settings" : "Dashboard";

    private void GoTo(string page)
    {
        var target = page switch
        {
            "Activity" => NavActivity,
            "Rules" => NavRules,
            "Connections" => NavConnections,
            "Blocked addresses" => NavAddresses,
            "Map" => NavMap,
            "Reports" => NavReports,
            "Settings" => NavSettings,
            _ => NavDashboard,
        };
        target.IsChecked = true;
    }

    private async void Show(string name, string? label)
    {
        var version = ++_navigation;
        _pageTimer.Stop();
        _opening?.Dispose();   // still opening another page: its cover must not stay over this one
        if (_shownPages.Contains(name))
        {
            await ShowAgainAsync(_pages[name], version);
            return;
        }

        var shownAt = Stopwatch.StartNew();

        // The indicator goes up at once on every switch and gets a frame drawn before any work
        // starts. Most of the wait is on this thread (filling the lists and laying them out), and a
        // delayed indicator could never appear while that runs.
        using var busy = Busy(L.T($"Opening {label ?? L.T(name)}…"), immediately: true);
        _opening = busy;
        await FrameShownAsync();
        if (version != _navigation)
        {
            return;
        }

        if (!_pages.TryGetValue(name, out var page))
        {
            try
            {
                page = name switch
                {
                    "Activity" => new ActivityPage(_model),
                    "Rules" => new RulesPage(_model),
                    "Connections" => new ConnectionsPage(_model),
                    "Blocked addresses" => new AddressesPage(_model),
                    "Map" => new MapPage(_model),
                    "Reports" => new ReportsPage(_model),
                    "Settings" => new SettingsPage(_model),
                    _ => (IPage)new DashboardPage(_model),
                };
            }
            catch (System.Windows.Markup.XamlParseException ex) when (!Checking)
            {
                // A mistake in one page must not take the app, with its alerts and the other pages, down.
                ShowMessage(L.T($"This page could not be opened: {(ex.InnerException ?? ex).Message}"));
                return;
            }

            _pages[name] = page;
        }

        await LoadSafely(page);
        if (version != _navigation)
        {
            return;
        }

        _current = page;
        PageHost.Content = page;
        PageActions.Content = page.Actions;
        ShowCurrent();
        _shownPages.Add(name);
        StartPageTimer(page);

        // Keep the indicator up until the new page has been laid out and drawn underneath it, and
        // for a moment at least, so a fast switch shows a brief indicator rather than a flicker.
        await Dispatcher.Yield(DispatcherPriority.Background);
        var rest = MinimumBusy - shownAt.Elapsed;
        if (rest > TimeSpan.Zero && version == _navigation)
        {
            await Task.Delay(rest);
        }
    }

    /// <summary>The cover of the page being opened.</summary>
    private BusyScope? _opening;

    private static readonly TimeSpan MinimumBusy = TimeSpan.FromMilliseconds(200);

    /// <summary>Pages that have been filled once: they are shown at once when you come back to them.</summary>
    private readonly HashSet<string> _shownPages = new(StringComparer.Ordinal);

    /// <summary>
    /// A page you have been to before still has what it showed then: it goes up at once, usable,
    /// and the small "Updating" note shows while the new data is read, however long that takes.
    /// </summary>
    private async Task ShowAgainAsync(IPage page, int version)
    {
        _current = page;
        PageHost.Content = page;
        PageActions.Content = page.Actions;
        PageTitle.Text = page.Title;
        PageSubtitle.Text = page.Subtitle;
        using (Busy(L.T("Updating…"), immediately: false, cover: false))
        {
            await LoadSafely(page);
        }

        if (version != _navigation)
        {
            return;
        }

        ShowCurrent();
        StartPageTimer(page);
    }

    private void StartPageTimer(IPage page)
    {
        if (page.AutoRefresh is { } every && IsVisible)   // not while the window waits in the tray
        {
            _pageTimer.Interval = every;
            _pageTimer.Start();
        }
    }

    /// <summary>
    /// Waits until WPF has drawn a frame with the indicator in it, so it is on screen before this
    /// thread gets busy. Yielding to the dispatcher alone did not always get it drawn in time.
    /// </summary>
    private async Task FrameShownAsync()
    {
        if (!IsVisible)
        {
            await Dispatcher.Yield(DispatcherPriority.Background);
            return;
        }

        var frames = 0;
        var drawn = new TaskCompletionSource();
        void OnRendering(object? sender, EventArgs e)
        {
            if (++frames >= 2)
            {
                drawn.TrySetResult();
            }
        }

        CompositionTarget.Rendering += OnRendering;
        try
        {
            await Task.WhenAny(drawn.Task, Task.Delay(150));   // never wait long for a frame
        }
        finally
        {
            CompositionTarget.Rendering -= OnRendering;
        }
    }

    /// <summary>Reloads the open page after a change (a rule, a filter, the theme).</summary>
    private void RefreshPage() => _ = ReloadAsync(busy: true);

    /// <summary>
    /// Loads the open page's data off the UI thread, then shows it. Requests that come in while a
    /// load is running are folded into one more load. With <paramref name="busy"/> a small
    /// "Updating" note appears if the load takes a moment; the timer refreshes quietly.
    /// </summary>
    private async Task ReloadAsync(bool busy)
    {
        if (_refreshing)
        {
            _refreshAgain = true;
            return;
        }

        _refreshing = true;
        try
        {
            do
            {
                _refreshAgain = false;
                if (_current is not { } page)
                {
                    return;
                }

                var version = _navigation;
                using (busy ? Busy(L.T("Updating…"), immediately: false, cover: false) : null)
                {
                    await LoadSafely(page);
                }

                if (version != _navigation || !ReferenceEquals(page, _current))
                {
                    continue;   // you moved on; reload the new page only if something asked for it
                }

                ShowCurrent();
            }
            while (_refreshAgain);
        }
        finally
        {
            _refreshing = false;
        }
    }

    private static async Task LoadSafely(IPage page)
    {
        try
        {
            await page.LoadAsync();
        }
        catch (Exception)
        {
            // Refresh reads the data again itself and shows the error on the page.
        }
    }

    private void ShowCurrent()
    {
        if (_current is null)
        {
            return;
        }

        _current.Refresh();
        PageTitle.Text = _current.Title;
        PageSubtitle.Text = _current.Subtitle;
        UpdateService();
    }

    /// <summary>
    /// Shows a progress indicator until the result is disposed: at once, or after a short delay so
    /// quick loads do not flash it. With <paramref name="cover"/> it covers the page (opening a
    /// page); otherwise a small "Updating" note appears at the top and the page stays usable, so
    /// typing in a search box is not interrupted. Several can overlap.
    /// </summary>
    private BusyScope Busy(string text, bool immediately, bool cover = true)
    {
        var slot = cover ? 0 : 1;
        FrameworkElement panel = cover ? BusyOverlay : UpdatingNote;
        FrameworkElement spinner = cover ? BusySpinner : UpdatingSpinner;
        var label = cover ? BusyText : UpdatingText;
        _busy[slot]++;
        DispatcherTimer? delay = null;
        void Reveal()
        {
            label.Text = text;
            if (panel.Visibility != Visibility.Visible)
            {
                panel.Visibility = Visibility.Visible;
                var spin = new RotateTransform();
                spinner.RenderTransform = spin;
                var turn = new DoubleAnimation(0, 360, TimeSpan.FromSeconds(0.9)) { RepeatBehavior = RepeatBehavior.Forever };
                if (!ThemeManager.HasGlow)
                {
                    Timeline.SetDesiredFrameRate(turn, 15);   // drawn on the processor, or sent over Remote Desktop
                }

                spin.BeginAnimation(RotateTransform.AngleProperty, turn);
            }
        }

        if (immediately)
        {
            Reveal();
        }
        else
        {
            var timer = new DispatcherTimer(DispatcherPriority.Normal) { Interval = TimeSpan.FromMilliseconds(cover ? 250 : 400) };
            delay = timer;
            timer.Tick += (_, _) =>
            {
                timer.Stop();
                if (_busy[slot] > 0)
                {
                    Reveal();
                }
            };
            timer.Start();
        }

        return new BusyScope(() =>
        {
            delay?.Stop();
            _busy[slot] = Math.Max(0, _busy[slot] - 1);
            if (_busy[slot] == 0)
            {
                panel.Visibility = Visibility.Collapsed;
                spinner.RenderTransform = null;
            }
        });
    }

    private sealed class BusyScope(Action done) : IDisposable
    {
        private Action? _done = done;

        public void Dispose()
        {
            _done?.Invoke();
            _done = null;
        }
    }

    /// <summary>Every 2 seconds: service status, rules, and in Ask mode new programs to ask about.</summary>
    /// <summary>
    /// Every 2 seconds: the service's state and, in Ask mode, new blocked programs. The calls run
    /// off the UI thread; a slow service used to freeze the window here, so a click on another
    /// page waited with nothing on screen.
    /// </summary>
    private async Task PollAsync()
    {
        if (_polling)
        {
            return;
        }

        _polling = true;
        try
        {
            await PollOnceAsync();
        }
        finally
        {
            _polling = false;
        }
    }

    private async Task PollOnceAsync()
    {
        var wasOnline = _model.Status is not null;
        var previousMode = _model.Mode;
        var previousPanic = _model.PanicMode;
        await _model.RefreshCoreAsync();
        UpdateService();
        if (wasOnline != (_model.Status is not null) || previousMode != _model.Mode || previousPanic != _model.PanicMode)
        {
            RefreshPage();
        }

        if (_model.Mode != "ask")
        {
            return;
        }

        var events = (await Task.Run(() => Service.Call(new ApiRequest { Op = ApiOps.Events, Minutes = 1 }, out _)))?.Events;
        if (events is null)
        {
            return;
        }

        var alerts = _tracker.NewAlerts(events, _model.Rules);
        foreach (var alert in alerts)
        {
            RaiseAlert(alert);
        }

        if (alerts.Count > 0)
        {
            RefreshPage();
            UpdateService();
        }
    }

    private void RaiseAlert(EventInfo blocked)
    {
        var app = blocked.App!;
        _model.AddPending(blocked);
        var window = new AlertWindow(blocked, _model);
        _alerts[app] = window;
        window.Closed += (_, _) =>
        {
            // Not in the map any more = decided on the dashboard; nothing left to do.
            if (!_alerts.Remove(app))
            {
                return;
            }

            switch (window.Choice)
            {
                case AlertChoice.Allow:
                    _model.SetRule(app, "allow");
                    _tracker.Decided(app);
                    break;
                case AlertChoice.AllowFor:
                    _model.SetRule(app, "allow", window.Minutes);
                    _tracker.Decided(app);
                    break;
                case AlertChoice.Block:
                    _model.SetRule(app, "block");
                    _tracker.Decided(app);
                    break;
                default:
                    _tracker.Dismissed(app);
                    break;
            }
        };
        window.Show();
    }

    /// <summary>A pending program was decided (on a page or in its alert): close the alert without acting twice.</summary>
    private void CloseAlert(string app)
    {
        _tracker.Decided(app);
        if (_alerts.Remove(app, out var window))
        {
            window.Close();
        }
    }

    private void UpdateService()
    {
        var status = _model.Status;
        _tray?.Update(status, _model.Mode, _model.Pending.Count);

        var panic = _model.PanicMode;
        PanicBanner.Visibility = panic == "off" ? Visibility.Collapsed : Visibility.Visible;
        PanicBannerText.Text = panic == "block"
            ? L.T("Panic: all network traffic is blocked. Your rules are kept.")
            : L.T("Panic: everything is allowed. Your rules are paused, not deleted.");
        if (panic != _panicSaid)
        {
            // Screen readers hear the banner when it appears (or changes), not just whoever looks at it.
            _panicSaid = panic;
            if (panic != "off")
            {
                ScreenReader.Say(this, PanicBannerText.Text, important: true);
            }
        }
        PanicButton.Content = panic == "off" ? L.T("Panic...") : L.T("Panic options...");

        var changed = status?.ChangedPrograms ?? 0;
        ChangedBanner.Visibility = changed > 0 ? Visibility.Visible : Visibility.Collapsed;
        ChangedBannerText.Text = changed == 1
            ? L.T("An allowed program changed since you allowed it (another publisher, or different contents). Check it before it connects again.")
            : L.T($"{changed} allowed programs changed since you allowed them (another publisher, or different contents). Check them before they connect again.");
        if (changed > _changedSeen)
        {
            _tray?.ShowHint(L.T("A program changed"), L.T("An allowed program is no longer the file you allowed. Open CrioFire to review it."));
            ScreenReader.Say(this, ChangedBannerText.Text, important: true);
        }

        _changedSeen = changed;
        ShowSelfProtection(status);
        ShowUpdate(status);
        if (status is null)
        {
            ServiceText.Text = L.T("Not running");
            ServiceDot.SetResourceReference(Shape.FillProperty, "FireBrush");
            ServiceDotGlow.Color = Color.FromRgb(0xFF, 0x4A, 0x32);
        }
        else
        {
            var mismatch = status.Version != "unknown" && AppVersion.Length > 0 && ShortVersion(status.Version) != ShortVersion(AppVersion);
            ServiceText.Text = !status.Installed ? L.T("Running · not set up")
                : mismatch ? $"Service {ShortVersion(status.Version)} · app {ShortVersion(AppVersion)}"
                : $"Running · {ShortVersion(status.Version)}";
            if (mismatch && !_toldVersion)
            {
                _toldVersion = true;
                ShowMessage(L.T($"The CrioFire service ({ShortVersion(status.Version)}) and this app ({ShortVersion(AppVersion)}) are different builds. ")
                    + L.T("Some views may stay empty until you install the latest CrioFire, which updates both."));
            }
            ServiceDot.SetResourceReference(Shape.FillProperty, "IceBrush");
            ServiceDotGlow.Color = Color.FromRgb(0x7D, 0xD8, 0xFF);
        }
    }

    private static readonly string AppVersion =
        System.Reflection.CustomAttributeExtensions.GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(typeof(MainWindow).Assembly)?.InformationalVersion ?? string.Empty;

    private static string ShortVersion(string version)
    {
        var plus = version.IndexOf('+', StringComparison.Ordinal);
        return "v" + (plus > 0 ? version[..plus] : version);
    }

    private void ShowMessage(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        MessageText.Text = text;
        MessageBar.Visibility = Visibility.Visible;
        ScreenReader.Say(this, text);
        _messageTimer.Stop();
        _messageTimer.Start();
    }

    private void OnPanic(object sender, RoutedEventArgs e) => _model.ShowPanic(this);

    private void OnResume(object sender, RoutedEventArgs e) => _model.Resume();

    private void OnReviewChanged(object sender, RoutedEventArgs e) => ChangedProgramsDialog.Review(this, _model);

    /// <summary>CrioFire's own files changed, or its service ended without being stopped: a banner and one notification each.</summary>
    private void ShowSelfProtection(StatusInfo? status)
    {
        var problems = status?.IntegrityProblems ?? 0;
        IntegrityBanner.Visibility = problems > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (problems > 0)
        {
            IntegrityBannerText.Text = problems == 1
                ? L.T("One of CrioFire's own files is not the one that was installed. Repair or reinstall CrioFire; your rules are kept.")
                : L.T($"{problems} of CrioFire's own files are not the ones that were installed. Repair or reinstall CrioFire; your rules are kept.");
            if (problems != _integritySeen)
            {
                _tray?.ShowHint(L.T("CrioFire's files changed"), L.T("Some of CrioFire's own files are not the installed ones. Open CrioFire to see which."));
                ScreenReader.Say(this, IntegrityBannerText.Text, important: true);
            }
        }

        _integritySeen = problems;

        var stop = status?.UnexpectedStopUtc?.ToString("O", System.Globalization.CultureInfo.InvariantCulture);
        var show = stop is not null && !string.Equals(stop, Prefs.Current.DismissedStop, StringComparison.Ordinal);
        StopBanner.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        if (show && stop != _stopSeen)
        {
            var when = status!.UnexpectedStopUtc!.Value.ToLocalTime().ToString("g", System.Globalization.CultureInfo.CurrentCulture);
            StopBannerText.Text = L.T($"The CrioFire service ended without being stopped (ended by a program, crashed, or the PC lost power). It was last running at {when} and has started again; your rules stayed in force.");
            _tray?.ShowHint(L.T("The CrioFire service was restarted"), L.T("It had ended without being stopped. Your rules stayed in force."));
            ScreenReader.Say(this, StopBannerText.Text, important: true);
        }

        _stopSeen = stop;

        var unlockedUntil = status?.UnlockedUntilUtc;
        UnlockBanner.Visibility = unlockedUntil is null ? Visibility.Collapsed : Visibility.Visible;
        if (unlockedUntil is { } until)
        {
            UnlockBannerText.Text = AppModel.UnlockedText(until);
        }
    }

    private void OnLockAgain(object sender, RoutedEventArgs e) => _model.LockAgain();

    private void OnIntegrityDetails(object sender, RoutedEventArgs e)
    {
        var findings = AppModel.Integrity()?.Findings ?? [];
        var lines = findings.Take(12).Select(f => $"{f.Path}: " + (f.Kind switch
        {
            IntegrityKinds.Missing => L.T("missing"),
            IntegrityKinds.Unexpected => L.T("a program file that is not part of CrioFire"),
            IntegrityKinds.Signature => L.T("not signed by CrioFire's publisher"),
            _ => L.T("changed since it was installed"),
        })).ToList();
        if (findings.Count > lines.Count)
        {
            lines.Add(L.T($"…and {findings.Count - lines.Count} more (criofire verify lists them all)."));
        }

        var text = (lines.Count == 0 ? L.T("The last check found no problems.") : string.Join("\n", lines)) + "\n\n"
            + L.T("To put the original files back: Settings → Apps → Installed apps → CrioFire Private Firewall → Modify → Repair, or install CrioFire again. Your rules and settings are kept. If you did not change these files yourself, also scan the PC for malware.");
        ChoiceDialog.Ask(this, L.T("CrioFire's own files"), text, [L.T("Close")]);
    }

    private void OnStopSeen(object sender, RoutedEventArgs e)
    {
        Prefs.Current.DismissedStop = _stopSeen;
        Prefs.Save();
        StopBanner.Visibility = Visibility.Collapsed;
    }

    /// <summary>A newer CrioFire: a banner (until "Not now"), and one notification per version.</summary>
    private void ShowUpdate(StatusInfo? status)
    {
        if (status?.UpdateStage == UpdateInstaller.Installing)
        {
            CloseForUpdate();
            return;
        }

        var busy = status?.UpdateStage is not null;
        if (_updateBusy && !busy && status is not null)
        {
            _ = SayUpdateResultAsync();   // it ended without replacing CrioFire: say why
        }

        _updateBusy = status is null ? _updateBusy : busy;
        var version = status?.NewVersion;
        var show = busy || version is not null && !string.Equals(version, Prefs.Current.DismissedUpdate, StringComparison.OrdinalIgnoreCase);
        UpdateBanner.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        if (!show)
        {
            return;
        }

        var canInstall = status!.CanInstallUpdate;
        UpdateInstallButton.Visibility = canInstall && !busy ? Visibility.Visible : Visibility.Collapsed;
        UpdateOpenButton.Visibility = UpdateLaterButton.Visibility = busy ? Visibility.Collapsed : Visibility.Visible;
        if (busy)
        {
            UpdateBannerText.Text = L.T("Downloading and checking the new CrioFire. The app closes for a moment while it is installed; your rules stay in force.");
            return;
        }

        UpdateBannerText.Text = canInstall
            ? L.T($"CrioFire {version} is available. Installing it keeps your rules and settings.")
            : L.T($"CrioFire {version} is available. Download it from the release page; installing it keeps your rules and settings.");
        if (!string.Equals(version, Prefs.Current.AnnouncedUpdate, StringComparison.OrdinalIgnoreCase))
        {
            ScreenReader.Say(this, UpdateBannerText.Text);
            Prefs.Current.AnnouncedUpdate = version;
            Prefs.Save();
            _tray?.ShowHint(L.T("A new CrioFire is available"), L.T($"Version {version}. Open CrioFire to see what's new."));
        }
    }

    private bool _updateBusy;

    /// <summary>Windows Installer is about to replace the app's files. The service opens the app again afterwards.</summary>
    private void CloseForUpdate()
    {
        if (_exiting)
        {
            return;
        }

        Prefs.Current.ReopenWindow = IsVisible;
        Prefs.Save();
        ExitApp();
    }

    /// <summary>Says how the last update went.</summary>
    internal async Task SayUpdateResultAsync()
    {
        var last = (await Task.Run(AppModel.UpdateState))?.LastInstall;
        if (last?.FinishedUtc is not null)
        {
            ShowMessage(last.Error is null
                ? L.T($"CrioFire was updated to {last.Version}.")
                : L.T($"The update could not be installed: {last.Error}"));
        }
    }

    private async void OnUpdateInstall(object sender, RoutedEventArgs e)
    {
        UpdateInstallButton.IsEnabled = false;
        try
        {
            await _model.InstallUpdateAsync();
        }
        finally
        {
            UpdateInstallButton.IsEnabled = true;
        }
    }

    private void OnUpdateOpen(object sender, RoutedEventArgs e)
    {
        Process.Start(new ProcessStartInfo(UpdateCheck.PageToOpen(_model.Status?.NewVersionUrl)) { UseShellExecute = true })?.Dispose();
    }

    private void OnUpdateLater(object sender, RoutedEventArgs e)
    {
        Prefs.Current.DismissedUpdate = _model.Status?.NewVersion;
        Prefs.Save();
        UpdateBanner.Visibility = Visibility.Collapsed;
    }

    private void OnToggleTheme(object sender, RoutedEventArgs e) => ThemeManager.Toggle();

    private void UpdateThemeButton()
    {
        // With a Windows contrast theme on, its colors are used and light/dark does not apply.
        ThemeButton.Visibility = ThemeManager.IsHighContrast ? Visibility.Collapsed : Visibility.Visible;
        var dark = ThemeManager.IsDark;
        ThemeButton.ToolTip = dark ? L.T("Switch to light mode") : L.T("Switch to dark mode");
        SunSpot.SetResourceReference(Border.BackgroundProperty, dark ? "TransparentBrush" : "SegOnBrush");
        MoonSpot.SetResourceReference(Border.BackgroundProperty, dark ? "SegOnBrush" : "TransparentBrush");
        SunSpot.SetResourceReference(Border.BorderBrushProperty, dark ? "TransparentBrush" : "SegOnBorderBrush");
        MoonSpot.SetResourceReference(Border.BorderBrushProperty, dark ? "SegOnBorderBrush" : "TransparentBrush");
        SunIcon.Stroke = dark ? (Brush)FindResource("NavTextBrush") : new SolidColorBrush(Color.FromRgb(0xE0, 0x8A, 0x00));
        MoonIcon.Stroke = dark ? (Brush)FindResource("IceTextBrush") : (Brush)FindResource("NavTextBrush");
    }
}
