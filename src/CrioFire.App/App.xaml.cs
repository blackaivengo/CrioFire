using System.Windows;
using CrioFire.Core;

namespace CrioFire.App;

/// <summary>
/// criofire-ui.exe: the CrioFire desktop app. One copy runs per user; starting it again brings
/// that copy forward. With --tray (how Windows starts it at sign-in) it starts in the
/// notification area without opening the window.
/// </summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001:Types that own disposable fields should be disposable",
    Justification = "The application object is not disposed; the single-instance lock is released on exit.")]
public partial class App : Application
{
    private SingleInstance? _instance;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        MouseWheel.Initialize();

        if (e.Args is [PageCheck.Argument, var report, var language])
        {
            PageCheck.Run(this, report, language);
            return;
        }

        // Started by the installer's machine-wide entry, but this user turned starting at sign-in off.
        if (e.Args.Any(a => string.Equals(a, AutostartCommand.MachineArgument, StringComparison.OrdinalIgnoreCase)) && Prefs.Current.AutostartOff)
        {
            Shutdown();
            return;
        }

        // Signing out, or the installer closing the app to replace its files: really exit,
        // instead of hiding in the tray.
        SessionEnding += (_, _) => (MainWindow as MainWindow)?.PrepareToExit();

        UiText.WaitForPrevious(e.Args);   // restarted to switch language: let the old copy exit first
        _instance = new SingleInstance();
        if (!_instance.IsFirst)
        {
            _instance.SignalFirst();
            _instance.Dispose();
            _instance = null;
            Shutdown();
            return;
        }

        ThemeManager.Initialize();
        UiText.Start();
        var window = new MainWindow();
        MainWindow = window;
        _instance.OnShowRequested(() => Dispatcher.BeginInvoke(() => window.ShowFromTray()));
        var inTray = e.Args.Any(a => string.Equals(a, AutostartCommand.TrayArgument, StringComparison.OrdinalIgnoreCase));
        var reopened = Prefs.Current.ReopenWindow;   // closed for an update, with the window open
        if (reopened)
        {
            Prefs.Current.ReopenWindow = false;
            Prefs.Save();
        }

        window.Start(showWindow: !inTray || reopened);
        if (reopened)
        {
            _ = window.SayUpdateResultAsync();
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _instance?.Dispose();
        base.OnExit(e);
    }
}
