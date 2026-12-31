using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.App.Pages;

/// <summary>Appearance, startup, recovery, networks, license, protection, history, backups and version.</summary>
public partial class SettingsPage : UserControl, IPage
{
    private readonly AppModel _model;

    internal SettingsPage(AppModel model)
    {
        _model = model;
        InitializeComponent();
    }

    public string Title => L.T("Settings");

    public string Subtitle => L.T("Appearance, startup, recovery, history and version.");

    public FrameworkElement? Actions => null;

    public TimeSpan? AutoRefresh => null;

    private IReadOnlyList<BackupInfo>? _backups;
    private LicenseStatus? _license;
    private CrioFire.Core.Management.ManagementInfo? _management;
    private IReadOnlyList<ConnectedNetwork>? _networks;
    private LogsInfo? _logs;
    private UpdateState? _update;
    private BlocklistInfo? _blocklist;
    private OffenderInfo? _offenders;
    private LogExportInfo? _export;
    private IncomingInfo? _incoming;
    private StayConnectedInfo? _connected;
    private bool _loaded;

    public async Task LoadAsync()
    {
        (_backups, _license, _management, _networks, _logs, _update, _blocklist, _offenders, _export, _incoming, _connected) = await Task.Run(() =>
            (AppModel.Backups(), AppModel.License(), AppModel.Management(), NetworkList.Current(), AppModel.Logs(), AppModel.UpdateState(), AppModel.Blocklist(), AppModel.Offenders(), AppModel.LogExport(), AppModel.Incoming(), AppModel.StayConnected()));
        _loaded = true;
    }

    public void Refresh()
    {
        ThemeSystem.IsChecked = ThemeManager.Choice == ThemeManager.System;
        ThemeLight.IsChecked = ThemeManager.Choice == ThemeManager.Light;
        ThemeDark.IsChecked = ThemeManager.Choice == ThemeManager.Dark;
        GlowAuto.IsChecked = Prefs.Current.Glow == "auto";
        GlowOn.IsChecked = Prefs.Current.Glow == "on";
        GlowOff.IsChecked = Prefs.Current.Glow == "off";
        AutostartSwitch.IsChecked = Autostart.IsEnabled;
        CloseToTraySwitch.IsChecked = Prefs.Current.CloseToTray;

        var app = typeof(SettingsPage).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "?";
        var service = _model.Status is { } s ? s.Version : L.T("not running");
        AboutText.Text =
            L.T($"CrioFire Private Firewall by CrioSoft LLC.\n") +
            L.T($"Free for personal use, non-profits, schools, government, and businesses on up to 3 computers. ") +
            L.T($"Other business use needs a CrioSoft commercial license (see LICENSING.md).\n") +
            $"App {app} · Service {service}\n" +
            L.T($"Blocked-connection log: {TrafficLog.DefaultPath}") +
            ManagedText(_management ?? AppModel.Management());
        _management = null;

        var networks = _networks ?? NetworkList.Current();
        _networks = null;
        NetworksText.Text = networks.Count == 0
            ? L.T("Windows does not report a network right now.")
            : L.T($"This PC is on {ConnectedNetworks.Describe(networks)}.");

        ShowLicense(_license ?? AppModel.License());
        _license = null;
        ProtectionSwitch.IsChecked = _model.Status?.RequireAdmin == true;
        ProtectionSwitch.IsEnabled = _model.Status is not null;
        var unlockedUntil = _model.Status?.UnlockedUntilUtc;
        UnlockPanel.Visibility = _model.Status?.RequireAdmin == true ? Visibility.Visible : Visibility.Collapsed;
        UnlockButton.Visibility = unlockedUntil is null ? Visibility.Visible : Visibility.Collapsed;
        LockButton.Visibility = unlockedUntil is null ? Visibility.Collapsed : Visibility.Visible;
        UnlockText.Text = unlockedUntil is { } until
            ? AppModel.UnlockedText(until)
            : L.T("Many changes to make? One approval lets this app change rules without asking for 10 minutes. During that time, a program that can steer the app could change them too.");
        ShowBackups(_backups ?? AppModel.Backups());
        _backups = null;
        LanguageText.Text = Prefs.Current.Language == Languages.System
            ? L.T($"{L.Current.Name}, the same as Windows.")
            : L.Current.Name;
        ShowLogs(_loaded ? _logs : AppModel.Logs());
        ShowUpdate(_loaded ? _update : AppModel.UpdateState());
        ShowBlocklist(_loaded ? _blocklist : AppModel.Blocklist());
        ShowOffenders(_loaded ? _offenders : AppModel.Offenders());
        ShowExport(_loaded ? _export : AppModel.LogExport());
        ShowIncoming(_loaded ? _incoming : AppModel.Incoming());
        ShowConnected(_loaded ? _connected : AppModel.StayConnected());
        _logs = null;
        _update = null;
        _blocklist = null;
        _offenders = null;
        _export = null;
        _incoming = null;
        _connected = null;
        _loaded = false;

        // The same panic choices as the sidebar, without "remove all rules": nothing here deletes a rule.
        var panic = _model.PanicMode;
        var online = _model.Status is not null;
        PanicState.Text = !online ? L.T("The CrioFire service is not running, so panic is not available here. Use the command line from an administrator prompt.")
            : panic switch
            {
                "allow" => L.T("Panic is on: everything is allowed and your rules are paused."),
                "block" => L.T("Panic is on: all network traffic is blocked. Your rules are kept."),
                _ => L.T("Panic is off. Your rules apply."),
            };
        ResumeButton.Visibility = online && panic != "off" ? Visibility.Visible : Visibility.Collapsed;
        AllowAllButton.Visibility = online && panic != "allow" ? Visibility.Visible : Visibility.Collapsed;
        BlockAllButton.Visibility = online && panic != "block" ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnTheme(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton { Tag: string choice })
        {
            ThemeManager.Apply(choice);
        }
    }

    private void OnGlow(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton { Tag: string choice })
        {
            Prefs.Current.Glow = choice;
            Prefs.Save();
            ThemeManager.ApplyGlow();
        }
    }

    private void OnAutostart(object sender, RoutedEventArgs e)
    {
        var enable = AutostartSwitch.IsChecked == true;
        if (!Autostart.Set(enable))
        {
            _model.Say(L.T("Could not change the Windows startup setting."));
        }

        AutostartSwitch.IsChecked = Autostart.IsEnabled;
    }

    private void OnCloseToTray(object sender, RoutedEventArgs e)
    {
        Prefs.Current.CloseToTray = CloseToTraySwitch.IsChecked == true;
        Prefs.Save();
    }

    private void ShowBackups(IReadOnlyList<BackupInfo> backups)
    {
        BackupList.Children.Clear();
        if (backups.Count == 0)
        {
            BackupList.Children.Add(new TextBlock { Text = L.T("No backups yet."), FontSize = 13 });
            return;
        }

        foreach (var backup in backups.Take(10))
        {
            var row = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
            var restore = new Button { Content = L.T("Restore..."), Style = (Style)FindResource("GhostButton"), MinHeight = 32 };
            restore.Click += (_, _) => Restore(backup);
            DockPanel.SetDock(restore, Dock.Right);
            row.Children.Add(restore);
            row.Children.Add(new TextBlock
            {
                Text = $"{backup.CreatedUtc.ToLocalTime():g} · {backup.Rules} rules · {ReasonText(backup.Reason)}",
                FontSize = 13,
                VerticalAlignment = VerticalAlignment.Center,
            });
            BackupList.Children.Add(row);
        }
    }

    private static string ReasonText(string reason) => reason switch
    {
        _ when reason.StartsWith("auto", StringComparison.Ordinal) => L.T("saved automatically"),
        _ when reason.StartsWith("before-import", StringComparison.Ordinal) => L.T("before an import"),
        _ when reason.StartsWith("before-remove-all", StringComparison.Ordinal) => L.T("before removing all rules"),
        _ => reason,
    };

    private void Restore(BackupInfo backup)
    {
        if (Window.GetWindow(this) is not { } owner || _model.PlanRestore(backup.Name) is not { } plan)
        {
            return;
        }

        var mode = plan.ModeChange is { } m ? L.T($" The mode goes back to {m}.") : string.Empty;
        var message = L.T($"This puts your rules back as they were on {backup.CreatedUtc.ToLocalTime():g}: ")
            + L.T($"{plan.Add} added, {plan.Change} changed, {plan.Remove} removed.{mode}")
            + (plan.Missing.Count > 0 ? L.T($" {plan.Missing.Count} program(s) are no longer on this PC and are skipped.") : string.Empty)
            + L.T(" Your rules from now are saved as a backup first.");
        if (ChoiceDialog.Ask(owner, L.T("Restore this backup?"), message, [L.T("Restore"), L.T("Cancel")], defaultIndex: 1) == 0)
        {
            _model.RestoreBackup(backup.Name);
        }
    }

    private static string ManagedText(CrioFire.Core.Management.ManagementInfo? info) => info is null
        ? string.Empty
        : L.T($"\nManaged by the CrioFire Server {info.Url}")
            + (info.LastCheckinUtc is { } last ? L.T($", last check-in {last.ToLocalTime():g}") : L.T(", not checked in yet"))
            + (info.LastError is { } error ? L.T($". Last problem: {error}") : ".")
            + (info.Policy is { } p
                ? L.T($"\nOrganization policy: {p.Name}, {p.Rules} rules")
                    + (p.Mode is null ? string.Empty : $", mode {p.Mode}")
                    + (p.AllowUserRules ? L.T(", your own rules allowed") : L.T(", your own rules not allowed"))
                    + (p.RequireAdmin ? L.T(", tamper protection required.") : ".")
                : string.Empty);

    private void ShowLicense(LicenseStatus? status)
    {
        LicenseText.Text = status?.Message ?? L.T("The license is shown when the CrioFire service is running.");
        LicenseText.SetResourceReference(TextBlock.ForegroundProperty,
            status?.State is LicenseStates.Expired or LicenseStates.Invalid or LicenseStates.Expiring ? "FireBrush" : "TextBrush");
        LicenseRemove.Visibility = status is { State: not LicenseStates.None } ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnNetworkSettings(object sender, RoutedEventArgs e)
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("ms-settings:network-status") { UseShellExecute = true })?.Dispose();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // No Settings app (Windows Server core): nothing to open.
        }
    }

    private void OnEnterLicense(object sender, RoutedEventArgs e)
    {
        var key = LicenseKeys.Clean(LicenseKeyBox.Text);
        if (key.Length == 0)
        {
            _model.Say(L.T("Paste the license key from your license email first."));
            return;
        }

        if (_model.SetLicense(key) is { } status)
        {
            LicenseKeyBox.Clear();
            ShowLicense(status);
        }
    }

    private void OnRemoveLicense(object sender, RoutedEventArgs e)
    {
        if (Window.GetWindow(this) is { } owner
            && ChoiceDialog.Ask(owner, L.T("Remove the license key?"), L.T("CrioFire goes back to free use. Keep the key if this PC belongs to a business with more than 3 computers."), [L.T("Remove"), L.T("Cancel")], defaultIndex: 1) == 0
            && _model.SetLicense(string.Empty) is { } status)
        {
            ShowLicense(status);
        }
    }

    private void OnLanguage(object sender, RoutedEventArgs e)
    {
        var menu = new ContextMenu { PlacementTarget = LanguageButton, Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom };
        var choices = new List<(string Code, string Name, string? Hint)> { (Languages.System, L.T("Same as Windows"), null) };
        choices.AddRange(Languages.All.Select(l => (l.Code, l.Name, (string?)l.EnglishName)));
        foreach (var (code, name, hint) in choices)
        {
            var item = new MenuItem { Header = name, IsCheckable = true, IsChecked = Prefs.Current.Language == code, ToolTip = hint };
            item.Click += (_, _) => ChooseLanguage(code);
            menu.Items.Add(item);
        }

        menu.IsOpen = true;
    }

    private void ChooseLanguage(string code)
    {
        Prefs.Current.Language = code;
        Prefs.Save();
        var next = Languages.Resolve(code, CultureInfo.CurrentUICulture);
        if (next.Code == L.Current.Code)
        {
            Refresh();
            return;
        }

        if (Window.GetWindow(this) is { } owner
            && ChoiceDialog.Ask(owner, L.T($"Switch to {next.Name}?"), L.T("CrioFire restarts to change its language. The firewall keeps working meanwhile."),
                [L.T("Restart now"), L.T("Later")]) == 0)
        {
            UiText.Restart();
            return;
        }

        Refresh();
    }

    /// <summary>A row of the own lists or of the blocked addresses.</summary>
    public sealed record AddressRow(string Id, string Location, string Status);

    private void ShowBlocklist(BlocklistInfo? info)
    {
        var lists = info?.Lists ?? [];
        BlocklistEntry? Entry(string id) => lists.FirstOrDefault(l => l.Id == id);
        foreach (var box in new[] { DropSwitch, FeodoSwitch })
        {
            box.IsChecked = Entry((string)box.Tag)?.On == true;
            box.IsEnabled = info is not null;
        }

        var on = lists.Where(l => l.On).ToList();
        BlocklistText.Text = info is null ? L.T("The CrioFire service is not running, or is too old to have blocklists.")
            : on.Count == 0 ? L.T("Off.")
            : on.Any(l => l.State.CheckedUtc is null) ? L.T("On. The list is being downloaded...")
            : L.T($"On: {Fmt.Count(on.Sum(l => l.State.Ranges))} address ranges are blocked.");
        foreach (var failed in on.Where(l => l.Location is null && l.State.Error is not null))
        {
            BlocklistText.Text += " " + L.T($"{failed.Name}: the last update failed. {failed.State.Error}");
        }

        OwnLists.ItemsSource = lists.Where(l => l.Location is not null).Select(l => new AddressRow(l.Id, l.Location!, ListStatus(l))).ToList();
        BlocklistExceptionList.ItemsSource = info?.Exceptions;
        BlocklistExceptions.Visibility = info?.Exceptions.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static string ListStatus(BlocklistEntry l) =>
        (l.State.Error is { } problem ? L.T($"The last update failed: {problem}")
            : l.State.CheckedUtc is null ? L.T("Being read...")
            : L.T($"{Fmt.Count(l.State.Ranges)} address ranges are blocked."))
        + (l.InboundOnly ? " " + L.T("Incoming connections only.") : string.Empty);

    /// <summary>Changes a blocklist, then follows until the service has loaded it: that takes seconds.</summary>
    private async Task ChangeBlocklistAsync(ApiRequest request)
    {
        var changed = await _model.ChangeBlocklistAsync(request);
        for (var i = 0; i < 10; i++)
        {
            var info = await Task.Run(AppModel.Blocklist);
            ShowBlocklist(info);   // what is really in force, also when it was not approved
            if (!changed || info?.Lists.Any(l => l.On && l.State.CheckedUtc is null) != true)
            {
                break;
            }

            await Task.Delay(TimeSpan.FromSeconds(2));
        }
    }

    private async void OnBlocklistSwitch(object sender, RoutedEventArgs e)
    {
        if (sender is CheckBox { Tag: string id } box)
        {
            await ChangeBlocklistAsync(new ApiRequest { Op = ApiOps.SetBlocklist, Name = id, Enabled = box.IsChecked == true });
        }
    }

    private async void OnAddList(object sender, RoutedEventArgs e)
    {
        var location = OwnListBox.Text.Trim();
        if (BlocklistSource.Problem(location) is { } problem)
        {
            _model.Say(problem);
            return;
        }

        await ChangeBlocklistAsync(new ApiRequest { Op = ApiOps.SetBlocklist, Name = location, Action = "addList", Direction = OwnListInbound.IsChecked == true ? "in" : "both" });
        if (OwnLists.Items.Count > 0)
        {
            OwnListBox.Text = string.Empty;
        }
    }

    private async void OnRemoveList(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string id })
        {
            await ChangeBlocklistAsync(new ApiRequest { Op = ApiOps.SetBlocklist, Name = id, Action = "removeList" });
        }
    }

    private async void OnBlocklistRemove(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string address })
        {
            await ChangeBlocklistAsync(new ApiRequest { Op = ApiOps.SetBlocklist, Addresses = address, Action = "remove" });
        }
    }

    /// <summary>One thing people sign in to, as set on this page. Changed by typing; saved with the button.</summary>
    public sealed class DefenseRow
    {
        public string Id { get; init; } = string.Empty;

        public string Name { get; init; } = string.Empty;

        public string Note { get; init; } = string.Empty;

        public Visibility NoteVisibility => Note.Length > 0 ? Visibility.Visible : Visibility.Collapsed;

        public bool On { get; set; }

        public string Failures { get; set; } = string.Empty;

        public string Minutes { get; set; } = string.Empty;

        /// <summary>Remote Desktop only.</summary>
        public string Port { get; set; } = string.Empty;

        public Visibility PortVisibility => Name == RemoteDesktop.Name ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>A port others used.</summary>
    public sealed record IncomingUseRow(string Text, Visibility ClosedVisibility);

    private void ShowIncoming(IncomingInfo? info)
    {
        var s = info?.Settings ?? new IncomingSettings();
        IncomingSave.IsEnabled = IncomingCheck.IsEnabled = info is not null;
        foreach (var choice in new[] { IncomingOff, IncomingLocal, IncomingAll })
        {
            choice.IsChecked = (string)choice.Tag == s.Scope;
        }

        IncomingAnyone.Text = s.Anyone ?? string.Empty;
        IncomingVpn.Text = s.Vpn ?? string.Empty;
        IncomingLan.Text = s.Local ?? string.Empty;
        IncomingAddresses.Text = s.Addresses ?? string.Empty;
        IncomingAddressPorts.Text = s.AddressPorts ?? string.Empty;
        IncomingText.Text = info is null ? L.T("The CrioFire service is not running, or is too old for this.")
            : (info.Networks.Count == 0 ? L.T("Local network: all private addresses.") : L.T($"Local network: all private addresses, and {string.Join(", ", info.Networks)}."))
                + " " + (info.HasVpn ? L.T("A VPN was found.") : L.T("No VPN was found."))
                + (s.Scope != IncomingSettings.Everyone && info.FirewallOff is { Count: > 0 } ? " " + L.T("Warning: Windows Firewall is off. Whoever is not kept out here reaches every open port.") : string.Empty);
    }

    public sealed record ConnectedRow(string Address, string Text);

    private void ShowConnected(StayConnectedInfo? info)
    {
        ConnectedSwitch.IsEnabled = info is not null;
        ConnectedSwitch.IsChecked = info?.On == true;
        ConnectedText.Text = info switch
        {
            null => L.T("The CrioFire service is not running, or is too old for this."),
            { On: false } => L.T("Off: whoever blocks everything from another computer locks themselves out."),
            { You: { } you } => L.T($"You are connected from {you}. This connection stays open, whatever is blocked."),
            { Unknown: true } => L.T("You are connected from another computer, but Windows does not say from where. Your connection cannot be kept open."),
            _ => L.T("You are at this PC itself."),
        };
        ConnectedList.ItemsSource = (info?.Kept ?? []).Select(k => new ConnectedRow(k.Address, $"{k.Address} · {k.How}, {L.T($"port {k.Ports}")} · {Fmt.Ago(k.LastUtc)}{(k.User is null ? string.Empty : " · " + k.User)}")).ToList();
    }

    private async void OnConnected(object sender, RoutedEventArgs e)
    {
        await _model.ChangeStayConnectedAsync(ConnectedSwitch.IsChecked == true);
        ShowConnected(await Task.Run(AppModel.StayConnected));   // not approved, or it failed: what is really in force
    }

    private async void OnForgetConnected(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is string address)
        {
            await _model.ChangeStayConnectedAsync(on: true, forget: address);
            ShowConnected(await Task.Run(AppModel.StayConnected));
        }
    }

    private IncomingSettings ChosenIncoming()
    {
        static string? Text(TextBox box) => box.Text.Trim() is { Length: > 0 } text ? text : null;
        return new IncomingSettings(
            new[] { IncomingLocal, IncomingAll }.FirstOrDefault(c => c.IsChecked == true)?.Tag as string ?? IncomingSettings.Off,
            Text(IncomingAnyone), Text(IncomingVpn), Text(IncomingLan), Text(IncomingAddresses), Text(IncomingAddressPorts));
    }

    private async void OnIncomingSave(object sender, RoutedEventArgs e)
    {
        var settings = ChosenIncoming();
        if (settings.Problem() is { } problem)
        {
            _model.Say(problem);
            return;
        }

        await _model.ChangeIncomingAsync(Window.GetWindow(this)!, settings);
        ShowIncoming(await Task.Run(AppModel.Incoming));
    }

    private async void OnIncomingCheck(object sender, RoutedEventArgs e)
    {
        var settings = ChosenIncoming();
        if (settings.Problem() is { } problem)
        {
            _model.Say(problem);
            return;
        }

        var used = await Task.Run(() => AppModel.IncomingUse(settings));
        IncomingUsePanel.Visibility = Visibility.Visible;
        IncomingUseList.ItemsSource = used.Count == 0
            ? [new IncomingUseRow(L.T("No other computer connected to this PC."), Visibility.Collapsed)]
            : used.Select(u => new IncomingUseRow(
                $"{u.Port.ToString(CultureInfo.InvariantCulture)}/{(u.Udp ? "udp" : "tcp")} · {u.Program ?? "?"} · "
                    + L.T($"{Fmt.Count(u.Internet)} from the internet, {Fmt.Count(u.Local)} from the local network, {Fmt.Count(u.Vpn)} through the VPN"),
                u.Closed ? Visibility.Visible : Visibility.Collapsed)).ToList();
    }

    private OffenderSettings _offenderSettings = new();
    private int? _rdpPort;   // the one set in Windows

    private void ShowOffenders(OffenderInfo? info)
    {
        var culture = CultureInfo.CurrentCulture;
        var on = info?.Settings.Enabled == true;
        OffendersSwitch.IsChecked = on;
        OffendersSwitch.IsEnabled = OffendersSave.IsEnabled = info is not null;
        OffendersText.Text = info is null ? L.T("The CrioFire service is not running, or is too old for this.")
            : !on ? L.T("Off.")
            : info.BlockedNow == 0 ? L.T("On. No address is blocked now.")
            : L.T($"On. Addresses blocked now: {Fmt.Count(info.BlockedNow)}.");
        var settings = _offenderSettings = info?.Settings ?? new OffenderSettings();
        _rdpPort = info?.RdpPort;
        DefenseList.ItemsSource = Defense.All.Select(d => new DefenseRow
        {
            Id = d.Id,
            Name = d.Name,
            Note = d.Mail && info?.MailServers.Contains(d.Name, StringComparer.OrdinalIgnoreCase) == true ? L.T("Its logs were found.") : string.Empty,
            On = settings.For(d).On,
            Failures = settings.For(d).Failures.ToString(culture),
            Minutes = settings.For(d).Minutes.ToString(culture),
            Port = settings.RdpPorts ?? (info?.RdpPort ?? RemoteDesktop.UsualPort).ToString(CultureInfo.InvariantCulture),
        }).ToList();
        StepsBox.Text = string.Join(", ", (settings.Steps ?? OffenderSettings.DefaultSteps).Select(m => m.ToString(culture)));
        MailLogsBox.Text = settings.MailLogs ?? string.Empty;
        KeepThreatsSwitch.IsChecked = settings.KeepThreats;
        NetworksSwitch.IsChecked = settings.Networks;
        AccountsSwitch.IsChecked = settings.Accounts;
    }

    private async Task ChangeOffendersAsync(ApiRequest request)
    {
        await _model.ChangeOffendersAsync(request);
        ShowOffenders(await Task.Run(AppModel.Offenders));
    }

    private async void OnOffendersSwitch(object sender, RoutedEventArgs e) =>
        await ChangeOffendersAsync(new ApiRequest { Op = ApiOps.SetOffenders, Enabled = OffendersSwitch.IsChecked == true });

    private async void OnOffendersSave(object sender, RoutedEventArgs e)
    {
        static int? Number(string text) => int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;
        var defenses = new List<DefenseSetting>();
        foreach (var row in DefenseList.Items.OfType<DefenseRow>())
        {
            if (Number(row.Failures) is not { } failures || Number(row.Minutes) is not { } minutes)
            {
                _model.Say(L.T($"{row.Name}: give whole numbers."));
                return;
            }

            defenses.Add(new DefenseSetting(row.Id, row.On, failures, minutes));
        }

        var steps = StepsBox.Text.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(Number).ToList();
        if (steps.Contains(null))
        {
            _model.Say(L.T("Give the minutes as whole numbers with commas in between, e.g. 5, 30, 1440."));
            return;
        }

        var port = DefenseList.Items.OfType<DefenseRow>().First(r => r.Name == RemoteDesktop.Name).Port.Trim();
        var folder = MailLogsBox.Text.Trim();
        var settings = _offenderSettings with
        {
            Enabled = OffendersSwitch.IsChecked == true,
            Defenses = defenses,
            Steps = [.. steps.OfType<int>()],
            MailLogs = folder.Length == 0 ? null : folder,
            KeepThreats = KeepThreatsSwitch.IsChecked == true,
            Networks = NetworksSwitch.IsChecked == true,
            Accounts = AccountsSwitch.IsChecked == true,
            RdpPorts = port.Length == 0 || port == _rdpPort?.ToString(CultureInfo.InvariantCulture) ? null : port,   // follows Windows when it is the same
        };
        if (settings.Problem() is { } problem)
        {
            _model.Say(problem);
            return;
        }

        await ChangeOffendersAsync(new ApiRequest { Op = ApiOps.SetOffenders, OffenderSettings = settings });
    }

    private void OnOpenAddresses(object sender, RoutedEventArgs e) => _model.GoTo("Blocked addresses");

    private LogExportSettings _exportSettings = new();

    private void ShowExport(LogExportInfo? info)
    {
        var s = _exportSettings = info?.Settings ?? new LogExportSettings();
        ExportEventLog.IsEnabled = ExportServer.IsEnabled = info is not null;
        ExportEventLog.IsChecked = s.EventLog;
        if (!ExportServer.IsKeyboardFocusWithin)
        {
            var host = s.Host?.Contains(':', StringComparison.Ordinal) == true ? $"[{s.Host}]" : s.Host;
            ExportServer.Text = host is null ? string.Empty : s.Port == (s.Protocol == "tls" ? 6514 : 514) ? host : $"{host}:{s.Port}";
            foreach (var p in new[] { ExportUdp, ExportTcp, ExportTls })
            {
                p.IsChecked = (string)p.Tag == s.Protocol;
            }
        }

        ExportText.Text = s.Host is null ? string.Empty
            : info!.State.Error is { } problem ? L.T($"Could not be sent: {problem}")
            : info.State.LastSentUtc is { } sent ? L.T($"Last sent {sent.ToLocalTime().ToString("g", CultureInfo.CurrentCulture)}.")
            : L.T("Nothing sent yet.");
    }

    private async Task ChangeExportAsync(LogExportSettings settings)
    {
        await _model.ChangeLogExportAsync(settings);
        ShowExport(await Task.Run(AppModel.LogExport));
    }

    private async void OnExportEventLog(object sender, RoutedEventArgs e) =>
        await ChangeExportAsync(_exportSettings with { EventLog = ExportEventLog.IsChecked == true });

    private async void OnExportSave(object sender, RoutedEventArgs e)
    {
        var protocol = new[] { ExportTcp, ExportTls }.FirstOrDefault(p => p.IsChecked == true)?.Tag as string ?? "udp";
        if (string.IsNullOrWhiteSpace(ExportServer.Text))
        {
            await ChangeExportAsync(_exportSettings with { Host = null });
        }
        else if (LogExportSettings.TryParseServer(ExportServer.Text, protocol, out var host, out var port))
        {
            await ChangeExportAsync(_exportSettings with { Host = host, Port = port, Protocol = protocol });
        }
        else
        {
            _model.Say(new LogExportSettings(Host: "?").Problem()!);
        }
    }

    private void ShowUpdate(UpdateState? state)
    {
        UpdateSwitch.IsChecked = state is { Enabled: true, TurnedOffByPolicy: false };
        UpdateSwitch.IsEnabled = CheckUpdateButton.IsEnabled = state is not null;
        if (state?.TurnedOffByPolicy == true)
        {
            UpdateSwitch.IsEnabled = false;
        }

        var culture = CultureInfo.CurrentCulture;
        var last = state?.Last;
        var when = last is null ? null : $" (checked {last.CheckedUtc.ToLocalTime().ToString("g", culture)})";
        UpdateText.Text = state is null ? L.T("The CrioFire service is not running, or is too old to check for updates.")
            : state.Newer && last?.Latest is { } latest ? L.T($"CrioFire {latest.Version} is available; you have {state.Current}.{when}")
            : last?.Error is { } problem ? L.T($"The last check failed: {problem}{when}")
            : last is null ? L.T($"You have CrioFire {state.Current}. Not checked yet.")
            : last.Latest is null ? L.T($"You have CrioFire {state.Current}. No release is published yet.{when}")
            : L.T($"You have the latest CrioFire, {state.Current}.{when}");
        if (state?.TurnedOffByPolicy == true)
        {
            UpdateText.Text += L.T(" Your administrator turned the daily check off for this PC.");
        }

        UpdateAutomatic.IsChecked = state?.Automatic == true;
        UpdateManual.IsChecked = state?.Automatic != true;
        UpdateModes.IsEnabled = state is { ModeSetByPolicy: false, CanInstall: true };
        InstallUpdateButton.Visibility = state is { Newer: true, CanInstall: true, Stage: null } ? Visibility.Visible : Visibility.Collapsed;
        var notes = new List<string>();
        if (state?.ModeSetByPolicy == true)
        {
            notes.Add(L.T("Your administrator decided this for this PC."));
        }

        if (state?.CanInstall == false)
        {
            notes.Add(L.T("This copy of CrioFire was not installed by its installer, so it can't replace itself: download new versions from the release page."));
        }

        if (state?.Stage is not null)
        {
            notes.Add(L.T("Downloading the new CrioFire..."));
        }
        else if (state?.LastInstall is { FinishedUtc: { } finished } done)
        {
            var on = finished.ToLocalTime().ToString("g", culture);
            notes.Add(done.Error is null
                ? L.T($"Last updated from {done.From} to {done.Version} ({on}).")
                : L.T($"The update to {done.Version} could not be installed ({on}): {done.Error}"));
        }

        UpdateModeText.Text = string.Join(" ", notes);
        UpdateModeText.Visibility = notes.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OnUpdateSwitch(object sender, RoutedEventArgs e)
    {
        _model.SetUpdateCheck(UpdateSwitch.IsChecked == true);
        ShowUpdate(AppModel.UpdateState());   // what is really in force, also when it was not approved
    }

    private async void OnUpdateMode(object sender, RoutedEventArgs e)
    {
        _model.SetUpdateMode(UpdateAutomatic.IsChecked == true);
        ShowUpdate(await Task.Run(AppModel.UpdateState));   // what is really in force, also when it was not approved
    }

    private async void OnInstallUpdate(object sender, RoutedEventArgs e)
    {
        InstallUpdateButton.IsEnabled = false;
        try
        {
            await _model.InstallUpdateAsync();
            ShowUpdate(await Task.Run(AppModel.UpdateState));
        }
        finally
        {
            InstallUpdateButton.IsEnabled = true;
        }
    }

    private async void OnCheckUpdate(object sender, RoutedEventArgs e)
    {
        CheckUpdateButton.IsEnabled = false;
        UpdateText.Text = L.T("Checking...");
        var (state, error) = await Task.Run(AppModel.CheckUpdate);
        ShowUpdate(state ?? AppModel.UpdateState());
        if (error is not null)
        {
            UpdateText.Text = L.T("Could not check: ") + error;
        }

        _model.NotifyChanged();   // the banner follows
    }

    private void OnReleasePage(object sender, RoutedEventArgs e) =>
        Process.Start(new ProcessStartInfo(UpdateCheck.PageToOpen(_model.Status?.NewVersionUrl)) { UseShellExecute = true })?.Dispose();

    private void ShowLogs(LogsInfo? logs)
    {
        var settings = logs?.Settings ?? new LogSettings();
        foreach (var choice in KeepChoices.Children.OfType<RadioButton>())
        {
            choice.IsChecked = choice.Tag as string == settings.KeepDays.ToString(CultureInfo.InvariantCulture);
        }

        foreach (var choice in SizeChoices.Children.OfType<RadioButton>())
        {
            choice.IsChecked = choice.Tag as string == settings.MaxMegabytes.ToString(CultureInfo.InvariantCulture);
        }

        RecordAllowedSwitch.IsChecked = settings.RecordAllowed;
        KeepChoices.IsEnabled = SizeChoices.IsEnabled = RecordAllowedSwitch.IsEnabled = ClearLogsButton.IsEnabled = logs is not null;
        var culture = CultureInfo.CurrentCulture;
        LogsText.Text = logs is null
            ? L.T("The CrioFire service is not running, or is too old to change this.")
            : L.T($"Keeping {LogSettings.KeepText(settings.KeepDays)}, up to {settings.MaxMegabytes} MB per log. Now: blocked {DataSize.Text(logs.BlockedBytes, culture)}, allowed {DataSize.Text(logs.AllowedBytes, culture)}")
              + (logs.OldestUtc is { } oldest ? L.T($", the oldest from {oldest.ToLocalTime().ToString("d", culture)}.") : L.T(", nothing recorded yet."));
    }

    private void ChangeLogs(Func<LogSettings, LogSettings> change)
    {
        var current = AppModel.Logs()?.Settings ?? new LogSettings();
        _model.SetLogs(change(current));
        ShowLogs(AppModel.Logs());   // what is really in force, also when it was not approved
    }

    private void OnLogKeep(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton { Tag: string tag } && int.TryParse(tag, CultureInfo.InvariantCulture, out var days))
        {
            ChangeLogs(s => s with { KeepDays = days });
        }
    }

    private void OnLogSize(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton { Tag: string tag } && int.TryParse(tag, CultureInfo.InvariantCulture, out var mb))
        {
            ChangeLogs(s => s with { MaxMegabytes = mb });
        }
    }

    private void OnRecordAllowed(object sender, RoutedEventArgs e)
    {
        var on = RecordAllowedSwitch.IsChecked == true;
        ChangeLogs(s => s with { RecordAllowed = on });
    }

    private void OnClearLogs(object sender, RoutedEventArgs e)
    {
        if (Window.GetWindow(this) is not { } owner
            || ChoiceDialog.Ask(owner, L.T("Clear the connection history?"), L.T("CrioFire forgets every blocked and allowed connection recorded so far. The Dashboard, Traffic and Reports start again from now. Your rules stay as they are."),
                ["Clear history", "Cancel"], defaultIndex: 1, danger: true) != 0)
        {
            return;
        }

        _model.ClearLogs();
        ShowLogs(AppModel.Logs());
    }

    private void OnProtection(object sender, RoutedEventArgs e)
    {
        var on = ProtectionSwitch.IsChecked == true;
        if (!_model.SetProtection(on))
        {
            ProtectionSwitch.IsChecked = !on;   // not approved, or it failed: show what is really in force
        }
    }

    private void OnUnlock(object sender, RoutedEventArgs e) => _model.Unlock();

    private void OnLockAgain(object sender, RoutedEventArgs e) => _model.LockAgain();

    private void OnResume(object sender, RoutedEventArgs e) => _model.Resume();

    private void OnAllowAll(object sender, RoutedEventArgs e) => AskThenPanic(
        "allow",
        L.T("Allow everything?"),
        L.T("Every program may connect, in and out, until you resume. Your rules, mode and automatic rules are paused, not deleted."),
        L.T("Allow everything"),
        danger: false);

    private void OnBlockAll(object sender, RoutedEventArgs e) => AskThenPanic(
        "block",
        L.T("Block all network traffic?"),
        L.T("Like pulling the network cable: no new connection in or out until you resume. Programs on this PC can still talk to each other. Your rules are kept.") + AppModel.FromAfar(),
        L.T("Block everything"),
        danger: true);

    /// <summary>One click on a settings page is easy to make by accident, so panic is confirmed here.</summary>
    private void AskThenPanic(string action, string title, string message, string yes, bool danger)
    {
        if (Window.GetWindow(this) is not { } owner)
        {
            return;
        }

        if (ChoiceDialog.Ask(owner, title, message, [yes, L.T("Cancel")], defaultIndex: 1, danger: danger) == 0)
        {
            _model.Panic(action);
        }
    }

    private void OnWelcome(object sender, RoutedEventArgs e)
    {
        if (Window.GetWindow(this) is { } owner)
        {
            _model.ShowWelcome(owner);
        }
    }
}
