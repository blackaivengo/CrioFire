using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.App.Pages;

/// <summary>The home screen: protection status and mode, today at a glance, decisions waiting, live connections.</summary>
public partial class DashboardPage : UserControl, IPage
{
    private const double ChartHeight = 190;
    private readonly AppModel _model;
    private DashboardData? _loaded;
    private bool _allIncidents;
    private ReportInfo? _report;
    private DateTime? _hour;           // the bar looked into
    private bool _topChosen;           // someone chose programs or addresses: no guessing any more

    internal DashboardPage(AppModel model)
    {
        _model = model;
        InitializeComponent();
        foreach (var list in new FrameworkElement[] { TopApps, TopAddresses, HourAddresses, AllowedList, PendingList, LiveList })
        {
            RowMenu.Attach(list, model, RowMenu.From);
        }

        PendingList.ItemsSource = model.Pending;
        model.Pending.CollectionChanged += (_, _) => UpdatePending();
    }

    public string Title => DateTime.Now.Hour switch
    {
        < 12 => L.T("Good morning"),
        < 18 => L.T("Good afternoon"),
        _ => L.T("Good evening"),
    };

    public string Subtitle => L.T("Here is what CrioFire did on this PC in the last 24 hours.");

    public FrameworkElement? Actions => null;

    public TimeSpan? AutoRefresh => TimeSpan.FromSeconds(10);

    /// <summary>The slow part of a refresh: the connection table and today's report.</summary>
    private sealed record DashboardData(IReadOnlyList<LiveConnection> Live, ReportInfo? Report, IReadOnlyList<Incident> Incidents);

    public async Task LoadAsync()
    {
        var withReport = _model.Status is not null;
        _loaded = await Task.Run(() => Read(withReport));
    }

    private static DashboardData Read(bool withReport) => new(
        ConnectionTable.Read(),
        withReport ? Service.Call(new ApiRequest { Op = ApiOps.Report, Period = ReportBuilder.Day }, out _)?.Report : null,
        withReport ? Service.Call(new ApiRequest { Op = ApiOps.Incidents }, out _)?.Incidents ?? [] : []);

    public void Refresh()
    {
        var data = _loaded ?? Read(_model.Status is not null);
        _loaded = null;
        UpdateProtection();
        UpdatePending();

        ShowIncidents(data.Incidents);

        var rules = _model.AppRules.ToList();
        var allowApps = rules.Where(r => r.Action == "allow").Select(r => r.App).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        var blockApps = rules.Where(r => r.Action == "block").Select(r => r.App).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        var temporary = rules.Where(r => r.ExpiresUtc is not null).Select(r => r.App).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        AllowChip.Text = (allowApps == 1 ? L.T("1 program allowed") : L.T($"{allowApps} programs allowed")) + (temporary == 0 ? string.Empty : $" ({temporary} temporary)");
        BlockChip.Text = blockApps == 1 ? L.T("1 block rule") : L.T($"{blockApps} block rules");
        AutoChip.Text = AutoChipText();

        var live = data.Live.Where(c => c.Remote is not null).ToList();
        KpiLive.Text = Fmt.Count(live.Count);
        KpiLiveNote.Text = L.T($"from {live.Select(c => c.ProcessId).Distinct().Count()} programs");
        LiveList.ItemsSource = live
            .Where(c => c.State == "Established")
            .OrderBy(c => c.ProcessPath, StringComparer.OrdinalIgnoreCase)
            .Take(6)
            .Select(c => LiveRow.From(c))
            .ToList();

        var report = data.Report;
        _report = report;
        UpdateAllowed(report);
        ShowHour();
        if (report is null)
        {
            KpiBlocked.Text = "–";
            KpiBlockedNote.Text = L.T("Reports need the CrioFire service.");
            HourBars.ItemsSource = null;
            ChartSpoken.ClearValue(System.Windows.Automation.AutomationProperties.NameProperty);
            TopApps.ItemsSource = TopAddresses.ItemsSource = null;
            ChartEmpty.Visibility = Visibility.Visible;
            TopAppsEmpty.Visibility = Visibility.Visible;
            return;
        }

        KpiBlocked.Text = Fmt.Count(report.Total);
        KpiBlockedNote.Text = L.T($"{Fmt.Count(report.ByRule)} by your rules · {Fmt.Count(report.ByMode)} with no rule");
        var bars = ShowBars(report);
        System.Windows.Automation.AutomationProperties.SetName(ChartSpoken, Bars.Spoken(bars));
        ChartEmpty.Visibility = report.Total == 0 ? Visibility.Visible : Visibility.Collapsed;
        if (report.Buckets.Count > 12)
        {
            AxisStart.Text = Fmt.Time(report.Buckets[0].StartUtc);
            AxisMid.Text = Fmt.Time(report.Buckets[12].StartUtc);
        }

        var top = report.TopPrograms.Take(5).ToList();
        var max = Math.Max(1, top.Count == 0 ? 1 : top.Max(p => p.Count));
        TopApps.ItemsSource = top.Select(p => new ShareRow(Bars.Name(p.App), p.App, Fmt.Count(p.Count), (double)p.Count / max)).ToList();
        TopAddresses.ItemsSource = AddressShareRow.From(report.TopAddresses, 5);
        TopAppsEmpty.Visibility = top.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        if (!_topChosen)
        {
            // On a server it is about who comes in; on a PC about which program goes out.
            (report.Inbound > report.Outbound ? TopByAddress : TopByProgram).IsChecked = true;
        }

        ShowTop();
    }

    private List<ChartBar> ShowBars(ReportInfo report)
    {
        var bars = Bars.From(report.Buckets, ChartHeight, _ => string.Empty, Hours)
            .Zip(report.Buckets, (bar, b) => bar with
            {
                StartUtc = b.StartUtc,
                Chosen = b.StartUtc == _hour ? Visibility.Visible : Visibility.Collapsed,
                Tip = b.TopAddresses is [var first, ..] ? bar.Tip + "\n" + L.T($"Most from or to: {first.Address} ({Fmt.Count(first.Count)})") : bar.Tip,
            }).ToList();
        HourBars.ItemsSource = bars;
        return bars;
    }

    private static string Hours(ReportBucket b) => $"{Fmt.Time(b.StartUtc)}–{Fmt.Time(b.StartUtc.AddHours(1))}";

    /// <summary>Who was behind the chosen bar.</summary>
    private void ShowHour()
    {
        if (_hour is null || _report?.Buckets.FirstOrDefault(b => b.StartUtc == _hour) is not { } hour)
        {
            _hour = null;
            HourDetail.Visibility = Visibility.Collapsed;
            return;
        }

        HourTitle.Text = L.T($"{Hours(hour)}: {Fmt.Count(hour.Total)} blocked · addresses: {Fmt.Count(hour.Addresses)}");
        HourAddresses.ItemsSource = AddressShareRow.From(hour.TopAddresses, ReportBuilder.TopInBucket);
        HourEmpty.Visibility = hour.TopAddresses is { Count: > 0 } ? Visibility.Collapsed : Visibility.Visible;
        HourDetail.Visibility = Visibility.Visible;
    }

    private void OnHour(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is DateTime start && _report is { } report)
        {
            _hour = _hour == start ? null : start;
            ShowBars(report);
            ShowHour();
        }
    }

    private void OnCloseHour(object sender, RoutedEventArgs e)
    {
        _hour = null;
        ShowHour();
        if (_report is { } report)
        {
            ShowBars(report);
        }
    }

    private void OnTopBy(object sender, RoutedEventArgs e)
    {
        _topChosen = true;
        ShowTop();
    }

    private void ShowTop()
    {
        var byAddress = TopByAddress.IsChecked == true;
        TopAddresses.Visibility = byAddress ? Visibility.Visible : Visibility.Collapsed;
        TopApps.Visibility = byAddress ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OnAddressClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is string address)
        {
            _model.OpenActivity(new ActivityQuery("blocked", Search: address));
        }
    }

    private void ShowIncidents(IReadOnlyList<Incident> incidents)
    {
        const int few = 5;
        IncidentsCard.Visibility = incidents.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        IncidentsMore.Visibility = incidents.Count > few && !_allIncidents ? Visibility.Visible : Visibility.Collapsed;
        IncidentsMore.Content = L.T($"Show all {incidents.Count}");
        IncidentList.ItemsSource = incidents.Take(_allIncidents ? incidents.Count : few).Select(IncidentRow.From).ToList();
        IncidentsMore.Tag = incidents;
    }

    /// <summary>For <see cref="PageCheck"/>: one incident of each kind, as a PC with a history shows them.</summary>
    internal void ShowSampleIncidents() => ShowIncidents(
        [.. new[] { Incidents.Threat, Incidents.Scan, Incidents.Attacker, Incidents.Knocking, Incidents.Program }.Select(kind =>
            new Incident(kind, kind == Incidents.Threat ? "high" : "low", DateTime.UtcNow.AddMinutes(-5), DateTime.UtcNow, @"C:\Apps\sample.exe", null, "203.0.113.5", 60, 1, 12, null))]);

    private void OnMoreIncidents(object sender, RoutedEventArgs e)
    {
        _allIncidents = true;
        ShowIncidents(IncidentsMore.Tag as IReadOnlyList<Incident> ?? []);
    }

    private void OnIncidentClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is IncidentRow { Incident: var i })
        {
            _model.OpenActivity(i.Kind switch
            {
                Incidents.Threat => new ActivityQuery("blocked", Why: "threats", App: i.App),
                Incidents.Program when i.Service is not null => new ActivityQuery("blocked", Service: i.Service),
                Incidents.Program => new ActivityQuery("blocked", App: i.App),
                _ => new ActivityQuery("blocked", Search: i.Remote),
            });
        }
    }

    private string AutoChipText()
    {
        if (_model.Mode == "learning")
        {
            return L.T("Learning: programs without a rule may connect");
        }

        var on = _model.AutoRules.Where(r => r.Enabled && r.Name != AutoRulePolicy.Essential).Select(r => r.Name switch
        {
            AutoRulePolicy.WindowsKernel => L.T("the Windows kernel"),
            AutoRulePolicy.LocalNetwork => L.T("the local network"),
            _ => L.T("Windows services"),
        }).ToList();
        return on.Count == 0 ? L.T("Only loopback is allowed automatically") : L.T($"Loopback and {string.Join(" and ", on)} allowed automatically");
    }

    private void UpdateAllowed(ReportInfo? report)
    {
        if (report is null)
        {
            KpiAllowed.Text = "–";
            KpiAllowedNote.Text = L.T("needs the CrioFire service");
            AllowedList.ItemsSource = null;
            AllowedNote.Text = string.Empty;
            AllowedEmpty.Visibility = Visibility.Visible;
            return;
        }

        KpiAllowed.Text = Fmt.Count(report.AllowedTotal);
        KpiAllowedNote.Text = L.T($"{Fmt.Count(report.AllowedAutomatic)} automatically · {Fmt.Count(report.AllowedProgramCount)} programs and services");
        AllowedNote.Text = L.T($"{Fmt.Count(report.AllowedTotal)} connections allowed, {Fmt.Count(report.AllowedAutomatic)} of them by automatic rules or with no rule.");

        var chipIce = (System.Windows.Media.Brush)FindResource("ChipIceBrush");
        var chipIceText = (System.Windows.Media.Brush)FindResource("ChipIceTextBrush");
        var chipAuto = (System.Windows.Media.Brush)FindResource("InsetBrush");
        var chipAutoText = (System.Windows.Media.Brush)FindResource("Text2Brush");
        var top = (report.TopAllowedPrograms ?? []).Where(p => p.Reason != nameof(AllowReason.Loopback)).Take(6).ToList();
        var max = Math.Max(1, top.Count == 0 ? 1 : top.Max(p => p.Count));
        AllowedList.ItemsSource = top.Select(p =>
        {
            var (name, detail) = Who.Of(p.App, p.Service);
            var automatic = AllowReasons.IsAutomatic(p.Reason);
            return new AllowedRow(name, detail, p.App, p.Service, Fmt.Count(p.Count), (double)p.Count / max,
                AllowReasons.Label(p.Reason, p.Direction), p.Direction, Fmt.Ago(p.LastUtc),
                automatic ? chipAuto : chipIce, automatic ? chipAutoText : chipIceText);
        }).ToList();
        AllowedEmpty.Visibility = top.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnBlockAllowed(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: AllowedRow row } && Window.GetWindow(this) is { } owner)
        {
            _model.Decide(owner, row.App, row.Service, "block");
        }
    }

    private void OnOpenAllowed(object sender, RoutedEventArgs e) => _model.ShowAllowed();

    /// <summary>A click on a panel (not on a button or switch inside it), or Enter on it, opens its full view.</summary>
    private void OnPanel(object sender, RoutedEventArgs e)
    {
        switch ((sender as FrameworkElement)?.Tag as string)
        {
            case "blocked":
                _model.OpenActivity(new ActivityQuery("blocked"));
                break;
            case "blocked-most":
                _model.OpenActivity(new ActivityQuery("blocked", Sort: "count"));
                break;
            case "allowed":
                _model.OpenActivity(new ActivityQuery("allowed"));
                break;
            case "allowed-most":
                _model.OpenActivity(new ActivityQuery("allowed", Sort: "count"));
                break;
            case "waiting":
                _model.OpenActivity(new ActivityQuery("blocked", Why: "norule"));
                break;
            case "live":
                _model.GoTo("Connections");
                break;
            case "rules":
                _model.GoTo("Rules");
                break;
        }
    }

    /// <summary>A program row in "Blocked most" or "Waiting for your decision": its blocked connections.</summary>
    private void OnTopAppClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is string app && app.Length > 0)
        {
            _model.OpenActivity(new ActivityQuery("blocked", App: app));
        }
    }

    /// <summary>A row in "Allowed most": that program's or service's allowed connections.</summary>
    private void OnAllowedRowClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.Tag is AllowedRow row)
        {
            var services = (row.Service ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            _model.OpenActivity(services.Length == 1
                ? new ActivityQuery("allowed", Service: services[0])
                : new ActivityQuery("allowed", App: row.App));
        }
    }

    private void UpdateProtection()
    {
        var status = _model.Status;
        var mode = _model.Mode;
        ModeLearning.IsChecked = mode == "learning";
        ModeAsk.IsChecked = mode == "ask";
        ModeAllowList.IsChecked = mode == "allowlist";
        PreviewAskButton.Visibility = mode == "learning" && status is { Installed: true } ? Visibility.Visible : Visibility.Collapsed;

        if (status is null || !status.Installed)
        {
            Ring.Data = Arcs.Arc(0.02, 84, 72);
            ProtectedText.Text = status is null ? L.T("Offline") : L.T("Not set up");
            ModeText.Text = string.Empty;
            ShieldIcon.SetResourceReference(System.Windows.Shapes.Shape.StrokeProperty, "FireTextBrush");
            Headline.Text = status is null ? L.T("The CrioFire service is not running") : L.T("CrioFire is not registered yet");
            Body.Text = status is null
                ? (_model.Error ?? L.T("Start it with 'sc start criofire' from an administrator prompt."))
                : L.T("Run 'criofire install' from an administrator prompt to register CrioFire with the Windows Filtering Platform.");
            return;
        }

        if (_model.PanicMode != "off")
        {
            var block = _model.PanicMode == "block";
            ShieldIcon.SetResourceReference(System.Windows.Shapes.Shape.StrokeProperty, "FireTextBrush");
            Ring.Data = Arcs.Arc(block ? 1 : 0.02, 84, 72);
            ProtectedText.Text = L.T("Panic");
            ModeText.Text = block ? L.T("Everything blocked") : L.T("Rules paused");
            Headline.Text = block ? L.T("All network traffic is blocked") : L.T("Everything is allowed for now");
            Body.Text = (block
                    ? L.T("No new connection gets in or out, whatever your rules say. Programs on this PC can still talk to each other.")
                    : L.T("Every program may connect. Your rules and the mode are paused, not deleted."))
                + L.T($" {AppModel.ModeName(mode)} mode and all your rules come back with 'Resume my rules' at the top.");
            return;
        }

        ShieldIcon.SetResourceReference(System.Windows.Shapes.Shape.StrokeProperty, "IceTextBrush");
        ProtectedText.Text = L.T("Protected");
        ModeText.Text = $"{AppModel.ModeName(mode)} mode";
        (Ring.Data, Headline.Text, Body.Text) = mode switch
        {
            "ask" => (Arcs.Arc(0.78, 84, 72), L.T("New programs need your OK"),
                L.T("A program without a rule is stopped the moment it tries to connect out, and CrioFire asks you: allow it, allow it for an hour, or keep it blocked.")),
            "allowlist" => (Arcs.Arc(1, 84, 72), L.T("Only programs you trust"),
                L.T("Programs without an allow rule are blocked silently. Nothing new reaches the network until you add it to your rules.")),
            _ => (Arcs.Arc(0.45, 84, 72), L.T("Watching, not blocking"),
                L.T("Programs without a rule may connect. CrioFire only blocks what your rules say, so you can see what talks to the network before you lock it down.")),
        };
    }

    private void UpdatePending()
    {
        var count = _model.Pending.Count;
        KpiWaiting.Text = Fmt.Count(count);
        KpiWaitingNote.Text = _model.Mode == "ask" ? L.T("new programs in Ask mode") : L.T("alerts come in Ask mode");
        PendingEmpty.Visibility = count == 0 ? Visibility.Visible : Visibility.Collapsed;
        PendingEmpty.Text = _model.Mode == "ask"
            ? L.T("Nothing waiting. Programs without a rule show up here when they try to connect.")
            : L.T("Nothing waiting. Switch to Ask mode to decide about each new program.");
    }

    private async void OnMode(object sender, RoutedEventArgs e)
    {
        if (sender is RadioButton { Tag: string mode } && Window.GetWindow(this) is { } owner)
        {
            await _model.SetModeAsync(owner, mode);
            UpdateProtection();
        }
    }

    private async void OnPreviewAsk(object sender, RoutedEventArgs e)
    {
        if (Window.GetWindow(this) is { } owner)
        {
            await _model.PreviewAskAsync(owner);
            UpdateProtection();
        }
    }

    private void OnAllowPending(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string app })
        {
            _model.SetRule(app, "allow");
        }
    }

    private void OnBlockPending(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: string app })
        {
            _model.SetRule(app, "block");
        }
    }

    private void OnOpenReports(object sender, RoutedEventArgs e) => _model.GoTo("Reports");

    private void OnOpenConnections(object sender, RoutedEventArgs e) => _model.GoTo("Connections");
}

/// <summary>One incident on the Overview page.</summary>
public sealed record IncidentRow(Incident Incident, string Title, string Detail, string When)
{
    public Visibility SeriousVisibility => Incident.Severity == "high" ? Visibility.Visible : Visibility.Collapsed;

    internal static IncidentRow From(Incident i)
    {
        var program = Who.Of(i.App, i.Service).Name;
        var title = i.Kind switch
        {
            Incidents.Threat => L.T($"{program} tried to reach a known bad address"),
            Incidents.Scan => L.T($"{i.Remote} tried many ports of this PC"),
            Incidents.Attacker => L.T($"{i.Remote} is blocked as a threat and kept trying to connect"),
            Incidents.Knocking => L.T($"{i.Remote} kept trying to connect"),
            _ => L.T($"{program} was blocked again and again"),
        };
        return new IncidentRow(i, title, L.T($"Blocked: {Fmt.Count(i.Count)} · Addresses: {Fmt.Count(i.Addresses)} · Ports: {Fmt.Count(i.Ports)}"), Fmt.Ago(i.LastUtc));
    }
}
