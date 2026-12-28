using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.App.Pages;

/// <summary>
/// Every address CrioFire blocked for failing to sign in, for being on a threat blocklist, or
/// because someone said so: filtered, sorted and paged by the service, and unblocked from here.
/// </summary>
public partial class AddressesPage : UserControl, IPage
{
    private const int PageSize = 50;

    private readonly AppModel _model;
    private readonly DispatcherTimer _searchDelay = new() { Interval = TimeSpan.FromMilliseconds(300) };
    private readonly Dictionary<GridViewColumn, string> _sorts;
    private GridViewColumn _sorted;
    private bool _descending = true;
    private int _offset;
    private Answer? _loaded;
    private OffenderFilter? _shown;

    private sealed record Answer(OffenderFilter Filter, OffenderPage? Page, OffenderInfo? Info, string? Error);

    /// <summary>One row.</summary>
    public sealed record AddressRow(string Address, string Until, string Reason, string Times, string Failures, string Attempts, string First, string Since, Brush ChipBrush, Brush ChipTextBrush)
    {
        public bool Forever { get; init; }

        /// <summary>Its time is up: only remembered.</summary>
        public bool Ended { get; init; }
    }

    internal AddressesPage(AppModel model)
    {
        _model = model;
        InitializeComponent();
        GridLayout.FillHeight(this, minimum: 560);
        RowMenu.Attach<AddressRow>(Table, d => d as AddressRow, (menu, owner, row) => FillMenu(menu, owner, SelectedRows() is { Count: > 1 } many && many.Contains(row) ? many : [row]));
        _sorts = new Dictionary<GridViewColumn, string>
        {
            [AddressColumn] = "address", [UntilColumn] = "until", [ReasonColumn] = "reason", [TimesColumn] = "times",
            [FailuresColumn] = "failures", [AttemptsColumn] = "attempts", [FirstColumn] = "first", [SinceColumn] = "since",
        };
        _sorted = SinceColumn;
        Table.AddHandler(GridViewColumnHeader.ClickEvent, new RoutedEventHandler(OnHeader));
        _searchDelay.Tick += (_, _) =>
        {
            _searchDelay.Stop();
            Reload();
        };
        Loaded += (_, _) => Dispatcher.BeginInvoke(() => ShowArrow(), DispatcherPriority.Background);   // after the headings were translated
        UpdateButtons();
    }

    public string Title => L.T("Blocked addresses");

    public string Subtitle { get; private set; } = L.T("Addresses blocked for failing to sign in, for being on a threat blocklist, or by hand.");

    public FrameworkElement? Actions => null;

    /// <summary>The list on screen is only touched when something in it changed.</summary>
    public TimeSpan? AutoRefresh => TimeSpan.FromSeconds(10);

    public bool FocusSearch()
    {
        SearchBox.SelectAll();
        return SearchBox.Focus();
    }

    public async Task LoadAsync()
    {
        var filter = Filter();
        _loaded = await Task.Run(() => Read(filter));
    }

    private OffenderFilter Filter() => new(
        new[] { StateNow, StateForever, StateEnded }.FirstOrDefault(r => r.IsChecked == true)?.Tag as string,
        new[] { SourceSignIn, SourceThreat, SourceManual }.FirstOrDefault(r => r.IsChecked == true)?.Tag as string,
        SearchBox.Text.Trim(), _sorts[_sorted], _descending, _offset, PageSize);

    private static Answer Read(OffenderFilter filter)
    {
        var page = Service.Call(new ApiRequest { Op = ApiOps.Addresses, OffenderFilter = filter }, out var error)?.OffenderPage;
        return new Answer(filter, page, page is null ? null : AppModel.Offenders(), error);
    }

    public void Refresh()
    {
        var data = _loaded ?? Read(Filter());
        _loaded = null;
        if (data.Filter != Filter())
        {
            return;   // another letter was typed, or a filter changed, while this was read: that answer is on its way
        }

        var now = DateTime.UtcNow;
        if (data.Page is not { } page)
        {
            Subtitle = data.Error ?? L.T("The list could not be read.");
            Table.ItemsSource = null;
            Empty.Visibility = Visibility.Collapsed;
            PageText.Text = string.Empty;
            PrevButton.IsEnabled = NextButton.IsEnabled = false;
            UpdateButtons();
            return;
        }

        _offset = page.Offset;
        var rows = page.Items.Select(o => ToRow(o, now)).ToList();
        if (Table.ItemsSource is not List<AddressRow> shown || !shown.SequenceEqual(rows))
        {
            var kept = Selected().ToHashSet(StringComparer.Ordinal);
            GridLayout.ReplaceRows(Table, rows, stay: _shown == data.Filter);   // refreshed: stay where the reader is
            foreach (var row in rows.Where(r => kept.Contains(r.Address)))
            {
                Table.SelectedItems.Add(row);
            }
        }

        _shown = data.Filter;
        if (data.Info is { } info)
        {
            Subtitle = L.T($"{Fmt.Count(info.BlockedNow)} blocked now, {Fmt.Count(info.Kept)} on the list. They stay here until you unblock them.");
        }

        Empty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        Empty.Text = data.Info is { Kept: 0, Settings.Enabled: false }
            ? L.T("Nothing blocked yet. Turn on attack protection and the threat blocklists in Settings.")
            : data.Info is { Kept: 0 } ? L.T("Nothing blocked yet. An address on a threat blocklist appears here once it was stopped.")
            : L.T("No address matches these filters.");
        PageText.Text = page.Total == 0 ? string.Empty : Fmt.Rows(page.Offset + 1, page.Offset + rows.Count, page.Total);
        PrevButton.IsEnabled = page.Offset > 0;
        NextButton.IsEnabled = page.Offset + rows.Count < page.Total;
        UpdateButtons();
    }

    private AddressRow ToRow(Offender o, DateTime now)
    {
        static string Time(DateTime utc) => utc.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);
        var blocked = o.BlockedAt(now);
        return new AddressRow(
            o.Address,
            o.UntilUtc is not { } until ? L.T("Until unblocked") : blocked ? L.T($"Until {Time(until)}") : L.T($"Time was up {Time(until)}"),
            o.Source switch { Offender.Threat => L.T("Threat blocklist"), Offender.Manual => L.T("Blocked by hand"), _ => o.Reason == Offender.SignInReason ? L.T("Failed sign-ins") : o.Reason },
            Fmt.Count(o.Times),
            Fmt.Count(o.Failures),
            Fmt.Count(o.Attempts),
            Time(o.FirstUtc ?? o.SinceUtc),
            Time(o.SinceUtc),
            (Brush)FindResource(blocked ? "ChipFireBrush" : "InsetBrush"),
            (Brush)FindResource(blocked ? "ChipFireTextBrush" : "Text2Brush"))
        {
            Forever = o.UntilUtc is null,
            Ended = !blocked,
        };
    }

    // ---- filters, order, pages ----

    private void Reload(int offset = 0)
    {
        _offset = Math.Max(0, offset);
        _model.NotifyChanged();
    }

    private void OnFilterChanged(object sender, RoutedEventArgs e) => Reload();

    private void OnRefresh(object sender, RoutedEventArgs e) => Reload(_offset);

    private void OnPrev(object sender, RoutedEventArgs e) => Reload(_offset - PageSize);

    private void OnNext(object sender, RoutedEventArgs e) => Reload(_offset + PageSize);

    private void OnSearchChanged(object sender, TextChangedEventArgs e)
    {
        _searchDelay.Stop();
        _searchDelay.Start();
    }

    /// <summary>The service sorts, so the order is that of all pages. Numbers and times start with the highest.</summary>
    private void OnHeader(object sender, RoutedEventArgs e)
    {
        if (e.OriginalSource is not GridViewColumnHeader { Column: { } column } || !_sorts.TryGetValue(column, out var sort))
        {
            return;
        }

        _descending = column == _sorted ? !_descending : sort is not ("address" or "reason");
        _sorted = column;
        ShowArrow();
        Reload();
    }

    private void ShowArrow()
    {
        foreach (var column in _sorts.Keys)
        {
            var plain = ((column.Header as string) ?? string.Empty).TrimEnd('▲', '▼', ' ');
            column.Header = column == _sorted ? $"{plain} {(_descending ? '▼' : '▲')}" : plain;
        }
    }

    // ---- actions ----

    /// <summary>The right-click menu: for the row under the mouse, or for all selected ones when it is among them.</summary>
    private void FillMenu(ContextMenu menu, Window owner, IReadOnlyList<AddressRow> rows)
    {
        List<string> addresses = [.. rows.Select(r => r.Address)];
        menu.Items.Add(RowMenu.Heading(rows.Count == 1 ? addresses[0] : L.T($"{rows.Count} selected rows")));
        menu.Items.Add(RowMenu.Item(rows.All(r => r.Ended) ? L.T("Remove from the list") : L.T("Unblock"), async () => await ChangeAsync("unblock", addresses)));
        menu.Items.Add(RowMenu.Item(L.T("Block permanently"), async () => await ChangeAsync("block", addresses), enabled: rows.Any(r => !r.Forever), danger: true));
        menu.Items.Add(RowMenu.Item(L.T("Never block"), async () => await ChangeAsync("never", addresses)));
        if (rows.Count == 1)
        {
            // A network (203.0.113.0/24, or the /64 an IPv6 attacker has) is looked up by its first address.
            var address = addresses[0];
            var first = address.Split('/', '-')[0].Trim();
            var search = address == first ? address : first.EndsWith("::", StringComparison.Ordinal) ? first[..^1] : first;
            menu.Items.Add(new Separator());
            menu.Items.Add(RowMenu.Item(L.T($"Show connections with {address}"), () => _model.OpenActivity(new ActivityQuery("all", Minutes: 43200, Search: search))));
            menu.Items.Add(RowMenu.Item(L.T($"Look up {first} online"), () => RowMenu.Browse($"https://ipinfo.io/{first}")));
            menu.Items.Add(RowMenu.Item(L.T("Network tools…"), () => NetworkToolsWindow.Open(owner, _model, address), enabled: NetworkTools.Address(address) is not null));
        }

        menu.Items.Add(new Separator());
        menu.Items.Add(RowMenu.Item(L.T("Copy address"), () => RowMenu.Copy(_model, string.Join(Environment.NewLine, addresses))));
    }

    /// <summary>For <see cref="PageCheck"/>: builds the menu for one row and for several.</summary>
    internal void CheckMenu()
    {
        var now = DateTime.UtcNow;
        List<AddressRow> rows = [ToRow(new Offender("203.0.113.5", now, null, "MailEnable", 3), now), ToRow(new Offender("2001:db8::/64", now, now.AddMinutes(-1), "MailEnable", 3), now)];
        foreach (var some in new List<AddressRow>[] { [rows[0]], [rows[1]], rows })
        {
            var menu = new ContextMenu();
            FillMenu(menu, Window.GetWindow(this)!, some);
            if (menu.Items.Count < 6)
            {
                throw new InvalidOperationException("The menu of a blocked address is not complete.");
            }
        }
    }

    private List<AddressRow> SelectedRows() => [.. Table.SelectedItems.OfType<AddressRow>()];

    private List<string> Selected() => [.. Table.SelectedItems.OfType<AddressRow>().Select(r => r.Address)];

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateButtons();

    private void UpdateButtons() => UnblockButton.IsEnabled = NeverButton.IsEnabled = KeepButton.IsEnabled = Table.SelectedItems.Count > 0;

    private async void OnUnblock(object sender, RoutedEventArgs e) => await ChangeAsync("unblock", Selected());

    private async void OnNever(object sender, RoutedEventArgs e) => await ChangeAsync("never", Selected());

    private async void OnKeep(object sender, RoutedEventArgs e) => await ChangeAsync("block", Selected());

    private async void OnBlock(object sender, RoutedEventArgs e) => await BlockNewAsync();

    private async void OnNewAddressKey(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            await BlockNewAsync();
        }
    }

    private async Task BlockNewAsync()
    {
        var address = NewAddress.Text.Trim();
        if (address.Length > 0 && await ChangeAsync("block", [address]))
        {
            NewAddress.Clear();
        }
    }

    private async Task<bool> ChangeAsync(string action, List<string> addresses)
    {
        if (addresses.Count == 0 || !await _model.ChangeAddressesAsync(action, string.Join(',', addresses)))
        {
            return false;
        }

        Reload(_offset);
        return true;
    }
}
