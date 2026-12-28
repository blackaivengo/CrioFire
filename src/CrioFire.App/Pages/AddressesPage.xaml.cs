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

    private sealed record Answer(OffenderFilter Filter, OffenderPage? Page, OffenderInfo? Info, string? Error);

    /// <summary>One row.</summary>
    public sealed record AddressRow(string Address, string Until, string Reason, string Times, string Failures, string Attempts, string First, string Since, Brush ChipBrush, Brush ChipTextBrush);

    internal AddressesPage(AppModel model)
    {
        _model = model;
        InitializeComponent();
        GridLayout.FillHeight(this, minimum: 560);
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
            Table.ItemsSource = rows;
            foreach (var row in rows.Where(r => kept.Contains(r.Address)))
            {
                Table.SelectedItems.Add(row);
            }
        }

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
            (Brush)FindResource(blocked ? "ChipFireTextBrush" : "Text2Brush"));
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
