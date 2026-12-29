using System.Globalization;
using System.IO;
using System.Net.NetworkInformation;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using CrioFire.Core;
using CrioFire.Core.Api;
using CrioFire.Core.Geo;
using Microsoft.Win32;

namespace CrioFire.App.Pages;

/// <summary>A country in the list next to the map.</summary>
public sealed record MapCountryRow(string Code, string Name, string CountText, string Tip, double Share, Brush BarBrush)
{
    public GridLength Fill => new(Math.Max(Share, 0.001), GridUnitType.Star);

    public GridLength Rest => new(Math.Max(1 - Share, 0.001), GridUnitType.Star);

    public override string ToString() => RowText.Join(Name, CountText, Tip);
}

/// <summary>An address in the chosen country.</summary>
public sealed record MapAddressRow(string Address, string CountText, string Detail)
{
    public override string ToString() => RowText.Join(Address, CountText, Detail);
}

/// <summary>
/// Where attacks come from and where connections go, on a globe or a flat map. The service adds up
/// the history by country; open connections are read here. Addresses are placed on this PC
/// (<see cref="GeoIp"/>), nothing is looked up online.
/// </summary>
public partial class MapPage : UserControl, IPage
{
    private readonly AppModel _model;
    private Answer? _loaded;
    private Answer? _shown;
    private Dictionary<string, CountryTraffic> _byCode = [];
    private string? _country;
    private string? _home;
    private bool _centered;
    private bool _filling;

    /// <param name="Show">attacks, connections or live.</param>
    private sealed record Question(string Show, int Minutes, string? Country);

    private sealed record Answer(Question Question, List<CountryTraffic> Countries, List<CountryTraffic> Addresses, Dictionary<string, string> Programs, string? Home, string? Error);

    internal MapPage(AppModel model)
    {
        _model = model;
        InitializeComponent();
        GridLayout.FillHeight(this, minimum: 560);
        RowMenu.Attach(Addresses, model, d => d is MapAddressRow row ? new MenuTarget(null, null, row.Address) : null);
        Globe.Describe = Describe;
        Globe.Picked += code => Choose(code, turn: false);
    }

    public string Title => L.T("Map");

    public string Subtitle { get; private set; } = L.T("Where attacks come from and where connections go.");

    public FrameworkElement? Actions => null;

    public TimeSpan? AutoRefresh => ShowLive.IsChecked == true ? TimeSpan.FromSeconds(5) : TimeSpan.FromSeconds(30);

    private Question Asked() => new(
        ShowLive.IsChecked == true ? "live" : ShowConnections.IsChecked == true ? "connections" : "attacks",
        Month.IsChecked == true ? 30 * 1440 : Week.IsChecked == true ? 7 * 1440 : 1440, _country);

    public async Task LoadAsync()
    {
        var question = Asked();
        _loaded = await Task.Run(() => Read(question));
    }

    private static Answer Read(Question question)
    {
        var home = Prefs.Current.MapHome ?? OwnCountry.Value;
        if (question.Show == "live")
        {
            var open = ConnectionTable.Read().Where(c => c.Remote is not null).ToList();
            var traffic = open.Select(c => new CountryTraffic(c.Remote!.Address.ToString(), AllowedOut: 1)).ToList();
            var programs = open.GroupBy(c => c.Remote!.Address.ToString(), StringComparer.Ordinal).ToDictionary(g => g.Key,
                g => string.Join(", ", g.Select(c => Path.GetFileName(c.ProcessPath) is { Length: > 0 } file ? file : $"PID {c.ProcessId}").Distinct(StringComparer.OrdinalIgnoreCase)), StringComparer.Ordinal);
            return new Answer(question, CountryTraffic.Add(traffic, [], default),
                question.Country is null ? [] : CountryTraffic.Add(traffic, [], default, question.Country), programs, home, null);
        }

        var countries = Service.Call(new ApiRequest { Op = ApiOps.Map, Minutes = question.Minutes }, out var error)?.Map;
        var addresses = question.Country is null || countries is null ? null
            : Service.Call(new ApiRequest { Op = ApiOps.Map, Minutes = question.Minutes, Name = question.Country }, out error)?.Map;
        return new Answer(question, countries ?? [], addresses ?? [], [], home, countries is null ? error ?? L.T("The map could not be read.") : null);
    }

    public void Refresh()
    {
        var asked = Asked();
        // What was just read; else what is on screen (the theme changed, or only in and out was switched).
        var data = _loaded ?? (_shown is { } shown && shown.Question == asked ? shown : Read(asked));
        _loaded = null;
        if (data.Question != asked)
        {
            return;   // something else was chosen while this was read: that answer is on its way
        }

        _shown = data;
        var (show, fire) = (asked.Show, asked.Show == "attacks");
        PeriodGroup.Visibility = show == "live" ? Visibility.Collapsed : Visibility.Visible;
        DirectionGroup.Visibility = show == "connections" ? Visibility.Visible : Visibility.Collapsed;

        var bar = (Brush)FindResource(fire ? "FireBrush" : "IceBrush");
        var countries = data.Countries.Where(c => Count(c) > 0).OrderByDescending(Count).ToList();
        _byCode = countries.ToDictionary(c => c.Name, StringComparer.Ordinal);
        var total = countries.Sum(Count);
        var most = countries.Count == 0 ? 1 : countries.Max(Count);
        var rows = countries.Select(c => new MapCountryRow(c.Name, CountryNames.Of(c.Name), Number(Count(c)), Tip(c), (double)Count(c) / Math.Max(total, 1), bar)).ToList();
        _filling = true;
        if (Countries.ItemsSource is not List<MapCountryRow> before || !before.SequenceEqual(rows))
        {
            GridLayout.ReplaceRows(Countries, rows, stay: true);
        }

        Countries.SelectedItem = rows.FirstOrDefault(r => r.Code == _country);
        _filling = false;
        Empty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        Countries.Visibility = rows.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        Empty.Text = data.Error ?? (fire ? L.T("No attacks recorded in this time.") : L.T("No connections recorded in this time."));

        AddressesCard.Visibility = _country is null ? Visibility.Collapsed : Visibility.Visible;
        AddressesRow.Height = _country is null ? new GridLength(0) : new GridLength(1, GridUnitType.Star);
        if (_country is not null)
        {
            CountryName.Text = CountryNames.Of(_country);
            CountryName.ToolTip = CountryName.Text;
            HomeButton.Visibility = _country == GeoIp.Unknown || _country == data.Home ? Visibility.Collapsed : Visibility.Visible;
            var addresses = data.Addresses.Where(a => Count(a) > 0 || (fire && a.Attackers > 0)).OrderByDescending(Count)
                .Select(a => new MapAddressRow(a.Name, Number(Count(a)), Detail(a, data.Programs))).ToList();
            if (Addresses.ItemsSource is not List<MapAddressRow> was || !was.SequenceEqual(addresses))
            {
                GridLayout.ReplaceRows(Addresses, addresses, stay: true);
            }
        }

        _home = data.Home;
        Globe.Show(countries.ToDictionary(c => c.Name, c => Math.Log(1 + Count(c)) / Math.Log(1 + most), StringComparer.Ordinal), fire, _home, _country);
        AutomationProperties.SetHelpText(Globe, string.Join("; ", rows.Take(5).Select(r => $"{r.Name}: {r.CountText}")));
        if (!_centered)
        {
            _centered = true;
            Globe.TurnTo(_home ?? "DE");
        }

        var when = asked.Minutes switch { 1440 => L.T("in the last 24 hours"), 7 * 1440 => L.T("in the last 7 days"), _ => L.T("in the last 30 days") };
        var known = countries.Count(c => c.Name != GeoIp.Unknown);
        Subtitle = data.Error ?? show switch
        {
            "live" => L.T($"{Number(total)} open connections with {known} countries. Updates every 5 seconds."),
            "connections" => L.T($"{Number(total)} connections with {known} countries {when}."),
            _ => L.T($"{Number(total)} hostile connections and failed sign-ins from {known} countries {when}."),
        };
    }

    private static string Number(long n) => n.ToString("N0", CultureInfo.CurrentCulture);

    /// <summary>What the page counts now.</summary>
    private long Count(CountryTraffic c) =>
        ShowAttacks.IsChecked == true ? c.Hostile
        : ShowLive.IsChecked == true ? c.AllowedOut
        : Incoming.IsChecked == true ? c.AllowedIn
        : Outgoing.IsChecked == true ? c.AllowedOut
        : c.AllowedIn + c.AllowedOut;

    private string Tip(CountryTraffic c) =>
        ShowAttacks.IsChecked == true ? Attacks(c)
        : ShowLive.IsChecked == true ? L.T($"{Number(c.AllowedOut)} open now")
        : L.T($"{Number(c.AllowedIn)} in, {Number(c.AllowedOut)} out");

    /// <summary>Only what there was: "77 stopped, 12 failed sign-ins".</summary>
    private static string Attacks(CountryTraffic c)
    {
        var parts = new List<string>();
        if (c.BlockedIn + c.Threats > 0)
        {
            parts.Add(L.T($"{Number(c.BlockedIn + c.Threats)} stopped"));
        }

        if (c.Failures > 0)
        {
            parts.Add(L.T($"{Number(c.Failures)} failed sign-ins"));
        }

        if (c.Attackers > 0)
        {
            parts.Add(L.T($"addresses blocked: {Number(c.Attackers)}"));
        }

        return string.Join(" · ", parts);
    }

    private string Detail(CountryTraffic a, Dictionary<string, string> programs)
    {
        var what = programs.GetValueOrDefault(a.Name) ?? Tip(a);
        return a.LastUtc == default ? what : $"{what} · {Fmt.Ago(a.LastUtc)}";
    }

    private string Describe(string code) =>
        _byCode.TryGetValue(code, out var c) ? $"{CountryNames.Of(code)}: {Number(Count(c))}\n{Tip(c)}" : CountryNames.Of(code);

    // ---- choices ----

    private void OnShow(object sender, RoutedEventArgs e) => _model.NotifyChanged();   // the window reads the answer and shows it

    private void OnForm(object sender, RoutedEventArgs e) => Globe.Flat = AsFlat.IsChecked == true;

    private void OnZoomIn(object sender, RoutedEventArgs e) => Globe.Zoom(1.4);

    private void OnZoomOut(object sender, RoutedEventArgs e) => Globe.Zoom(1 / 1.4);

    private void OnCredit(object sender, RoutedEventArgs e) => RowMenu.Browse("https://db-ip.com");

    private void OnCountrySelected(object sender, SelectionChangedEventArgs e)
    {
        if (!_filling && Countries.SelectedItem is MapCountryRow row)
        {
            Choose(row.Code, turn: true);
        }
    }

    private void OnClose(object sender, RoutedEventArgs e) => Choose(null, turn: false);

    private void OnHome(object sender, RoutedEventArgs e)
    {
        Prefs.Current.MapHome = _country;
        Prefs.Save();
        _model.NotifyChanged();
    }

    private void Choose(string? code, bool turn)
    {
        if (code == _country)
        {
            return;
        }

        _country = code;
        Globe.Select(code);   // at once; the addresses follow
        if (turn)
        {
            Globe.TurnTo(code);
        }

        _model.NotifyChanged();
    }

    /// <summary>
    /// The country this PC is in: where its own address on the internet is, if it has one (a hosted
    /// server), else the country set in Windows.
    /// </summary>
    private static readonly Lazy<string?> OwnCountry = new(() =>
    {
        try
        {
            var own = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up)
                .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                .Select(a => GeoIp.Country(a.Address))
                .FirstOrDefault(c => c is not null and not GeoIp.Unknown);
            if (own is not null)
            {
                return own;
            }
        }
        catch (NetworkInformationException)
        {
            // Then as set in Windows.
        }

        return Registry.GetValue(@"HKEY_CURRENT_USER\Control Panel\International\Geo", "Name", null) is string { Length: 2 } set && World.Places.ContainsKey(set) ? set : null;
    });

    /// <summary>For <see cref="PageCheck"/>: draws the map with every country marked, both ways, from several sides.</summary>
    internal void CheckDrawing()
    {
        var marks = World.Places.Keys.Select((code, i) => (code, share: i % 10 / 9.0)).ToDictionary(m => m.code, m => m.share, StringComparer.Ordinal);
        foreach (var flat in new[] { true, false })
        {
            Globe.Flat = flat;
            foreach (var code in new[] { "US", "NZ", "AQ", "SG" })
            {
                Globe.Show(marks, fire: flat, home: "DE", selected: code);
                Globe.TurnTo(code);
                Globe.UpdateLayout();
                var picture = new System.Windows.Media.Imaging.RenderTargetBitmap(400, 400, 96, 96, PixelFormats.Pbgra32);
                picture.Render(Globe);
            }
        }

        foreach (var code in World.Places.Keys)
        {
            if (string.IsNullOrWhiteSpace(CountryNames.Of(code)) || Describe(code).Length == 0)
            {
                throw new InvalidOperationException($"The country {code} has no name.");
            }
        }
    }
}

/// <summary>Countries' names in the app's language, as Windows knows them.</summary>
internal static class CountryNames
{
    private static readonly Dictionary<string, string> Known = new(StringComparer.Ordinal);

    public static string Of(string code)
    {
        if (code == GeoIp.Unknown)
        {
            return L.T("Unknown location");
        }

        if (!Known.TryGetValue(code, out var name))
        {
            Known[code] = name = Find(code);
        }

        return name;
    }

    private static string Find(string code)
    {
        var english = World.Places.TryGetValue(code, out var place) ? place.Name : code;
        if (L.Current.Code == Languages.English)
        {
            return english;
        }

        var before = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(L.Current.Code);   // decides the language of DisplayName
            return new RegionInfo(code).DisplayName is { Length: > 2 } name ? name : english;
        }
        catch (ArgumentException)
        {
            return english;   // Windows does not know this one
        }
        finally
        {
            CultureInfo.CurrentUICulture = before;
        }
    }
}
