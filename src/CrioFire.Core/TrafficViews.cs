namespace CrioFire.Core;

/// <summary>
/// Keeps the grouped rows of the last few traffic questions for a short while. Grouping a long
/// history takes a second or more; the next page, another sort order, a filter or each letter
/// typed in the search box asks about the same rows, and then takes milliseconds. Asking exactly
/// the same question again (Refresh) reads the history again if it changed. The rows can take
/// tens of megabytes, so they are let go when nobody has asked for a moment.
/// </summary>
public sealed class TrafficViews : IDisposable
{
    /// <summary>A different question about the same rows is answered from them for this long.</summary>
    public static readonly TimeSpan ReuseFor = TimeSpan.FromSeconds(60);

    /// <summary>Rows nobody asked about for this long are let go.</summary>
    public static readonly TimeSpan KeepFor = TimeSpan.FromSeconds(90);

    private const int MaxKept = 2;

    private sealed class View
    {
        public required List<TrafficItem> Rows { get; init; }
        public required DateTime ReadUtc { get; init; }
        public required string State { get; init; }
        public DateTime AskedUtc { get; set; }
        public string? LastQuestion { get; set; }
    }

    private readonly Lock _gate = new();
    private readonly Dictionary<(string Kind, int Minutes), View> _views = [];
    private readonly Func<DateTime> _now;
    private readonly Timer _sweep;

    public TrafficViews(Func<DateTime>? now = null)
    {
        _now = now ?? (() => DateTime.UtcNow);
        _sweep = new Timer(_ => Sweep(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    /// <summary>How many sets of rows are kept now.</summary>
    public int Kept
    {
        get
        {
            lock (_gate)
            {
                return _views.Count;
            }
        }
    }

    /// <summary>
    /// The rows for a kind and a number of minutes back: kept ones, or from <paramref name="read"/>.
    /// Two clients asking at once read the history once.
    /// </summary>
    /// <param name="question">The whole question, to tell "the same again" from "another page".</param>
    /// <param name="state">Changes when the history does.</param>
    public IReadOnlyList<TrafficItem> Rows(string kind, int minutes, string question, string state, Func<List<TrafficItem>> read)
    {
        ArgumentNullException.ThrowIfNull(read);
        lock (_gate)
        {
            var now = _now();
            if (_views.TryGetValue((kind, minutes), out var view)
                && now - view.ReadUtc < ReuseFor && now >= view.ReadUtc
                && (view.State == state || view.LastQuestion != question))
            {
                view.AskedUtc = now;
                view.LastQuestion = question;
                return view.Rows;
            }

            _views.Remove((kind, minutes));   // let the old rows go before reading the new ones
            while (_views.Count >= MaxKept)
            {
                _views.Remove(_views.MinBy(v => v.Value.AskedUtc).Key);
            }

            var rows = read();
            _views[(kind, minutes)] = new View { Rows = rows, ReadUtc = now, State = state, AskedUtc = now, LastQuestion = question };
            _sweep.Change(KeepFor, KeepFor);
            return rows;
        }
    }

    /// <summary>Forgets everything: the history was cleared.</summary>
    public void Clear()
    {
        lock (_gate)
        {
            _views.Clear();
        }
    }

    public void Sweep()
    {
        lock (_gate)
        {
            var now = _now();
            foreach (var key in _views.Where(v => now - v.Value.AskedUtc >= KeepFor || now < v.Value.AskedUtc).Select(v => v.Key).ToList())
            {
                _views.Remove(key);
            }

            if (_views.Count == 0)
            {
                _sweep.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            }
        }
    }

    public void Dispose() => _sweep.Dispose();
}
