using System.Buffers;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;

namespace CrioFire.Core;

/// <summary>
/// The traffic history in memory, made for questions: every connection is 24 bytes, and says which
/// row of the Activity page it belongs to, so grouping is adding up numbers. The log files stay the
/// record; they are read once, and after that only what was added. Let go when nobody has asked for
/// a while, so an unattended PC keeps none of it.
/// </summary>
public sealed class TrafficIndex : IDisposable
{
    /// <summary>Nobody asked for this long: the memory is given back.</summary>
    public static readonly TimeSpan KeepFor = TimeSpan.FromMinutes(10);

    /// <summary>Lines are in order of time, give or take this much.</summary>
    private static readonly long Slack = TimeSpan.FromMinutes(10).Ticks;

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private readonly record struct Entry(long Ticks, int Row, int Count, int LocalAddress, ushort LocalPort, ushort RemotePort);

    /// <summary>A row: what its connections have in common. Texts are numbers in <see cref="Data.Texts"/>.</summary>
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private readonly record struct Row(ulong FilterId, int App, int Service, int Remote, int Port, int Why, int Protocol, int Direction, bool Allowed);

    /// <summary>Finds a row's number by what it is, without keeping it twice.</summary>
    private sealed class RowComparer(Column<Row> rows) : IEqualityComparer<int>, IAlternateEqualityComparer<Row, int>
    {
        public bool Equals(int x, int y) => x == y;

        public int GetHashCode(int number) => rows.Items[number].GetHashCode();

        public bool Equals(Row row, int number) => rows.Items[number] == row;

        public int GetHashCode(Row row) => row.GetHashCode();

        public int Create(Row row)
        {
            rows.Add(row);
            return rows.Count - 1;
        }
    }

    private struct Tally
    {
        public long First;
        public long Last;
        public long Count;
        public int LocalAddress;
        public ushort LocalPort;
    }

    /// <summary>A list whose items never change once added: what was handed out stays valid while more is added.</summary>
    private sealed class Column<T>
    {
        public T[] Items = new T[1024];
        public int Count;

        public void Add(T item)
        {
            if (Count == Items.Length)
            {
                Array.Resize(ref Items, Count * 2);
            }

            Items[Count++] = item;
        }
    }

    private readonly record struct View(Entry[] Blocked, int BlockedCount, Entry[] Allowed, int AllowedCount, Row[] Rows, int RowCount, string[] Texts)
    {
        private string? Text(int number) => number == 0 ? null : Texts[number];

        /// <summary>A row in words, without its times and count.</summary>
        public TrafficItem Item(in Row r) => new(r.Allowed, default, default, Text(r.App), Text(r.Service), Text(r.Protocol), Text(r.Direction), Text(r.Remote), r.Port, null, Text(r.Why), r.FilterId, 0);
    }


    /// <summary>Everything read so far. Thrown away as a whole when a log was rotated, shortened or cleared.</summary>
    private sealed class Data
    {
        public readonly Column<Entry> Blocked = new();
        public readonly Column<Entry> Allowed = new();
        public readonly Column<Row> Rows = new();
        public readonly Column<string> Texts = new();
        public readonly HashSet<int>.AlternateLookup<Row> RowIds;
        public readonly Dictionary<string, int> TextIds = new(StringComparer.Ordinal);
        public Followed BlockedFile;
        public Followed AllowedFile;

        public Data()
        {
            RowIds = new HashSet<int>(new RowComparer(Rows)).GetAlternateLookup<Row>();
            Texts.Add(string.Empty);   // 0: none
            TextIds[string.Empty] = 0;
        }

        public View Snapshot() => new(Blocked.Items, Blocked.Count, Allowed.Items, Allowed.Count, Rows.Items, Rows.Count, Texts.Items);
    }

    /// <summary>How far a log was read, and how its two files began: another beginning means other files.</summary>
    private record struct Followed(long Position, string Begins, string PreviousBegins, long PreviousLength);

    private readonly TrafficLog? _blocked;
    private readonly TrafficLog? _allowed;
    private readonly Func<DateTime> _now;
    private readonly Lock _gate = new();
    private readonly Timer _sweep;
    private Data? _data;
    private DateTime _askedUtc;

    public TrafficIndex(TrafficLog? blocked, TrafficLog? allowed, Func<DateTime>? now = null)
    {
        _blocked = blocked;
        _allowed = allowed;
        _now = now ?? (() => DateTime.UtcNow);
        _sweep = new Timer(_ => Sweep(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    /// <summary>Connections in memory now.</summary>
    public int Loaded
    {
        get
        {
            lock (_gate)
            {
                return _data is { } d ? d.Blocked.Count + d.Allowed.Count : 0;
            }
        }
    }

    /// <summary>The page of rows <paramref name="filter"/> asks for.</summary>
    /// <param name="untilUtc">Leaves out what came later, so page 2 continues page 1 while connections keep coming in.</param>
    public TrafficPage Page(TrafficFilter filter, DateTime? untilUtc = null)
    {
        ArgumentNullException.ThrowIfNull(filter);
        var view = Current();
        var tallies = ArrayPool<Tally>.Shared.Rent(Math.Max(1, view.RowCount));
        try
        {
            Array.Clear(tallies, 0, view.RowCount);
            var from = filter.FromUtc.Ticks;
            var until = untilUtc?.Ticks ?? long.MaxValue;
            if (filter.Kind is "blocked" or "all")
            {
                AddUp(view.Blocked, view.BlockedCount, from, until, tallies);
            }

            if (filter.Kind is "allowed" or "all")
            {
                AddUp(view.Allowed, view.AllowedCount, from, until, tallies);
            }

            var everything = filter is { Search: null or "", Why: null or "", Direction: null or "", App: null or "", Service: null or "", IncludeLoopback: true };
            var words = filter.Search?.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) ?? [];
            var found = new List<int>();
            var connections = 0L;
            for (var i = 0; i < view.RowCount; i++)
            {
                ref var tally = ref tallies[i];
                if (tally.Count > 0 && (everything || TrafficQuery.Shown(view.Item(view.Rows[i]), filter, words, words.Length == 0 ? null : Local(view, tally))))
                {
                    found.Add(i);
                    connections += tally.Count;
                }
            }

            var limit = Math.Clamp(filter.Limit, 1, TrafficFilter.MaxLimit);
            var lastPage = found.Count == 0 ? 0 : (found.Count - 1) / limit * limit;
            var offset = Math.Clamp(filter.Offset, 0, lastPage);
            Comparison<int> order = filter.Sort == "count"
                ? (a, b) => tallies[b].Count != tallies[a].Count ? tallies[b].Count.CompareTo(tallies[a].Count) : Latest(a, b)
                : Latest;
            int Latest(int a, int b) => tallies[b].Last != tallies[a].Last ? tallies[b].Last.CompareTo(tallies[a].Last)
                : tallies[b].Count != tallies[a].Count ? tallies[b].Count.CompareTo(tallies[a].Count) : a.CompareTo(b);
            found.Sort(order);
            var items = new List<TrafficItem>();
            foreach (var i in found.Skip(offset).Take(limit))
            {
                var tally = tallies[i];
                items.Add(view.Item(view.Rows[i]) with
                {
                    FirstUtc = new DateTime(tally.First, DateTimeKind.Utc),
                    LastUtc = new DateTime(tally.Last, DateTimeKind.Utc),
                    Count = (int)Math.Min(tally.Count, int.MaxValue),
                    Local = Local(view, tally),
                });
            }

            return new TrafficPage(found.Count, (int)Math.Min(connections, int.MaxValue), offset, items);
        }
        finally
        {
            ArrayPool<Tally>.Shared.Return(tallies);
        }
    }

    /// <summary>The connections since a time, for reports and incidents: blocked ones first, each kind in order of time.</summary>
    public IEnumerable<LoggedEvent> Events(bool blocked, bool allowed, DateTime fromUtc)
    {
        var view = Current();
        var kinds = new List<(Entry[] Entries, int Count)>();
        if (blocked)
        {
            kinds.Add((view.Blocked, view.BlockedCount));
        }

        if (allowed)
        {
            kinds.Add((view.Allowed, view.AllowedCount));
        }

        var last = -1;
        TrafficItem row = null!;
        foreach (var (entries, count) in kinds)
        {
            for (var i = Start(entries, count, fromUtc.Ticks); i < count; i++)
            {
                var e = entries[i];
                if (e.Ticks < fromUtc.Ticks)
                {
                    continue;
                }

                if (e.Row != last)
                {
                    (last, row) = (e.Row, view.Item(view.Rows[e.Row]));   // the same program often tries many times in a row
                }

                yield return new LoggedEvent(new DateTime(e.Ticks, DateTimeKind.Utc), row.App, row.Protocol, row.Remote, row.Direction,
                    row.Allowed ? null : row.Why, row.Allowed, e.Count, row.Allowed ? row.Why : null, row.Service, row.Allowed ? row.Port : 0, null, row.FilterId)
                {
                    RemotePort = row.Allowed ? null : e.RemotePort,
                    LocalPort = row.Allowed ? null : e.LocalPort,
                };
            }
        }
    }

    /// <summary>Forgets everything: the history was cleared.</summary>
    public void Clear()
    {
        lock (_gate)
        {
            _data = null;
        }
    }

    public void Sweep()
    {
        lock (_gate)
        {
            if (_data is null || _now() - _askedUtc >= KeepFor || _now() < _askedUtc)
            {
                _data = null;
                _sweep.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            }
        }
    }

    public void Dispose() => _sweep.Dispose();

    private static string? Local(View view, in Tally tally) =>
        tally.LocalAddress == 0 ? null : view.Texts[tally.LocalAddress] + ":" + tally.LocalPort.ToString(CultureInfo.InvariantCulture);

    /// <summary>The first entry that can be as late as <paramref name="from"/>.</summary>
    private static int Start(Entry[] entries, int count, long from)
    {
        var i = count;
        while (i > 0 && entries[i - 1].Ticks >= from - Slack)
        {
            i--;
        }

        return i;
    }

    private static void AddUp(Entry[] entries, int count, long from, long until, Tally[] tallies)
    {
        for (var i = count - 1; i >= 0; i--)
        {
            ref readonly var e = ref entries[i];
            if (e.Ticks < from)
            {
                if (e.Ticks < from - Slack)
                {
                    break;
                }

                continue;
            }

            if (e.Ticks > until)
            {
                continue;
            }

            ref var tally = ref tallies[e.Row];
            if (tally.Count == 0 || e.Ticks < tally.First)
            {
                tally.First = e.Ticks;
            }

            if (e.Ticks > tally.Last)
            {
                tally.Last = e.Ticks;
                tally.LocalAddress = e.LocalAddress;
                tally.LocalPort = e.LocalPort;
            }

            tally.Count += e.Count;
        }
    }

    // ---- reading ----

    private View Current()
    {
        lock (_gate)
        {
            _askedUtc = _now();
            var data = _data;
            if (data is null || !Same(_blocked, data.BlockedFile) || !Same(_allowed, data.AllowedFile))
            {
                _data = null;   // let the old go before reading the new
                data = new Data();
                Open(_blocked, ref data.BlockedFile, data, data.Blocked);
                Open(_allowed, ref data.AllowedFile, data, data.Allowed);
                _sweep.Change(KeepFor, KeepFor);
            }

            Follow(_blocked, ref data.BlockedFile, data, data.Blocked);
            Follow(_allowed, ref data.AllowedFile, data, data.Allowed);
            _data = data;
            return data.Snapshot();
        }
    }

    private static bool Same(TrafficLog? log, Followed f) =>
        log is null || (Begins(log.Path) is var begins && (begins == f.Begins || (f.Position == 0 && f.Begins.Length == 0))
            && Length(log.Path) >= f.Position && Begins(log.RotatedPath) == f.PreviousBegins && Length(log.RotatedPath) == f.PreviousLength);

    private static void Open(TrafficLog? log, ref Followed followed, Data data, Column<Entry> to)
    {
        if (log is null)
        {
            return;
        }

        followed = new Followed(0, Begins(log.Path), Begins(log.RotatedPath), Length(log.RotatedPath));
        Read(log.RotatedPath, 0, data, to);
    }

    private static void Follow(TrafficLog? log, ref Followed followed, Data data, Column<Entry> to)
    {
        if (log is not null && Length(log.Path) > followed.Position)
        {
            if (followed.Begins.Length == 0)
            {
                followed.Begins = Begins(log.Path);
            }

            followed.Position = Read(log.Path, followed.Position, data, to);
        }
    }

    /// <summary>Adds the whole lines from a position on; returns where the next one starts.</summary>
    private static long Read(string path, long position, Data data, Column<Entry> to)
    {
        if (!File.Exists(path))
        {
            return position;
        }

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.SequentialScan);
        stream.Position = position;
        var texts = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (e, next) in TrafficHistory.ReadWhole(stream, position, texts))
        {
            position = next;
            if (e is not null)
            {
                Add(e, data, to);
            }
        }

        return position;
    }

    private static void Add(LoggedEvent e, Data data, Column<Entry> to)
    {
        int Id(ReadOnlySpan<char> text)
        {
            var known = data.TextIds.GetAlternateLookup<ReadOnlySpan<char>>();
            if (!known.TryGetValue(text, out var id))
            {
                id = data.Texts.Count;
                var made = text.ToString();
                data.Texts.Add(made);
                data.TextIds[made] = id;
            }

            return id;
        }

        // Allowed lines have the address alone, and the service's port next to it.
        var remote = e.Allowed ? new Split(e.Remote, 0) : Endpoint(e.Remote);
        var local = e.Allowed ? default : Endpoint(e.Local, keepBrackets: true);
        var port = e.Allowed ? e.Port : e.Direction != "in" ? remote.Port : local.Port;
        var key = new Row(e.FilterId, Id(e.App), Id(e.Allowed ? e.Service : null), Id(remote.Address), port, Id(e.Allowed ? e.Reason : e.Kind), Id(e.Protocol), Id(e.Direction), e.Allowed);
        if (!data.RowIds.TryGetValue(key, out var row))
        {
            data.RowIds.Add(key);
            row = data.Rows.Count - 1;
        }

        to.Add(new Entry(DateTime.SpecifyKind(e.TimeUtc, DateTimeKind.Utc).Ticks, row, e.Allowed ? e.Count : 1, Id(local.Address), (ushort)local.Port, (ushort)remote.Port));
    }

    private readonly ref struct Split(ReadOnlySpan<char> address, int port)
    {
        public readonly ReadOnlySpan<char> Address = address;
        public readonly int Port = port;
    }

    /// <summary>"203.0.113.5:443" or "[2001:db8::1]:443", taken apart.</summary>
    private static Split Endpoint(ReadOnlySpan<char> text, bool keepBrackets = false)
    {
        var colon = text.LastIndexOf(':');
        if (colon <= 0 || !ushort.TryParse(text[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var port))
        {
            return new Split(text, 0);
        }

        var address = text[..colon];
        return address[0] == '[' && address[^1] == ']' ? new Split(keepBrackets ? address : address[1..^1], port)
            : address.Contains(':') ? new Split(text, 0)   // an IPv6 address on its own
            : new Split(address, port);
    }

    private static long Length(string path) => new FileInfo(path) is { Exists: true } file ? file.Length : 0;

    /// <summary>How the file begins: with the time of its first line, to a ten-millionth of a second.</summary>
    private static string Begins(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);
            Span<byte> bytes = stackalloc byte[38];
            var read = stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
            return Encoding.Latin1.GetString(bytes[..read]);
        }
        catch (IOException)
        {
            return string.Empty;   // no such file
        }
    }
}
