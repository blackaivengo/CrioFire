using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CrioFire.Core;

/// <summary>A list the administrator added.</summary>
/// <param name="Location">An https address, or a file on this PC.</param>
/// <param name="InboundOnly">Only connections coming in from these addresses are blocked: right for lists of attackers.</param>
public sealed record CustomBlocklist(string Location, bool InboundOnly)
{
    [JsonIgnore]
    public string Id => "own-" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Location)))[..12];
}

/// <summary>The threat blocklists' settings. Every list is off until someone turns it on.</summary>
/// <param name="On">The ids of the built-in lists that are on.</param>
/// <param name="Exceptions">Addresses and ranges that stay reachable although a list names them.</param>
/// <param name="Custom">The administrator's own lists.</param>
/// <param name="Enabled">Written by the first version, which had one list.</param>
public sealed record BlocklistSettings(List<string>? On, List<string>? Exceptions, List<CustomBlocklist>? Custom = null, bool? Enabled = null);

/// <summary>What the service last did about a list.</summary>
/// <param name="CheckedUtc">The last download, also a failed one.</param>
/// <param name="UpdatedUtc">The last good download.</param>
/// <param name="IssuedUtc">When its publisher made it, if it says so.</param>
/// <param name="Ranges">Address ranges blocked because of it now.</param>
/// <param name="Error">Why the last download was not used; null when it was.</param>
/// <param name="Copyright">The list's own copyright line, which stays with the data.</param>
public sealed record BlocklistState(DateTime? CheckedUtc = null, DateTime? UpdatedUtc = null, DateTime? IssuedUtc = null, int Ranges = 0, string? Error = null, string? Copyright = null);

/// <summary>One list as the app and the command line show it.</summary>
/// <param name="Location">Where an own list comes from; null for a built-in one.</param>
public sealed record BlocklistEntry(string Id, string Name, bool On, bool InboundOnly, string? Location, BlocklistState State);

public sealed record BlocklistInfo(List<BlocklistEntry> Lists, List<string> Exceptions);

/// <summary>A list's addresses, for the filtering engine.</summary>
public sealed record BlocklistPart(string Id, string Name, bool InboundOnly, IReadOnlyList<AddressRange> Ranges);

public sealed record ParsedBlocklist(List<AddressRange> Ranges, DateTime? IssuedUtc = null, string? Copyright = null);

/// <summary>Where a list comes from, how often, and how to read it.</summary>
/// <param name="ByIssue">Judge its age by the publisher's date: a list that is still served but no longer kept up is not used.</param>
public sealed record BlocklistSource(
    string Id,
    string Name,
    IReadOnlyList<string> Urls,
    bool InboundOnly,
    TimeSpan Every,
    TimeSpan TooOld,
    bool ByIssue,
    Func<IReadOnlyList<string>, ParsedBlocklist> Parse)
{
    public const string DropId = "drop";
    public const string FeodoId = "feodo";

    /// <summary>
    /// The lists CrioFire offers. Only ones whose publisher allows use in a commercial product, and
    /// careful enough to block outright. They are not CrioFire's to pass on: every PC gets them from
    /// the publisher, no more often than the publisher asks.
    /// </summary>
    public static IReadOnlyList<BlocklistSource> BuiltIn { get; } =
    [
        // Networks hijacked or run by criminals. Free for any use, with credit to The Spamhaus Project.
        new(DropId, "Spamhaus DROP", ["https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"], false,
            TimeSpan.FromDays(1), TimeSpan.FromDays(14), false, BlocklistParser.Drop),

        // Servers that control botnets, by abuse.ch: CC0. Empty or old for months at a time, as the
        // botnets it follows are taken down; then it blocks nothing.
        new(FeodoId, "Feodo Tracker", ["https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"], false,
            TimeSpan.FromHours(6), TimeSpan.FromDays(7), true, BlocklistParser.Feodo),
    ];

    public static BlocklistSource From(CustomBlocklist list)
    {
        ArgumentNullException.ThrowIfNull(list);
        var web = IsWeb(list.Location);
        var name = web ? new Uri(list.Location).Host : Path.GetFileName(list.Location);
        return new(list.Id, name, [list.Location], list.InboundOnly, web ? TimeSpan.FromHours(6) : TimeSpan.FromMinutes(5), TimeSpan.FromDays(14), false, texts => BlocklistParser.Plain(texts[0]));
    }

    public static bool IsWeb(string location) => location.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

    /// <summary>Why a location can't be used; null when it can.</summary>
    public static string? Problem(string? location)
    {
        if (string.IsNullOrWhiteSpace(location))
        {
            return "Give the list's https address, or a file on this PC.";
        }

        if (location.Contains("://", StringComparison.Ordinal))
        {
            return !IsWeb(location) || !Uri.TryCreate(location, UriKind.Absolute, out var uri) || uri.Host.Length == 0 ? "A list must come from an https address, so nobody can change it on the way."
                : uri.UserInfo.Length > 0 ? "The address must not hold a user name or password." : null;
        }

        return location.Length > 3 && char.IsAsciiLetter(location[0]) && location[1] == ':' && location[2] is '\\' or '/' ? null
            : "Give the file's full path on this PC, e.g. C:\\Lists\\block.txt.";
    }

    /// <summary>An address as anyone may see it: what comes after "?" is often a key.</summary>
    public static string Shown(string location) => IsWeb(location) && location.IndexOf('?', StringComparison.Ordinal) is var q and > 0 ? location[..q] + "?..." : location;
}

/// <summary>Reads lists. Throws <see cref="InvalidDataException"/> for anything that should not be used.</summary>
public static class BlocklistParser
{
    private const int MaxEntries = 50_000;

    /// <summary>1/16 of all IPv4 addresses. Real lists cover far less: one that covers more is a mistake, or not a blocklist.</summary>
    private static readonly BigInteger MostIPv4 = BigInteger.One << 28;

    /// <summary>Private, local and multicast networks. An entry that touches one is left out: no list may cut a PC off from its own network.</summary>
    private static readonly AddressRange[] Special = Ranges(
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3");

    private static readonly AddressRange Internet6 = Ranges("2000::/3")[0];

    /// <summary>The whole range is on the internet: not private, local or multicast.</summary>
    public static bool OnInternet(AddressRange range)
    {
        ArgumentNullException.ThrowIfNull(range);
        return range.Family == AddressFamily.InterNetworkV6 ? Internet6.Contains(range.Low) && Internet6.Contains(range.High) : !Special.Any(s => Overlap(s, range));
    }

    /// <summary>Spamhaus DROP: one file for IPv4 and one for IPv6.</summary>
    public static ParsedBlocklist Drop(IReadOnlyList<string> texts)
    {
        ArgumentNullException.ThrowIfNull(texts);
        var (v4, issued, copyright) = DropFile(texts[0], AddressFamily.InterNetwork);
        var (v6, _, _) = DropFile(texts[1], AddressFamily.InterNetworkV6);
        return new ParsedBlocklist(Checked([.. v4, .. v6]), issued, copyright);
    }

    /// <summary>One JSON object per line; the last one says how many there are, so half a download is noticed.</summary>
    private static (List<AddressRange> Ranges, DateTime IssuedUtc, string? Copyright) DropFile(string text, AddressFamily family)
    {
        var ranges = new List<AddressRange>();
        (DateTime Issued, string? Copyright)? end = null;
        foreach (var line in Lines(text))
        {
            try
            {
                using var doc = JsonDocument.Parse(line);
                var e = doc.RootElement;
                if (e.TryGetProperty("cidr", out var cidr))
                {
                    if (!AddressRange.TryParse(cidr.GetString(), out var range) || range is null || range.Family != family)
                    {
                        throw new InvalidDataException("The list has an address that can't be read.");
                    }

                    ranges.Add(range);
                }
                else if (e.TryGetProperty("type", out var type) && type.GetString() == "metadata")
                {
                    if (!e.TryGetProperty("records", out var records) || records.GetInt32() != ranges.Count)
                    {
                        throw new InvalidDataException("The list is not complete.");
                    }

                    end = (DateTimeOffset.FromUnixTimeSeconds(e.GetProperty("timestamp").GetInt64()).UtcDateTime,
                        e.TryGetProperty("copyright", out var c) ? c.GetString() : null);
                }
            }
            catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException or ArgumentOutOfRangeException)
            {
                throw new InvalidDataException("The answer is not the list.", ex);
            }
        }

        return end is { } meta && ranges.Count > 0 ? (ranges, meta.Issued, meta.Copyright) : throw new InvalidDataException("The list is not complete.");
    }

    /// <summary>abuse.ch Feodo Tracker: an address per line, "# Last updated: ... UTC" and "# END n entries". Empty is a real answer.</summary>
    public static ParsedBlocklist Feodo(IReadOnlyList<string> texts)
    {
        ArgumentNullException.ThrowIfNull(texts);
        const string updated = "# Last updated:", end = "# END ";
        DateTime? issued = null;
        var count = -1;
        foreach (var line in Lines(texts[0]))
        {
            if (line.StartsWith(updated, StringComparison.Ordinal)
                && DateTime.TryParseExact(line[updated.Length..].Trim('#', ' ').Replace(" UTC", string.Empty, StringComparison.Ordinal), "yyyy-MM-dd HH:mm:ss",
                    CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time))
            {
                issued = time;
            }
            else if (line.StartsWith(end, StringComparison.Ordinal))
            {
                _ = int.TryParse(line[end.Length..].Split(' ')[0], NumberStyles.None, CultureInfo.InvariantCulture, out count);
            }
        }

        var (ranges, bad) = Read(texts[0]);
        return issued is null || bad > 0 || count != ranges.Count
            ? throw new InvalidDataException("The list is not complete.")
            : new ParsedBlocklist(Checked(ranges), issued);
    }

    /// <summary>
    /// Any plain list: an address, CIDR block or range at the start of each line (or a start and an
    /// end address, as DShield writes them); "#" and ";" start a comment.
    /// </summary>
    public static ParsedBlocklist Plain(string text)
    {
        var (ranges, bad) = Read(text);
        return ranges.Count == 0 || bad > ranges.Count
            ? throw new InvalidDataException("This is not a list of addresses, one on each line.")
            : new ParsedBlocklist(Checked(ranges));
    }

    private static (List<AddressRange> Ranges, int Bad) Read(string text)
    {
        var ranges = new List<AddressRange>();
        var bad = 0;
        foreach (var raw in Lines(text))
        {
            var comment = raw.IndexOfAny(['#', ';']);
            var fields = (comment >= 0 ? raw[..comment] : raw).Split([' ', '\t', ',', '|'], 3, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (fields.Length == 0)
            {
                continue;
            }

            var pair = fields.Length > 1 && IPAddress.TryParse(fields[0], out _) && fields[1].AsSpan().ContainsAny('.', ':') && IPAddress.TryParse(fields[1], out _);
            if (AddressRange.TryParse(pair ? $"{fields[0]}-{fields[1]}" : fields[0], out var range) && range is not null)
            {
                ranges.Add(range);
            }
            else
            {
                bad++;
            }
        }

        return (ranges, bad);
    }

    private static List<AddressRange> Checked(List<AddressRange> ranges)
    {
        if (ranges.Count > MaxEntries)
        {
            throw new InvalidDataException($"The list has more than {MaxEntries} entries.");
        }

        List<AddressRange> kept = [.. ranges.Where(OnInternet)];
        return Merge(kept.Where(r => r.Family == AddressFamily.InterNetwork)).Aggregate(BigInteger.Zero, (sum, r) => sum + Number(r.High) - Number(r.Low) + 1) > MostIPv4
            ? throw new InvalidDataException("The list would block an implausibly large part of the internet.")
            : kept;
    }

    private static string[] Lines(string text) => text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>The ranges to block: neighbours joined into one, exceptions cut out.</summary>
    public static List<AddressRange> ToBlock(IEnumerable<AddressRange> ranges, IEnumerable<AddressRange> exceptions)
    {
        ArgumentNullException.ThrowIfNull(ranges);
        ArgumentNullException.ThrowIfNull(exceptions);
        var result = Merge(ranges);
        foreach (var x in exceptions)
        {
            var (low, high) = (Number(x.Low), Number(x.High));
            result = [.. result.SelectMany(r => !Overlap(r, x) ? [r] : new[]
            {
                Number(r.Low) < low ? Range(Number(r.Low), low - 1, r.Family) : null,
                Number(r.High) > high ? Range(high + 1, Number(r.High), r.Family) : null,
            }.OfType<AddressRange>())];
        }

        return result;
    }

    private static List<AddressRange> Merge(IEnumerable<AddressRange> ranges)
    {
        var merged = new List<AddressRange>();
        foreach (var r in ranges.OrderBy(r => r.Family).ThenBy(r => Number(r.Low)))
        {
            if (merged.Count > 0 && merged[^1] is var last && last.Family == r.Family && Number(r.Low) <= Number(last.High) + 1)
            {
                if (Number(r.High) > Number(last.High))
                {
                    merged[^1] = Range(Number(last.Low), Number(r.High), r.Family);
                }
            }
            else
            {
                merged.Add(r);
            }
        }

        return merged;
    }

    private static BigInteger Number(IPAddress a) => AddressRange.ToNumber(a);

    private static AddressRange Range(BigInteger low, BigInteger high, AddressFamily family)
    {
        var (a, b) = (AddressRange.FromNumber(low, family), AddressRange.FromNumber(high, family));
        return new AddressRange(a, b, low == high ? a.ToString() : $"{a}-{b}");
    }

    public static bool Overlap(AddressRange a, AddressRange b) =>
        a.Family == b.Family && Number(a.Low) <= Number(b.High) && Number(b.Low) <= Number(a.High);

    private static AddressRange[] Ranges(params string[] texts) => [.. texts.Select(t => AddressRange.TryParse(t, out var r) ? r! : throw new ArgumentException(t))];
}

/// <summary>%ProgramData%\criofire\blocklist: the settings, the state and the downloaded lists.</summary>
public sealed class BlocklistStore(string folder)
{
    private const int MaxExceptions = 500;
    private const int MaxCustom = 10;

    public static string DefaultFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "criofire", "blocklist");

    private string SettingsPath => Path.Combine(folder, "settings.json");

    private string StatePath => Path.Combine(folder, "lists.json");

    public string ListPath(string id, int part) => Path.Combine(folder, $"{id}-{part}.txt");

    public BlocklistSettings Settings()
    {
        var s = Read(SettingsPath, BlocklistJson.Default.BlocklistSettings) ?? new BlocklistSettings(null, null);
        return new BlocklistSettings(s.On ?? (s.Enabled == true ? [BlocklistSource.DropId] : []), s.Exceptions ?? [], s.Custom ?? []);
    }

    public Dictionary<string, BlocklistState> States() => Read(StatePath, BlocklistJson.Default.DictionaryStringBlocklistState) ?? [];

    public void SaveStates(Dictionary<string, BlocklistState> states) => Write(StatePath, JsonSerializer.Serialize(states, BlocklistJson.Default.DictionaryStringBlocklistState));

    public void SaveList(string id, int part, string text) => Write(ListPath(id, part), text);

    /// <summary>The lists that are on.</summary>
    public IReadOnlyList<BlocklistSource> Active()
    {
        var s = Settings();
        return [.. BlocklistSource.BuiltIn.Where(b => s.On!.Contains(b.Id)), .. s.Custom!.Select(BlocklistSource.From)];
    }

    /// <param name="full">Show own lists' addresses with the key they may hold; for administrators.</param>
    public BlocklistInfo Info(bool full)
    {
        var s = Settings();
        var states = States();
        BlocklistState State(string id) => states.GetValueOrDefault(id) ?? new BlocklistState();
        return new BlocklistInfo(
            [
                .. BlocklistSource.BuiltIn.Select(b => new BlocklistEntry(b.Id, b.Name, s.On!.Contains(b.Id), b.InboundOnly, null, s.On.Contains(b.Id) ? State(b.Id) : new BlocklistState())),
                .. s.Custom!.Select(c => new BlocklistEntry(c.Id, BlocklistSource.From(c).Name, true, c.InboundOnly, full ? c.Location : BlocklistSource.Shown(c.Location), State(c.Id))),
            ],
            s.Exceptions!);
    }

    public void SetEnabled(string id, bool enabled)
    {
        if (BlocklistSource.BuiltIn.All(b => b.Id != id))
        {
            throw new ArgumentException($"There is no list '{id}'. The lists are: {string.Join(", ", BlocklistSource.BuiltIn.Select(b => b.Id))}.");
        }

        var s = Settings();
        Save(s with { On = [.. s.On!.Where(o => o != id), .. enabled ? new[] { id } : []] });
    }

    public void AllOff() => Save(Settings() with { On = [], Custom = [] });

    public void AddList(string? location, bool inboundOnly)
    {
        location = location?.Trim();
        if (BlocklistSource.Problem(location) is { } problem)
        {
            throw new ArgumentException(problem);
        }

        var s = Settings();
        var list = new CustomBlocklist(location!, inboundOnly);
        List<CustomBlocklist> lists = [.. s.Custom!.Where(c => c.Id != list.Id), list];
        if (lists.Count > MaxCustom)
        {
            throw new ArgumentException($"At most {MaxCustom} lists of your own can be used.");
        }

        Save(s with { Custom = lists });
    }

    /// <param name="list">Its id or its location.</param>
    public void RemoveList(string? list)
    {
        var s = Settings();
        List<CustomBlocklist> left = [.. s.Custom!.Where(c => c.Id != list && c.Location != list)];
        if (left.Count == s.Custom!.Count)
        {
            throw new ArgumentException("There is no such list.");
        }

        Save(s with { Custom = left });
    }

    /// <summary>Adds or removes exceptions: addresses, CIDR blocks or ranges, separated by commas.</summary>
    public void ChangeExceptions(string? addresses, bool add)
    {
        if (!AddressRange.TryParseList(addresses, out var ranges, out var error) || ranges.Count == 0)
        {
            throw new ArgumentException(error ?? "Give an address, e.g. 203.0.113.5 or 203.0.113.0/24.");
        }

        var settings = Settings();
        var names = ranges.Select(r => r.Text).ToHashSet(StringComparer.OrdinalIgnoreCase);
        List<string> kept = [.. settings.Exceptions!.Where(x => !names.Contains(x)), .. add ? names : []];
        if (kept.Count > MaxExceptions)
        {
            throw new ArgumentException($"At most {MaxExceptions} exceptions can be kept.");
        }

        Save(settings with { Exceptions = kept });
    }

    public List<AddressRange> Exceptions() => [.. Settings().Exceptions!.Select(x => AddressRange.TryParse(x, out var r) ? r : null).OfType<AddressRange>()];

    private void Save(BlocklistSettings settings) => Write(SettingsPath, JsonSerializer.Serialize(settings, BlocklistJson.Default.BlocklistSettings));

    private static void Write(string path, string text) => JsonFile.Write(path, text);

    private static T? Read<T>(string path, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> type)
        where T : class => JsonFile.Read(path, type);
}

/// <summary>Small settings files: replaced in one step, and unreadable means missing.</summary>
internal static class JsonFile
{
    public static void Write(string path, string text)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path + ".tmp", text);
        File.Move(path + ".tmp", path, overwrite: true);
    }

    /// <summary>
    /// Reads what is about to be changed and written back. A file that is there but cannot be read
    /// is not the same as none: it is tried again, and then the error is reported, never written over.
    /// </summary>
    public static T? ReadToChange<T>(string path, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> type)
        where T : class
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return File.Exists(path) ? JsonSerializer.Deserialize(File.ReadAllText(path), type) : null;
            }
            catch (JsonException)
            {
                File.Copy(path, path + ".damaged", overwrite: true);   // kept for someone to look at
                return null;
            }
            catch (Exception ex) when (attempt < 5 && ex is (IOException or UnauthorizedAccessException))
            {
                Thread.Sleep(100 * attempt);   // a virus scanner or a backup has it open
            }
        }
    }

    public static T? Read<T>(string path, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> type)
        where T : class
    {
        try
        {
            return File.Exists(path) ? JsonSerializer.Deserialize(File.ReadAllText(path), type) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }
}

/// <summary>
/// Keeps the filtering engine in step with the settings and the lists: downloads each when it is
/// due and applies them when something changed. Without the network the last good list stays in
/// force, but not forever: addresses change hands.
/// </summary>
public sealed class BlocklistKeeper(BlocklistStore store, Func<string, CancellationToken, Task<string>> fetch, Action<IReadOnlyList<BlocklistPart>> apply)
{
    public static readonly TimeSpan RetryAfter = TimeSpan.FromHours(1);

    private string? _applied;

    /// <summary>One round; the service runs it every few seconds. Returns the states when something changed.</summary>
    public async Task<IReadOnlyDictionary<string, BlocklistState>?> TickAsync(DateTime nowUtc, CancellationToken cancellationToken)
    {
        var sources = store.Active();
        var states = store.States();
        var changed = false;
        foreach (var source in sources)
        {
            var state = states.GetValueOrDefault(source.Id) ?? new BlocklistState();
            if (Due(source, state, nowUtc))
            {
                states[source.Id] = await DownloadAsync(source, state, nowUtc, cancellationToken).ConfigureAwait(false);
                changed = true;
            }
        }

        var exceptions = store.Exceptions();
        var usable = sources.Where(s => states.GetValueOrDefault(s.Id) is { UpdatedUtc: { } updated } state && nowUtc - (s.ByIssue ? state.IssuedUtc ?? updated : updated) < s.TooOld).ToList();
        var key = string.Join('\n', usable.Select(s => $"{s.Id}|{s.InboundOnly}|{states[s.Id].UpdatedUtc:O}")) + "\n" + string.Join(',', exceptions);
        if (key != _applied)
        {
            var parts = new List<BlocklistPart>();
            foreach (var source in sources)
            {
                var state = states.GetValueOrDefault(source.Id) ?? new BlocklistState();
                List<AddressRange> ranges = [];
                if (usable.Contains(source))
                {
                    if (Load(source) is { } loaded)
                    {
                        ranges = BlocklistParser.ToBlock(loaded, [.. exceptions, .. SharedAddresses.Cloudflare]);
                    }
                    else
                    {
                        state = state with { UpdatedUtc = null };   // missing or damaged on disk: fetched again within the hour
                    }
                }

                states[source.Id] = state with { Ranges = ranges.Count };
                if (ranges.Count > 0)
                {
                    parts.Add(new BlocklistPart(source.Id, source.Name, source.InboundOnly, ranges));
                }
            }

            apply(parts);
            _applied = key;
            changed = true;
        }

        if (!changed)
        {
            return null;
        }

        foreach (var gone in states.Keys.Except(sources.Select(s => s.Id)).ToList())
        {
            states.Remove(gone);
        }

        store.SaveStates(states);
        return states;
    }

    private static bool Due(BlocklistSource source, BlocklistState state, DateTime nowUtc)
    {
        var retry = source.Every < RetryAfter ? source.Every : RetryAfter;
        return (state.CheckedUtc is not { } last || nowUtc - last >= retry || last > nowUtc)
            && (state.UpdatedUtc is not { } updated || nowUtc - updated >= source.Every || updated > nowUtc);
    }

    private async Task<BlocklistState> DownloadAsync(BlocklistSource source, BlocklistState state, DateTime nowUtc, CancellationToken cancellationToken)
    {
        try
        {
            var texts = new List<string>();
            foreach (var url in source.Urls)
            {
                texts.Add(await fetch(url, cancellationToken).ConfigureAwait(false));
            }

            var parsed = source.Parse(texts);   // all of it must be good before any is kept
            for (var i = 0; i < texts.Count; i++)
            {
                store.SaveList(source.Id, i, texts[i]);
            }

            return state with { CheckedUtc = nowUtc, UpdatedUtc = nowUtc, IssuedUtc = parsed.IssuedUtc, Error = null, Copyright = parsed.Copyright };
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException or InvalidDataException or NotSupportedException or ArgumentException
            || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return state with
            {
                CheckedUtc = nowUtc,
                Error = ex is OperationCanceledException ? "There was no answer in time."
                    : ex is FileNotFoundException or DirectoryNotFoundException ? "The file was not found."
                    : ex is InvalidDataException ? ex.Message : ex.GetBaseException().Message,
            };
        }
    }

    private List<AddressRange>? Load(BlocklistSource source)
    {
        try
        {
            return source.Parse([.. source.Urls.Select((_, i) => File.ReadAllText(store.ListPath(source.Id, i)))]).Ranges;
        }
        catch (Exception ex) when (ex is InvalidDataException or FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(BlocklistSettings))]
[JsonSerializable(typeof(Dictionary<string, BlocklistState>))]
internal sealed partial class BlocklistJson : JsonSerializerContext;
