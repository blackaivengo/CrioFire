using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CrioFire.Core;

/// <summary>The threat blocklist's settings. Off until someone turns it on.</summary>
/// <param name="Exceptions">Addresses and ranges that stay reachable although the list names them.</param>
public sealed record BlocklistSettings(bool Enabled, List<string> Exceptions);

/// <summary>What the service last did about the list.</summary>
/// <param name="CheckedUtc">The last download, also a failed one.</param>
/// <param name="UpdatedUtc">The last good download.</param>
/// <param name="IssuedUtc">When Spamhaus made that list.</param>
/// <param name="Ranges">Address ranges blocked now.</param>
/// <param name="Error">Why the last download was not used; null when it was.</param>
/// <param name="Copyright">The list's own copyright line, which stays with the data.</param>
public sealed record BlocklistState(DateTime? CheckedUtc = null, DateTime? UpdatedUtc = null, DateTime? IssuedUtc = null, int Ranges = 0, string? Error = null, string? Copyright = null);

/// <summary>The threat blocklist as the app and the command line show it.</summary>
public sealed record BlocklistInfo(BlocklistSettings Settings, BlocklistState State);

/// <summary>
/// The Spamhaus DROP list ("Don't Route Or Peer"): networks hijacked or run by criminals, a list
/// kept small and careful enough to block outright. Free for any use, also in products, with
/// credit to The Spamhaus Project. It may not be passed on by us, so every PC gets it from
/// Spamhaus itself, once a day (they ask for no more than once an hour).
/// </summary>
public static class DropList
{
    public const string Source = "Spamhaus DROP";
    public const string Page = "https://www.spamhaus.org/blocklists/do-not-route-or-peer/";
    public const string UrlV4 = "https://www.spamhaus.org/drop/drop_v4.json";
    public const string UrlV6 = "https://www.spamhaus.org/drop/drop_v6.json";

    private const int MaxEntries = 50_000;

    /// <summary>The list covers well under 1% of all IPv4 addresses. One that covers more than this is a mistake, or not the list.</summary>
    private static readonly BigInteger MostIPv4 = BigInteger.One << 28;

    /// <summary>Private, local and multicast networks. An entry that touches one is left out: no list may cut a PC off from its own network.</summary>
    private static readonly AddressRange[] Special = Ranges(
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3");

    private static readonly AddressRange Internet6 = Ranges("2000::/3")[0];

    /// <summary>
    /// Reads one of Spamhaus' files: one JSON object per line, the last one says how many there
    /// are, so half a download is noticed. Throws <see cref="InvalidDataException"/> for anything
    /// that should not be used.
    /// </summary>
    public static (List<AddressRange> Ranges, DateTime IssuedUtc, string? Copyright) Parse(string text, AddressFamily family)
    {
        ArgumentNullException.ThrowIfNull(text);
        var ranges = new List<AddressRange>();
        var entries = 0;
        (DateTime Issued, string? Copyright)? end = null;
        foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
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

                    if (++entries > MaxEntries)
                    {
                        throw new InvalidDataException("The list is far longer than it should be.");
                    }

                    if (family == AddressFamily.InterNetworkV6 ? Internet6.Contains(range.Low) && Internet6.Contains(range.High) : !Special.Any(s => Overlap(s, range)))
                    {
                        ranges.Add(range);
                    }
                }
                else if (e.TryGetProperty("type", out var type) && type.GetString() == "metadata")
                {
                    if (!e.TryGetProperty("records", out var records) || records.GetInt32() != entries)
                    {
                        throw new InvalidDataException("The list is not complete.");
                    }

                    end = (DateTimeOffset.FromUnixTimeSeconds(e.GetProperty("timestamp").GetInt64()).UtcDateTime,
                        e.TryGetProperty("copyright", out var c) ? c.GetString() : null);
                }
            }
            catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException or ArgumentOutOfRangeException)
            {
                throw new InvalidDataException("The answer is not Spamhaus' list.", ex);
            }
        }

        if (end is not { } meta || entries == 0)
        {
            throw new InvalidDataException("The list is not complete.");
        }

        if (family == AddressFamily.InterNetwork && Merge(ranges).Aggregate(BigInteger.Zero, (sum, r) => sum + Number(r.High) - Number(r.Low) + 1) > MostIPv4)
        {
            throw new InvalidDataException("The list would block an implausibly large part of the internet.");
        }

        return (ranges, meta.Issued, meta.Copyright);
    }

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

    private static bool Overlap(AddressRange a, AddressRange b) =>
        a.Family == b.Family && Number(a.Low) <= Number(b.High) && Number(b.Low) <= Number(a.High);

    private static AddressRange[] Ranges(params string[] texts) => [.. texts.Select(t => AddressRange.TryParse(t, out var r) ? r! : throw new ArgumentException(t))];
}

/// <summary>%ProgramData%\criofire\blocklist: the settings, the state and the two downloaded lists.</summary>
public sealed class BlocklistStore(string folder)
{
    private const int MaxExceptions = 500;

    public static string DefaultFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "criofire", "blocklist");

    public string SettingsPath => Path.Combine(folder, "settings.json");

    private string StatePath => Path.Combine(folder, "state.json");

    public string ListPath(AddressFamily family) => Path.Combine(folder, family == AddressFamily.InterNetworkV6 ? "drop_v6.json" : "drop_v4.json");

    public BlocklistSettings Settings()
    {
        var s = Read(SettingsPath, BlocklistJson.Default.BlocklistSettings);
        return s is null ? new BlocklistSettings(false, []) : s with { Exceptions = s.Exceptions ?? [] };
    }

    public BlocklistState State() => Read(StatePath, BlocklistJson.Default.BlocklistState) ?? new BlocklistState();

    public BlocklistInfo Info() => new(Settings(), State());

    public void SetEnabled(bool enabled) => Write(SettingsPath, JsonSerializer.Serialize(Settings() with { Enabled = enabled }, BlocklistJson.Default.BlocklistSettings));

    /// <summary>Adds or removes exceptions: addresses, CIDR blocks or ranges, separated by commas.</summary>
    public void ChangeExceptions(string? addresses, bool add)
    {
        if (!AddressRange.TryParseList(addresses, out var ranges, out var error) || ranges.Count == 0)
        {
            throw new ArgumentException(error ?? "Give an address, e.g. 203.0.113.5 or 203.0.113.0/24.");
        }

        var settings = Settings();
        var names = ranges.Select(r => r.Text).ToHashSet(StringComparer.OrdinalIgnoreCase);
        List<string> kept = [.. settings.Exceptions.Where(x => !names.Contains(x))];
        if (add)
        {
            kept.AddRange(names);
        }

        if (kept.Count > MaxExceptions)
        {
            throw new ArgumentException($"At most {MaxExceptions} exceptions can be kept.");
        }

        Write(SettingsPath, JsonSerializer.Serialize(settings with { Exceptions = kept }, BlocklistJson.Default.BlocklistSettings));
    }

    public void SaveState(BlocklistState state) => Write(StatePath, JsonSerializer.Serialize(state, BlocklistJson.Default.BlocklistState));

    public void SaveList(AddressFamily family, string text) => Write(ListPath(family), text);

    private void Write(string path, string text)
    {
        Directory.CreateDirectory(folder);
        File.WriteAllText(path + ".tmp", text);
        File.Move(path + ".tmp", path, overwrite: true);
    }

    private static T? Read<T>(string path, System.Text.Json.Serialization.Metadata.JsonTypeInfo<T> type)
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
/// Keeps the filtering engine in step with the settings and the list: downloads it when it is a
/// day old, and applies it when it or the settings changed. Without the network the last good list
/// stays in force, but not for longer than two weeks: networks change hands.
/// </summary>
public sealed class BlocklistKeeper(BlocklistStore store, Func<string, CancellationToken, Task<string>> fetch, Action<IReadOnlyList<AddressRange>> apply)
{
    public static readonly TimeSpan UpdateEvery = TimeSpan.FromDays(1);
    public static readonly TimeSpan RetryAfter = TimeSpan.FromHours(1);
    public static readonly TimeSpan TooOld = TimeSpan.FromDays(14);

    private string? _applied;

    /// <summary>One round; the service runs it every few seconds. Returns the state when something changed.</summary>
    public async Task<BlocklistState?> TickAsync(DateTime nowUtc, CancellationToken cancellationToken)
    {
        var settings = store.Settings();
        var state = store.State();
        var before = state;
        if (settings.Enabled && Due(state, nowUtc))
        {
            state = await DownloadAsync(state, nowUtc, cancellationToken).ConfigureAwait(false);
            store.SaveState(state);
        }

        var usable = settings.Enabled && state.UpdatedUtc is { } updated && nowUtc - updated < TooOld;
        var key = usable ? $"{state.UpdatedUtc:O}|{string.Join(',', settings.Exceptions)}" : "off";
        if (key != _applied)
        {
            var ranges = usable ? Load(settings) : [];
            if (ranges is null)
            {
                // A list went missing or was damaged on disk: it is fetched again within the hour.
                state = state with { UpdatedUtc = null };
                (ranges, key) = ([], "off");
            }

            apply(ranges);
            _applied = key;
            state = state with { Ranges = ranges.Count };
            store.SaveState(state);
        }

        return state == before ? null : state;
    }

    private static bool Due(BlocklistState state, DateTime nowUtc) =>
        (state.CheckedUtc is not { } last || nowUtc - last >= RetryAfter || last > nowUtc)
        && (state.UpdatedUtc is not { } updated || nowUtc - updated >= UpdateEvery || updated > nowUtc);

    private async Task<BlocklistState> DownloadAsync(BlocklistState state, DateTime nowUtc, CancellationToken cancellationToken)
    {
        try
        {
            var v4 = await fetch(DropList.UrlV4, cancellationToken).ConfigureAwait(false);
            var v6 = await fetch(DropList.UrlV6, cancellationToken).ConfigureAwait(false);
            var (_, issued, copyright) = DropList.Parse(v4, AddressFamily.InterNetwork);   // both must be good before either is kept
            _ = DropList.Parse(v6, AddressFamily.InterNetworkV6);
            store.SaveList(AddressFamily.InterNetwork, v4);
            store.SaveList(AddressFamily.InterNetworkV6, v6);
            return state with { CheckedUtc = nowUtc, UpdatedUtc = nowUtc, IssuedUtc = issued, Error = null, Copyright = copyright };
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException or InvalidDataException
            || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return state with { CheckedUtc = nowUtc, Error = ex is OperationCanceledException ? "Spamhaus did not answer in time." : ex is InvalidDataException ? ex.Message : ex.GetBaseException().Message };
        }
    }

    private List<AddressRange>? Load(BlocklistSettings settings)
    {
        var exceptions = settings.Exceptions.Select(x => AddressRange.TryParse(x, out var r) ? r : null).OfType<AddressRange>();
        try
        {
            return DropList.ToBlock(
                DropList.Parse(File.ReadAllText(store.ListPath(AddressFamily.InterNetwork)), AddressFamily.InterNetwork).Ranges
                    .Concat(DropList.Parse(File.ReadAllText(store.ListPath(AddressFamily.InterNetworkV6)), AddressFamily.InterNetworkV6).Ranges),
                exceptions);
        }
        catch (Exception ex) when (ex is InvalidDataException or FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(BlocklistSettings))]
[JsonSerializable(typeof(BlocklistState))]
internal sealed partial class BlocklistJson : JsonSerializerContext;
