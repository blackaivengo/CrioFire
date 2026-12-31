using System.Globalization;
using System.Net;

namespace CrioFire.Core;

/// <summary>
/// Blocked and allowed connections from the traffic logs, grouped and filtered for the Activity
/// page: one row per program (or service), direction, protocol, remote address, port and reason.
/// </summary>
/// <param name="Allowed">True for allowed traffic, false for blocked.</param>
/// <param name="Why">For blocked traffic the kind of filter (DefaultBlock, AppRule, NetRule, ServiceRule, Panic);
/// for allowed traffic an <see cref="AllowReason"/> name.</param>
/// <param name="Port">The port that names the service: the remote port outbound, the local port inbound.</param>
/// <param name="Local">Blocked traffic only: the local address and port of the last attempt.</param>
/// <param name="FilterId">Blocked traffic only: the CrioFire filter that blocked it.</param>
public sealed record TrafficItem(
    bool Allowed,
    DateTime FirstUtc,
    DateTime LastUtc,
    string? App,
    string? Service,
    string? Protocol,
    string? Direction,
    string? Remote,
    int Port,
    string? Local,
    string? Why,
    ulong FilterId,
    int Count)
{
    /// <summary>A short label for the reason, e.g. "No rule yet" or "Automatic: Windows services".</summary>
    public string WhyLabel => Allowed ? AllowReasons.Label(Why, Direction) : BlockedLabel(Why);

    public static string BlockedLabel(string? kind) => kind switch
    {
        nameof(FilterKind.DefaultBlock) => "No rule yet (mode)",
        nameof(FilterKind.AppRule) => "Your block rule",
        nameof(FilterKind.NetRule) => "Your port/address rule",
        nameof(FilterKind.ServiceRule) => "Your service rule",
        nameof(FilterKind.DomainAddress) => "Your domain rule",
        nameof(FilterKind.Panic) => "Panic: block all",
        nameof(FilterKind.Blocklist) => "Threat blocklist",
        nameof(FilterKind.Offender) => "Blocked address",
        nameof(FilterKind.Incoming) => "Closed port",
        _ => "Blocked",
    };
}

/// <summary>One page of <see cref="TrafficItem"/>s.</summary>
/// <param name="Total">Rows matching the filter, on all pages.</param>
/// <param name="Connections">Connections in those rows (rows group repeated connections).</param>
public sealed record TrafficPage(int Total, int Connections, int Offset, List<TrafficItem> Items);

/// <summary>What to show: kind, time, text search, reason group, direction, one program or service, paging.</summary>
/// <param name="Kind">blocked, allowed or all.</param>
/// <param name="Why">A reason group: mine (your rules), norule (no rule yet / Learning), automatic (Windows services and kernel),
/// loopback, panic; or null for all.</param>
/// <param name="Sort">recent (default) or count.</param>
public sealed record TrafficFilter(
    string Kind,
    DateTime FromUtc,
    string? Search = null,
    string? Why = null,
    string? Direction = null,
    string? App = null,
    string? Service = null,
    bool IncludeLoopback = false,
    string? Sort = null,
    int Offset = 0,
    int Limit = 100)
{
    public const int MaxLimit = 500;
}

public static class TrafficQuery
{
    public static IReadOnlyList<string> WhyGroups { get; } = ["mine", "norule", "automatic", "loopback", "panic", "threats"];

    public static TrafficPage Run(IEnumerable<LoggedEvent> events, TrafficFilter filter)
    {
        ArgumentNullException.ThrowIfNull(events);
        ArgumentNullException.ThrowIfNull(filter);
        return Page(Group(events, filter.Kind, filter.FromUtc), filter);
    }

    /// <summary>
    /// The slow half: every connection of a kind since a time, grouped into rows, the latest first.
    /// The rows answer any question about that kind and time (<see cref="Page"/>), so they are worth
    /// keeping while someone pages, sorts and searches.
    /// </summary>
    public static List<TrafficItem> Group(IEnumerable<LoggedEvent> events, string kind, DateTime fromUtc)
    {
        ArgumentNullException.ThrowIfNull(events);
        var wantBlocked = kind is "blocked" or "all";
        var wantAllowed = kind is "allowed" or "all";
        var groups = new Dictionary<RowKey, Tally>();
        var remotes = new Dictionary<string, (string Address, int Port)>(StringComparer.Ordinal);
        foreach (var e in events)
        {
            var time = DateTime.SpecifyKind(e.TimeUtc, DateTimeKind.Utc);
            if (time < fromUtc || !(e.Allowed ? wantAllowed : wantBlocked))
            {
                continue;
            }

            var key = Key(e, remotes);
            ref var tally = ref System.Runtime.InteropServices.CollectionsMarshal.GetValueRefOrAddDefault(groups, key, out var known);
            if (!known)
            {
                tally = new Tally(time, time, e.Allowed ? null : e.Local, 0);
            }
            else if (time > tally.Last)
            {
                tally.Last = time;
                tally.Local = e.Allowed ? null : e.Local;
            }
            else if (time < tally.First)
            {
                tally.First = time;
            }

            tally.Count += e.Allowed ? e.Count : 1;
        }

        var rows = new List<TrafficItem>(groups.Count);
        foreach (var (k, t) in groups)
        {
            rows.Add(new TrafficItem(
                k.Allowed, t.First, t.Last, Null(k.App), Null(k.Service), Null(k.Protocol), Null(k.Direction), Null(k.Remote),
                k.Port, t.Local, Null(k.Why), k.FilterId, t.Count));
        }

        rows.Sort(static (a, b) => b.LastUtc != a.LastUtc ? b.LastUtc.CompareTo(a.LastUtc) : b.Count.CompareTo(a.Count));
        return rows;
    }

    /// <summary>The quick half: the page of <paramref name="rows"/> (from <see cref="Group"/>) that <paramref name="filter"/> asks for.</summary>
    public static TrafficPage Page(IReadOnlyList<TrafficItem> rows, TrafficFilter filter)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(filter);
        var words = filter.Search?.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) ?? [];
        var found = new List<TrafficItem>();
        var connections = 0L;
        foreach (var row in rows)
        {
            if (Shown(row, filter, words, row.Local))
            {
                found.Add(row);
                connections += row.Count;
            }
        }

        if (filter.Sort == "count")
        {
            found.Sort(static (a, b) => b.Count != a.Count ? b.Count.CompareTo(a.Count) : b.LastUtc.CompareTo(a.LastUtc));
        }

        var limit = Math.Clamp(filter.Limit, 1, TrafficFilter.MaxLimit);
        var lastPage = found.Count == 0 ? 0 : (found.Count - 1) / limit * limit;
        var offset = Math.Clamp(filter.Offset, 0, lastPage);
        return new TrafficPage(found.Count, (int)Math.Min(connections, int.MaxValue), offset, found.GetRange(offset, Math.Min(limit, found.Count - offset)));
    }

    private readonly record struct RowKey(
        bool Allowed, string App, string Service, string Protocol, string Direction, string Remote, int Port, string Why, ulong FilterId);

    private record struct Tally(DateTime First, DateTime Last, string? Local, int Count);

    /// <summary>Is this reason one of the group's? Groups: mine, norule, automatic, loopback, panic, threats.</summary>
    public static bool InGroup(TrafficItem item, string group)
    {
        ArgumentNullException.ThrowIfNull(item);
        return (group, item.Allowed) switch
        {
            ("mine", false) => item.Why is nameof(FilterKind.AppRule) or nameof(FilterKind.NetRule) or nameof(FilterKind.ServiceRule) or nameof(FilterKind.DomainAddress) or nameof(FilterKind.Incoming),
            ("mine", true) => item.Why is nameof(AllowReason.Rule) or nameof(AllowReason.NetRule) or nameof(AllowReason.ServiceRule),
            ("norule", false) => item.Why == nameof(FilterKind.DefaultBlock),
            ("norule", true) => item.Why == nameof(AllowReason.NoRule),
            ("automatic", true) => item.Why is nameof(AllowReason.WindowsServices) or nameof(AllowReason.WindowsKernel) or nameof(AllowReason.LocalNetwork) or nameof(AllowReason.StayConnected),
            ("loopback", true) => item.Why == nameof(AllowReason.Loopback),
            ("panic", false) => item.Why == nameof(FilterKind.Panic),
            ("threats", false) => item.Why is nameof(FilterKind.Blocklist) or nameof(FilterKind.Offender),
            ("panic", true) => item.Why == nameof(AllowReason.Paused),
            _ => false,
        };
    }

    /// <summary>Is the row one of those the filter asks for? Its times and count do not matter here.</summary>
    internal static bool Shown(TrafficItem row, TrafficFilter filter, string[] words, string? local) =>
        (filter.IncludeLoopback || filter.Why == "loopback" || !(row.Allowed && row.Why == nameof(AllowReason.Loopback)))
        && Matches(row, filter, words, local);

    private static bool Matches(TrafficItem i, TrafficFilter f, string[] words, string? local)
    {
        if (f.Why is { Length: > 0 } group && !InGroup(i, group))
        {
            return false;
        }

        if (f.Direction is "in" or "out" && i.Direction != f.Direction)
        {
            return false;
        }

        if (f.App is { Length: > 0 } app && !string.Equals(i.App, app, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (f.Service is { Length: > 0 } service
            && (i.Service is null || !i.Service.Split(',', StringSplitOptions.TrimEntries).Contains(service, StringComparer.OrdinalIgnoreCase)))
        {
            return false;
        }

        foreach (var word in words)
        {
            var hit = Has(i.App, word) || Has(i.Service, word) || Has(i.Remote, word) || Has(i.Protocol, word)
                || Has(i.WhyLabel, word) || Has(local, word) || i.Port.ToString(CultureInfo.InvariantCulture) == word.TrimStart(':');
            if (!hit)
            {
                return false;
            }
        }

        return true;
    }

    private static bool Has(string? text, string word) => text is not null && text.Contains(word, StringComparison.OrdinalIgnoreCase);

    private static string? Null(string s) => s.Length == 0 ? null : s;

    /// <summary>
    /// Blocked lines carry "address:port" endpoints; allowed lines an address and the service port.
    /// The same few remote addresses come back over and over, so each is taken apart once.
    /// </summary>
    private static RowKey Key(LoggedEvent e, Dictionary<string, (string Address, int Port)> remotes)
    {
        if (e.Allowed)
        {
            return new RowKey(true, e.App ?? string.Empty, e.Service ?? string.Empty, e.Protocol ?? string.Empty, e.Direction ?? string.Empty,
                e.Remote ?? string.Empty, e.Port, e.Reason ?? string.Empty, 0);
        }

        var text = e.Remote ?? string.Empty;
        if (!remotes.TryGetValue(text, out var remote))
        {
            remote = IPEndPoint.TryParse(text, out var r) ? (r.Address.ToString(), r.Port) : (text, 0);
            remotes[text] = remote;
        }

        var port = e.Direction != "in" ? remote.Port : IPEndPoint.TryParse(e.Local ?? string.Empty, out var l) ? l.Port : 0;
        return new RowKey(false, e.App ?? string.Empty, string.Empty, e.Protocol ?? string.Empty, e.Direction ?? string.Empty,
            remote.Address, port, e.Kind ?? string.Empty, e.FilterId);
    }
}

/// <summary>Plain-language facts about a port and a remote address, for the details pane.</summary>
public static class NetworkFacts
{
    private static readonly Dictionary<int, string> Ports = new()
    {
        [20] = "FTP data", [21] = "FTP", [22] = "SSH", [23] = "Telnet", [25] = "SMTP (mail)", [53] = "DNS (name lookups)",
        [67] = "DHCP", [68] = "DHCP", [69] = "TFTP", [80] = "HTTP (web)", [88] = "Kerberos", [110] = "POP3 (mail)",
        [123] = "NTP (time sync)", [135] = "Windows RPC", [137] = "NetBIOS name", [138] = "NetBIOS datagram",
        [139] = "NetBIOS session", [143] = "IMAP (mail)", [161] = "SNMP", [389] = "LDAP", [443] = "HTTPS (web)",
        [445] = "SMB (file sharing)", [465] = "SMTPS (mail)", [500] = "IPsec/IKE", [587] = "SMTP submission (mail)",
        [636] = "LDAPS", [853] = "DNS over TLS", [993] = "IMAPS (mail)", [995] = "POP3S (mail)", [1194] = "OpenVPN",
        [1433] = "SQL Server", [1900] = "SSDP/UPnP (device discovery)", [3306] = "MySQL", [3389] = "Remote Desktop",
        [3478] = "STUN (calls, games)", [4500] = "IPsec NAT-T", [5040] = "Windows CDP", [5222] = "XMPP (chat)",
        [5353] = "mDNS (local discovery)", [5355] = "LLMNR (local name lookups)", [5432] = "PostgreSQL", [5900] = "VNC",
        [7680] = "Delivery Optimization", [8080] = "HTTP (alternate)", [8443] = "HTTPS (alternate)", [51820] = "WireGuard",
    };

    /// <summary>"HTTPS (web)" for 443, or null.</summary>
    public static string? PortName(int port) => Ports.GetValueOrDefault(port);

    /// <summary>Where an address is: this PC, the local network, a link-local address, multicast, or the internet.</summary>
    public static string AddressScope(string? address)
    {
        if (!IPAddress.TryParse(address ?? string.Empty, out var ip))
        {
            return "unknown";
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip))
        {
            return "this PC (loopback)";
        }

        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return b[0] switch
            {
                10 => "local network (private)",
                172 when b[1] is >= 16 and <= 31 => "local network (private)",
                192 when b[1] == 168 => "local network (private)",
                169 when b[1] == 254 => "link-local (this network segment)",
                100 when b[1] is >= 64 and <= 127 => "carrier-grade NAT (shared)",
                >= 224 and <= 239 => "multicast (local discovery)",
                255 => "broadcast",
                _ => "internet",
            };
        }

        if (ip.IsIPv6LinkLocal)
        {
            return "link-local (this network segment)";
        }

        if (ip.IsIPv6Multicast)
        {
            return "multicast (local discovery)";
        }

        return (b[0] & 0xFE) == 0xFC ? "local network (private)" : "internet";
    }
}
