using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace CrioFire.Core;

/// <summary>One thing people sign in to, watched for addresses that keep failing.</summary>
/// <param name="Id">For the command line and the settings file.</param>
/// <param name="Name">Shown, and kept with the addresses it had blocked. Also a <see cref="SignInFailure.Target"/>.</param>
/// <param name="Mail">A mail server.</param>
/// <param name="On">Whether it is protected when nobody set it.</param>
public sealed record Defense(string Id, string Name, bool Mail = false, bool On = true)
{
    public static IReadOnlyList<Defense> All { get; } =
    [
        new("windows", "Windows"),
        new("rdp", "Remote Desktop"),
        new("ssh", "SSH"),
        new("sql", "SQL Server"),
        new("exchange", "Exchange", Mail: true),
        new("hmailserver", "hMailServer", Mail: true),
        new("mailenable", "MailEnable", Mail: true),
        new("smartermail", "SmarterMail", Mail: true),
        new("ftp", "FTP"),
        new("web", "Websites", On: false),   // behind a proxy or a CDN every visitor has the same few addresses
    ];
}

/// <summary>How one <see cref="Defense"/> is set: this many failed sign-ins within this many minutes block an address.</summary>
public sealed record DefenseSetting(string Id, bool On = true, int Failures = OffenderSettings.DefaultFailures, int Minutes = OffenderSettings.DefaultMinutes);

/// <summary>When an address that keeps failing to sign in is blocked, and for how long. Off until someone turns it on.</summary>
/// <param name="Failures">For every defense without its own setting.</param>
/// <param name="Minutes">Likewise.</param>
/// <param name="MailLogs">A folder with a mail server's logs, when they are not where that server usually keeps them.</param>
/// <param name="Defenses">The defenses that were set on their own.</param>
/// <param name="Steps">How many minutes an address is blocked the first time, the second and so on. After the last step it stays blocked until someone unblocks it.</param>
/// <param name="RdpPorts">The ports Remote Desktop is reached on, e.g. "3390"; null: the one Windows uses.</param>
/// <param name="Networks">A whole network is blocked when several of its addresses were.</param>
/// <param name="Accounts">While many addresses attack one account, a single failure on it is enough.</param>
/// <param name="KeepThreats">An address that was blocked because a threat blocklist named it stays blocked, also when the list no longer does.</param>
public sealed record OffenderSettings(
    bool Enabled = false, int Failures = OffenderSettings.DefaultFailures, int Minutes = OffenderSettings.DefaultMinutes, string? MailLogs = null,
    List<DefenseSetting>? Defenses = null, List<int>? Steps = null, bool KeepThreats = true, string? RdpPorts = null, bool Networks = true, bool Accounts = true)
{
    public const int DefaultFailures = 10;
    public const int DefaultMinutes = 10;
    public const int DefaultMailMinutes = 1440;
    public const int MaxSteps = 10;

    /// <summary>5 minutes, 30 minutes, 24 hours; then until unblocked.</summary>
    public static IReadOnlyList<int> DefaultSteps { get; } = [5, 30, 1440];

    public DefenseSetting For(Defense defense)
    {
        ArgumentNullException.ThrowIfNull(defense);
        // Mail servers are tried slowly: once every ten or twenty minutes, all day long.
        return Defenses?.FirstOrDefault(d => d.Id == defense.Id) ?? new DefenseSetting(defense.Id, defense.On, Failures, defense.Mail && Minutes == DefaultMinutes ? DefaultMailMinutes : Minutes);
    }

    /// <summary>The Remote Desktop ports to watch.</summary>
    public IReadOnlyList<int> PortsOfRemoteDesktop() => RemoteDesktop.ParsePorts(RdpPorts) ?? [RemoteDesktop.PortInUse() ?? RemoteDesktop.UsualPort];

    /// <summary>The same settings with one defense set on its own.</summary>
    public OffenderSettings With(DefenseSetting setting)
    {
        ArgumentNullException.ThrowIfNull(setting);
        return this with { Defenses = [.. (Defenses ?? []).Where(d => d.Id != setting.Id), setting] };
    }

    /// <summary>When a block ends that is the address's <paramref name="times"/>th; null: not by itself.</summary>
    public DateTime? Until(int times, DateTime nowUtc) =>
        (Steps ?? DefaultSteps) is var steps && times <= steps.Count ? nowUtc.AddMinutes(steps[Math.Max(times, 1) - 1]) : null;

    /// <summary>Why these settings can't be used; null when they can.</summary>
    public string? Problem()
    {
        foreach (var (failures, minutes) in (Defenses ?? []).Select(d => (d.Failures, d.Minutes)).Prepend((Failures, Minutes)))
        {
            if (failures is < 2 or > 1000)
            {
                return "Block after 2 to 1000 failed sign-ins.";
            }

            if (minutes is < 1 or > 1440)
            {
                return "Count failed sign-ins over 1 to 1440 minutes.";
            }
        }

        return Defenses?.FirstOrDefault(d => Defense.All.All(a => a.Id != d.Id)) is { } unknown ? $"There is no '{unknown.Id}' to protect. Known are: {string.Join(", ", Defense.All.Select(d => d.Id))}."
            : Steps is not null && (Steps.Count > MaxSteps || Steps.Any(m => m is < 1 or > 525_600)) ? $"Give up to {MaxSteps} steps of 1 to 525600 minutes."
            : RdpPorts is not null && RemoteDesktop.ParsePorts(RdpPorts) is null ? "Give the Remote Desktop port as a number from 1 to 65535, several with commas in between."
            : MailLogs is not null && (MailLogs.Length < 4 || !char.IsAsciiLetter(MailLogs[0]) || MailLogs[1] != ':' || MailLogs[2] is not ('\\' or '/')) ? "Give the log folder's full path on this PC, e.g. D:\\Mail\\Logs."
            : null;
    }
}

/// <summary>An address that was blocked. Kept after its time is up, so the next block is longer, until someone removes it.</summary>
/// <param name="Address">An IPv4 address, or an IPv6 /64: one attacker has all of it.</param>
/// <param name="SinceUtc">When it was blocked last.</param>
/// <param name="UntilUtc">When that ends; null: when someone unblocks it.</param>
/// <param name="Reason">What it attacked (<see cref="Defense.Name"/>), or how else it came here.</param>
/// <param name="Failures">Failed sign-ins that led to blocks, all together.</param>
/// <param name="Times">How often it was blocked.</param>
/// <param name="Source">One of the constants here.</param>
/// <param name="Attempts">Connections stopped since.</param>
/// <param name="LastUtc">The last of them.</param>
public sealed record Offender(
    string Address, DateTime SinceUtc, DateTime? UntilUtc, string Reason, int Failures,
    int Times = 1, DateTime? FirstUtc = null, string Source = Offender.SignIn, int Attempts = 0, DateTime? LastUtc = null)
{
    /// <summary>It kept failing to sign in.</summary>
    public const string SignIn = "signin";

    /// <summary>A threat blocklist named it.</summary>
    public const string Threat = "threat";

    /// <summary>Someone blocked it by hand.</summary>
    public const string Manual = "manual";

    public const string ThreatReason = "Threat blocklist";
    public const string ManualReason = "Blocked by hand";

    /// <summary>Failed to sign in; to what was not kept.</summary>
    public const string SignInReason = "Failed sign-ins";

    public bool BlockedAt(DateTime nowUtc) => UntilUtc is not { } until || until > nowUtc;
}

/// <param name="MailServers">Mail servers whose text logs are followed.</param>
/// <param name="BlockedNow">Addresses blocked at this moment.</param>
/// <param name="Kept">All addresses in the list, those whose time is up included.</param>
/// <param name="RdpPort">The port Windows' Remote Desktop uses now.</param>
public sealed record OffenderInfo(OffenderSettings Settings, List<string> MailServers, int BlockedNow = 0, int Kept = 0, int? RdpPort = null);

/// <summary>Which addresses to show.</summary>
/// <param name="State">now (blocked), forever (until someone unblocks them), ended (their time is up), or null for all.</param>
/// <param name="Source">See <see cref="Offender.Source"/>; null for all.</param>
/// <param name="Sort">address, reason, times, failures, attempts, first, until or since (the default).</param>
public sealed record OffenderFilter(string? State = null, string? Source = null, string? Search = null, string? Sort = null, bool Descending = true, int Offset = 0, int Limit = 50);

/// <param name="Total">Addresses the filter finds, on all pages.</param>
public sealed record OffenderPage(int Total, int Offset, List<Offender> Items);

/// <summary>One failed sign-in from another computer.</summary>
/// <param name="Target">What it tried to sign in to: the name of a <see cref="Defense"/>.</param>
public sealed record SignInFailure(IPAddress Address, string Target)
{
    /// <summary>Whose account, where the log says so. The attacker's own words: only compared with each other, never shown.</summary>
    public string? Account { get; init; }

    /// <summary>When it happened, where the log says so.</summary>
    public DateTime? AtUtc { get; init; }

    /// <summary>The event logs that record sign-ins with the other computer's address: name and query.</summary>
    public static IReadOnlyList<(string Log, string Query)> Logs { get; } =
    [
        ("Security", "*[System[EventID=4625]]"),
        (RemoteDesktop.ConnectionLog, RemoteDesktop.ConnectionQuery),   // failed ones, and connections
        (RemoteDesktop.SignInLog, RemoteDesktop.SignInQuery),   // successful ones, see RemoteDesktop
        ("OpenSSH/Operational", "*[System[EventID=4]]"),
        ("Application", "*[System[EventID=18456 or EventID=1035]]"),   // SQL Server, Exchange
    ];

    /// <summary>
    /// Reads an event; null when it is not a failed sign-in from an address. User names in these
    /// events are the attacker's own words: only what the system wrote itself is believed, so nobody
    /// can have somebody else's address blocked.
    /// </summary>
    public static SignInFailure? Parse(string xml)
    {
        XElement e;
        try
        {
            e = XElement.Parse(xml);
        }
        catch (XmlException)
        {
            return null;
        }

        var ns = e.Name.Namespace;
        var system = e.Element(ns + "System");
        var provider = (string?)system?.Element(ns + "Provider")?.Attribute("Name") ?? string.Empty;
        var id = system?.Element(ns + "EventID")?.Value;
        var data = e.Element(ns + "EventData")?.Elements(ns + "Data").ToList() ?? [];
        string? Field(string name) => data.FirstOrDefault(d => (string?)d.Attribute("Name") == name)?.Value;
        return (id, provider) switch
        {
            ("4625", "Microsoft-Windows-Security-Auditing") => Create(Field("IpAddress"), Field("LogonType") == "10" ? "Remote Desktop" : "Windows", Field("TargetUserName")),
            ("140", "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS") => Create(Field("IPString"), "Remote Desktop"),
            ("4", "OpenSSH") => Create(Match(@"^(?:sshd[^:]*: )?Failed \S+ for .* from (\S+) port \d+(?: ssh2)?(?:: \S+ \S+)?$", Field("payload")), "SSH", Match(@"^(?:sshd[^:]*: )?Failed \S+ for (?:invalid user )?(.*) from \S+ port ", Field("payload"))),
            // Only a wrong user name or password: other errors here are Exchange servers failing to trust each other.
            ("1035", "MSExchangeTransport" or "MSExchangeFrontEndTransport") when data.Count >= 4 && data[0].Value == "LogonDenied" => Create(data[3].Value, "Exchange"),
            ("18456", _) when provider == "MSSQLSERVER" || provider.StartsWith("MSSQL$", StringComparison.Ordinal) =>
                Create(Match(@"\[CLIENT: ([^\]\s]+)\]\s*$", data.Count > 0 ? data.Where(d => d.Value.Length > 0).LastOrDefault()?.Value : null), "SQL Server", data.Count > 0 ? data[0].Value : null),
            _ => null,
        };
    }

    private static string? Match(string pattern, string? text) =>
        text is not null && Regex.Match(text, pattern, RegexOptions.Singleline | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)) is { Success: true } m ? m.Groups[1].Value : null;

    private static SignInFailure? Create(string? address, string target, string? account = null) =>
        IPAddress.TryParse(address, out var ip) ? new SignInFailure(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip, target) { Account = account } : null;
}

/// <summary>Counts failed sign-ins per address. In memory; a flood of different addresses can't make it grow without limit.</summary>
public sealed class OffenderTracker
{
    private const int MaxTracked = 20_000;

    private readonly Dictionary<string, List<DateTime>> _failures = new(StringComparer.Ordinal);

    public int Tracked => _failures.Count;

    /// <summary>What is counted and blocked for an address: itself, or its /64 network for IPv6. Null for addresses that are not on the internet.</summary>
    public static AddressRange? Subject(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var text = address.AddressFamily == AddressFamily.InterNetworkV6 ? $"{new IPAddress([.. address.GetAddressBytes()[..8], .. new byte[8]])}/64" : address.ToString();
        return AddressRange.TryParse(text, out var range) && range is not null && BlocklistParser.OnInternet(range) ? range : null;
    }

    /// <summary>Counts one failure; returns how many there were when the address has now failed too often. Each defense counts for itself.</summary>
    /// <param name="atUtc">When it happened, if not now.</param>
    public int? Observe(string subject, string target, DefenseSetting setting, DateTime nowUtc, DateTime? atUtc = null)
    {
        ArgumentNullException.ThrowIfNull(setting);
        var key = subject + "|" + target;
        var since = nowUtc - TimeSpan.FromMinutes(setting.Minutes);
        if (!_failures.TryGetValue(key, out var times))
        {
            if (_failures.Count >= MaxTracked)
            {
                Forget(since);
                if (_failures.Count >= MaxTracked)
                {
                    _failures.Remove(_failures.MinBy(f => f.Value.Count == 0 ? DateTime.MinValue : f.Value[^1]).Key);
                }
            }

            _failures[key] = times = [];
        }

        times.RemoveAll(t => t <= since || t > nowUtc);
        if (atUtc is not { } at || at > nowUtc)
        {
            times.Add(nowUtc);
        }
        else if (at > since)
        {
            times.Add(at);
        }
        if (times.Count < setting.Failures)
        {
            if (times.Count == 0)
            {
                _failures.Remove(key);
            }

            return null;
        }

        _failures.Remove(key);
        return times.Count;
    }

    /// <summary>Someone signed in after all: the failures before were typing mistakes.</summary>
    public void Forgive(string subject, string target) => _failures.Remove(subject + "|" + target);

    /// <summary>Drops addresses that have not failed since then.</summary>
    public void Forget(DateTime sinceUtc)
    {
        foreach (var quiet in _failures.Where(f => f.Value.Count == 0 || f.Value[^1] <= sinceUtc).Select(f => f.Key).ToList())
        {
            _failures.Remove(quiet);
        }
    }
}

/// <summary>
/// Finds accounts that many addresses attack together, each of them too seldom to stand out. In
/// memory, with an upper limit; names are kept as a hash.
/// </summary>
public sealed class TargetedAccounts
{
    /// <summary>So many addresses failing on one account within a day are an attack.</summary>
    public const int Attackers = 10;

    private const int MaxAccounts = 5_000;
    private static readonly TimeSpan Day = TimeSpan.FromDays(1);

    private readonly Dictionary<string, Dictionary<string, DateTime>> _seen = new(StringComparer.Ordinal);

    /// <summary>Notes a failure; true when the account is under attack from many addresses.</summary>
    public bool Observe(string subject, SignInFailure failure, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(failure);
        // Mail servers often don't say whose account it was (or refuse before a name was given). Those
        // count together. Not for Remote Desktop: there it would be the administrator's own mistake.
        if (string.IsNullOrWhiteSpace(failure.Account) && Defense.All.All(d => d.Name != failure.Target || !d.Mail))
        {
            return false;
        }

        var at = failure.AtUtc is { } t && t < nowUtc ? t : nowUtc;
        if (nowUtc - at > Day)
        {
            return false;
        }

        // "INFO@Example.com" and "info" are the same mailbox to an attacker.
        var name = (failure.Account ?? string.Empty).Trim().ToUpperInvariant();
        name = name[(name.LastIndexOf('\\') + 1)..].Split('@')[0];
        var key = failure.Target + "|" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(name)));
        if (!_seen.TryGetValue(key, out var from))
        {
            if (_seen.Count >= MaxAccounts)
            {
                foreach (var quiet in _seen.Where(s => s.Value.Values.All(v => nowUtc - v > Day)).Select(s => s.Key).ToList())
                {
                    _seen.Remove(quiet);
                }

                if (_seen.Count >= MaxAccounts)
                {
                    _seen.Remove(_seen.MinBy(s => s.Value.Values.Max()).Key);
                }
            }

            _seen[key] = from = new Dictionary<string, DateTime>(StringComparer.Ordinal);
        }

        if (from.Count < Attackers * 4 || from.ContainsKey(subject))
        {
            from[subject] = at;
        }

        if (from.Count < Attackers)
        {
            return false;
        }

        foreach (var old in from.Where(f => nowUtc - f.Value > Day).Select(f => f.Key).ToList())
        {
            from.Remove(old);
        }

        return from.Count >= Attackers;
    }
}

/// <summary>
/// %ProgramData%\criofire\offenders: the settings, and every address that was blocked. The list is
/// held in memory; the service uses one store (<see cref="Default"/>) for the firewall and for questions.
/// </summary>
public sealed class OffenderStore(string folder)
{
    /// <summary>The most addresses kept. When there are more, those not blocked at the moment make room first.</summary>
    public const int MaxKept = 20_000;

    /// <summary>Counters may wait this long before they are written.</summary>
    private static readonly TimeSpan WriteEvery = TimeSpan.FromSeconds(10);

    private const int MaxSeen = 10_000;

    private readonly Lock _gate = new();
    private readonly System.Collections.Concurrent.ConcurrentQueue<(string Address, bool Threat)> _seen = new();
    private Dictionary<string, Offender>? _list;
    private Dictionary<string, DateTime>? _forgiven;
    private bool _unsaved;
    private DateTime _writtenUtc;

    public static string DefaultFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "criofire", "offenders");

    public static OffenderStore Default { get; } = new(DefaultFolder);

    private string SettingsPath => Path.Combine(folder, "settings.json");

    private string BlockedPath => Path.Combine(folder, "blocked.json");

    /// <summary>There once the history was looked through: see <see cref="AddFromHistory"/>.</summary>
    private string HistoryPath => Path.Combine(folder, "history.txt");

    private string ForgivenPath => Path.Combine(folder, "forgiven.json");

    private string MailPath => Path.Combine(folder, "mail.json");

    /// <summary>Goes up when an address comes, goes or changes its time: the firewall has to follow.</summary>
    public int Version { get; private set; }

    public OffenderSettings Settings() => JsonFile.Read(SettingsPath, OffenderJson.Default.OffenderSettings) is { } s && s.Problem() is null ? s : new OffenderSettings();

    public void Save(OffenderSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (settings.Problem() is { } problem)
        {
            throw new ArgumentException(problem);
        }

        JsonFile.Write(SettingsPath, JsonSerializer.Serialize(settings, OffenderJson.Default.OffenderSettings));
    }

    /// <summary>Every address in the list.</summary>
    public List<Offender> All()
    {
        lock (_gate)
        {
            return [.. List().Values];
        }
    }

    public Offender? Find(string address)
    {
        lock (_gate)
        {
            return List().GetValueOrDefault(address);
        }
    }

    /// <summary>Adds an address, or replaces what was known about it.</summary>
    public void Put(Offender offender, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(offender);
        lock (_gate)
        {
            var list = List();
            list[offender.Address] = offender;
            if (list.Count > MaxKept)
            {
                var room = list.Values.Where(o => o.Address != offender.Address)
                    .OrderBy(o => o.Source == Offender.Manual).ThenBy(o => o.BlockedAt(nowUtc)).ThenBy(o => o.LastUtc > o.SinceUtc ? o.LastUtc : o.SinceUtc).First();
                list.Remove(room.Address);
            }

            Version++;
            _unsaved = true;
        }
    }

    /// <summary>Takes addresses off the list: they can connect again, and start over if they fail again. Returns those that were on it.</summary>
    public List<Offender> Unblock(string? addresses)
    {
        var ranges = Ranges(addresses);
        lock (_gate)
        {
            var list = List();
            List<Offender> gone = [.. list.Values.Where(o => AddressRange.TryParse(o.Address, out var r) && ranges.Any(x => BlocklistParser.Overlap(x, r!)))];
            var now = DateTime.UtcNow;
            var forgiven = Forgiven();
            foreach (var offender in gone)
            {
                list.Remove(offender.Address);
                forgiven[offender.Address] = now;
            }

            if (gone.Count > 0)
            {
                foreach (var old in forgiven.Where(f => now - f.Value > TimeSpan.FromDays(2)).Select(f => f.Key).ToList())
                {
                    forgiven.Remove(old);   // no failure that old is counted any more
                }

                Version++;
                Write();
                JsonFile.Write(ForgivenPath, JsonSerializer.Serialize(forgiven, OffenderJson.Default.DictionaryStringDateTime));
            }

            return gone;
        }
    }

    /// <summary>Failures of an address up to this time are dealt with: they led to its last block, or it was unblocked since.</summary>
    internal DateTime SettledUtc(string address)
    {
        lock (_gate)
        {
            var blocked = List().GetValueOrDefault(address)?.SinceUtc ?? DateTime.MinValue;
            var forgiven = Forgiven().GetValueOrDefault(address);
            return blocked > forgiven ? blocked : forgiven;
        }
    }

    private Dictionary<string, DateTime> Forgiven() => _forgiven ??= JsonFile.Read(ForgivenPath, OffenderJson.Default.DictionaryStringDateTime) ?? [];

    /// <summary>Blocks addresses until someone unblocks them; those on the list already keep their history. Returns how many.</summary>
    public int Block(string? addresses, DateTime nowUtc)
    {
        var ranges = Ranges(addresses);
        if (ranges.FirstOrDefault(r => !BlocklistParser.OnInternet(r)) is { } own)
        {
            throw new ArgumentException($"{own.Text} is not an address on the internet. To block a computer in your own network, make a network rule.");
        }

        lock (_gate)
        {
            foreach (var range in ranges)
            {
                Put(Find(range.Text) is { } known
                    ? known with { UntilUtc = null, Source = SharedAddresses.Contain(range) ? Offender.Manual : known.Source }   // see DropShared
                    : new Offender(range.Text, nowUtc, null, Offender.ManualReason, 0, FirstUtc: nowUtc, Source: Offender.Manual), nowUtc);
            }

            Write();
        }

        return ranges.Count;
    }

    /// <summary>
    /// Takes addresses off that many people share and that were not blocked by hand: versions up to
    /// 0.1.0-rc.11 could block them. Returns how many.
    /// </summary>
    internal int DropShared()
    {
        lock (_gate)
        {
            var list = List();
            List<string> shared = [.. list.Values.Where(o => o.Source != Offender.Manual && SharedAddresses.Contain(o.Address)).Select(o => o.Address)];
            shared.ForEach(a => list.Remove(a));
            if (shared.Count > 0)
            {
                Version++;
                _unsaved = true;
            }

            return shared.Count;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _list = [];
            Version++;
            Write();
        }
    }

    /// <summary>A connection with a listed or blocked address was stopped. Quick: only noted here.</summary>
    /// <param name="threat">A threat blocklist stopped it.</param>
    public void Seen(IPAddress address, bool threat)
    {
        if (_seen.Count < MaxSeen && OffenderTracker.Subject(address) is { } subject)
        {
            _seen.Enqueue((subject.Text, threat));
        }
    }

    /// <summary>Counts what <see cref="Seen"/> noted, and puts addresses a threat blocklist stopped on the list when they are to stay.</summary>
    internal void TakeSeen(bool keepThreats, Func<string, bool> allowed, DateTime nowUtc)
    {
        lock (_gate)
        {
            while (_seen.TryDequeue(out var seen))
            {
                if (List().TryGetValue(seen.Address, out var known))
                {
                    List()[seen.Address] = known with { Attempts = known.Attempts + 1, LastUtc = nowUtc };
                    _unsaved = true;
                }
                else if (seen.Threat && keepThreats && !allowed(seen.Address))
                {
                    Put(new Offender(seen.Address, nowUtc, null, Offender.ThreatReason, 0, FirstUtc: nowUtc, Source: Offender.Threat, Attempts: 1, LastUtc: nowUtc), nowUtc);
                }
            }
        }
    }

    /// <summary>
    /// Once: puts the addresses on the list that were blocked before CrioFire kept one, from the
    /// history of blocked connections. Returns how many.
    /// </summary>
    public int AddFromHistory(Func<IEnumerable<LoggedEvent>> history, Func<string, bool> allowed, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(history);
        ArgumentNullException.ThrowIfNull(allowed);
        if (File.Exists(HistoryPath))
        {
            return 0;
        }

        var keepThreats = Settings().KeepThreats;
        var found = new Dictionary<string, (bool Threat, DateTime First, DateTime Last, int Count)>(StringComparer.Ordinal);
        foreach (var e in history())
        {
            if (e.Allowed || e.Kind is not (nameof(FilterKind.Blocklist) or nameof(FilterKind.Offender))
                || !IPEndPoint.TryParse(e.Remote ?? string.Empty, out var remote) || OffenderTracker.Subject(remote.Address) is not { } subject)
            {
                continue;
            }

            var threat = e.Kind == nameof(FilterKind.Blocklist);
            var time = DateTime.SpecifyKind(e.TimeUtc, DateTimeKind.Utc);
            found[subject.Text] = found.TryGetValue(subject.Text, out var f)
                ? (f.Threat || threat, time < f.First ? time : f.First, time > f.Last ? time : f.Last, f.Count + 1)
                : (threat, time, time, 1);
        }

        var added = 0;
        lock (_gate)
        {
            foreach (var (address, f) in found)
            {
                if (List().ContainsKey(address) || allowed(address) || (f.Threat && !keepThreats))
                {
                    continue;
                }

                // The versions before blocked failed sign-ins for a day.
                Put(f.Threat
                    ? new Offender(address, f.First, null, Offender.ThreatReason, 0, FirstUtc: f.First, Source: Offender.Threat, Attempts: f.Count, LastUtc: f.Last)
                    : new Offender(address, f.First, f.First.AddDays(1), Offender.SignInReason, 0, FirstUtc: f.First, Attempts: f.Count, LastUtc: f.Last), nowUtc);
                added++;
            }

            if (added > 0)
            {
                Write();
            }
        }

        File.WriteAllText(HistoryPath, "The history of blocked connections was looked through for addresses to put on the list.\n");
        return added;
    }

    /// <summary>Writes the list when it changed: at once, or every now and then.</summary>
    public void Flush(DateTime nowUtc, bool now = false)
    {
        lock (_gate)
        {
            if (_unsaved && (now || nowUtc - _writtenUtc >= WriteEvery || nowUtc < _writtenUtc))
            {
                Write();
                _writtenUtc = nowUtc;
            }
        }
    }

    public OffenderPage Page(OffenderFilter filter, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(filter);
        var words = filter.Search?.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) ?? [];
        List<Offender> found = [.. All().Where(o =>
            (filter.State switch { "now" => o.BlockedAt(nowUtc), "forever" => o.UntilUtc is null, "ended" => !o.BlockedAt(nowUtc), _ => true })
            && (filter.Source is not { Length: > 0 } source || o.Source == source)
            && words.All(w => o.Address.Contains(w, StringComparison.OrdinalIgnoreCase) || o.Reason.Contains(w, StringComparison.OrdinalIgnoreCase)))];
        Comparison<Offender> order = filter.Sort switch
        {
            "address" => (a, b) => string.CompareOrdinal(AddressKey(a.Address), AddressKey(b.Address)),
            "reason" => (a, b) => string.CompareOrdinal(a.Reason, b.Reason),
            "times" => (a, b) => a.Times.CompareTo(b.Times),
            "failures" => (a, b) => a.Failures.CompareTo(b.Failures),
            "attempts" => (a, b) => a.Attempts.CompareTo(b.Attempts),
            "first" => (a, b) => (a.FirstUtc ?? a.SinceUtc).CompareTo(b.FirstUtc ?? b.SinceUtc),
            "until" => (a, b) => (a.UntilUtc ?? DateTime.MaxValue).CompareTo(b.UntilUtc ?? DateTime.MaxValue),
            _ => (a, b) => a.SinceUtc.CompareTo(b.SinceUtc),
        };
        found.Sort((a, b) => (filter.Descending ? order(b, a) : order(a, b)) is var first and not 0 ? first : string.CompareOrdinal(a.Address, b.Address));
        var limit = Math.Clamp(filter.Limit, 1, 500);
        var offset = Math.Clamp(filter.Offset, 0, found.Count == 0 ? 0 : (found.Count - 1) / limit * limit);
        return new OffenderPage(found.Count, offset, found.GetRange(offset, Math.Min(limit, found.Count - offset)));
    }

    public void SaveMailServers(List<string> servers) => JsonFile.Write(MailPath, JsonSerializer.Serialize(servers, OffenderJson.Default.ListString));

    public OffenderInfo Info(DateTime nowUtc)
    {
        var all = All();
        return new(Settings(), JsonFile.Read(MailPath, OffenderJson.Default.ListString) ?? [], all.Count(o => o.BlockedAt(nowUtc)), all.Count, RemoteDesktop.PortInUse());
    }

    /// <summary>Addresses in the order of their numbers, IPv4 first.</summary>
    private static string AddressKey(string address) =>
        IPAddress.TryParse(address.Split('/', '-')[0], out var ip) ? (ip.AddressFamily == AddressFamily.InterNetwork ? "4" : "6") + Convert.ToHexString(ip.GetAddressBytes()) : address;

    private static List<AddressRange> Ranges(string? addresses) =>
        AddressRange.TryParseList(addresses, out var ranges, out var error) && ranges.Count > 0 ? [.. ranges]
            : throw new ArgumentException(error ?? "Give the address, e.g. 203.0.113.5.");

    private Dictionary<string, Offender> List()
    {
        if (_list is null)
        {
            var list = new Dictionary<string, Offender>(StringComparer.OrdinalIgnoreCase);
            foreach (var offender in JsonFile.ReadToChange(BlockedPath, OffenderJson.Default.ListOffender) ?? [])
            {
                list[offender.Address] = offender;
            }

            _list = list;
        }

        return _list;
    }

    private void Write()
    {
        JsonFile.Write(BlockedPath, JsonSerializer.Serialize([.. List().Values], OffenderJson.Default.ListOffender));
        _unsaved = false;
    }
}

/// <summary>Turns failed sign-ins into blocks that get longer each time, and keeps the firewall as the list says.</summary>
/// <param name="apply">Blocks these: the first for incoming connections only, the second both ways.</param>
public sealed class OffenderKeeper(OffenderStore store, Func<IReadOnlyList<AddressRange>> exceptions, Action<IReadOnlyList<AddressRange>, IReadOnlyList<AddressRange>> apply)
{
    /// <summary>So many blocked addresses of one network within a week, and the whole network is blocked.</summary>
    public const int NetworkAfter = 5;

    private static readonly TimeSpan Week = TimeSpan.FromDays(7);

    private readonly OffenderTracker _tracker = new();
    private readonly TargetedAccounts _targeted = new();
    private readonly Dictionary<string, DateTime> _signedIn = new(StringComparer.Ordinal);
    private string? _judged;
    private string? _applied;
    private bool _started;
    private DateTime _nextEnd = DateTime.MaxValue;

    /// <summary>Someone signed in to Remote Desktop from this address.</summary>
    public void SignedIn(string subject)
    {
        _tracker.Forgive(subject, RemoteDesktop.Name);
        _signedIn[subject] = DateTime.UtcNow;
    }

    /// <summary>The network an address belongs to: the last number of an IPv4 address left open, or an IPv6 /48 (often one customer's).</summary>
    public static string? NetworkOf(string subject)
    {
        ArgumentNullException.ThrowIfNull(subject);
        return !IPAddress.TryParse(subject.Split('/')[0], out var ip) || (subject.Contains('/', StringComparison.Ordinal) && ip.AddressFamily == AddressFamily.InterNetwork) ? null
            : ip.AddressFamily == AddressFamily.InterNetwork ? $"{new IPAddress([.. ip.GetAddressBytes()[..3], 0])}/24"
            : subject.EndsWith("/64", StringComparison.Ordinal) ? $"{new IPAddress([.. ip.GetAddressBytes()[..6], .. new byte[10]])}/48" : null;
    }

    /// <summary>Blocks the network of an address that was just blocked, when it is one of several there. Null: not (yet).</summary>
    private Offender? BlockNetwork(Offender latest, OffenderSettings settings, Func<string, bool> allowed, DateTime nowUtc)
    {
        if (NetworkOf(latest.Address) is not { } network || allowed(network) || !AddressRange.TryParse(network, out var range) || range is null)
        {
            return null;
        }

        var known = store.Find(network);
        var there = store.All().Where(o => o.Source == Offender.SignIn && nowUtc - o.SinceUtc < Week && NetworkOf(o.Address) == network).ToList();
        if (known?.BlockedAt(nowUtc) == true || there.Count < NetworkAfter
            || _signedIn.Any(s => nowUtc - s.Value < Week && AddressRange.TryParse(s.Key, out var r) && BlocklistParser.Overlap(range, r!)))   // someone of ours is there too
        {
            return null;
        }

        // Several addresses are no typing mistake: it starts with the longest time.
        var times = (known?.Times ?? 0) + 1;
        var offender = new Offender(network, nowUtc, settings.Until(times - 1 + Math.Max(1, (settings.Steps ?? OffenderSettings.DefaultSteps).Count), nowUtc), latest.Reason,
            there.Sum(o => o.Failures), times, known?.FirstUtc ?? nowUtc, Offender.SignIn, known?.Attempts ?? 0, known?.LastUtc);
        store.Put(offender, nowUtc);
        return offender;
    }

    /// <summary>One round; returns the addresses that were blocked in it.</summary>
    public IReadOnlyList<Offender> Tick(IEnumerable<SignInFailure> failures, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(failures);
        var settings = store.Settings();
        var allowed = exceptions();
        bool Allowed(string address) => AddressRange.TryParse(address, out var r) && allowed.Any(x => BlocklistParser.Overlap(x, r!));
        bool Spared(string address) => SharedAddresses.Contain(address) || Allowed(address);   // never by itself
        if (!_started)
        {
            store.DropShared();
            _started = true;
        }

        var added = new List<Offender>();
        store.TakeSeen(settings.KeepThreats, Spared, nowUtc);
        if (settings.Enabled)
        {
            foreach (var failure in failures)
            {
                if (Defense.All.FirstOrDefault(d => d.Name == failure.Target) is { } defense && settings.For(defense) is { On: true } setting
                    && OffenderTracker.Subject(failure.Address) is { } subject
                    && !(failure.AtUtc is { } at && at <= store.SettledUtc(subject.Text))   // read again after a restart: led to a block already, or was forgiven
                    && _tracker.Observe(subject.Text, failure.Target, _targeted.Observe(subject.Text, failure, nowUtc) && settings.Accounts ? setting with { Failures = 1 } : setting, nowUtc, failure.AtUtc) is { } count && !Spared(subject.Text))
                {
                    var known = store.Find(subject.Text);
                    if (known?.BlockedAt(nowUtc) == true)
                    {
                        continue;   // tried before it was blocked, read after
                    }

                    var times = known is null ? 1 : known.Times + 1;
                    var offender = new Offender(subject.Text, nowUtc, settings.Until(times, nowUtc), failure.Target, (known?.Failures ?? 0) + count,
                        times, known?.FirstUtc ?? known?.SinceUtc ?? nowUtc, Offender.SignIn, known?.Attempts ?? 0, known?.LastUtc);
                    store.Put(offender, nowUtc);
                    added.Add(offender);
                    if (settings.Networks && BlockNetwork(offender, settings, Spared, nowUtc) is { } network)
                    {
                        added.Add(network);
                    }
                }
            }

            _tracker.Forget(nowUtc - TimeSpan.FromMinutes(Math.Max(settings.Minutes, OffenderSettings.DefaultMailMinutes)));
        }

        // Which addresses are blocked now changes with the list, the settings, the exceptions, and when a time is up.
        var judged = $"{store.Version}|{settings.Enabled}|{settings.KeepThreats}|{string.Join(',', allowed.Select(a => a.Text))}";
        if (judged != _judged || nowUtc >= _nextEnd)
        {
            List<Offender> blocked = [.. store.All().Where(o => o.BlockedAt(nowUtc) && !Allowed(o.Address)
                && (o.Source switch { Offender.SignIn => settings.Enabled, Offender.Threat => settings.KeepThreats, _ => true }))];
            var key = string.Join(',', blocked.Select(o => o.Source + o.Address).Order(StringComparer.Ordinal));
            if (key != _applied)
            {
                List<AddressRange> Of(bool signIn) => BlocklistParser.ToBlock(
                    blocked.Where(o => o.Source == Offender.SignIn == signIn).Select(o => AddressRange.TryParse(o.Address, out var r) ? r : null).OfType<AddressRange>(), []);
                apply(Of(signIn: true), Of(signIn: false));
                _applied = key;
            }

            _judged = judged;
            _nextEnd = blocked.Min(o => o.UntilUtc) ?? DateTime.MaxValue;
        }

        store.Flush(nowUtc, now: added.Count > 0);
        return added;
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(OffenderSettings))]
[JsonSerializable(typeof(List<Offender>))]
[JsonSerializable(typeof(List<string>))]
[JsonSerializable(typeof(Dictionary<string, DateTime>))]
internal sealed partial class OffenderJson : JsonSerializerContext;
