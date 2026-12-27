using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace CrioFire.Core;

/// <summary>When an address that keeps failing to sign in is blocked. Off until someone turns it on.</summary>
/// <param name="Failures">This many failed sign-ins...</param>
/// <param name="Minutes">...within this many minutes...</param>
/// <param name="Hours">...block the address for this many hours.</param>
/// <param name="MailLogs">A folder with a mail server's logs, when they are not where that server usually keeps them.</param>
public sealed record OffenderSettings(bool Enabled = false, int Failures = 10, int Minutes = 10, int Hours = 24, string? MailLogs = null)
{
    /// <summary>Why these settings can't be used; null when they can.</summary>
    public string? Problem() =>
        Failures is < 3 or > 1000 ? "Block after 3 to 1000 failed sign-ins."
        : Minutes is < 1 or > 1440 ? "Count failed sign-ins over 1 to 1440 minutes."
        : Hours is < 1 or > 8760 ? "Block for 1 to 8760 hours."
        : MailLogs is not null && (MailLogs.Length < 4 || !char.IsAsciiLetter(MailLogs[0]) || MailLogs[1] != ':' || MailLogs[2] is not ('\\' or '/')) ? "Give the log folder's full path on this PC, e.g. D:\\Mail\\Logs."
        : null;
}

/// <summary>A blocked address.</summary>
/// <param name="Address">An IPv4 address, or an IPv6 /64: one attacker has all of it.</param>
/// <param name="Reason">What it attacked: see <see cref="SignInFailure.Target"/>.</param>
public sealed record Offender(string Address, DateTime SinceUtc, DateTime UntilUtc, string Reason, int Failures);

/// <param name="MailServers">Mail servers whose text logs are followed.</param>
public sealed record OffenderInfo(OffenderSettings Settings, List<Offender> Blocked, List<string> MailServers);

/// <summary>One failed sign-in from another computer.</summary>
/// <param name="Target">Windows, Remote Desktop, SSH, SQL Server or Mail.</param>
public sealed record SignInFailure(IPAddress Address, string Target)
{
    /// <summary>The event logs that record failed sign-ins with the other computer's address: name and query.</summary>
    public static IReadOnlyList<(string Log, string Query)> Logs { get; } =
    [
        ("Security", "*[System[EventID=4625]]"),
        ("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational", "*[System[EventID=140]]"),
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
            ("4625", "Microsoft-Windows-Security-Auditing") => Create(Field("IpAddress"), Field("LogonType") == "10" ? "Remote Desktop" : "Windows"),
            ("140", "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS") => Create(Field("IPString"), "Remote Desktop"),
            ("4", "OpenSSH") => Create(Match(@"^(?:sshd[^:]*: )?Failed \S+ for .* from (\S+) port \d+(?: ssh2)?(?:: \S+ \S+)?$", Field("payload")), "SSH"),
            // Only a wrong user name or password: other errors here are Exchange servers failing to trust each other.
            ("1035", "MSExchangeTransport" or "MSExchangeFrontEndTransport") when data.Count >= 4 && data[0].Value == "LogonDenied" => Create(data[3].Value, CrioFire.Core.MailLogs.Target),
            ("18456", _) when provider == "MSSQLSERVER" || provider.StartsWith("MSSQL$", StringComparison.Ordinal) =>
                Create(Match(@"\[CLIENT: ([^\]\s]+)\]\s*$", data.Count > 0 ? data.Where(d => d.Value.Length > 0).LastOrDefault()?.Value : null), "SQL Server"),
            _ => null,
        };
    }

    private static string? Match(string pattern, string? text) =>
        text is not null && Regex.Match(text, pattern, RegexOptions.Singleline | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)) is { Success: true } m ? m.Groups[1].Value : null;

    private static SignInFailure? Create(string? address, string target) =>
        IPAddress.TryParse(address, out var ip) ? new SignInFailure(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip, target) : null;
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

    /// <summary>Counts one failure; returns the address when it has now failed too often.</summary>
    public Offender? Observe(SignInFailure failure, OffenderSettings settings, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(failure);
        ArgumentNullException.ThrowIfNull(settings);
        if (Subject(failure.Address) is not { } subject)
        {
            return null;
        }

        var since = nowUtc - TimeSpan.FromMinutes(settings.Minutes);
        if (!_failures.TryGetValue(subject.Text, out var times))
        {
            if (_failures.Count >= MaxTracked)
            {
                Forget(since);
                if (_failures.Count >= MaxTracked)
                {
                    _failures.Remove(_failures.MinBy(f => f.Value[^1]).Key);
                }
            }

            _failures[subject.Text] = times = [];
        }

        times.RemoveAll(t => t <= since || t > nowUtc);
        times.Add(nowUtc);
        if (times.Count < settings.Failures)
        {
            return null;
        }

        _failures.Remove(subject.Text);
        return new Offender(subject.Text, nowUtc, nowUtc + TimeSpan.FromHours(settings.Hours), failure.Target, times.Count);
    }

    /// <summary>Drops addresses that have not failed since then.</summary>
    public void Forget(DateTime sinceUtc)
    {
        foreach (var quiet in _failures.Where(f => f.Value.Count == 0 || f.Value[^1] <= sinceUtc).Select(f => f.Key).ToList())
        {
            _failures.Remove(quiet);
        }
    }
}

/// <summary>%ProgramData%\criofire\offenders: the settings and the addresses blocked now.</summary>
public sealed class OffenderStore(string folder)
{
    public static string DefaultFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "criofire", "offenders");

    private string SettingsPath => Path.Combine(folder, "settings.json");

    private string BlockedPath => Path.Combine(folder, "blocked.json");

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

    public List<Offender> Blocked() => JsonFile.Read(BlockedPath, OffenderJson.Default.ListOffender) ?? [];

    public void SaveBlocked(List<Offender> blocked) => JsonFile.Write(BlockedPath, JsonSerializer.Serialize(blocked, OffenderJson.Default.ListOffender));

    /// <summary>Lets addresses in again; returns how many were blocked.</summary>
    public int Unblock(string? addresses)
    {
        if (!AddressRange.TryParseList(addresses, out var ranges, out var error) || ranges.Count == 0)
        {
            throw new ArgumentException(error ?? "Give the address, e.g. 203.0.113.5.");
        }

        var blocked = Blocked();
        var removed = blocked.RemoveAll(o => AddressRange.TryParse(o.Address, out var r) && ranges.Any(x => BlocklistParser.Overlap(x, r!)));
        if (removed > 0)
        {
            SaveBlocked(blocked);
        }

        return removed;
    }

    private string MailPath => Path.Combine(folder, "mail.json");

    public void SaveMailServers(List<string> servers) => JsonFile.Write(MailPath, JsonSerializer.Serialize(servers, OffenderJson.Default.ListString));

    public OffenderInfo Info() => new(Settings(), Blocked(), JsonFile.Read(MailPath, OffenderJson.Default.ListString) ?? []);
}

/// <summary>Turns failed sign-ins into blocks, and lets addresses in again when their time is up.</summary>
public sealed class OffenderKeeper(OffenderStore store, Func<IReadOnlyList<AddressRange>> exceptions, Action<IReadOnlyList<AddressRange>> apply)
{
    /// <summary>The most addresses blocked at once; the ones whose time is up first make room.</summary>
    public const int MaxBlocked = 5000;

    private readonly OffenderTracker _tracker = new();
    private string? _applied;

    /// <summary>One round; returns the addresses that were blocked in it.</summary>
    public IReadOnlyList<Offender> Tick(IEnumerable<SignInFailure> failures, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(failures);
        var settings = store.Settings();
        var allowed = exceptions();
        bool Allowed(string address) => AddressRange.TryParse(address, out var r) && allowed.Any(x => BlocklistParser.Overlap(x, r!));
        var before = store.Blocked();
        List<Offender> blocked = [.. before.Where(o => settings.Enabled && o.UntilUtc > nowUtc && !Allowed(o.Address))];
        var added = new List<Offender>();
        if (settings.Enabled)
        {
            foreach (var failure in failures)
            {
                if (_tracker.Observe(failure, settings, nowUtc) is { } offender && !Allowed(offender.Address) && blocked.All(o => o.Address != offender.Address))
                {
                    blocked.Add(offender);
                    added.Add(offender);
                }
            }

            _tracker.Forget(nowUtc - TimeSpan.FromMinutes(settings.Minutes));
        }

        if (blocked.Count > MaxBlocked)
        {
            blocked = [.. blocked.OrderByDescending(o => o.UntilUtc).Take(MaxBlocked)];
        }

        if (added.Count > 0 || blocked.Count != before.Count)
        {
            store.SaveBlocked(blocked);
        }

        var key = string.Join(',', blocked.Select(o => o.Address).Order(StringComparer.Ordinal));
        if (key != _applied)
        {
            apply(BlocklistParser.ToBlock(blocked.Select(o => AddressRange.TryParse(o.Address, out var r) ? r : null).OfType<AddressRange>(), []));
            _applied = key;
        }

        return added;
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(OffenderSettings))]
[JsonSerializable(typeof(List<Offender>))]
[JsonSerializable(typeof(List<string>))]
internal sealed partial class OffenderJson : JsonSerializerContext;
