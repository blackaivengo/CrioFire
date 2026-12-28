using System.Globalization;
using System.Net;

namespace CrioFire.Core;

/// <summary>Blocked connections that belong together, as one entry.</summary>
/// <param name="Kind">One of the constants of <see cref="Incidents"/>.</param>
/// <param name="Severity">high, medium or low.</param>
/// <param name="App">The program, for connections going out.</param>
/// <param name="Remote">The other side, for connections coming in; for others the address tried most.</param>
/// <param name="Count">Blocked connections.</param>
/// <param name="Addresses">Different addresses on the other side (counted up to <see cref="Incidents.MostCounted"/>).</param>
/// <param name="Ports">Different ports (likewise).</param>
/// <param name="Why">Why the last one was blocked: a <see cref="FilterKind"/> name.</param>
public sealed record Incident(string Kind, string Severity, DateTime FirstUtc, DateTime LastUtc, string? App, string? Service, string? Remote, int Count, int Addresses, int Ports, string? Why)
{
    /// <summary>In plain English, for the command line and the management console.</summary>
    public string Title
    {
        get
        {
            var program = Service is { Length: > 0 } s ? $"The Windows service {s}" : KnownApps.DisplayName(App) is { Length: > 0 } name ? name : "A program";
            return Kind switch
            {
                Incidents.Threat => $"{program} tried to reach a known bad address",
                Incidents.Scan => $"{Remote} tried many ports of this PC",
                Incidents.Attacker => $"{Remote} is blocked as a threat and kept trying to connect",
                Incidents.Knocking => $"{Remote} kept trying to connect",
                _ => $"{program} was blocked again and again",
            };
        }
    }
}

/// <summary>
/// Turns hundreds of blocked connections into a few incidents: what one program tried, or what one
/// address did to this PC, in one go (pauses of up to 10 minutes included).
/// </summary>
public static class Incidents
{
    /// <summary>A program tried to reach an address on a threat blocklist: the sign of malware, so even once counts.</summary>
    public const string Threat = "threat";

    /// <summary>One address tried many ports of this PC.</summary>
    public const string Scan = "scan";

    /// <summary>An address on a threat blocklist, or one that kept failing to sign in, tried to connect.</summary>
    public const string Attacker = "attacker";

    /// <summary>One address kept trying to connect.</summary>
    public const string Knocking = "knocking";

    /// <summary>A program was blocked over and over, by a rule or for having none.</summary>
    public const string Program = "program";

    public const int MostCounted = 1000;
    public const int MaxShown = 200;

    public static readonly TimeSpan Pause = TimeSpan.FromMinutes(10);

    private const int ScanPorts = 10;
    private const int AttackerCount = 5;
    private const int KnockingCount = 20;
    private const int ProgramCount = 50;

    private sealed class Burst
    {
        public DateTime First;
        public DateTime Last;
        public int Count;
        public string? Why;
        public string? App;
        public readonly Dictionary<string, int> Remotes = new(StringComparer.Ordinal);
        public readonly HashSet<int> Ports = [];
    }

    /// <summary>The incidents since a time, the most serious first, then the latest.</summary>
    public static List<Incident> Find(IEnumerable<LoggedEvent> events, DateTime fromUtc)
    {
        ArgumentNullException.ThrowIfNull(events);
        var open = new Dictionary<(bool Inbound, bool Bad, string Who, string Service), Burst>();
        var found = new List<Incident>();
        var remotes = new Dictionary<string, (string Address, int Port, bool Loopback)>(StringComparer.Ordinal);
        foreach (var e in events)
        {
            var time = DateTime.SpecifyKind(e.TimeUtc, DateTimeKind.Utc);
            if (e.Allowed || time < fromUtc || e.Remote is null)
            {
                continue;
            }

            if (!remotes.TryGetValue(e.Remote, out var remote))
            {
                remote = IPEndPoint.TryParse(e.Remote, out var p) ? (p.Address.ToString(), p.Port, IPAddress.IsLoopback(p.Address)) : (string.Empty, 0, true);
                if (remotes.Count < 65_536)
                {
                    remotes[e.Remote] = remote;
                }
            }

            if (remote.Loopback)
            {
                continue;
            }

            var inbound = e.Direction == "in";
            // A program reaching an address that failed to sign in here is no sign of malware; one on a threat list is.
            var bad = e.Kind == nameof(FilterKind.Blocklist) || (inbound && e.Kind == nameof(FilterKind.Offender));
            var key = (inbound, bad, inbound ? remote.Address : (e.App ?? string.Empty).ToUpperInvariant(), inbound ? string.Empty : e.Service ?? string.Empty);
            if (open.TryGetValue(key, out var burst) && time - burst.Last > Pause)
            {
                Close(key, burst, found);
                burst = null;
            }

            if (burst is null)
            {
                open[key] = burst = new Burst { First = time, Last = time, App = e.App };
            }

            burst.Count++;
            burst.Why = e.Kind;
            burst.First = time < burst.First ? time : burst.First;
            burst.Last = time > burst.Last ? time : burst.Last;
            if (burst.Remotes.Count < MostCounted || burst.Remotes.ContainsKey(remote.Address))
            {
                burst.Remotes[remote.Address] = burst.Remotes.GetValueOrDefault(remote.Address) + 1;
            }

            var port = inbound ? e.LocalPort ?? PortOf(e.Local) : e.RemotePort ?? remote.Port;
            if (port > 0 && burst.Ports.Count < MostCounted)
            {
                burst.Ports.Add(port);
            }
        }

        foreach (var (key, burst) in open)
        {
            Close(key, burst, found);
        }

        return [.. found.OrderBy(i => i.Severity switch { "high" => 0, "medium" => 1, _ => 2 }).ThenByDescending(i => i.LastUtc).Take(MaxShown)];
    }

    private static void Close((bool Inbound, bool Bad, string Who, string Service) key, Burst b, List<Incident> found)
    {
        var kind = key switch
        {
            { Inbound: false, Bad: true } => Threat,
            { Inbound: true, Bad: true } when b.Count >= AttackerCount => Attacker,
            { Inbound: true, Bad: false } when b.Ports.Count >= ScanPorts => Scan,
            { Inbound: true, Bad: false } when b.Count >= KnockingCount => Knocking,
            { Inbound: false, Bad: false } when b.Count >= ProgramCount => Program,
            _ => null,
        };
        if (kind is not null)
        {
            var severity = kind switch { Threat => "high", Scan or Attacker => "medium", _ => "low" };
            found.Add(new Incident(kind, severity, b.First, b.Last, key.Inbound ? null : b.App, key.Service.Length > 0 ? key.Service : null,
                b.Remotes.MaxBy(r => r.Value).Key, b.Count, b.Remotes.Count, b.Ports.Count, b.Why));
        }
    }

    private static int PortOf(string? endpoint) =>
        endpoint is not null && endpoint.LastIndexOf(':') is var colon and >= 0 && int.TryParse(endpoint.AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : 0;
}
