using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Xml;
using System.Xml.Linq;

namespace CrioFire.Core;

/// <summary>
/// Finds attacks on Remote Desktop. Windows does not reliably record failed Remote Desktop sign-ins
/// with an address, so every connection from the internet that no sign-in follows counts as a failed
/// one. Successful sign-ins are recorded, always with the address.
/// </summary>
/// <remarks>
/// Only connections that were really made count. The filtering engine reports one at its first
/// packet, whose sender anyone can forge: counting that would let an attacker have somebody else's
/// address blocked. So a connection counts once Remote Desktop has accepted it (event 131), or once
/// the PC's table of connections has it as established (a port that something else answers on).
/// </remarks>
public sealed class RemoteDesktop
{
    /// <summary>The log of sign-ins (21) and reconnections (25) to sessions.</summary>
    public const string SignInLog = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

    public const string SignInQuery = "*[System[EventID=21 or EventID=25]]";

    /// <summary>The log of connections Remote Desktop accepted (131), and of failed sign-ins (140).</summary>
    public const string ConnectionLog = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";

    public const string ConnectionQuery = "*[System[EventID=131 or EventID=140]]";

    /// <summary>The defense, and the target of its failures.</summary>
    public const string Name = "Remote Desktop";

    /// <summary>Windows' own port, when nothing else is set.</summary>
    public const int UsualPort = 3389;

    /// <summary>Time to type the password.</summary>
    public static readonly TimeSpan Grace = TimeSpan.FromMinutes(3);

    /// <summary>Connections of an address that signed in are not counted for this long: they drop and come back.</summary>
    public static readonly TimeSpan Trusted = TimeSpan.FromHours(24);

    /// <summary>This many connections of one address within <see cref="Grace"/> are no typing mistakes: they count at once.</summary>
    public const int Burst = 10;

    /// <summary>How long a first packet waits to become a connection.</summary>
    private static readonly TimeSpan Handshake = TimeSpan.FromSeconds(30);

    private const int MaxWaiting = 20_000;

    private readonly Lock _gate = new();
    private readonly Queue<Attempt> _waiting = new();
    private readonly HashSet<IPEndPoint> _accepted = [];                     // those in _waiting
    private readonly Dictionary<IPEndPoint, DateTime> _knocks = [];          // a first packet, the sender not proven
    private readonly Dictionary<string, DateTime> _signedIn = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _recorded = new(StringComparer.Ordinal);
    private HashSet<int> _ports = [];

    /// <summary>The one the service feeds and asks.</summary>
    public static RemoteDesktop Default { get; } = new();

    /// <summary>The ports to watch; empty: none.</summary>
    public void Watch(IReadOnlyCollection<int> ports)
    {
        ArgumentNullException.ThrowIfNull(ports);
        lock (_gate)
        {
            if (!_ports.SetEquals(ports))
            {
                _ports = [.. ports];
                _waiting.Clear();
                _accepted.Clear();
                _knocks.Clear();
            }
        }
    }

    /// <summary>The filtering engine let a first packet through. Called for every connection: quick.</summary>
    public void Connected(AllowedConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (connection is not { Direction: TrafficDirection.Inbound, Protocol: ProtocolType.Tcp, IsLoopback: false, Local: { } local, Remote: { } remote })
        {
            return;
        }

        lock (_gate)
        {
            // Full only in a flood of forged packets; it empties by itself, and event 131 does not need it.
            if (_ports.Contains(local.Port) && _knocks.Count < MaxWaiting && OffenderTracker.Subject(remote.Address) is not null)
            {
                var client = Plain(remote);
                if (!_accepted.Contains(client))
                {
                    _knocks[client] = connection.TimeUtc;
                }
            }
        }
    }

    /// <summary>Remote Desktop accepted a connection from there: the client answered, so the address is its own.</summary>
    public void Accepted(IPEndPoint client, DateTime atUtc)
    {
        ArgumentNullException.ThrowIfNull(client);
        lock (_gate)
        {
            if (_ports.Count > 0)
            {
                Accept(Plain(client), atUtc);
            }
        }
    }

    /// <summary>Whether first packets wait for <see cref="Established"/>.</summary>
    public bool Knocking
    {
        get
        {
            lock (_gate)
            {
                return _knocks.Count > 0;
            }
        }
    }

    /// <summary>The PC's connections now: those among them that were waited for are real.</summary>
    public void Established(IEnumerable<LiveConnection> connections)
    {
        ArgumentNullException.ThrowIfNull(connections);
        lock (_gate)
        {
            foreach (var c in connections)
            {
                if (c is { Protocol: ProtocolType.Tcp, State: "Established", Remote: { } remote } && _ports.Contains(c.Local.Port)
                    && _knocks.TryGetValue(Plain(remote), out var at))
                {
                    Accept(Plain(remote), at);
                }
            }
        }
    }

    private void Accept(IPEndPoint client, DateTime atUtc)
    {
        _knocks.Remove(client);
        if (OffenderTracker.Subject(client.Address) is not { } subject || !_accepted.Add(client))
        {
            return;
        }

        if (_waiting.Count >= MaxWaiting)
        {
            _accepted.Remove(_waiting.Dequeue().Client);
        }

        _waiting.Enqueue(new Attempt(subject.Text, client, atUtc));
    }

    private static IPEndPoint Plain(IPEndPoint e) => e.Address.IsIPv4MappedToIPv6 ? new IPEndPoint(e.Address.MapToIPv4(), e.Port) : e;

    /// <summary>Someone signed in from this address.</summary>
    public void SignedIn(IPAddress address, DateTime atUtc)
    {
        if (OffenderTracker.Subject(address) is { } subject)
        {
            lock (_gate)
            {
                _signedIn[subject.Text] = atUtc;
            }
        }
    }

    /// <summary>
    /// The connections whose time to sign in is up. Those Windows recorded as failed, given in
    /// <paramref name="recorded"/>, are not counted a second time.
    /// </summary>
    /// <param name="signedIn">Addresses someone signed in from lately: their earlier failures were typing mistakes.</param>
    public List<SignInFailure> Take(IEnumerable<SignInFailure> recorded, DateTime nowUtc, out List<string> signedIn)
    {
        ArgumentNullException.ThrowIfNull(recorded);
        var failures = new List<SignInFailure>();
        lock (_gate)
        {
            foreach (var failure in recorded)
            {
                if (failure.Target == Name && OffenderTracker.Subject(failure.Address) is { } subject && _recorded.Count < MaxWaiting)
                {
                    _recorded[subject.Text] = _recorded.GetValueOrDefault(subject.Text) + 1;
                }
            }

            foreach (var old in _signedIn.Where(s => nowUtc - s.Value > Trusted).Select(s => s.Key).ToList())
            {
                _signedIn.Remove(old);
            }

            foreach (var forged in _knocks.Where(k => nowUtc - k.Value > Handshake).Select(k => k.Key).ToList())
            {
                _knocks.Remove(forged);
            }

            signedIn = [.. _signedIn.Keys];
            var bursts = _waiting.GroupBy(w => w.Subject, StringComparer.Ordinal).Where(g => g.Count() >= Burst).Select(g => g.Key).ToHashSet(StringComparer.Ordinal);
            foreach (var first in _waiting.Where(w => !w.Judged && (nowUtc - w.AtUtc >= Grace || bursts.Contains(w.Subject))))
            {
                first.Judged = true;
                if (_signedIn.ContainsKey(first.Subject))
                {
                    continue;
                }

                if (_recorded.TryGetValue(first.Subject, out var known))
                {
                    if (known > 1)
                    {
                        _recorded[first.Subject] = known - 1;
                    }
                    else
                    {
                        _recorded.Remove(first.Subject);
                    }

                    continue;
                }

                failures.Add(new SignInFailure(first.Client.Address, Name) { AtUtc = first.AtUtc });
            }

            while (_waiting.TryPeek(out var done) && nowUtc - done.AtUtc >= Grace)
            {
                _accepted.Remove(_waiting.Dequeue().Client);
            }

            if (_waiting.Count == 0)
            {
                _recorded.Clear();
            }
        }

        return failures;
    }

    /// <summary>The client in the event of an accepted connection (131); null for every other event, and for UDP, which proves no address.</summary>
    public static IPEndPoint? ParseConnection(string xml)
    {
        try
        {
            var e = XElement.Parse(xml);
            var ns = e.Name.Namespace;
            var system = e.Element(ns + "System");
            var data = e.Element(ns + "EventData")?.Elements(ns + "Data").Select(d => d.Value).ToList() ?? [];   // the kind, and address:port; Windows writes both
            return (string?)system?.Element(ns + "Provider")?.Attribute("Name") == "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS"
                && system.Element(ns + "EventID")?.Value == "131"
                && data.Contains("TCP")
                    ? data.Select(d => IPEndPoint.TryParse(d, out var client) && client.Port > 0 ? Plain(client) : null).FirstOrDefault(c => c is not null)
                    : null;
        }
        catch (XmlException)
        {
            return null;
        }
    }

    /// <summary>The address in the event of a successful sign-in; null for every other event, and for the server's own screen.</summary>
    public static IPAddress? ParseSignIn(string xml)
    {
        try
        {
            var e = XElement.Parse(xml);
            var ns = e.Name.Namespace;
            var system = e.Element(ns + "System");
            return (string?)system?.Element(ns + "Provider")?.Attribute("Name") == "Microsoft-Windows-TerminalServices-LocalSessionManager"
                && system.Element(ns + "EventID")?.Value is "21" or "25"
                && IPAddress.TryParse(e.Element(ns + "UserData")?.Descendants().FirstOrDefault(d => d.Name.LocalName == "Address")?.Value, out var address)
                    ? address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address
                    : null;
        }
        catch (XmlException)
        {
            return null;
        }
    }

    /// <summary>The port Windows' Remote Desktop listens on; null where that cannot be read.</summary>
    public static int? PortInUse()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp");
            return key?.GetValue("PortNumber") is int port and > 0 and <= 65535 ? port : null;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }

    /// <summary>"3390" or "3389, 3390"; null when it is not a list of ports.</summary>
    public static List<int>? ParsePorts(string? text)
    {
        var ports = new List<int>();
        foreach (var part in (text ?? string.Empty).Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries))
        {
            if (!int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535)
            {
                return null;
            }

            ports.Add(port);
        }

        return ports.Count is 0 or > 10 ? null : ports;
    }

    private sealed class Attempt(string subject, IPEndPoint client, DateTime atUtc)
    {
        public string Subject { get; } = subject;

        public IPEndPoint Client { get; } = client;

        public DateTime AtUtc { get; } = atUtc;

        /// <summary>Counted, or found not to be a failure.</summary>
        public bool Judged { get; set; }
    }
}
