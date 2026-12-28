using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Xml;
using System.Xml.Linq;

namespace CrioFire.Core;

/// <summary>
/// Finds attacks on Remote Desktop by its port. Windows does not reliably record failed Remote
/// Desktop sign-ins with an address, so every connection from the internet that no sign-in follows
/// counts as a failed one. Successful sign-ins are recorded, always with the address.
/// </summary>
public sealed class RemoteDesktop
{
    /// <summary>The log of sign-ins (21) and reconnections (25) to sessions.</summary>
    public const string SignInLog = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

    public const string SignInQuery = "*[System[EventID=21 or EventID=25]]";

    /// <summary>The defense, and the target of its failures.</summary>
    public const string Name = "Remote Desktop";

    /// <summary>Windows' own port, when nothing else is set.</summary>
    public const int UsualPort = 3389;

    /// <summary>Time to type the password.</summary>
    public static readonly TimeSpan Grace = TimeSpan.FromMinutes(3);

    /// <summary>Connections of an address that signed in are not counted for this long: they drop and come back.</summary>
    public static readonly TimeSpan Trusted = TimeSpan.FromHours(24);

    private const int MaxWaiting = 20_000;

    private readonly Lock _gate = new();
    private readonly Queue<(string Subject, IPAddress Address, DateTime AtUtc)> _waiting = new();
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
            }
        }
    }

    /// <summary>A connection was allowed. Called for every one: quick.</summary>
    public void Connected(AllowedConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (connection is not { Direction: TrafficDirection.Inbound, Protocol: ProtocolType.Tcp, IsLoopback: false, Local: { } local, Remote: { } remote })
        {
            return;
        }

        lock (_gate)
        {
            if (_ports.Contains(local.Port) && OffenderTracker.Subject(remote.Address) is { } subject)
            {
                if (_waiting.Count >= MaxWaiting)
                {
                    _waiting.Dequeue();
                }

                _waiting.Enqueue((subject.Text, remote.Address, connection.TimeUtc));
            }
        }
    }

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

            signedIn = [.. _signedIn.Keys];
            while (_waiting.TryPeek(out var first) && nowUtc - first.AtUtc >= Grace)
            {
                _waiting.Dequeue();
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

                failures.Add(new SignInFailure(first.Address, Name) { AtUtc = first.AtUtc });
            }

            if (_waiting.Count == 0)
            {
                _recorded.Clear();
            }
        }

        return failures;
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
}
