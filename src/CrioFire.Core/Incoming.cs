using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CrioFire.Core;

/// <summary>Which incoming connections are closed, and the ports that stay open. Ports: "80, 443, 53/udp, 8000-8100".</summary>
/// <param name="Scope">One of the constants here.</param>
/// <param name="Anyone">Ports open to everyone.</param>
/// <param name="Vpn">Ports open to this PC's VPN networks.</param>
/// <param name="Local">Ports open to the local network.</param>
/// <param name="Addresses">Addresses and networks for which <paramref name="AddressPorts"/> are open.</param>
/// <param name="AddressPorts">"*" for every port.</param>
public sealed record IncomingSettings(string Scope = IncomingSettings.Off, string? Anyone = null, string? Vpn = null, string? Local = null, string? Addresses = null, string? AddressPorts = null)
{
    /// <summary>Incoming connections are left to Windows Firewall.</summary>
    public const string Off = "off";

    /// <summary>Closed to the local network: at a hosting provider, the servers of its other customers.</summary>
    public const string LocalNetwork = "local";

    /// <summary>Closed to everyone.</summary>
    public const string Everyone = "all";

    /// <summary>Why these settings can't be used; null when they can.</summary>
    public string? Problem()
    {
        if (Scope is not (Off or LocalNetwork or Everyone))
        {
            return "Say off, local or all.";
        }

        foreach (var ports in new[] { Anyone, Vpn, Local, AddressPorts })
        {
            if (PortSpec.Parse(ports) is null)
            {
                return $"'{ports}' is not a list of ports. Write them like 80, 443, 53/udp, 8000-8100.";
            }
        }

        return !AddressRange.TryParseList(Addresses, out var ranges, out var error) ? error
            : ranges.Count == 0 != (PortSpec.Parse(AddressPorts)!.Count == 0) ? "Give both the addresses and the ports open to them, or neither."
            : null;
    }
}

/// <summary>Ports of one protocol.</summary>
public readonly record struct PortSpec(bool Udp, int Low, int High)
{
    /// <summary>"80, 443, 53/udp, 8000-8100"; TCP unless it says otherwise; "*": all of both. Null when it is not such a list.</summary>
    public static List<PortSpec>? Parse(string? text)
    {
        var found = new List<PortSpec>();
        foreach (var part in (text ?? string.Empty).Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == "*")
            {
                found.AddRange([new(false, 0, 65535), new(true, 0, 65535)]);
                continue;
            }

            var pieces = part.Split('/');
            var ends = pieces[0].Split('-');
            if (pieces.Length > 2 || (pieces.Length == 2 && pieces[1].ToLowerInvariant() is not ("tcp" or "udp")) || ends.Length > 2
                || !int.TryParse(ends[0], NumberStyles.None, CultureInfo.InvariantCulture, out var low)
                || !int.TryParse(ends[^1], NumberStyles.None, CultureInfo.InvariantCulture, out var high) || low < 1 || high > 65535 || high < low)
            {
                return null;
            }

            found.Add(new(pieces.Length == 2 && pieces[1].Equals("udp", StringComparison.OrdinalIgnoreCase), low, high));
        }

        return found;
    }
}

/// <summary>What is around this PC: the local network, and its VPNs.</summary>
/// <param name="Local">Private addresses, and the public ones on the same cable: a hosting provider's other customers.</param>
/// <param name="Vpn">Networks reached through a VPN on this PC.</param>
/// <param name="OwnSubnets">For people: the networks this PC's adapters are in.</param>
public sealed record Surroundings(IReadOnlyList<AddressRange> Local, IReadOnlyList<AddressRange> Vpn, IReadOnlyList<string> OwnSubnets)
{
    private static readonly AddressRange[] Private = Ranges("10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10");
    private static readonly AddressRange[] Tailscale = Ranges("100.64.0.0/10", "fd7a:115c:a1e0::/48");

    /// <summary>IF_TYPE_PROP_VIRTUAL: Wintun, which WireGuard and Tailscale use.</summary>
    private const int VirtualAdapter = 53;

    /// <summary>One adapter's address.</summary>
    public readonly record struct Own(IPAddress Address, int Prefix, bool Vpn, bool Tailscale);

    public static Surroundings Read()
    {
        var own = new List<Own>();
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus != OperationalStatus.Up || adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            {
                continue;
            }

            var tailscale = adapter.Name.Contains("Tailscale", StringComparison.OrdinalIgnoreCase) || adapter.Description.Contains("Tailscale", StringComparison.OrdinalIgnoreCase);
            var vpn = tailscale || adapter.NetworkInterfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel || (int)adapter.NetworkInterfaceType == VirtualAdapter;
            own.AddRange(adapter.GetIPProperties().UnicastAddresses.Select(a => new Own(a.Address, a.PrefixLength, vpn, tailscale)));
        }

        return From(own);
    }

    public static Surroundings From(IEnumerable<Own> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        List<AddressRange> local = [.. Private], vpn = [];
        var subnets = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var own in addresses)
        {
            var v6 = own.Address.AddressFamily == AddressFamily.InterNetworkV6;
            if (own.Address.IsIPv6LinkLocal || IPAddress.IsLoopback(own.Address))
            {
                continue;
            }

            if (own.Tailscale)
            {
                vpn.AddRange(Tailscale);
                continue;
            }

            // A prefix shorter than any real local network would close half the internet: only the address itself then.
            var prefix = own.Prefix < (v6 ? 48 : 16) ? (v6 ? 128 : 32) : own.Prefix;
            if (!AddressRange.TryParse($"{new IPAddress(own.Address.GetAddressBytes())}/{prefix.ToString(CultureInfo.InvariantCulture)}", out var subnet) || subnet is null)
            {
                continue;
            }

            if (!own.Vpn)
            {
                local.Add(subnet);
                subnets.Add($"{subnet.Low}/{prefix.ToString(CultureInfo.InvariantCulture)}");
            }
            else if (Private.Any(p => p.Contains(subnet.Low)))   // not Teredo and the like, which are the internet
            {
                vpn.Add(subnet);
            }
        }

        return new Surroundings(local, vpn, [.. subnets]);
    }

    /// <summary>Whether an address is one Tailscale gives out.</summary>
    internal static bool InTailscale(AddressRange address) => Tailscale.Any(t => t.Contains(address.Low) && t.Contains(address.High));

    public bool IsVpn(IPAddress address) => Vpn.Any(r => r.Contains(address));

    public bool IsLocal(IPAddress address) => !IsVpn(address) && Local.Any(r => r.Contains(address));

    private static AddressRange[] Ranges(params string[] texts) => [.. texts.Select(t => AddressRange.TryParse(t, out var r) ? r! : throw new ArgumentException(t))];
}

/// <summary>One block: incoming connections of a protocol to these ports from these addresses.</summary>
/// <param name="Ports">Null: every port.</param>
/// <param name="From">Null: every address.</param>
public sealed record IncomingBlock(bool Udp, AddressFamily Family, IReadOnlyList<PortRange>? Ports, IReadOnlyList<AddressRange>? From)
{
    public bool Stops(bool udp, int port, IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var plain = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return udp == Udp && plain.AddressFamily == Family && !IPAddress.IsLoopback(plain)
            && (Ports is null || Ports.Any(p => port >= p.Low && port <= p.High))
            && (From is null || From.Any(r => r.Contains(plain)));
    }
}

/// <summary>
/// Works out the blocks. There are only blocks, and none for an open port: so an open port is left to
/// the user's own rules and to Windows Firewall, and nothing here can open what they close.
/// </summary>
public static class IncomingPlan
{
    /// <summary>Without these a PC loses its own address: answers of the DHCP servers (IPv4 and IPv6), which come as new connections.</summary>
    private static readonly PortSpec[] Always = [new(true, 68, 68), new(true, 546, 546)];

    /// <summary>TCP and UDP only: ping and what keeps IPv6 working (neighbor discovery) are neither.</summary>
    public static List<IncomingBlock> Build(IncomingSettings settings, Surroundings around)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(around);
        var blocks = new List<IncomingBlock>();
        if (settings.Scope == IncomingSettings.Off)
        {
            return blocks;
        }

        if (settings.Problem() is { } problem)
        {
            throw new ArgumentException(problem);
        }

        _ = AddressRange.TryParseList(settings.Addresses, out var addresses, out _);
        foreach (var family in new[] { AddressFamily.InterNetwork, AddressFamily.InterNetworkV6 })
        {
            var everyone = Numbers.All(family);
            var loopback = Numbers.Of([Loopback(family)], family);
            var vpn = Numbers.Of(around.Vpn, family);
            var local = Numbers.Minus(Numbers.Of(around.Local, family), vpn);
            var scope = Numbers.Minus(settings.Scope == IncomingSettings.LocalNetwork ? local : everyone, loopback);
            foreach (var udp in new[] { false, true })
            {
                var open = new List<(PortSpec Ports, List<(BigInteger Low, BigInteger High)> From)>();
                void Open(IEnumerable<PortSpec> ports, List<(BigInteger, BigInteger)> from) => open.AddRange(ports.Where(p => p.Udp == udp).Select(p => (p, from)));
                Open(Always, everyone);
                Open(PortSpec.Parse(settings.Anyone)!, everyone);
                Open(PortSpec.Parse(settings.Vpn)!, vpn);
                Open(PortSpec.Parse(settings.Local)!, local);
                Open(PortSpec.Parse(settings.AddressPorts)!, Numbers.Of(addresses, family));

                // Between two neighbouring edges every port is open to the same addresses.
                int[] edges = [.. open.SelectMany(o => new[] { o.Ports.Low, o.Ports.High + 1 }).Append(0).Append(65536).Distinct().Order()];
                var closed = new Dictionary<string, (List<PortRange> Ports, List<(BigInteger, BigInteger)> From)>(StringComparer.Ordinal);
                for (var i = 0; i + 1 < edges.Length; i++)
                {
                    var (low, high) = (edges[i], edges[i + 1] - 1);
                    var from = open.Where(o => o.Ports.Low <= low && o.Ports.High >= high).Aggregate(scope, (rest, o) => Numbers.Minus(rest, o.From));
                    if (from.Count == 0)
                    {
                        continue;
                    }

                    var key = string.Join(',', from);
                    if (!closed.TryGetValue(key, out var group))
                    {
                        closed[key] = group = ([], from);
                    }

                    if (group.Ports.Count > 0 && group.Ports[^1].High == low - 1)
                    {
                        group.Ports[^1] = new PortRange(group.Ports[^1].Low, (ushort)high);
                    }
                    else
                    {
                        group.Ports.Add(new PortRange((ushort)low, (ushort)high));
                    }
                }

                var all = string.Join(',', Numbers.Minus(everyone, loopback));
                blocks.AddRange(closed.Select(c => new IncomingBlock(udp, family,
                    c.Value.Ports is [{ Low: 0, High: 65535 }] ? null : c.Value.Ports,
                    c.Key == all ? null : Numbers.Ranges(c.Value.From, family))));
            }
        }

        return blocks;
    }

    private static AddressRange Loopback(AddressFamily family) =>
        AddressRange.TryParse(family == AddressFamily.InterNetwork ? "127.0.0.0/8" : "::1", out var r) ? r! : throw new InvalidOperationException();

    /// <summary>Sets of addresses as sorted ranges of numbers that do not touch.</summary>
    private static class Numbers
    {
        public static List<(BigInteger Low, BigInteger High)> All(AddressFamily family) => [(0, (BigInteger.One << (family == AddressFamily.InterNetwork ? 32 : 128)) - 1)];

        public static List<(BigInteger Low, BigInteger High)> Of(IEnumerable<AddressRange> ranges, AddressFamily family)
        {
            var merged = new List<(BigInteger Low, BigInteger High)>();
            foreach (var (low, high) in ranges.Where(r => r.Family == family).Select(r => (AddressRange.ToNumber(r.Low), AddressRange.ToNumber(r.High))).Order())
            {
                if (merged.Count > 0 && low <= merged[^1].High + 1)
                {
                    merged[^1] = (merged[^1].Low, BigInteger.Max(merged[^1].High, high));
                }
                else
                {
                    merged.Add((low, high));
                }
            }

            return merged;
        }

        public static List<(BigInteger Low, BigInteger High)> Minus(List<(BigInteger Low, BigInteger High)> from, List<(BigInteger Low, BigInteger High)> what)
        {
            var rest = from;
            foreach (var (low, high) in what)
            {
                var next = new List<(BigInteger, BigInteger)>();
                foreach (var r in rest)
                {
                    if (r.High < low || r.Low > high)
                    {
                        next.Add(r);
                        continue;
                    }

                    if (r.Low < low)
                    {
                        next.Add((r.Low, low - 1));
                    }

                    if (r.High > high)
                    {
                        next.Add((high + 1, r.High));
                    }
                }

                rest = next;
            }

            return rest;
        }

        public static List<AddressRange> Ranges(List<(BigInteger Low, BigInteger High)> numbers, AddressFamily family) =>
            [.. numbers.Select(n => (Low: AddressRange.FromNumber(n.Low, family), High: AddressRange.FromNumber(n.High, family))).Select(r => new AddressRange(r.Low, r.High, $"{r.Low}-{r.High}"))];
    }
}

/// <summary>A port others connected to lately.</summary>
/// <param name="Closed">Someone who used it would be stopped now, or with the settings asked about.</param>
public sealed record IncomingUse(int Port, bool Udp, string? Program, int Internet, int Local, int Vpn, bool Closed)
{
    public const int Most = 40;

    /// <summary>From the history of allowed connections, the most used first.</summary>
    public static List<IncomingUse> From(IEnumerable<LoggedEvent> events, IncomingSettings settings, Surroundings around)
    {
        ArgumentNullException.ThrowIfNull(events);
        ArgumentNullException.ThrowIfNull(around);
        var blocks = IncomingPlan.Build(settings, around);
        var used = new Dictionary<(int, bool, string?), IncomingUse>();
        foreach (var e in events)
        {
            if (!e.Allowed || e.Direction != "in" || e.Port <= 0 || e.Protocol?.ToUpperInvariant() is not ("TCP" or "UDP") || e.Reason == nameof(AllowReason.Loopback)
                || !IPAddress.TryParse(e.Remote, out var address) || IPAddress.IsLoopback(address))
            {
                continue;
            }

            var udp = e.Protocol.Equals("UDP", StringComparison.OrdinalIgnoreCase);
            var program = KnownApps.IsKernel(e.App ?? string.Empty) ? KnownApps.Kernel : e.App is null ? null : e.App[(e.App.LastIndexOf('\\') + 1)..];
            var key = (e.Port, udp, program);
            var known = used.GetValueOrDefault(key) ?? new IncomingUse(e.Port, udp, program, 0, 0, 0, false);
            var (vpn, local) = (around.IsVpn(address), around.IsLocal(address));
            used[key] = known with
            {
                Internet = known.Internet + (vpn || local ? 0 : e.Count),
                Local = known.Local + (local ? e.Count : 0),
                Vpn = known.Vpn + (vpn ? e.Count : 0),
                Closed = known.Closed || blocks.Any(b => b.Stops(udp, e.Port, address)),
            };
        }

        return [.. used.Values.OrderByDescending(u => (long)u.Internet + u.Local + u.Vpn).ThenBy(u => u.Port).Take(Most)];
    }
}

/// <summary>What is in force, and until when it is only tried out.</summary>
/// <param name="Before">What comes back when the trial ends without a "keep".</param>
public sealed record IncomingState(IncomingSettings Settings, IncomingSettings? Before = null, DateTime? TrialUntilUtc = null)
{
    public IncomingSettings At(DateTime nowUtc) => TrialUntilUtc is { } until && nowUtc >= until ? Before ?? new IncomingSettings() : Settings;
}

/// <param name="Networks">The networks this PC's adapters are in: the local network, next to all private addresses.</param>
/// <param name="HasVpn">A VPN was found.</param>
/// <param name="FirewallOff">The kinds of network Windows Firewall is switched off on.</param>
public sealed record IncomingInfo(IncomingSettings Settings, DateTime? TrialUntilUtc, List<string> Networks, bool HasVpn, List<string>? FirewallOff = null);

/// <summary>%ProgramData%\criofire\incoming\settings.json.</summary>
public sealed class IncomingStore(string folder)
{
    /// <summary>Closing ports can cut off whoever does it from afar: undone after this time unless they say that all is well.</summary>
    public static readonly TimeSpan Trial = TimeSpan.FromMinutes(2);

    private static readonly Lock Gate = new();

    public static string DefaultFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "criofire", "incoming");

    private string FilePath => Path.Combine(folder, "settings.json");

    public IncomingState State() => JsonFile.Read(FilePath, IncomingJson.Default.IncomingState) is { Settings: { } s } state && s.Problem() is null ? state : new IncomingState(new IncomingSettings());

    /// <param name="keep">False: tried out first.</param>
    public IncomingState Save(IncomingSettings settings, bool keep, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (settings.Problem() is { } problem)
        {
            throw new ArgumentException(problem);
        }

        lock (Gate)
        {
            var now = State();
            var running = now.TrialUntilUtc is { } until && nowUtc < until;
            var before = running ? now.Before : now.At(nowUtc);   // a second change in the same trial: back to what was good
            return Write(keep || settings.Scope == IncomingSettings.Off ? new IncomingState(settings) : new IncomingState(settings, before, nowUtc + Trial));
        }
    }

    /// <summary>Ends a trial: what is tried out stays, or what was before comes back. Without a trial nothing changes. False when there was nothing left to keep.</summary>
    public bool EndTrial(bool keep, DateTime nowUtc)
    {
        lock (Gate)
        {
            var now = State();
            if (now.TrialUntilUtc is not { } until)
            {
                return !keep;   // undone already, or kept before
            }

            var late = nowUtc >= until;
            Write(new IncomingState(keep && !late ? now.Settings : now.Before ?? new IncomingSettings()));
            return !(keep && late);
        }
    }

    private IncomingState Write(IncomingState state)
    {
        JsonFile.Write(FilePath, JsonSerializer.Serialize(state, IncomingJson.Default.IncomingState));
        return state;
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(IncomingState))]
internal sealed partial class IncomingJson : JsonSerializerContext;
