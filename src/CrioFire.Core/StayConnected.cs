using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Xml;
using System.Xml.Linq;

namespace CrioFire.Core;

/// <summary>An address from which an administrator changed CrioFire over the network: it can always connect again.</summary>
/// <param name="Address">An address, or an IPv6 /64: a PC changes its address within it.</param>
/// <param name="Ports">This PC's ports it came in on, e.g. "3389".</param>
/// <param name="How">Remote Desktop or SSH.</param>
/// <param name="LastUtc">When it was connected last.</param>
public sealed record KeptAccess(string Address, string Ports, string How, DateTime LastUtc, string? User = null)
{
    [JsonIgnore]
    public string Name => $"CrioFire: keeps {Address} connected ({How}, port {Ports})";
}

/// <param name="On">Whoever changes CrioFire from afar stays connected. On unless an administrator turns it off.</param>
/// <param name="Kept">Latest first.</param>
public sealed record StayConnectedSettings(bool On = true, List<KeptAccess>? Kept = null);

/// <param name="You">The address the one who asks is connected from; null: at the PC itself, or not known.</param>
/// <param name="Unknown">Connected from afar, but Windows does not say from where.</param>
public sealed record StayConnectedInfo(bool On, List<KeptAccess> Kept, string? You = null, bool Unknown = false);

/// <summary>Where someone who uses CrioFire is connected from.</summary>
/// <param name="Address">Null: from afar, but the address is not known.</param>
public sealed record RemoteCaller(IPAddress? Address, IReadOnlyList<int> Ports, string How);

/// <summary>The rules of staying connected; no Windows calls.</summary>
public static class StayConnected
{
    public const int Most = 5;

    /// <summary>An address on the internet that has not been connected for so long belongs to somebody else by now.</summary>
    public static readonly TimeSpan Forgotten = TimeSpan.FromDays(30);

    /// <summary>A block of more addresses than this is not aimed at one of them.</summary>
    private const int Aimed = 256;

    /// <summary>The range that is kept for an address; null when it is none another PC can have.</summary>
    public static AddressRange? RangeOf(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var plain = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : new IPAddress(address.GetAddressBytes());   // without "%3", the adapter
        if (IPAddress.IsLoopback(plain) || plain.Equals(IPAddress.Any) || plain.Equals(IPAddress.IPv6Any))
        {
            return null;
        }

        return OffenderTracker.Subject(plain) ?? (AddressRange.TryParse(plain.ToString(), out var range) ? range : null);
    }

    /// <summary>Someone is about to change CrioFire: their address comes first, the oldest makes room.</summary>
    public static StayConnectedSettings Note(StayConnectedSettings now, RemoteCaller caller, string? user, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(now);
        ArgumentNullException.ThrowIfNull(caller);
        if (!now.On || caller.Ports.Count == 0 || caller.Address is null || RangeOf(caller.Address) is not { } range)
        {
            return now;
        }

        var kept = new KeptAccess(range.Text, string.Join(',', caller.Ports.Distinct().Order().Select(p => p.ToString(CultureInfo.InvariantCulture))), caller.How, nowUtc, user);
        return now with { Kept = [kept, .. (now.Kept ?? []).Where(k => k.Address != kept.Address).Take(Most - 1)] };
    }

    /// <summary>
    /// Someone blocked addresses. An intruder's must not stay open: an address that a block aims at
    /// is given up, unless it is the one of whoever blocks.
    /// </summary>
    public static StayConnectedSettings GiveUp(StayConnectedSettings now, IReadOnlyList<AddressRange> blocked, IPAddress? own)
    {
        ArgumentNullException.ThrowIfNull(now);
        ArgumentNullException.ThrowIfNull(blocked);
        var you = own is null ? null : RangeOf(own)?.Text;
        var aimed = blocked.Where(IsAimed).ToList();
        return now with { Kept = [.. (now.Kept ?? []).Where(k => k.Address == you || !AddressRange.TryParse(k.Address, out var r) || !aimed.Any(b => BlocklistParser.Overlap(b, r!)))] };
    }

    /// <summary>Whether a block is meant for one PC or its network, not for a large part of the world.</summary>
    public static bool IsAimed(AddressRange blocked)
    {
        ArgumentNullException.ThrowIfNull(blocked);
        return AddressRange.ToNumber(blocked.High) - AddressRange.ToNumber(blocked.Low) < (blocked.Family == AddressFamily.InterNetwork ? Aimed : System.Numerics.BigInteger.One << 80);
    }

    /// <summary>Notes who is connected now, and forgets addresses on the internet that have not been for long. Writes nothing for an hour's difference.</summary>
    public static StayConnectedSettings Look(StayConnectedSettings now, IEnumerable<LiveConnection> connections, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(now);
        var open = connections.Where(c => c is { Protocol: ProtocolType.Tcp, State: "Established", Remote: not null }).ToList();
        List<KeptAccess> kept = [];
        foreach (var k in now.Kept ?? [])
        {
            if (!AddressRange.TryParse(k.Address, out var range) || PortsOf(k) is not { Count: > 0 } ports)
            {
                continue;
            }

            var last = nowUtc - k.LastUtc > TimeSpan.FromHours(1) && open.Any(c => ports.Contains(c.Local.Port) && range!.Contains(c.Remote!.Address)) ? nowUtc : k.LastUtc;
            if (nowUtc - last < Forgotten || !BlocklistParser.OnInternet(range!))
            {
                kept.Add(k with { LastUtc = last });
            }
        }

        return kept.SequenceEqual(now.Kept ?? []) ? now : now with { Kept = kept };
    }

    public static List<int> PortsOf(KeptAccess kept)
    {
        ArgumentNullException.ThrowIfNull(kept);
        return RemoteDesktop.ParsePorts(kept.Ports) ?? [];
    }

    /// <summary>"client port server port", as OpenSSH leaves it for the programs it starts.</summary>
    public static RemoteCaller? FromSsh(string? connection)
    {
        var parts = connection?.Split(' ', StringSplitOptions.RemoveEmptyEntries) ?? [];
        return parts.Length == 4 && IPAddress.TryParse(parts[0], out var client) && int.TryParse(parts[3], NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and <= 65535
            ? new RemoteCaller(client, [port], "SSH") : null;
    }

    /// <summary>
    /// Who is in a Remote Desktop session. The address of the latest sign-in to it; the ports are
    /// those it has connections to now.
    /// </summary>
    /// <param name="signIns">Events 21 and 25 of <see cref="RemoteDesktop.SignInLog"/>, latest first.</param>
    /// <param name="usual">The port Remote Desktop is set to.</param>
    public static RemoteCaller FromSession(uint session, IEnumerable<string> signIns, IEnumerable<LiveConnection> connections, int usual)
    {
        ArgumentNullException.ThrowIfNull(signIns);
        ArgumentNullException.ThrowIfNull(connections);
        var latest = signIns.FirstOrDefault(xml => SessionOf(xml) == session);
        if (latest is null || RemoteDesktop.ParseSignIn(latest) is not { } address || RangeOf(address) is not { } range)
        {
            return new RemoteCaller(null, [], RemoteDesktop.Name);
        }

        // Remote Desktop is the only thing of svchost.exe that people connect to for so long; a web page on the same PC is not.
        var ports = connections.Where(c => c is { Protocol: ProtocolType.Tcp, State: "Established", Remote: not null }
                && range.Contains(c.Remote.Address) && (c.Local.Port == usual || KnownApps.IsServiceHost(c.ProcessPath)) && c.Local.Port is not (135 or 139 or 445 or > 49151))
            .Select(c => c.Local.Port).Prepend(usual).Distinct().Take(3).ToList();
        return new RemoteCaller(address, ports, RemoteDesktop.Name);
    }

    internal static uint? SessionOf(string xml)
    {
        try
        {
            return uint.TryParse(XElement.Parse(xml).Descendants().FirstOrDefault(d => d.Name.LocalName == "SessionID")?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var id) ? id : null;
        }
        catch (XmlException)
        {
            return null;
        }
    }
}

/// <summary>%ProgramData%\criofire\connected\settings.json.</summary>
public sealed class StayConnectedStore(string folder)
{
    public static string DefaultFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "criofire", "connected");

    private string FilePath => Path.Combine(folder, "settings.json");

    public StayConnectedSettings Load() => JsonFile.Read(FilePath, StayConnectedJson.Default.StayConnectedSettings) ?? new StayConnectedSettings();

    public void Save(StayConnectedSettings settings) => JsonFile.Write(FilePath, JsonSerializer.Serialize(settings, StayConnectedJson.Default.StayConnectedSettings));
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(StayConnectedSettings))]
internal sealed partial class StayConnectedJson : JsonSerializerContext;

/// <summary>
/// Keeps whoever changes CrioFire over the network connected: before a change takes effect, their
/// address gets a filter above every rule, closed ports, blocklists and panic. Used by the service,
/// and by the command line where it works without it.
/// </summary>
/// <param name="caller">Where the client in a Windows session (null: this process) is connected from; null: at the PC itself.</param>
public sealed class StayConnectedKeeper(StayConnectedStore store, Func<uint?, RemoteCaller?> caller)
{
    private readonly Lock _gate = new();

    /// <returns>False: whoever changes something is connected from afar, but Windows does not say from where, so nothing keeps them connected.</returns>
    public bool BeforeChange(WfpEngine engine, uint? session, string? user, DateTime nowUtc)
    {
        lock (_gate)
        {
            var now = store.Load();
            var who = now.On ? caller(session) : null;
            if (who is not null && StayConnected.Note(now, who, user, nowUtc) is var next && next != now)
            {
                store.Save(next);
            }

            Apply(engine);
            return who is not { Address: null };
        }
    }

    public void Blocked(WfpEngine engine, string? addresses, uint? session)
    {
        if (string.IsNullOrWhiteSpace(addresses) || !AddressRange.TryParseList(addresses, out var ranges, out _) || ranges.Count == 0)
        {
            return;
        }

        lock (_gate)
        {
            var now = store.Load();
            if (now.Kept is { Count: > 0 } kept && StayConnected.GiveUp(now, ranges, caller(session)?.Address) is var next && next.Kept!.Count != kept.Count)
            {
                store.Save(next);
                Apply(engine);
            }
        }
    }

    /// <param name="on">Null: as it is.</param>
    /// <param name="forget">An address to give up.</param>
    public void Change(WfpEngine engine, bool? on, string? forget)
    {
        lock (_gate)
        {
            var now = store.Load();
            store.Save(new StayConnectedSettings(on ?? now.On, on == false ? [] : [.. (now.Kept ?? []).Where(k => k.Address != forget)]));
            Apply(engine);
        }
    }

    public StayConnectedInfo Info(uint? session)
    {
        var now = store.Load();
        var who = caller(session);
        return new StayConnectedInfo(now.On, now.Kept ?? [], who?.Address?.ToString(), who is { Address: null });
    }

    /// <summary>One look of the service, every now and then: who is connected, what is out of date, and whether the filters are there.</summary>
    public void Look(WfpEngine engine, IEnumerable<LiveConnection> connections, DateTime nowUtc)
    {
        lock (_gate)
        {
            var now = store.Load();
            if (StayConnected.Look(now, connections, nowUtc) is var next && next != now)
            {
                store.Save(next);
            }

            Apply(engine);
        }
    }

    /// <summary>What the filters should be.</summary>
    public IReadOnlyList<KeptAccess> Wanted() => store.Load() is { On: true, Kept: { } kept } ? kept : [];

    private void Apply(WfpEngine engine)
    {
        if (engine.IsInstalled())
        {
            engine.SetStayConnected(Wanted(), VpnProgram);
        }
    }

    /// <summary>The program an address is reached through, which must stay online too; null: none known. Tailscale's service; WireGuard has none, and other VPNs are not recognized.</summary>
    public static string? VpnProgram(AddressRange address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (!OperatingSystem.IsWindows() || !Surroundings.InTailscale(address))
        {
            return null;
        }

        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tailscale");
            var path = (key?.GetValue("ImagePath") as string)?.Trim();
            path = path is null ? null : path.StartsWith('"') ? path.Split('"')[1] : path.IndexOf(".exe", StringComparison.OrdinalIgnoreCase) is var end and > 0 ? path[..(end + 4)] : path;
            return path is not null && File.Exists(path) ? path : null;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return null;
        }
    }
}

/// <summary>Asks Windows where a session comes from.</summary>
public static unsafe partial class RemoteSessions
{
    private const int LookedAt = 500;

    /// <param name="session">Null: this process.</param>
    /// <returns>Null: at the PC itself.</returns>
    public static RemoteCaller? Find(uint? session)
    {
        if (session is null)
        {
            if (StayConnected.FromSsh(Environment.GetEnvironmentVariable("SSH_CONNECTION")) is { } ssh)
            {
                return ssh;
            }

            if (!ProcessIdToSessionId((uint)Environment.ProcessId, out var own))
            {
                return null;
            }

            session = own;
        }

        return session is { } id && UserSession.IsRemoteDesktop(id)
            ? StayConnected.FromSession(id, SignIns(), ConnectionTable.Read(), RemoteDesktop.PortInUse() ?? RemoteDesktop.UsualPort) : null;
    }

    /// <summary>The latest sign-ins to sessions, latest first; ends where the log cannot be read.</summary>
    private static IEnumerable<string> SignIns()
    {
        var query = EvtQuery(0, RemoteDesktop.SignInLog, RemoteDesktop.SignInQuery, 0x1 | 0x200);   // a log's name, latest first
        if (query == 0)
        {
            yield break;
        }

        try
        {
            for (var i = 0; i < LookedAt && EvtNext(query, 1, out var e, 1000, 0, out _); i++)
            {
                string? xml;
                try
                {
                    xml = Render(e);
                }
                finally
                {
                    EvtClose(e);
                }

                if (xml is not null)
                {
                    yield return xml;
                }
            }
        }
        finally
        {
            EvtClose(query);
        }
    }

    private static string? Render(nint e)
    {
        const uint asXml = 1;
        EvtRender(0, e, asXml, 0, null, out var bytes, out _);
        if (bytes is 0 or > 1_000_000)
        {
            return null;
        }

        var text = new char[(bytes / 2) + 1];
        fixed (char* buffer = text)
        {
            return EvtRender(0, e, asXml, bytes, buffer, out _, out _) ? new string(buffer) : null;
        }
    }

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ProcessIdToSessionId(uint process, out uint session);

    [LibraryImport("wevtapi.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint EvtQuery(nint session, string path, string query, uint flags);

    [LibraryImport("wevtapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EvtNext(nint results, uint size, out nint e, uint timeout, uint flags, out uint returned);

    [LibraryImport("wevtapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EvtRender(nint context, nint fragment, uint flags, uint size, char* buffer, out uint used, out uint properties);

    [LibraryImport("wevtapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EvtClose(nint handle);
}
