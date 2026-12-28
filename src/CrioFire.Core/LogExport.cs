using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CrioFire.Core;

/// <summary>Where blocked connections and changes are sent, besides CrioFire's own logs. Nowhere until an administrator says so.</summary>
/// <param name="EventLog">The Windows Event Log (Application, source criofire), where log collectors pick them up.</param>
/// <param name="Host">A syslog server (SIEM); null: none.</param>
/// <param name="Protocol">udp, tcp or tls.</param>
public sealed record LogExportSettings(bool EventLog = false, string? Host = null, int Port = 514, string Protocol = "udp", bool Blocked = true, bool Changes = true)
{
    [JsonIgnore]
    public bool Any => (EventLog || Host is not null) && (Blocked || Changes);

    /// <summary>Why these settings can't be used; null when they can.</summary>
    public string? Problem() =>
        Host is not null && Uri.CheckHostName(Host) == UriHostNameType.Unknown ? "Give the syslog server's name or address, e.g. siem.example.com."
        : Port is < 1 or > 65535 ? "The port must be 1 to 65535."
        : Protocol is not ("udp" or "tcp" or "tls") ? "The protocol must be udp, tcp or tls."
        : null;

    /// <summary>"host", "host:port" or "[v6]:port"; false when it is none of them.</summary>
    public static bool TryParseServer(string text, string protocol, out string host, out int port)
    {
        ArgumentNullException.ThrowIfNull(text);
        text = text.Trim();
        port = protocol == "tls" ? 6514 : 514;
        host = text;
        var colon = text.LastIndexOf(':');
        if (text.StartsWith('['))
        {
            var end = text.IndexOf(']', StringComparison.Ordinal);
            if (end < 0 || (end != text.Length - 1 && end != colon - 1))
            {
                return false;
            }

            host = text[1..end];
            colon = end == text.Length - 1 ? -1 : colon;
        }
        else if (colon >= 0 && text.IndexOf(':', StringComparison.Ordinal) != colon)
        {
            colon = -1;   // an IPv6 address without a port
        }
        else if (colon >= 0)
        {
            host = text[..colon];
        }

        return (colon < 0 || (int.TryParse(text[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out port) && port is > 0 and < 65536))
            && Uri.CheckHostName(host) != UriHostNameType.Unknown;
    }
}

/// <summary>How sending goes.</summary>
public sealed record LogExportState(DateTime? LastSentUtc = null, string? Error = null, long Lost = 0);

public sealed record LogExportInfo(LogExportSettings Settings, LogExportState State);

/// <summary>%ProgramData%\criofire\log-export.json and log-export-state.json.</summary>
public sealed class LogExportStore(string folder)
{
    public static string DefaultFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "criofire");

    private string SettingsPath => Path.Combine(folder, "log-export.json");

    private string StatePath => Path.Combine(folder, "log-export-state.json");

    public LogExportSettings Settings() => JsonFile.Read(SettingsPath, LogExportJson.Default.LogExportSettings) is { } s && s.Problem() is null ? s : new LogExportSettings();

    public void Save(LogExportSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (settings.Problem() is { } problem)
        {
            throw new ArgumentException(problem);
        }

        JsonFile.Write(SettingsPath, JsonSerializer.Serialize(settings, LogExportJson.Default.LogExportSettings));
    }

    public void SaveState(LogExportState state) => JsonFile.Write(StatePath, JsonSerializer.Serialize(state, LogExportJson.Default.LogExportState));

    public LogExportInfo Info() => new(Settings(), JsonFile.Read(StatePath, LogExportJson.Default.LogExportState) ?? new LogExportState());
}

/// <summary>Something to tell a log collector.</summary>
/// <param name="Id">Its number: the event ID in the Event Log, the signature ID in CEF.</param>
/// <param name="Severity">CEF: 0 to 10.</param>
/// <param name="Fields">CEF keys and values, in order.</param>
public sealed record SecurityEvent(int Id, string Name, int Severity, DateTime TimeUtc, IReadOnlyList<(string Key, string? Value)> Fields)
{
    public const int BlockedId = 1001;
    public const int ChangeId = 1002;
    public const int OffenderId = 1003;
    public const int LostId = 1004;

    /// <summary>
    /// Blocked connections, repeats summed: a program that retries ten times a second is one event
    /// with a count. At most <paramref name="max"/>; the rest is one event saying how many there were.
    /// </summary>
    public static IReadOnlyList<SecurityEvent> From(IEnumerable<BlockedConnection> blocked, int max = 200)
    {
        ArgumentNullException.ThrowIfNull(blocked);
        var groups = blocked.GroupBy(b => (App: b.AppPath?.ToUpperInvariant(), b.Protocol, b.Remote?.Address, b.Direction, Kind: b.Rule?.Kind,
            Port: b.Direction == TrafficDirection.Inbound ? b.Local?.Port : b.Remote?.Port)).OrderByDescending(g => g.Count()).ToList();
        var events = groups.Take(max).Select(g =>
        {
            var last = g.MaxBy(b => b.TimeUtc)!;
            var inbound = last.Direction == TrafficDirection.Inbound;
            var (source, target) = inbound ? (last.Remote, last.Local) : (last.Local, last.Remote);
            return new SecurityEvent(BlockedId, "Connection blocked", last.Rule?.Kind is FilterKind.Blocklist or FilterKind.Offender ? 7 : 3, last.TimeUtc,
            [
                ("act", "blocked"),
                ("deviceDirection", inbound ? "0" : "1"),
                ("proto", last.ProtocolName),
                ("src", source?.Address.ToString()),
                ("spt", source?.Port.ToString(CultureInfo.InvariantCulture)),
                ("dst", target?.Address.ToString()),
                ("dpt", target?.Port.ToString(CultureInfo.InvariantCulture)),
                (inbound ? "dproc" : "sproc", last.AppPath),
                ("reason", last.Rule is { } rule ? TrafficItem.BlockedLabel(rule.Kind.ToString()) : null),
                ("cnt", g.Count().ToString(CultureInfo.InvariantCulture)),
            ]);
        }).ToList();
        if (groups.Count > max)
        {
            var rest = groups.Skip(max).Sum(g => g.Count());
            events.Add(new SecurityEvent(LostId, "More connections blocked than reported one by one", 5, groups.SelectMany(g => g).Max(b => b.TimeUtc), [("cnt", rest.ToString(CultureInfo.InvariantCulture))]));
        }

        return events;
    }

    public static SecurityEvent From(ChangeEntry change)
    {
        ArgumentNullException.ThrowIfNull(change);
        return new SecurityEvent(ChangeId, "CrioFire changed", 5, change.TimeUtc, [("suser", change.User), ("act", change.Op), ("sourceServiceName", change.Via), ("msg", change.Text)]);
    }

    public static SecurityEvent From(Offender offender)
    {
        ArgumentNullException.ThrowIfNull(offender);
        return new SecurityEvent(OffenderId, "Address blocked after failed sign-ins", 8, offender.SinceUtc,
        [
            ("act", "blocked"),
            ("src", offender.Address.Split('/')[0]),
            ("app", offender.Reason),
            ("cnt", offender.Failures.ToString(CultureInfo.InvariantCulture)),
            .. offender.UntilUtc is { } until ? new[] { ("end", new DateTimeOffset(until).ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture)) } : [],
        ]);
    }

    /// <summary>ArcSight Common Event Format, which SIEM products read without setting anything up.</summary>
    public string ToCef()
    {
        static string Header(string s) => Clean(s).Replace("\\", "\\\\", StringComparison.Ordinal).Replace("|", "\\|", StringComparison.Ordinal);
        static string Value(string s) => Clean(s).Replace("\\", "\\\\", StringComparison.Ordinal).Replace("=", "\\=", StringComparison.Ordinal);
        var text = new StringBuilder(string.Create(CultureInfo.InvariantCulture,
            $"CEF:0|CrioSoft|CrioFire|{Header(UpdateCheck.CurrentVersion)}|{Id}|{Header(Name)}|{Severity}|rt={new DateTimeOffset(TimeUtc).ToUnixTimeMilliseconds()}"));
        foreach (var (key, value) in Fields)
        {
            if (!string.IsNullOrEmpty(value))
            {
                text.Append(' ').Append(key).Append('=').Append(Value(value));
            }
        }

        return text.ToString();
    }

    /// <summary>An RFC 5424 syslog message: facility "log audit" (13), CEF as the text.</summary>
    public string ToSyslog(string computer)
    {
        var severity = Severity >= 7 ? 4 : Severity >= 5 ? 5 : 6;   // warning, notice, informational
        return string.Create(CultureInfo.InvariantCulture,
            $"<{(13 * 8) + severity}>1 {TimeUtc:yyyy-MM-ddTHH:mm:ss.fffZ} {computer} CrioFire {Environment.ProcessId} {Id} - {ToCef()}");
    }

    /// <summary>For the Event Log: a sentence, then a line for each field.</summary>
    public string ToText() => Name + ".\n\n" + string.Join('\n', Fields.Where(f => !string.IsNullOrEmpty(f.Value)).Select(f => $"{f.Key}: {Clean(f.Value!)}"));

    /// <summary>File names and rule texts can hold line breaks: they must not look like a second event.</summary>
    private static string Clean(string s) => s.Any(char.IsControl) ? new string([.. s.Select(c => char.IsControl(c) ? ' ' : c)]) : s;
}

/// <summary>
/// Sends events to a syslog server. Keeps the latest ones while the server can't be reached, and
/// says how many it had to drop.
/// </summary>
public sealed class SyslogSender : IDisposable
{
    public const int MaxWaiting = 10_000;
    private const int MaxDatagram = 2048;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private readonly Queue<string> _waiting = new();
    private TcpClient? _tcp;
    private Stream? _stream;
    private UdpClient? _udp;
    private LogExportSettings? _connected;

    /// <summary>Events dropped because the server could not be reached for too long.</summary>
    public long Lost { get; private set; }

    public int Waiting => _waiting.Count;

    public void Add(string message)
    {
        if (_waiting.Count >= MaxWaiting)
        {
            _waiting.Dequeue();
            Lost++;
        }

        _waiting.Enqueue(message);
    }

    /// <summary>Sends what is waiting; returns how many. Throws when the server can't be reached: they are kept for the next time.</summary>
    public async Task<int> SendAsync(LogExportSettings settings, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (settings.Host is null || _waiting.Count == 0)
        {
            return 0;
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(Timeout);
        var sent = 0;
        try
        {
            await ConnectAsync(settings, timeout.Token).ConfigureAwait(false);
            while (_waiting.TryPeek(out var message))
            {
                var bytes = Encoding.UTF8.GetBytes(message);
                if (_udp is not null)
                {
                    await _udp.SendAsync(bytes.AsMemory(0, Math.Min(bytes.Length, MaxDatagram)), timeout.Token).ConfigureAwait(false);
                }
                else
                {
                    // TLS: the length in front (RFC 5425). Plain TCP: a line each, which every server reads.
                    byte[] framed = settings.Protocol == "tls"
                        ? [.. Encoding.ASCII.GetBytes(bytes.Length.ToString(CultureInfo.InvariantCulture) + " "), .. bytes]
                        : [.. bytes, (byte)'\n'];
                    await _stream!.WriteAsync(framed, timeout.Token).ConfigureAwait(false);
                }

                _waiting.Dequeue();
                sent++;
            }

            return sent;
        }
        catch (Exception ex)
        {
            Disconnect();
            if (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                throw new IOException("The syslog server did not answer in time.");
            }

            throw;
        }
    }

    public void Dispose() => Disconnect();

    private async Task ConnectAsync(LogExportSettings s, CancellationToken cancellationToken)
    {
        // A server that went away is only noticed when it is asked: a readable socket with nothing to read is closed.
        var gone = _tcp?.Client is { } socket && socket.Poll(0, SelectMode.SelectRead) && socket.Available == 0;
        if (!gone && _connected is { } c && (c.Host, c.Port, c.Protocol) == (s.Host, s.Port, s.Protocol))
        {
            return;
        }

        Disconnect();
        if (s.Protocol == "udp")
        {
            var address = (await Dns.GetHostAddressesAsync(s.Host!, cancellationToken).ConfigureAwait(false))[0];
            _udp = new UdpClient(address.AddressFamily);
            _udp.Connect(address, s.Port);
        }
        else
        {
            _tcp = new TcpClient();
            await _tcp.ConnectAsync(s.Host!, s.Port, cancellationToken).ConfigureAwait(false);
            _stream = _tcp.GetStream();
            if (s.Protocol == "tls")
            {
                var tls = new SslStream(_stream);   // the server's certificate must be one this PC trusts
                _stream = tls;
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = s.Host }, cancellationToken).ConfigureAwait(false);
            }
        }

        _connected = s;
    }

    private void Disconnect()
    {
        _stream?.Dispose();
        _tcp?.Dispose();
        _udp?.Dispose();
        (_stream, _tcp, _udp, _connected) = (null, null, null, null);
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(LogExportSettings))]
[JsonSerializable(typeof(LogExportState))]
internal sealed partial class LogExportJson : JsonSerializerContext;
