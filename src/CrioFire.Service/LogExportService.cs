using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading.Channels;
using CrioFire.Core;

namespace CrioFire.Service;

/// <summary>What the other parts of the service report for <see cref="LogExportService"/>. Never grows without limit.</summary>
internal sealed class SecurityEvents
{
    private readonly Channel<object> _events = Channel.CreateBounded<object>(new BoundedChannelOptions(20_000) { FullMode = BoundedChannelFullMode.DropOldest });

    /// <summary>Somebody wants them.</summary>
    public volatile bool Wanted;

    public void Add(IEnumerable<BlockedConnection> blocked)
    {
        if (Wanted)
        {
            foreach (var b in blocked)
            {
                _events.Writer.TryWrite(b);
            }
        }
    }

    public void Add(Offender offender)
    {
        if (Wanted)
        {
            _events.Writer.TryWrite(offender);
        }
    }

    public List<object> Take()
    {
        var taken = new List<object>();
        while (_events.Reader.TryRead(out var e))
        {
            taken.Add(e);
        }

        return taken;
    }
}

/// <summary>
/// Sends blocked connections and changes to the Windows Event Log and to a syslog server (SIEM), if
/// an administrator turned that on. Its own connections are allowed in every mode, as the service's.
/// </summary>
internal sealed partial class LogExportService(ILogger<LogExportService> logger, ILoggerFactory loggers, SecurityEvents events) : BackgroundService
{
    /// <summary>The logger category whose entries go to the Event Log at every level (see Program.cs).</summary>
    public const string Category = "CrioFire.Security";

    private static readonly TimeSpan RoundEvery = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan RetryEvery = TimeSpan.FromSeconds(30);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var store = new LogExportStore(LogExportStore.DefaultFolder);
        var changes = new LogTail(LogExportStore.DefaultFolder, "changes.log");
        var security = loggers.CreateLogger(Category);
        var computer = Environment.MachineName;
        var state = new LogExportState();
        var saved = store.Info().State;
        var tryAgain = DateTime.MinValue;
        LogExportSettings? used = null;
        using var syslog = new SyslogSender();
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    var now = DateTime.UtcNow;
                    var settings = store.Settings();
                    if (settings != used)
                    {
                        used = settings;
                        tryAgain = DateTime.MinValue;
                        state = state with { Error = null };
                    }

                    events.Wanted = settings.Any && settings.Blocked;
                    var taken = events.Take();
                    var round = new List<SecurityEvent>();
                    if (settings.Any && settings.Blocked)
                    {
                        round.AddRange(SecurityEvent.From(taken.OfType<BlockedConnection>()));
                        round.AddRange(taken.OfType<Offender>().Select(SecurityEvent.From));
                    }

                    var written = changes.Read(now);   // read also when nobody wants them: older ones are not sent later
                    if (settings.Any && settings.Changes)
                    {
                        round.AddRange(written.Select(ChangeJournal.Parse).OfType<ChangeEntry>().Select(SecurityEvent.From));
                    }

                    foreach (var e in round.OrderBy(e => e.TimeUtc))
                    {
                        if (settings.EventLog)
                        {
                            LogSecurity(security, e);
                        }

                        if (settings.Host is not null)
                        {
                            syslog.Add(e.ToSyslog(computer));
                        }
                    }

                    if (settings.Host is not null && now >= tryAgain)
                    {
                        try
                        {
                            if (await syslog.SendAsync(settings, stoppingToken).ConfigureAwait(false) > 0)
                            {
                                state = new LogExportState(now, null, syslog.Lost);
                            }
                        }
                        catch (Exception ex) when (ex is IOException or SocketException or AuthenticationException or ArgumentException)
                        {
                            if (state.Error is null)
                            {
                                LogNotSent(logger, settings.Host, ex.Message);
                            }

                            state = state with { Error = ex.Message, Lost = syslog.Lost };
                            tryAgain = now + RetryEvery;
                        }
                    }

                    // The time of the last message changes all the time: written once a minute.
                    if (state.Error != saved.Error || state.Lost != saved.Lost || (state.LastSentUtc is { } sent && (saved.LastSentUtc is not { } before || sent - before > TimeSpan.FromMinutes(1))))
                    {
                        store.SaveState(state);
                        saved = state;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    LogFailed(logger, ex);
                }

                await Task.Delay(RoundEvery, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Service stopping.
        }
    }

    private static void LogSecurity(ILogger security, SecurityEvent e) =>
        security.Log(e.Severity >= 7 ? LogLevel.Warning : LogLevel.Information, new EventId(e.Id), e, null, static (x, _) => x.ToText());

    [LoggerMessage(Level = LogLevel.Warning, Message = "Events could not be sent to the syslog server {Host}; they are kept and tried again. {Reason}")]
    private static partial void LogNotSent(ILogger logger, string host, string reason);

    [LoggerMessage(Level = LogLevel.Debug, Message = "The log export could not read or write its files.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
