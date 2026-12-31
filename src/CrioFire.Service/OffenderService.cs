using System.Diagnostics.Eventing.Reader;
using System.Threading.Channels;
using CrioFire.Core;

namespace CrioFire.Service;

/// <summary>
/// Attack protection, meant for servers: follows the event logs that record failed sign-ins
/// (Windows, Remote Desktop, OpenSSH, SQL Server, Exchange) and the logs of other mail servers, and blocks incoming connections from addresses
/// that keep failing, longer each time. Off by default. Also keeps the addresses blocked by hand and
/// those a threat blocklist named. Uses its own filtering-engine session.
/// </summary>
internal sealed partial class OffenderService(ILogger<OffenderService> logger, SecurityEvents security) : BackgroundService
{
    private static readonly TimeSpan LookEvery = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan LogsAgain = TimeSpan.FromMinutes(10);

    private readonly Channel<SignInFailure> _failures = Channel.CreateBounded<SignInFailure>(new BoundedChannelOptions(20_000) { FullMode = BoundedChannelFullMode.DropOldest });
    private readonly Dictionary<string, EventLogWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<(string Server, string Folder, string Files), LogTail> _mail = [];
    private readonly Dictionary<(string Folder, bool Ftp), IisLog> _iis = [];

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var engine = WfpEngine.Open();
            var store = OffenderStore.Default;
            var exceptions = new BlocklistStore(BlocklistStore.DefaultFolder);
            var keeper = new OffenderKeeper(store, exceptions.Exceptions, engine.SetOffenders);
            var lookForLogs = DateTime.MinValue;
            string? reported = null;
            string? mailFolder = null;
            var iis = (Web: false, Ftp: false);
            var lookedBack = false;
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    var settings = store.Settings();
                    if (!settings.Enabled)
                    {
                        StopWatching();
                        lookForLogs = DateTime.MinValue;
                    }
                    else if (DateTime.UtcNow >= lookForLogs || settings.MailLogs != mailFolder || iis != On(settings))
                    {
                        Watch();   // again now and then: OpenSSH or SQL Server may be installed later
                        mailFolder = settings.MailLogs;
                        FollowMail(store, mailFolder);
                        iis = On(settings);
                        FollowIis(iis.Web, iis.Ftp);
                        lookForLogs = DateTime.UtcNow + LogsAgain;
                    }

                    var failures = new List<SignInFailure>();
                    while (_failures.Reader.TryRead(out var failure))
                    {
                        failures.Add(failure);
                    }

                    foreach (var log in _mail.Values)
                    {
                        // The first time what the log holds from before, by its own times; then what is new, which is now.
                        var before = !log.Started;
                        failures.AddRange(log.Read(DateTime.UtcNow).Select(MailLogs.Parse).OfType<SignInFailure>()
                            .Where(f => !before || f.AtUtc is not null).Select(f => before ? f : f with { AtUtc = null }));
                    }

                    RemoteDesktop.Default.Watch(settings.Enabled && settings.For(Defense.All.First(d => d.Name == RemoteDesktop.Name)).On ? settings.PortsOfRemoteDesktop() : []);
                    foreach (var log in _iis.Values)
                    {
                        failures.AddRange(log.Read(DateTime.UtcNow));
                    }

                    if (RemoteDesktop.Default.Knocking)
                    {
                        try
                        {
                            RemoteDesktop.Default.Established(ConnectionTable.Read());
                        }
                        catch (System.ComponentModel.Win32Exception ex)
                        {
                            LogUnreadable(logger, ex);   // the next round reads it again
                        }
                    }

                    failures.AddRange(RemoteDesktop.Default.Take([.. failures], DateTime.UtcNow, out var signedIn));
                    signedIn.ForEach(keeper.SignedIn);

                    if (engine.IsInstalled())
                    {
                        if (!lookedBack)
                        {
                            var allowed = exceptions.Exceptions();
                            var log = new TrafficLog(TrafficLog.DefaultPath);
                            store.AddFromHistory(() => TrafficHistory.Read(log, DateTime.UtcNow.AddDays(-365)),
                                a => SharedAddresses.Contain(a) || (AddressRange.TryParse(a, out var r) && allowed.Any(x => BlocklistParser.Overlap(x, r!))), DateTime.UtcNow);
                            lookedBack = true;
                        }

                        foreach (var offender in keeper.Tick(failures, DateTime.UtcNow))
                        {
                            security.Add(offender);
                            LogBlocked(logger, offender.Address, offender.Failures, offender.Reason, offender.Times, offender.UntilUtc is { } until ? "until " + until.ToLocalTime().ToString(System.Globalization.CultureInfo.CurrentCulture) : "until someone unblocks it");
                        }

                        reported = null;
                    }
                }
                catch (Exception ex) when (ex is WfpException or IOException or UnauthorizedAccessException)
                {
                    if (ex.Message != reported)
                    {
                        LogFailed(logger, ex);
                        reported = ex.Message;
                    }
                }

                await Task.Delay(LookEvery, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Service stopping.
        }
        catch (WfpException ex)
        {
            LogFailed(logger, ex);
        }
        finally
        {
            StopWatching();
            try
            {
                OffenderStore.Default.Flush(DateTime.UtcNow, now: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                LogFailed(logger, ex);
            }
        }
    }

    private void Watch()
    {
        foreach (var (log, query) in SignInFailure.Logs)
        {
            if (_watchers.ContainsKey(log))
            {
                continue;
            }

            EventLogWatcher? watcher = null;
            try
            {
                watcher = new EventLogWatcher(new EventLogQuery(log, PathType.LogName, query));
                watcher.EventRecordWritten += OnEvent;
                watcher.Enabled = true;
                _watchers[log] = watcher;
                LogWatching(logger, log);
            }
            catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
            {
                watcher?.Dispose();   // no such log on this PC: that program is not installed
            }
        }
    }

    private void FollowMail(OffenderStore store, string? ownFolder)
    {
        var found = MailLogs.Find().ToList();
        if (ownFolder is not null)
        {
            found.Add(("Mail", ownFolder, "*.log"));
        }

        foreach (var gone in _mail.Keys.Except(found).ToList())
        {
            _mail.Remove(gone);
        }

        foreach (var log in found.Where(f => !_mail.ContainsKey(f)))
        {
            _mail[log] = new LogTail(log.Folder, log.Files, readBack: true);
            LogWatching(logger, log.Folder);
        }

        store.SaveMailServers([.. found.Select(f => f.Server == "Mail" ? f.Folder : f.Server).Distinct(StringComparer.OrdinalIgnoreCase)]);
    }

    private static (bool Web, bool Ftp) On(OffenderSettings settings) =>
        (settings.For(Defense.All.First(d => d.Id == "web")).On, settings.For(Defense.All.First(d => d.Id == "ftp")).On);

    private void FollowIis(bool web, bool ftp)
    {
        var found = IisLog.Find(web, ftp);
        foreach (var gone in _iis.Keys.Except(found).ToList())
        {
            _iis.Remove(gone);
        }

        foreach (var log in found.Where(f => !_iis.ContainsKey(f)))
        {
            _iis[log] = new IisLog(log.Folder, log.Ftp);
            LogWatching(logger, log.Folder);
        }
    }

    private void StopWatching()
    {
        _mail.Clear();
        _iis.Clear();
        foreach (var watcher in _watchers.Values)
        {
            watcher.EventRecordWritten -= OnEvent;
            watcher.Dispose();
        }

        _watchers.Clear();
    }

    private void OnEvent(object? sender, EventRecordWrittenEventArgs e)
    {
        using var record = e.EventRecord;
        try
        {
            if (record?.ToXml() is not { } xml)
            {
                return;
            }

            if (RemoteDesktop.ParseSignIn(xml) is { } address)
            {
                RemoteDesktop.Default.SignedIn(address, DateTime.UtcNow);
            }
            else if (RemoteDesktop.ParseConnection(xml) is { } client)
            {
                RemoteDesktop.Default.Accepted(client, DateTime.UtcNow);
            }
            else if (SignInFailure.Parse(xml) is { } failure)
            {
                _failures.Writer.TryWrite(failure);
            }
        }
#pragma warning disable CA1031 // on a thread of Windows' own: one odd event must not end the service
        catch (Exception ex)
#pragma warning restore CA1031
        {
            LogUnreadable(logger, ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Attack protection follows {Log}.")]
    private static partial void LogWatching(ILogger logger, string log);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Blocked {Address}: {Failures} failed sign-ins ({Target}). Block number {Times}, {Until}.")]
    private static partial void LogBlocked(ILogger logger, string address, int failures, string target, int times, string until);

    [LoggerMessage(Level = LogLevel.Debug, Message = "An event, or the PC's connections, could not be read.")]
    private static partial void LogUnreadable(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Error, Message = "Attack protection could not change the firewall.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
