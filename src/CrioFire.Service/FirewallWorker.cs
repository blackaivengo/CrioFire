using CrioFire.Core;
using CrioFire.Core.Management;

namespace CrioFire.Service;

/// <summary>
/// The service's main loop: makes sure CrioFire is registered with the filtering engine, then
/// every <see cref="PollInterval"/> reads the connections CrioFire blocked and appends them to the
/// traffic log (%ProgramData%\criofire\blocked.log), and every connection that was allowed, with
/// the reason, summed per minute to allowed.log. WFP filters are persistent, so blocking keeps
/// working even while this service is stopped.
/// </summary>
internal sealed partial class FirewallWorker(ILogger<FirewallWorker> logger, NetEventFeed feed, SecurityEvents security) : BackgroundService
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan Overlap = TimeSpan.FromSeconds(10);

    /// <summary>How often allowed programs are checked against the files the user allowed.</summary>
    private static readonly TimeSpan IdentityInterval = TimeSpan.FromSeconds(30);

    /// <summary>How often blocked programs are read, to recognize copies of them.</summary>
    private static readonly TimeSpan CopiesInterval = TimeSpan.FromSeconds(30);

    /// <summary>How often Store app rules are checked for app updates (a new version folder).</summary>
    private static readonly TimeSpan PackageInterval = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan LogSettingsInterval = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan TrimInterval = TimeSpan.FromHours(1);

    /// <summary>A round takes milliseconds. After this long (of a PC that is awake) it is stuck for good.</summary>
    private static readonly TimeSpan StuckAfter = TimeSpan.FromMinutes(15);

    private static readonly TimeSpan StuckCheck = TimeSpan.FromSeconds(30);

    /// <summary>How often the rules are compared with the last backup (a new backup only when they changed).</summary>
    private static readonly TimeSpan BackupInterval = TimeSpan.FromMinutes(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        WfpEngine? engine = null;
        try
        {
            engine = WfpEngine.Open();
            if (!engine.IsInstalled())
            {
                engine.Install();
                LogInstalled(logger);
            }
            else
            {
                engine.EnableNetEventCollection();
            }

            // Block rules made by an earlier version also stopped connections inside this PC.
            var spared = engine.SpareLocalInExistingBlocks();
            if (spared > 0)
            {
                LogSparedLocal(logger, spared);
            }

            // The automatic rules as this version has them (an earlier one let the kernel reach the internet).
            _ = engine.RefreshAutoRules(AutoRulePolicy.Load(AutoRulePolicy.DefaultPath));

            var filterCount = engine.ListFilters().Count;
            LogStarted(logger, filterCount);
        }
        catch (WfpException ex)
        {
            // Windows' filtering engine is not there yet, or the PC has no memory left: try again.
            LogWfpError(logger, ex);
            engine?.Dispose();
            await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken).ConfigureAwait(false);
            await ExecuteAsync(stoppingToken).ConfigureAwait(false);
            return;
        }

        using (engine)
        {
            // Windows delivers blocked and allowed connections as they happen. Asking for them
            // every round instead leaks each event (a defect in Windows' own library): kept only
            // as the fallback for a Windows that refuses the subscription.
            WfpEngine? eventsEngine = null;
            IDisposable? subscription = null;
            try
            {
                if (DiagnosticSwitches.Has(DiagnosticSwitches.NoSubscription))
                {
                    LogSwitchedOff(logger, DiagnosticSwitches.NoSubscription);
                }
                else
                {
                    eventsEngine = WfpEngine.Open();
                    subscription = eventsEngine.SubscribeNetEvents(feed.Add, feed.Add);
                    feed.Active = true;
                    LogSubscribed(logger);
                }
            }
            catch (Exception ex) when (ex is WfpException or EntryPointNotFoundException)
            {
                eventsEngine?.Dispose();
                eventsEngine = null;
                LogNotSubscribed(logger, ex);
            }

            using var endSubscription = new AtEnd(() =>
            {
                feed.Active = false;
                subscription?.Dispose();
                eventsEngine?.Dispose();
            });

            var log = new TrafficLog(TrafficLog.DefaultPath);
            var allowedLog = new TrafficLog(TrafficLog.AllowedPath);
            var paths = NtPathMapper.FromSystem();
            var started = DateTime.UtcNow;
            var recent = new RecentEvents(Overlap);
            var recentAllowed = new RecentEvents(Overlap);
            var allowedWorks = true;
            var allowedAskedUntil = DateTime.MinValue;   // allowed connections up to here were asked for: not taken again from the feed
            var temporaryRules = new TemporaryRuleStore(TemporaryRuleStore.DefaultPath);
            using var licenseKey = LicenseKeys.ProductPublicKey();
            var identities = new IdentityGuard(new ProgramIdentityStore(ProgramIdentityStore.DefaultPath), new AuthenticodeSignatures());
            var nextIdentityCheck = DateTime.UtcNow;
            var nextPackageCheck = DateTime.UtcNow;
            var packagesSeen = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var backups = new RuleBackupStore(RuleBackupStore.DefaultFolder);
            var nextBackup = DateTime.UtcNow + TimeSpan.FromMinutes(1);
            string? lastBackup = null;
            var watch = new RuleWatch();
            var copies = new BlockedCopies(BlockedCopies.DefaultPath);
            var nextCopies = DateTime.UtcNow;
            var journal = new ChangeJournal(ChangeJournal.DefaultPath);
            var links = new ServerLinkStore(ServerLinkStore.DefaultPath);
            var nextCheckin = DateTime.UtcNow + TimeSpan.FromSeconds(10);
            var checkinEvery = ServerDefaults.CheckinInterval(ServerDefaults.CheckinSeconds);
            Task<CheckinOutcome?>? checkin = null;
            var policies = new ManagedPolicyStore(ManagedPolicyStore.DefaultPath);
            var logSettingsStore = new LogSettingsStore(LogSettingsStore.DefaultPath);
            LogSettings? logSettings = null;
            var nextLogCheck = DateTime.UtcNow;
            var nextTrim = DateTime.UtcNow + TimeSpan.FromMinutes(1);

            var gaveUp = false;
            var nextRestart = DateTime.MinValue;
            var restartWait = NetEventFeed.TooQuiet;
            var receivedAtRestart = -1L;

            // A round that never ends would stop the history, the alerts and the watch over the rules, while
            // the service still looks healthy. Windows starts the service again after this. Counted in
            // checks, not by the clock, so that a PC that slept is not taken for a stuck one.
            var checksWithoutRound = 0;
            using var stuck = new Timer(_ =>
            {
                if (Interlocked.Increment(ref checksWithoutRound) >= StuckAfter / StuckCheck && !stoppingToken.IsCancellationRequested)
                {
                    LogStuck(logger, (int)StuckAfter.TotalMinutes);
                    Environment.FailFast("CrioFire: the service's main loop is stuck.");
                }
            }, null, StuckCheck, StuckCheck);
            using var timer = new PeriodicTimer(PollInterval);
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                Interlocked.Exchange(ref checksWithoutRound, 0);
                feed.BeginRound();
                try
                {
                    // Re-read a short overlap each time, because the engine can record an event a
                    // moment after its timestamp; RecentEvents drops the ones already logged.
                    var now = DateTime.UtcNow;
                    var from = now - Overlap < started ? started : now - Overlap;

                    // How much history to keep: read every minute; a change applies at once.
                    if (now >= nextLogCheck)
                    {
                        nextLogCheck = now + LogSettingsInterval;
                        if (engine.KeepNetEventCollection())
                        {
                            LogCollectionWasOff(logger);
                        }

                        var current = logSettingsStore.Load();
                        if (current != logSettings)
                        {
                            log.MaxBytes = allowedLog.MaxBytes = current.RotateBytes;
                            nextTrim = logSettings is null ? nextTrim : now;
                            logSettings = current;
                        }
                    }

                    if (now >= nextTrim && logSettings is not null)
                    {
                        nextTrim = now + TrimInterval;
                        var removed = LogRetention.Trim(log, now.AddDays(-logSettings.KeepDays)) + LogRetention.Trim(allowedLog, now.AddDays(-logSettings.KeepDays));
                        if (removed > 0)
                        {
                            LogTrimmed(logger, removed, logSettings.KeepDays);
                        }
                    }

                    // Windows can stop delivering without a word (its filtering engine was started again, or the PC had no memory left).
                    if (feed.Active && feed.Silence >= NetEventFeed.TooQuiet && now >= nextRestart)
                    {
                        // Seen when the PC ran out of memory: Windows ended the delivery, and may refuse a new
                        // one until there is memory again. The old one goes only when the new one is there.
                        nextRestart = now + TimeSpan.FromSeconds(30);
                        var minutes = (int)feed.Silence.TotalMinutes;
                        var opened = WfpEngine.Open();
                        IDisposable delivery;
                        try
                        {
                            delivery = opened.SubscribeNetEvents(feed.Add, feed.Add);
                        }
                        catch
                        {
                            opened.Dispose();
                            throw;   // logged below; the next try in half a minute
                        }

                        var (oldSubscription, oldEngine) = (subscription, eventsEngine);
                        (subscription, eventsEngine) = (delivery, opened);

                        // Not on this thread: ending a dead subscription may wait for Windows.
                        _ = Task.Run(() =>
                        {
                            oldSubscription?.Dispose();
                            oldEngine?.Dispose();
                        }, CancellationToken.None);

                        // Nothing came since the last time either: perhaps this PC really is quiet.
                        restartWait = feed.Received == receivedAtRestart ? TimeSpan.FromMinutes(Math.Min(30, restartWait.TotalMinutes * 2)) : NetEventFeed.TooQuiet;
                        receivedAtRestart = feed.Received;
                        nextRestart = now + restartWait;
                        feed.Restarted();
                        LogDeliveryRestarted(logger, minutes);
                    }

                    // One listing of the filters per round, shared by everything below: it reads every
                    // filter on the PC (thousands), which is the costliest thing this loop does.
                    var filters = engine.ListFilters();
                    var gone = watch.Look(filters, LastChange.Default.Utc(), now);
                    if (gone.Count > 0)
                    {
                        var restored = RuleWatch.Restore(engine, gone);
                        LogRulesRemoved(logger, gone.Count, restored);
                        journal.Add(new ChangeEntry(now, "unknown program", "outside CrioFire", "restore", $"Rules were removed without CrioFire: {gone.Count} filters. {restored} rules were put back."));
                        filters = engine.ListFilters();
                    }
                    else if (watch.GaveUp && !gaveUp)
                    {
                        LogGaveUp(logger);
                        journal.Add(new ChangeEntry(now, "unknown program", "outside CrioFire", "restore", "Rules keep being removed without CrioFire. They are no longer put back: look for the program that does it."));
                    }

                    gaveUp = watch.GaveUp;
                    IReadOnlyList<BlockedConnection> blocked;
                    if (feed.Active)
                    {
                        var ours = filters.ToDictionary(f => f.FilterId);
                        blocked = [.. feed.TakeBlocked().Select(b => b with { Rule = ours.GetValueOrDefault(b.FilterId) }).Where(b => b.Rule is not null)];
                    }
                    else
                    {
                        blocked = recent.KeepNew(engine.ReadBlockedConnections(from, now, crioFireOnly: true, paths, filters), now);
                    }

                    if (blocked.Count > 0)
                    {
                        log.Append(blocked);
                        security.Add(blocked);
                        foreach (var stopped in blocked)
                        {
                            if (stopped is { Remote: { } remote, Rule.Kind: FilterKind.Blocklist or FilterKind.Offender })
                            {
                                OffenderStore.Default.Seen(remote.Address, stopped.Rule.Kind == FilterKind.Blocklist);
                            }
                        }

                        LogBlocked(logger, blocked.Count);
                    }

                    // Managed PCs send the company's CrioFire Server a small state report every few
                    // minutes (the server sets how often). Connections go only when an administrator
                    // asks for them. The check-in runs beside this loop, so a slow or unreachable
                    // server never delays the firewall's work.
                    if (checkin is { IsCompletedSuccessfully: true } done && done.Result is { } outcome)
                    {
                        checkin = null;
                        checkinEvery = outcome.Interval;
                        watch.Forget();
                        ApplyPolicy(engine, links, policies, outcome, backups, temporaryRules, now);
                    }

                    if (now >= nextCheckin && checkin is null or { IsCompleted: true })
                    {
                        nextCheckin = now + checkinEvery;
                        checkin = null;
                        if (links.Load() is { } link)
                        {
                            var license = LicenseKeys.Check(new LicenseStore(LicenseStore.DefaultPath).Key, now, licenseKey);
                            var report = CheckinReports.Build(engine, identities.Store.Changed().Count,
                                new TamperProtection(TamperProtection.DefaultPath).RequireAdmin,
                                license.State,
                                link.PolicyId,
                                link.PolicyVersion,
                                license.LicenseId);
                            checkin = CheckinAsync(links, link, report, log, allowedLog, stoppingToken);
                        }
                    }

                    feed.KeepAllowed = logSettings?.RecordAllowed != false;
                    if (allowedWorks && logSettings?.RecordAllowed != false)
                    {
                        try
                        {
                            // Some Windows deliver blocked connections but no allowed ones. Until the
                            // first allowed one arrives that way, ask for them (which leaks, but a
                            // history with nothing in it would be worse).
                            IReadOnlyList<AllowedConnection> allowed;
                            if (feed.Active && feed.AllowedReceived > 0)
                            {
                                var asked = allowedAskedUntil;
                                allowed = [.. feed.TakeAllowed().Where(a => a.TimeUtc > asked).Select(a => a with { Rule = AllowReasons.Resolve(filters, a) })];
                            }
                            else
                            {
                                allowed = recentAllowed.KeepNew(engine.ReadAllowedConnections(from, now, paths, filters), now);
                                allowedAskedUntil = now;
                                foreach (var connection in allowed)
                                {
                                    RemoteDesktop.Default.Connected(connection);
                                }
                            }

                            if (now >= nextCopies)
                            {
                                nextCopies = now + CopiesInterval;
                                copies.Follow([.. filters.Where(f => f is { Kind: FilterKind.AppRule, Rule.Action: RuleAction.Block }).Select(f => f.Rule!.AppPath).Distinct(StringComparer.OrdinalIgnoreCase)]);
                            }

                            foreach (var app in allowed.Where(a => a is { AppPath: not null, IsLoopback: false, Rule: not { Kind: FilterKind.AppRule } }).Select(a => a.AppPath!).Distinct(StringComparer.OrdinalIgnoreCase))
                            {
                                if (copies.OriginalOf(app) is { } original)
                                {
                                    var direction = filters.Where(f => f is { Kind: FilterKind.AppRule, Rule.Action: RuleAction.Block } && string.Equals(f.Rule!.AppPath, original, StringComparison.OrdinalIgnoreCase))
                                        .Aggregate((TrafficDirection)0, (d, f) => d | f.Rule!.Direction);
                                    engine.SetAppRule(app, RuleAction.Block, direction == 0 ? TrafficDirection.Outbound : direction);
                                    LogCopyBlocked(logger, app, original);
                                    journal.Add(new ChangeEntry(now, "CrioFire", "service", "blockCopy", $"Blocked {app}: it is a copy of {original}, which you blocked. If you remove this rule, it stays allowed."));
                                }
                            }

                            if (allowed.Count > 0)
                            {
                                allowedLog.AppendSummaries(AllowedSummary.Aggregate(NameServices(allowed, filters)));
                            }
                        }
                        catch (EntryPointNotFoundException ex)
                        {
                            // Windows without FwpmNetEventEnum2: keep blocking, stop trying this.
                            allowedWorks = false;
                            LogAllowedUnavailable(logger, ex);
                        }
                    }

                    // "Allow for 1 hour" and similar: remove rules whose time is up.
                    var expired = temporaryRules.ExpireDue(engine, now);
                    if (expired > 0)
                    {
                        watch.Forget();
                        LogExpired(logger, expired);
                    }

                    // Store apps move to a new folder with every update; renew their rules to match.
                    if (now >= nextPackageCheck)
                    {
                        nextPackageCheck = now + PackageInterval;
                        try
                        {
                            foreach (var package in StoreApps.Refresh(engine, packagesSeen))
                            {
                                watch.Forget();
                                LogPackageRenewed(logger, package);
                            }
                        }
                        catch (ArgumentException ex)
                        {
                            LogPollError(logger, ex);
                        }
                    }

                    // Automatic backups: days of rule-making must not be lost to one wrong click.
                    if (now >= nextBackup)
                    {
                        nextBackup = now + BackupInterval;
                        lastBackup ??= backups.LatestFingerprint() ?? string.Empty;
                        var rules = RuleBackup.Export(engine, temporaryRules, now, new DomainRuleStore(DomainRuleStore.DefaultPath));
                        var fingerprint = RuleBackup.Fingerprint(rules);
                        if (rules.Count > 0 && fingerprint != lastBackup)
                        {
                            var saved = backups.Save(rules, "auto");
                            LogBackedUp(logger, saved);
                            lastBackup = fingerprint;
                        }
                    }

                    // A program put in place of an allowed one, or a tampered copy, loses the permission.
                    if (now >= nextIdentityCheck || identities.AnyTouched())
                    {
                        nextIdentityCheck = now + IdentityInterval;
                        foreach (var changed in identities.Enforce(engine, now, temporaryRules))
                        {
                            watch.Forget();
                            LogProgramChanged(logger, changed.App, changed.WasPublisher ?? "unsigned", changed.NowPublisher ?? "unsigned", changed.Blocked);
                        }
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // Whatever went wrong this round (a damaged file, an answer nobody expected), the
                    // service keeps running: stopping would take alerts and the history with it.
                    LogPollError(logger, ex);
                }
            }
        }
    }

    /// <summary>
    /// One check-in with the CrioFire Server, and the connections when an administrator asked for
    /// them. The result is kept in server.json for the app and the command line. Returns the
    /// interval the server wants until the next check-in, or null after a failure.
    /// </summary>
    private async Task<CheckinOutcome?> CheckinAsync(ServerLinkStore links, ServerLink link, CheckinReport report, TrafficLog blockedLog, TrafficLog allowedLog, CancellationToken stoppingToken)
    {
        try
        {
            using var client = new ManagementClient(link.Url, link.Fingerprint);
            // Reads a day of history: not on the loop that keeps the rules.
            var serious = await Task.Run(() => CheckinReports.SeriousIncidents(blockedLog, DateTime.UtcNow), stoppingToken).ConfigureAwait(false);
            var answer = await client.CheckinAsync(link, report with { SeriousIncidents = serious }, stoppingToken).ConfigureAwait(false);
            if (answer.Activity is { } asked)
            {
                var upload = CheckinReports.Activity(asked, blockedLog, allowedLog, DateTime.UtcNow);
                await client.UploadActivityAsync(link, upload, stoppingToken).ConfigureAwait(false);
                LogActivitySent(logger, upload.Page.Items.Count, link.Url);
            }

            // The organization's license, so nobody types the key on each PC.
            if (answer.LicenseKey is { } key)
            {
                using var publicKey = LicenseKeys.ProductPublicKey();
                try
                {
                    if (CheckinReports.AcceptLicense(key, new LicenseStore(LicenseStore.DefaultPath), publicKey, DateTime.UtcNow))
                    {
                        LogLicenseReceived(logger, link.Url);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    LogPollError(logger, ex);   // the check-in itself worked; the key comes again next time
                }
            }

            SaveIfStillEnrolled(links, link with { LastCheckinUtc = DateTime.UtcNow, LastError = null });
            return new CheckinOutcome(link.DeviceId, ServerDefaults.CheckinInterval(answer.NextCheckinSeconds), answer.PolicyId, answer.PolicyVersion, answer.Policy);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException
                                   or System.Text.Json.JsonException or NotSupportedException or InvalidOperationException or ArgumentException or UnauthorizedAccessException)
        {
            // Also an answer that is not what a CrioFire Server sends (a proxy's error page, say): noted, tried again later.
            if (!stoppingToken.IsCancellationRequested)
            {
                SaveIfStillEnrolled(links, link with { LastError = ex.Message });
                LogCheckinFailed(logger, link.Url, ex.Message);
            }

            return null;
        }
    }

    /// <summary>
    /// Puts the organization's policy in force when the server sent a new one, or removes the
    /// organization's rules when the PC no longer has a policy. Runs on the main loop, which owns
    /// the filtering-engine session.
    /// </summary>
    private void ApplyPolicy(WfpEngine engine, ServerLinkStore links, ManagedPolicyStore policies, CheckinOutcome outcome,
        RuleBackupStore backups, TemporaryRuleStore temporaryRules, DateTime now)
    {
        if (links.Load() is not { } link || link.DeviceId != outcome.DeviceId)
        {
            return;
        }

        try
        {
            if (outcome.Policy is { } policy)
            {
                var rules = ManagedPolicies.Apply(engine, policy, backups, temporaryRules, new TamperProtection(TamperProtection.DefaultPath), now,
                    new DomainRuleStore(DomainRuleStore.DefaultPath));
                policies.Save(policy);
                links.Save(link with { PolicyId = policy.Id, PolicyVersion = policy.Version });
                LogPolicyApplied(logger, policy.Name, policy.Version, rules);
                new ChangeJournal(ChangeJournal.DefaultPath).Add(new ChangeEntry(now, "CrioFire Server", "server", "policy", $"The organization's policy {policy.Name}, version {policy.Version}, was applied: {rules} rules."));
            }
            else if (outcome.PolicyId is null && link.PolicyId is not null)
            {
                ManagedPolicies.Clear(engine, policies, new DomainRuleStore(DomainRuleStore.DefaultPath));
                links.Save(link with { PolicyId = null, PolicyVersion = 0 });
                LogPolicyRemoved(logger);
                new ChangeJournal(ChangeJournal.DefaultPath).Add(new ChangeEntry(now, "CrioFire Server", "server", "policy", "The organization's policy was removed."));
            }
        }
        catch (Exception ex) when (ex is WfpException or ArgumentException or IOException or InvalidOperationException)
        {
            links.Save(link with { LastError = $"Could not apply the organization's policy: {ex.Message}" });
            LogPollError(logger, ex);
        }
    }

    /// <summary>What one check-in brought back.</summary>
    private sealed record CheckinOutcome(string DeviceId, TimeSpan Interval, string? PolicyId, int PolicyVersion, ManagedPolicy? Policy);

    /// <summary>Records a check-in result, unless the PC was unenrolled or enrolled elsewhere meanwhile.</summary>
    private static void SaveIfStillEnrolled(ServerLinkStore links, ServerLink link)
    {
        if (links.Load()?.DeviceId == link.DeviceId)
        {
            links.Save(link);
        }
    }

    /// <summary>For svchost.exe connections: finds which service owns the socket, when it is still open.</summary>
    private static IReadOnlyList<AllowedConnection> NameServices(IReadOnlyList<AllowedConnection> allowed, IReadOnlyList<CrioFireFilter> filters)
    {
        if (!allowed.Any(a => KnownApps.IsServiceHost(a.AppPath)))
        {
            return allowed;
        }

        IReadOnlyList<LiveConnection> table;
        IReadOnlyDictionary<int, string[]> services;
        try
        {
            table = ConnectionTable.Read();
            services = WindowsServiceList.ByProcess(WindowsServiceList.Read());
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            return allowed;
        }

        // With the service known, a service rule may turn out to be what allowed it.
        return allowed
            .Select(a => KnownApps.IsServiceHost(a.AppPath)
                ? a with { Service = ServiceAttribution.Find(table, services, a.Protocol, a.Local, a.Remote) }
                : a)
            .Select(a => a.Service is null ? a : a with { Rule = AllowReasons.Resolve(filters, a) })
            .ToList();
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "This Windows version cannot report allowed connections; only blocked ones will be shown.")]
    private static partial void LogAllowedUnavailable(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Information, Message = "{Count} block filters from an earlier version now let connections inside this PC through.")]
    private static partial void LogSparedLocal(ILogger logger, int count);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Left out because diagnostics.txt says '{Word}'.")]
    private static partial void LogSwitchedOff(ILogger logger, string word);

    [LoggerMessage(Level = LogLevel.Information, Message = "Windows delivers blocked and allowed connections as they happen.")]
    private static partial void LogSubscribed(ILogger logger);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Windows refused to deliver connections as they happen; asking for them every round instead. This way of asking leaks memory in Windows' own library: the service will grow until it is restarted.")]
    private static partial void LogNotSubscribed(ILogger logger, Exception exception);

    /// <summary>Runs something when the worker ends, however it ends.</summary>
    private sealed class AtEnd(Action action) : IDisposable
    {
        public void Dispose() => action();
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Registered CrioFire with the Windows Filtering Platform.")]
    private static partial void LogInstalled(ILogger logger);

    [LoggerMessage(Level = LogLevel.Information, Message = "CrioFire service started; {FilterCount} filters active.")]
    private static partial void LogStarted(ILogger logger, int filterCount);

    [LoggerMessage(Level = LogLevel.Error, Message = "Filtering engine call failed.")]
    private static partial void LogWfpError(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Blocked {App}: a copy of the blocked program {Original}.")]
    private static partial void LogCopyBlocked(ILogger logger, string app, string original);

    [LoggerMessage(Level = LogLevel.Warning, Message = "{Count} filters of CrioFire's rules were removed by something else; {Restored} rules were put back.")]
    private static partial void LogRulesRemoved(ILogger logger, int count, int restored);

    [LoggerMessage(Level = LogLevel.Error, Message = "CrioFire's rules keep being removed by something else. They are no longer put back.")]
    private static partial void LogGaveUp(ILogger logger);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Logged {Count} blocked connections.")]
    private static partial void LogBlocked(ILogger logger, int count);

    [LoggerMessage(Level = LogLevel.Information, Message = "Removed {Count} expired temporary rules.")]
    private static partial void LogExpired(ILogger logger, int count);

    [LoggerMessage(Level = LogLevel.Information, Message = "Removed {Count} history lines older than {Days} days.")]
    private static partial void LogTrimmed(ILogger logger, int count, int days);

    [LoggerMessage(Level = LogLevel.Information, Message = "Applied the organization's policy {Name} (version {Version}, {Rules} rules).")]
    private static partial void LogPolicyApplied(ILogger logger, string name, int version, int rules);

    [LoggerMessage(Level = LogLevel.Information, Message = "This PC no longer has an organization policy; its rules were removed.")]
    private static partial void LogPolicyRemoved(ILogger logger);

    [LoggerMessage(Level = LogLevel.Information, Message = "Sent {Rows} rows of connections to the CrioFire Server {Url}, as an administrator asked.")]
    private static partial void LogActivitySent(ILogger logger, int rows, string url);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not check in with the CrioFire Server {Url}: {Error}")]
    private static partial void LogCheckinFailed(ILogger logger, string url, string error);

    [LoggerMessage(Level = LogLevel.Information, Message = "Received the organization's license from {Url}")]
    private static partial void LogLicenseReceived(ILogger logger, string url);

    [LoggerMessage(Level = LogLevel.Information, Message = "Saved a backup of the rules: {Name}.")]
    private static partial void LogBackedUp(ILogger logger, string name);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Renewed the rules of the Store app {Package}.")]
    private static partial void LogPackageRenewed(ILogger logger, string package);

    [LoggerMessage(Level = LogLevel.Warning, Message = "{App} changed since it was allowed (publisher {Was} -> {Now}); blocked: {Blocked}.")]
    private static partial void LogProgramChanged(ILogger logger, string app, string was, string now, bool blocked);

    [LoggerMessage(Level = LogLevel.Critical, Message = "The service's main loop has not moved for {Minutes} minutes. The service ends, so that Windows starts it again.")]
    private static partial void LogStuck(ILogger logger, int minutes);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Another program had turned off the recording of connections in Windows. It is on again.")]
    private static partial void LogCollectionWasOff(ILogger logger);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Windows delivered no connections for {Minutes} minutes. Delivery was started again.")]
    private static partial void LogDeliveryRestarted(ILogger logger, int minutes);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Reading blocked connections failed; will retry.")]
    private static partial void LogPollError(ILogger logger, Exception exception);
}
