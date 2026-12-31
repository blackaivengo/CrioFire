using System.Reflection;

namespace CrioFire.Core.Api;

/// <summary>
/// Carries out API requests against the filtering engine. Used by the service for pipe clients,
/// and directly by criofire.exe when it runs elevated (so both paths behave identically).
/// Thread-safe: requests are handled one at a time.
/// </summary>
/// <param name="allowedLog">The service's log of allowed connections (allowed.log), for reports and the allowed list.</param>
/// <param name="identities">Checks that allowed programs stay the files the user allowed; null where not used (tests).</param>
/// <param name="backups">Where rule backups are kept (automatic, and before imports and "remove all"); null in tests.</param>
/// <param name="protection">Tamper protection; null means off (tests).</param>
/// <param name="license">The license key entered on this PC; null in tests.</param>
/// <param name="serverLink">The link to a company's CrioFire Server, when this PC is managed; null in tests.</param>
/// <param name="policy">The organization's policy in force, which can stop users from changing rules, the mode or tamper protection.</param>
/// <param name="domainRules">The domain rules (the service turns them into address filters); null where not used (tests).</param>
/// <param name="logSettings">How much connection history the service keeps; null where not used (tests).</param>
/// <param name="updates">The update check's setting and last result; null where not used (tests).</param>
/// <param name="selfProtection">The check of CrioFire's own files and the way to stop the service; null where not used (tests).</param>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001:Types that own disposable fields should be disposable",
    Justification = "One per process, for as long as it runs; its timer only runs while history is kept in memory.")]
public sealed class ApiHandler(WfpEngine engine, TemporaryRuleStore? temporaryRules = null, TrafficLog? trafficLog = null, TrafficLog? allowedLog = null, IdentityGuard? identities = null, RuleBackupStore? backups = null, TamperProtection? protection = null, LicenseStore? license = null, global::CrioFire.Core.Management.ServerLinkStore? serverLink = null, ManagedPolicyStore? policy = null, DomainRuleStore? domainRules = null, DataUsageStore? usage = null, LogSettingsStore? logSettings = null, UpdateStore? updates = null, SelfProtection? selfProtection = null)
{
    /// <summary>The connections Windows delivers to the service as they happen; null outside the service.</summary>
    public NetEventFeed? Feed { get; init; }

    /// <summary>The threat blocklists' settings; null where not used (tests).</summary>
    public BlocklistStore? Blocklist { get; init; }

    /// <summary>Where events are sent; null where not used (tests).</summary>
    public LogExportStore? LogExport { get; init; }

    /// <summary>Attack protection's settings; null where not used (tests).</summary>
    public OffenderStore? Offenders { get; init; }

    /// <summary>Closed ports; null where not used (tests).</summary>
    public IncomingStore? Incoming { get; init; }

    /// <summary>Whoever changes something from afar stays connected; null: not (tests).</summary>
    public StayConnectedKeeper? StayConnected { get; init; }

    /// <summary>What is around this PC; tests say it themselves.</summary>
    public Func<Surroundings> Around { get; init; } = Surroundings.Read;

    /// <summary>Installs newer versions; null outside the service.</summary>
    public UpdateInstaller? Installer { get; init; }

    private static readonly string Version =
        typeof(ApiHandler).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";

    private readonly Lock _gate = new();
    private readonly Lazy<System.Security.Cryptography.ECDsa?> _licenseKey = new(LicenseKeys.ProductPublicKey);

    /// <summary>For callers that are either fully trusted (an elevated command line) or read-only.</summary>
    public ApiResponse Handle(ApiRequest request, bool canWrite) =>
        Handle(request, canWrite ? ClientRights.Administrator : ClientRights.ReadOnly);

    /// <summary>The longest the app may be left to change rules without asking.</summary>
    public const int MaxUnlockMinutes = 60;

    /// <summary>What an unlock lasts when no time is given.</summary>
    public const int DefaultUnlockMinutes = 10;

    // Windows session -> until when its app may change rules without asking. In memory only:
    // a restart of the service, or any change to tamper protection, ends every one.
    private readonly Dictionary<uint, DateTime> _unlocked = [];

    [ThreadStatic]
    private static uint? _session;

    /// <summary>Where changes are recorded; null: nowhere (tests).</summary>
    public ChangeJournal? Journal { get; init; }

    /// <summary>Told about every change, so that rules that vanish without one stand out; null: not (tests).</summary>
    public LastChange? Changed { get; init; }

    /// <summary>Whom to name in the journal, for a client in a Windows session (null: this process).</summary>
    public Func<uint?, string> UserName { get; init; } = _ => $"{Environment.UserDomainName}\\{Environment.UserName}";

    /// <summary>For the service: <paramref name="session"/> is the Windows session the client runs in.</summary>
    public ApiResponse Handle(ApiRequest request, ClientRights rights, uint? session)
    {
        var before = _session;
        _session = session;
        try
        {
            return Handle(request, rights);
        }
        finally
        {
            _session = before;
        }
    }

    /// <summary>Until when the app in this session may change rules without asking; null when it must ask.</summary>
    private DateTime? UnlockedUntil(uint? session, DateTime nowUtc)
    {
        if (session is not { } id)
        {
            return null;
        }

        lock (_unlocked)
        {
            if (_unlocked.TryGetValue(id, out var until))
            {
                if (until > nowUtc)
                {
                    return until;
                }

                _unlocked.Remove(id);
            }

            return null;
        }
    }

    private ApiResponse Unlock(ApiRequest request, ClientRights rights)
    {
        if (rights != ClientRights.Administrator)
        {
            return ApiResponse.Failure("Letting the app change rules without asking needs administrator approval.", ApiOps.ApprovalRequired);
        }

        if (_session is not { } session)
        {
            return ApiResponse.Failure("This needs the criofire service to be running.");
        }

        if (protection?.RequireAdmin != true)
        {
            return ApiResponse.Failure("Tamper protection is off: the app already changes rules without asking.");
        }

        var minutes = Math.Clamp(request.ExpiresMinutes ?? DefaultUnlockMinutes, 1, MaxUnlockMinutes);
        var until = DateTime.UtcNow.AddMinutes(minutes);
        lock (_unlocked)
        {
            _unlocked[session] = until;
        }

        return new ApiResponse { Ok = true, UnlockedUntilUtc = until };
    }

    private ApiResponse LockAgain()
    {
        lock (_unlocked)
        {
            if (_session is { } session)
            {
                _unlocked.Remove(session);
            }
        }

        return new ApiResponse { Ok = true };
    }

    public ApiResponse Handle(ApiRequest request, ClientRights rights)
    {
        ArgumentNullException.ThrowIfNull(request);
        var changes = Changed is not null && rights != ClientRights.ReadOnly && ApiOps.IsWrite(request.Op);
        if (changes)
        {
            Changed!.Note();
        }

        var response = Answer(request, rights);
        if (changes)
        {
            Changed!.Note();   // a long one: from its end
        }

        if (response.Ok && StayConnected is not null
            && ((request.Op == ApiOps.SetOffenders && string.Equals(request.Action, "block", StringComparison.OrdinalIgnoreCase))
                || (request.Op == ApiOps.AddNetRule && string.Equals(request.Action, "block", StringComparison.OrdinalIgnoreCase))))
        {
            try
            {
                lock (_gate)
                {
                    StayConnected.Blocked(engine, request.Addresses, _session);
                }
            }
            catch (Exception ex) when (ex is WfpException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
            {
                return ApiResponse.Failure($"Blocked, but the address may still connect, because it was kept connected: {ex.Message} Try: criofire connected forget <address>");
            }
        }

        if (response.Ok && Journal is not null
            && ChangeJournal.For(request, UserName(_session), _session is null ? "command line" : rights == ClientRights.Administrator ? "administrator" : "app", DateTime.UtcNow) is { } change)
        {
            Journal.Add(change);
        }

        return response;
    }

    private ApiResponse Answer(ApiRequest request, ClientRights rights)
    {
        if (request.Op == ApiOps.Lock)
        {
            // Asking again is always safe, so the app may do it; other programs have no say in it.
            return rights == ClientRights.ReadOnly ? ApiResponse.Failure("Not allowed.") : LockAgain();
        }

        if (request.Op == ApiOps.Unlock)
        {
            return rights == ClientRights.ReadOnly
                ? ApiResponse.Failure("Not allowed: changing CrioFire needs the CrioFire app or an administrator prompt (right-click Terminal or Command Prompt, Run as administrator).")
                : Unlock(request, rights);
        }

        if (ApiOps.IsWrite(request.Op))
        {
            if (rights == ClientRights.ReadOnly)
            {
                return ApiResponse.Failure("Not allowed: changing CrioFire needs the CrioFire app or an administrator prompt (right-click Terminal or Command Prompt, Run as administrator).");
            }

            // The setting itself always needs approval; other changes do unless this session was unlocked for a while.
            if (rights == ClientRights.CrioFireApp
                && (request.Op == ApiOps.SetProtection || (protection?.RequireAdmin == true && UnlockedUntil(_session, DateTime.UtcNow) is null)))
            {
                return ApiResponse.Failure(
                    request.Op == ApiOps.SetProtection
                        ? "Changing tamper protection needs administrator approval."
                        : "Tamper protection is on: changing rules needs administrator approval (approve the prompt in the app, or use an administrator prompt).",
                    ApiOps.ApprovalRequired);
            }

            if (policy?.Load() is { } managed && ManagedRefusal(request, managed) is { } refusal)
            {
                return ApiResponse.Failure(refusal);
            }

            if (StayConnected is not null && request.Op != ApiOps.SetStayConnected)
            {
                string? why = null;
                try
                {
                    lock (_gate)
                    {
                        why = StayConnected.BeforeChange(engine, _session, UserName(_session), DateTime.UtcNow) ? null : "Windows does not say where you are connected from";
                    }
                }
                catch (Exception ex) when (ex is WfpException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or ArgumentException)
                {
                    why = ex.Message.TrimEnd('.');
                }

                // Pulling the plug without knowing that one can come back is what this is there to prevent.
                if (why is not null && BlocksEveryone(request))
                {
                    return ApiResponse.Failure($"Not done: this blocks everyone, and your own connection could not be kept open ({why}). To do it all the same: criofire connected off");
                }
            }
        }

        if (request.Op == ApiOps.StopService)
        {
            // Stopping the firewall's service is never left to a program that merely runs as the user.
            if (rights != ClientRights.Administrator)
            {
                return ApiResponse.Failure("Stopping the CrioFire service needs administrator approval (use an administrator prompt).", ApiOps.ApprovalRequired);
            }

            if (selfProtection?.StopRequested is not { } stop)
            {
                return ApiResponse.Failure("The criofire service is not running.");
            }

            stop();
            return new ApiResponse { Ok = true };
        }

        if (request.Op == ApiOps.Diagnostics)
        {
            // Numbers for anyone who may ask the service anything; collecting first stops the world for a moment: administrators only.
            return new ApiResponse
            {
                Ok = true,
                Memory = MemoryInfo.OfThisProcess(collect: request.All == true && rights == ClientRights.Administrator) with
                {
                    Events = (DiagnosticSwitches.Load() is { Count: > 0 } off ? $"[diagnostics.txt: {string.Join(", ", off.Order())}] " : string.Empty) + (Feed is null ? null
                        : !Feed.Active ? "asked for every round (the old way, which leaks)"
                        : Feed.AllowedReceived > 0 ? $"delivered by Windows ({Feed.Received} so far, {Feed.AllowedReceived} of them allowed)"
                        : $"delivered by Windows ({Feed.Received} so far, none of them allowed - allowed ones are still asked for every round, which leaks)") + (Feed is null ? null : $"; {Feed.Health()}"),
                    Blocks = TryBlockSummary(),
                },
            };
        }

        if (request.Op == ApiOps.Integrity)
        {
            if (selfProtection is null)
            {
                return ApiResponse.Failure("The file check is not available here.");
            }

            try
            {
                // Anyone may read the last result; checking again reads every file, so not for read-only clients.
                var fresh = request.All == true && rights != ClientRights.ReadOnly;
                return new ApiResponse { Ok = true, Integrity = fresh ? selfProtection.Check(DateTime.UtcNow) : selfProtection.Latest ?? selfProtection.Check(DateTime.UtcNow) };
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return ApiResponse.Failure(ex.Message);
            }
        }

        if (request.Op == ApiOps.ResetUsage && rights == ClientRights.ReadOnly)
        {
            return ApiResponse.Failure("Not allowed: clearing the data counts needs the CrioFire app or an administrator prompt.");
        }

        if (request.Op is ApiOps.Update or ApiOps.CheckUpdate or ApiOps.SetUpdateCheck or ApiOps.SetUpdateMode or ApiOps.InstallUpdate)
        {
            if (request.Op == ApiOps.CheckUpdate && rights == ClientRights.ReadOnly)
            {
                return ApiResponse.Failure("Not allowed: checking for updates needs the CrioFire app or an administrator prompt.");
            }

            if (request.Op is ApiOps.SetUpdateMode or ApiOps.InstallUpdate && rights != ClientRights.Administrator)
            {
                // Which software gets installed on the PC is the administrator's decision, with tamper protection off too.
                return ApiResponse.Failure("Installing updates needs administrator approval.", ApiOps.ApprovalRequired);
            }

            try
            {
                return updates is null
                    ? ApiResponse.Failure("The update check needs the criofire service.")
                    : Update(request, updates);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException)
            {
                return ApiResponse.Failure(ex.Message);
            }
        }

        if (request.Op == ApiOps.Changes)
        {
            // Names people: not for every program that runs on the PC.
            return rights == ClientRights.ReadOnly ? ApiResponse.Failure("Not allowed: the list of changes needs the CrioFire app or an administrator prompt.")
                : Journal is null ? ApiResponse.Failure("Changes are not recorded here.")
                : new ApiResponse { Ok = true, Changes = [.. Journal.Read(DateTime.UtcNow.AddMinutes(-(request.Minutes ?? 7 * 24 * 60)))] };
        }

        if (request.Op is ApiOps.LogExport or ApiOps.SetLogExport)
        {
            if (rights != ClientRights.Administrator && request.Op == ApiOps.SetLogExport)
            {
                // Where a record of this PC's connections is sent is the administrator's decision, with tamper protection off too.
                return ApiResponse.Failure("Sending logs elsewhere needs administrator approval.", ApiOps.ApprovalRequired);
            }

            try
            {
                var store = LogExport ?? throw new InvalidOperationException("Sending logs needs the criofire service.");
                if (request.Op == ApiOps.SetLogExport)
                {
                    store.Save(request.LogExport ?? throw new ArgumentException("Give the settings."));
                }

                return new ApiResponse { Ok = true, LogExport = store.Info() };
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException)
            {
                return ApiResponse.Failure(ex.Message);
            }
        }

        if (request.Op is ApiOps.Blocklist or ApiOps.SetBlocklist or ApiOps.Offenders or ApiOps.Addresses or ApiOps.SetOffenders)
        {
            if (request.Op == ApiOps.SetBlocklist && rights != ClientRights.Administrator && string.Equals(request.Action, "addList", StringComparison.OrdinalIgnoreCase))
            {
                // The service, which may read any file and reach any address, is told where to read: an administrator's decision.
                return ApiResponse.Failure("Adding a list needs administrator approval.", ApiOps.ApprovalRequired);
            }

            try
            {
                return request.Op is ApiOps.Offenders or ApiOps.Addresses or ApiOps.SetOffenders ? ChangeOffenders(request) : ChangeBlocklist(request, rights);
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                return ApiResponse.Failure(ex.Message);
            }
        }

        if (request.Op is ApiOps.StayConnected or ApiOps.SetStayConnected)
        {
            try
            {
                var keeper = StayConnected ?? throw new InvalidOperationException("Staying connected needs the criofire service.");
                if (request.Op == ApiOps.SetStayConnected)
                {
                    lock (_gate)
                    {
                        keeper.Change(engine, request.Enabled, request.Addresses);
                    }
                }

                return new ApiResponse { Ok = true, StayConnected = keeper.Info(_session) };
            }
            catch (Exception ex) when (ex is WfpException or IOException or UnauthorizedAccessException or InvalidOperationException or System.ComponentModel.Win32Exception or ArgumentException)
            {
                return ApiResponse.Failure(ex.Message);
            }
        }

        if (request.Op is ApiOps.Incoming or ApiOps.SetIncoming or ApiOps.KeepIncoming or ApiOps.IncomingUse)
        {
            if (request.Op == ApiOps.KeepIncoming && rights == ClientRights.ReadOnly)
            {
                return ApiResponse.Failure("Not allowed: this needs the CrioFire app or an administrator prompt.");
            }

            try
            {
                return ChangeIncoming(request);
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or InvalidOperationException or System.Net.NetworkInformation.NetworkInformationException)
            {
                return ApiResponse.Failure(ex.Message);
            }
        }

        if (request.Op is ApiOps.Logs or ApiOps.SetLogs or ApiOps.ClearLogs)
        {
            try
            {
                return Logs(request);
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                return ApiResponse.Failure(ex.Message);
            }
        }

        if (request.Op is ApiOps.Report or ApiOps.Allowed or ApiOps.Traffic or ApiOps.Map or ApiOps.Usage or ApiOps.ResetUsage or ApiOps.WouldBlock or ApiOps.Incidents)
        {
            // Reads the log files, which can take seconds: other clients (the app asks for the
            // status and the rules every 2 seconds) must not wait for it.
            try
            {
                return request.Op switch
                {
                    ApiOps.Report => Remembered(request, () => Report(request), request.Period is ReportBuilder.Week or ReportBuilder.Month ? TimeSpan.FromMinutes(2) : TimeSpan.FromSeconds(20)),
                    ApiOps.Allowed => Remembered(request, () => Allowed(request)),
                    ApiOps.Map => Remembered(request, () => Map(request), TimeSpan.FromSeconds(20)),
                    ApiOps.Usage => Usage(request, DateOnly.FromDateTime(DateTime.Now)),
                    ApiOps.ResetUsage => ResetUsage(),
                    ApiOps.WouldBlock => WouldBlock(request),
                    ApiOps.Incidents => Remembered(request, () => FindIncidents(request), TimeSpan.FromMinutes(1)),
                    _ => Traffic(request),
                };
            }
            catch (Exception ex) when (ex is WfpException or IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException)
            {
                return ApiResponse.Failure(ex.Message);
            }
        }

        lock (_gate)
        {
            try
            {
                return request.Op switch
                {
                    ApiOps.Status => Status(),
                    ApiOps.List => List(),
                    ApiOps.Events => Events(request),
                    ApiOps.SetRule => SetRule(request),
                    ApiOps.RemoveRules => RemoveRules(request),
                    ApiOps.RemoveFilter => RemoveFilter(request),
                    ApiOps.SetMode => SetMode(request),
                    ApiOps.Panic => Panic(request),
                    ApiOps.AddNetRule => AddNetRule(request),
                    ApiOps.SetServiceRule => SetServiceRule(request),
                    ApiOps.RemoveServiceRules => RemoveServiceRules(request),
                    ApiOps.SetAutoRule => SetAutoRule(request),
                    ApiOps.Changed => new ApiResponse { Ok = true, Changed = identities?.Store.Changed().ToList() ?? [] },
                    ApiOps.Trust => Trust(request),
                    ApiOps.ExportRules => new ApiResponse { Ok = true, RuleSet = RuleBackup.Export(engine, temporaryRules, DateTime.UtcNow, domainRules) },
                    ApiOps.Domains => Domains(),
                    ApiOps.SetDomainRule => SetDomainRule(request),
                    ApiOps.RemoveDomainRule => RemoveDomainRule(request),
                    ApiOps.ImportRules => Import(request.RuleSet ?? throw new ArgumentException("ruleSet is required."), request),
                    ApiOps.SetProtection => SetProtection(request),
                    ApiOps.License => new ApiResponse { Ok = true, License = LicenseKeys.Check(license?.Key, DateTime.UtcNow, _licenseKey.Value) },
                    ApiOps.SetLicense => SetLicense(request),
                    ApiOps.Management => new ApiResponse { Ok = true, Management = serverLink?.Load() is { } link ? global::CrioFire.Core.Management.ManagementInfo.From(link, policy?.Load()) : null },
                    ApiOps.Backups => new ApiResponse { Ok = true, Backups = backups?.List().ToList() ?? [] },
                    ApiOps.RestoreBackup => Import(
                        (backups ?? throw new InvalidOperationException("Backups need the criofire service.")).Load(Required(request.Name, "name")),
                        request with { ImportMode = "replace", WithMode = true }),
                    _ => ApiResponse.Failure($"Unknown operation '{request.Op}'."),
                };
            }
            catch (Exception ex) when (ex is WfpException or IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException)
            {
                return ApiResponse.Failure(ex.Message);
            }
        }
    }

    private ApiResponse Status()
    {
        var installed = engine.IsInstalled();
        return new ApiResponse
        {
            Ok = true,
            Status = new StatusInfo(
                installed,
                FilterDescriptions.ModeText(installed ? engine.GetMode() : FirewallMode.Learning),
                installed ? engine.ListFilters().Count : 0,
                Version,
                FilterDescriptions.PanicText(installed ? engine.GetPanic() : PanicState.Off),
                identities?.Store.Changed().Count ?? 0,
                protection?.RequireAdmin ?? false,
                NewVersion(out var url),
                url,
                selfProtection?.Latest?.Findings.Count ?? 0,
                selfProtection?.UnexpectedStopUtc,
                protection?.RequireAdmin == true ? UnlockedUntil(_session, DateTime.UtcNow) : null,
                Installer?.Stage,
                Installer?.CanInstall == true),
        };
    }

    /// <summary>The newer release the daily check found, for the app's banner; null when there is none or the check is off.</summary>
    private string? NewVersion(out string? url)
    {
        url = null;
        if (updates is null || !updates.Enabled || updates.TurnedOffByPolicy || updates.State(UpdateCheck.CurrentVersion) is not { Newer: true, Last.Latest: { } latest })
        {
            return null;
        }

        url = latest.Url;
        return latest.Version;
    }

    private ApiResponse ChangeIncoming(ApiRequest request)
    {
        var store = Incoming ?? throw new InvalidOperationException("Closing ports needs the criofire service.");
        var now = DateTime.UtcNow;
        if (request.Op == ApiOps.IncomingUse)
        {
            var minutes = request.Minutes is > 0 and <= 43200 ? request.Minutes.Value : 7 * 24 * 60;
            var events = _index.Events(blocked: false, allowed: true, now.AddMinutes(-minutes));
            return new ApiResponse { Ok = true, IncomingUse = IncomingUse.From(events, request.IncomingSettings ?? store.State().At(now), Around()) };
        }

        if (request.Op == ApiOps.SetIncoming)
        {
            store.Save(request.IncomingSettings ?? throw new ArgumentException("Give the settings."), keep: request.Enabled == true, now);
        }
        else if (request.Op == ApiOps.KeepIncoming && !store.EndTrial(request.Enabled ?? throw new ArgumentException("Say enabled true or false."), now))
        {
            return ApiResponse.Failure("There is nothing to keep: the change was undone already, or kept before. criofire incoming shows what is in force.");
        }

        var state = store.State();
        var around = Around();
        return new ApiResponse
        {
            Ok = true,
            Incoming = new IncomingInfo(state.At(now), state.TrialUntilUtc is { } until && until > now ? until : null, [.. around.OwnSubnets], around.Vpn.Count > 0, WindowsFirewall.OffOn()),
        };
    }

    private ApiResponse ChangeOffenders(ApiRequest request)
    {
        var store = Offenders ?? throw new InvalidOperationException("Attack protection needs the criofire service.");
        int? count = null;
        if (request.Op == ApiOps.Addresses)
        {
            return new ApiResponse { Ok = true, OffenderPage = store.Page(request.OffenderFilter ?? new OffenderFilter(), DateTime.UtcNow) };
        }

        if (request.Op == ApiOps.SetOffenders)
        {
            if (request.Addresses is not null)
            {
                switch (request.Action?.ToLowerInvariant())
                {
                    case "block":
                        count = store.Block(request.Addresses, DateTime.UtcNow);
                        Blocklist?.ChangeExceptions(request.Addresses, add: false);   // an exception would win
                        break;
                    case null or "unblock" or "never":
                        var gone = store.Unblock(request.Addresses);
                        count = gone.Count;

                        // A threat blocklist would put its addresses back with their next attempt.
                        var except = request.Action?.ToLowerInvariant() == "never" ? request.Addresses
                            : string.Join(',', gone.Where(o => o.Source == Offender.Threat).Select(o => o.Address));
                        if (except.Length > 0)
                        {
                            (Blocklist ?? throw new InvalidOperationException("Exceptions need the criofire service.")).ChangeExceptions(except, add: true);
                        }

                        break;
                    default:
                        throw new ArgumentException("action must be unblock, block or never.");
                }
            }
            else
            {
                store.Save(request.OffenderSettings ?? store.Settings() with { Enabled = request.Enabled ?? throw new ArgumentException("Say enabled true or false, give new settings, or addresses to unblock.") });
            }
        }

        return new ApiResponse { Ok = true, Offenders = store.Info(DateTime.UtcNow), Count = count };
    }

    private ApiResponse ChangeBlocklist(ApiRequest request, ClientRights rights)
    {
        var store = Blocklist ?? throw new InvalidOperationException("The threat blocklist needs the criofire service.");
        if (request.Op == ApiOps.SetBlocklist)
        {
            if (request.Enabled is { } enabled)
            {
                store.SetEnabled(request.Name ?? BlocklistSource.DropId, enabled);   // the service sees it within seconds
            }
            else
            {
                switch (request.Action?.ToLowerInvariant())
                {
                    case "add" or "remove":
                        store.ChangeExceptions(request.Addresses, request.Action.Equals("add", StringComparison.OrdinalIgnoreCase));
                        break;
                    case "addlist":
                        store.AddList(request.Name, request.Direction == "in");
                        break;
                    case "removelist":
                        store.RemoveList(request.Name);
                        break;
                    default:
                        throw new ArgumentException("Say enabled true or false, or action add, remove, addList or removeList.");
                }
            }
        }

        return new ApiResponse { Ok = true, Blocklist = store.Info(full: rights == ClientRights.Administrator) };
    }

    /// <summary>
    /// update: the setting and the last result. checkUpdate: ask GitHub now (works with the check
    /// turned off too: the user asked). setUpdateCheck: turn the daily check on or off.
    /// setUpdateMode: install newer versions automatically or by hand. installUpdate: do it now.
    /// </summary>
    private ApiResponse Update(ApiRequest request, UpdateStore updates)
    {
        if (request.Op == ApiOps.SetUpdateCheck)
        {
            updates.SetEnabled(request.Enabled ?? throw new ArgumentException("Say whether to check: enabled true or false."));
        }
        else if (request.Op == ApiOps.CheckUpdate)
        {
            updates.Save(UpdateCheck.Fetch(DateTime.UtcNow));
        }
        else if (request.Op == ApiOps.SetUpdateMode)
        {
            var automatic = request.Mode?.ToLowerInvariant() switch
            {
                "automatic" => true,
                "manual" => false,
                _ => throw new ArgumentException("mode must be manual or automatic."),
            };
            if (updates.ModePolicy is not null)
            {
                throw new InvalidOperationException("Group policy decides how updates are installed on this PC.");
            }

            updates.SetAutomatic(automatic);
        }
        else if (request.Op == ApiOps.InstallUpdate)
        {
            _ = (Installer ?? throw new InvalidOperationException("Installing an update needs the criofire service.")).TryStart();
        }

        return new ApiResponse
        {
            Ok = true,
            Update = updates.State(UpdateCheck.CurrentVersion) with { CanInstall = Installer?.CanInstall == true, Stage = Installer?.Stage },
        };
    }

    /// <summary>
    /// What in CrioFire can block right now. Learning mode and "allow everything" leave these in
    /// place: in Learning mode every one of them still blocks; under panic "allow everything" only
    /// the organization's do (they sit above the user's sublayer).
    /// </summary>
    /// <summary>The block summary, or what stopped it: the numbers above must come back even when the filters cannot be read.</summary>
    private string? TryBlockSummary()
    {
        if (engine is null)
        {
            return null;
        }

        try
        {
            return BlockSummary(engine.ListFilters());
        }
        catch (Exception ex) when (ex is WfpException or ObjectDisposedException or InvalidOperationException)
        {
            return $"CrioFire block filters: could not be read ({ex.Message})";
        }
    }

    internal static string BlockSummary(IReadOnlyList<CrioFireFilter> filters)
    {
        var panic = filters.FirstOrDefault(f => f.Kind == FilterKind.Panic)?.Panic ?? PanicState.Off;
        var mode = filters.FirstOrDefault(f => f.Kind == FilterKind.DefaultBlock)?.Mode ?? FirewallMode.Learning;
        var blocks = filters.Where(f => f.Blocks && f.Kind != FilterKind.Panic).ToList();
        string Kind(CrioFireFilter f) => (f.Managed ? "organization " : string.Empty) + f.Kind switch
        {
            FilterKind.AppRule => "program rule",
            FilterKind.NetRule => "port or address rule",
            FilterKind.ServiceRule => "service rule",
            FilterKind.DomainAddress => "domain rule address",
            FilterKind.Blocklist => "threat blocklist",
            FilterKind.Offender => "address on the list of blocked addresses",
            FilterKind.Incoming => "closed ports",
            FilterKind.DefaultBlock => "catch-all block (Ask or Allow-list mode)",
            _ => "filter this version does not recognise",
        };
        var counts = blocks.GroupBy(Kind).OrderBy(g => g.Key, StringComparer.Ordinal).Select(g => $"{g.Count()} {g.Key}");
        return $"mode {FilterDescriptions.ModeText(mode)}; panic {FilterDescriptions.PanicText(panic)}; CrioFire block filters: "
            + (blocks.Count == 0 ? "none" : string.Join(", ", counts));
    }

    private ApiResponse Events(ApiRequest request)
    {
        var minutes = request.Minutes is > 0 and <= 10080 ? request.Minutes.Value : 10;
        var from = DateTime.UtcNow.AddMinutes(-minutes);
        IEnumerable<BlockedConnection> events;
        if (Feed is { Active: true } feed)
        {
            // What the service was told as it happened (the last hour of it). Asking Windows for
            // "the events since" instead leaks every event it returns; the app asks every two seconds.
            var ours = engine.ListFilters().ToDictionary(f => f.FilterId);
            events = feed.Recent(from)
                .Select(e => e with { Rule = ours.GetValueOrDefault(e.FilterId) })
                .Where(e => request.All == true || e.Rule is not null);
        }
        else
        {
            events = engine.ReadBlockedConnections(from, crioFireOnly: request.All != true);
        }

        var infos = events.Select(EventInfo.From).ToList();
        if (request.All == true)
        {
            // Say who dropped each one: CrioFire, Windows Firewall or another program's filter.
            var owners = new Dictionary<ulong, string>();
            infos = infos.Select(e =>
            {
                if (!owners.TryGetValue(e.FilterId, out var owner))
                {
                    owner = owners[e.FilterId] = engine.DescribeFilter(e.FilterId)?.ToString() ?? $"filter {e.FilterId}, removed since";
                }

                return e with { DroppedBy = owner };
            }).ToList();
        }

        return new ApiResponse { Ok = true, Events = infos };
    }

    private ApiResponse SetRule(ApiRequest request)
    {
        var action = request.Action?.ToLowerInvariant() switch
        {
            "block" => RuleAction.Block,
            "allow" => RuleAction.Allow,
            _ => throw new ArgumentException("action must be block or allow."),
        };
        KnownApps.RequireLocal(request.App);
        var app = KnownApps.Normalize(Required(request.App, "app"));
        var direction = ParseDirection(request.Direction, TrafficDirection.Outbound);
        if (request.ExpiresMinutes is not null && (request.ExpiresMinutes < 1 || request.ExpiresMinutes > 7 * 24 * 60))
        {
            throw new ArgumentException("expiresMinutes must be between 1 and 10080.");
        }

        if (request.ExpiresMinutes is not null && temporaryRules is null)
        {
            throw new InvalidOperationException("Temporary rules need the criofire service.");
        }

        EnsureInstalled();
        var ids = engine.SetAppRule(app, action, direction, ParseNetworks(request.Networks));
        temporaryRules?.Remove(app);
        if (action == RuleAction.Allow)
        {
            identities?.Record(app, DateTime.UtcNow);   // what the user allowed, so a changed file is noticed
        }
        else
        {
            identities?.Store.Forget(app);
        }
        if (request.ExpiresMinutes is int minutes)
        {
            temporaryRules!.Add(new TemporaryRule(app, RuleDescription.DirectionText(direction), DateTime.UtcNow.AddMinutes(minutes)));
        }

        return new ApiResponse { Ok = true, Count = ids.Count };
    }

    // The last answers about the history, while the history files are as they were. The app asks
    // the same question every few seconds; on a quiet PC nothing was written in between, and
    // reading days of history again would only make garbage.
    private readonly Dictionary<string, (string State, DateTime BuiltUtc, ApiResponse Response)> _answers = new(StringComparer.Ordinal);
    private readonly TrafficIndex _index = new(trafficLog, allowedLog);

    /// <param name="reuse">Give the same answer for this long even though the history grew: a report over days hardly changes in a minute, and takes a second to add up.</param>
    private ApiResponse Remembered(ApiRequest request, Func<ApiResponse> build, TimeSpan reuse = default)
    {
        var state = HistoryState();
        var key = ApiJson.Serialize(request);
        lock (_answers)
        {
            if (_answers.TryGetValue(key, out var kept)
                && (kept.State == state || (DateTime.UtcNow - kept.BuiltUtc is var age && age >= TimeSpan.Zero && age < reuse)))
            {
                return kept.Response;
            }
        }

        var response = build();
        lock (_answers)
        {
            if (_answers.Count >= 24)
            {
                _answers.Clear();
            }

            _answers[key] = (state, DateTime.UtcNow, response);
        }

        return response;
    }

    /// <summary>Changes whenever a history file does, and every half minute (a question about "the last hour" moves with the clock).</summary>
    private string HistoryState()
    {
        var text = new System.Text.StringBuilder();
        text.Append(DateTime.UtcNow.Ticks / TimeSpan.FromSeconds(30).Ticks);
        foreach (var log in new[] { trafficLog, allowedLog })
        {
            foreach (var path in log is null ? [] : new[] { log.Path, log.RotatedPath })
            {
                var file = new FileInfo(path);
                text.Append('|').Append(file.Exists ? file.Length : -1).Append(':').Append(file.Exists ? file.LastWriteTimeUtc.Ticks : 0);
            }
        }

        return text.ToString();
    }

    private ApiResponse FindIncidents(ApiRequest request)
    {
        if (trafficLog is null)
        {
            throw new InvalidOperationException("Incidents need the criofire service, which keeps the traffic log.");
        }

        var from = DateTime.UtcNow.AddMinutes(-Math.Clamp(request.Minutes ?? 1440, 1, 30 * 1440));
        return new ApiResponse { Ok = true, Incidents = Incidents.Find(_index.Events(blocked: true, allowed: false, from), from) };
    }

    private ApiResponse Report(ApiRequest request)
    {
        var period = request.Period ?? ReportBuilder.Day;
        if (!ReportBuilder.IsPeriod(period))
        {
            throw new ArgumentException("period must be 24h, 7d or 30d.");
        }

        if (trafficLog is null)
        {
            throw new InvalidOperationException("Reports need the criofire service, which keeps the traffic log.");
        }

        var now = DateTime.UtcNow;
        var (from, to, _) = ReportBuilder.Window(period, now, TimeZoneInfo.Local);
        var events = _index.Events(blocked: true, allowed: true, from - (to - from));   // the period before, for the comparison
        return new ApiResponse { Ok = true, Report = ReportBuilder.Build(events, period, now) };
    }

    private ApiResponse Map(ApiRequest request)
    {
        if (trafficLog is null)
        {
            throw new InvalidOperationException("The map needs the criofire service, which keeps the traffic log.");
        }

        const int most = 500;
        var from = DateTime.UtcNow.AddMinutes(-Math.Clamp(request.Minutes ?? 1440, 1, 30 * 1440));
        var country = string.IsNullOrWhiteSpace(request.Name) ? null : request.Name.Trim().ToUpperInvariant();
        return new ApiResponse { Ok = true, Map = [.. Geo.CountryTraffic.Add(_index.Remotes(from), Offenders?.All() ?? [], from, country).Take(most)] };
    }

    private ApiResponse Allowed(ApiRequest request)
    {
        if (allowedLog is null)
        {
            throw new InvalidOperationException("The allowed list needs the criofire service, which records allowed connections.");
        }

        var minutes = request.Minutes is > 0 and <= 43200 ? request.Minutes.Value : 60;
        var events = _index.Events(blocked: false, allowed: true, DateTime.UtcNow.AddMinutes(-minutes));
        return new ApiResponse { Ok = true, Allowed = AllowedGroup.From(events, request.IncludeLoopback == true) };
    }

    /// <summary>wouldBlock: what Ask mode would stop, judged by the rules as they are now (see <see cref="AskPreview"/>).</summary>
    private ApiResponse WouldBlock(ApiRequest request)
    {
        if (allowedLog is null)
        {
            throw new InvalidOperationException("This needs the criofire service, which records allowed connections.");
        }

        var minutes = request.Minutes is > 0 and <= 43200 ? request.Minutes.Value : 7 * 24 * 60;
        var events = _index.Events(blocked: false, allowed: true, DateTime.UtcNow.AddMinutes(-minutes));
        IReadOnlyList<CrioFireFilter> filters;
        string mode;
        lock (_gate)   // only while asking the engine, not while reading a week of history
        {
            filters = engine.ListFilters();
            mode = FilterDescriptions.ModeText(engine.GetMode());
        }

        var programs = AskPreview.Programs(events, filters, AutoRulePolicy.Load(AutoRulePolicy.DefaultPath));
        return new ApiResponse { Ok = true, WouldBlock = programs, Mode = mode };
    }

    private ApiResponse Traffic(ApiRequest request)
    {
        if (trafficLog is null && allowedLog is null)
        {
            throw new InvalidOperationException("Traffic history needs the criofire service, which records it.");
        }

        var kind = request.TrafficKind?.ToLowerInvariant() ?? "all";
        if (kind is not ("blocked" or "allowed" or "all"))
        {
            throw new ArgumentException("trafficKind must be blocked, allowed or all.");
        }

        if (request.Why is { Length: > 0 } why && !TrafficQuery.WhyGroups.Contains(why))
        {
            throw new ArgumentException($"why must be one of: {string.Join(", ", TrafficQuery.WhyGroups)}.");
        }

        var minutes = request.Minutes is > 0 and <= 43200 ? request.Minutes.Value : 60;
        var from = DateTime.UtcNow.AddMinutes(-minutes);
        var filter = new TrafficFilter(
            kind, from, request.Search, request.Why, request.Direction, request.App, request.Service,
            request.IncludeLoopback == true, request.Sort, request.Offset ?? 0, request.Limit ?? 100);
        return new ApiResponse { Ok = true, Traffic = _index.Page(filter, request.UntilUtc) };
    }

    private ApiResponse SetServiceRule(ApiRequest request)
    {
        var action = request.Action?.ToLowerInvariant() switch
        {
            "block" => RuleAction.Block,
            "allow" => RuleAction.Allow,
            _ => throw new ArgumentException("action must be block or allow."),
        };
        var service = Required(request.Service, "service");
        EnsureInstalled();
        var ids = engine.SetServiceRule(service, action, ParseDirection(request.Direction, TrafficDirection.Outbound), ParseNetworks(request.Networks));
        return new ApiResponse { Ok = true, Count = ids.Count };
    }

    private ApiResponse RemoveServiceRules(ApiRequest request)
    {
        var count = engine.RemoveServiceRules(Required(request.Service, "service"), ParseDirection(request.Direction, TrafficDirection.Both));
        return new ApiResponse { Ok = true, Count = count };
    }

    private ApiResponse SetAutoRule(ApiRequest request)
    {
        var name = Required(request.AutoRule, "autoRule").ToLowerInvariant();
        if (!AutoRulePolicy.IsKnown(name))
        {
            throw new ArgumentException($"autoRule must be one of: {string.Join(", ", AutoRulePolicy.Names)}.");
        }

        EnsureInstalled();
        engine.SetAutoRule(name, request.Enabled ?? throw new ArgumentException("enabled is required."));
        return new ApiResponse { Ok = true, AutoRules = AutoRules() };
    }

    /// <summary>
    /// trust: the user checked a changed program and allows it again as it is now, in the
    /// direction its allow rule had.
    /// </summary>
    private ApiResponse Trust(ApiRequest request)
    {
        if (identities is null)
        {
            throw new InvalidOperationException("Checking programs needs the criofire service.");
        }

        KnownApps.RequireLocal(request.App);
        var app = KnownApps.Normalize(Required(request.App, "app"));
        var changed = identities.Store.Changed(app);
        var direction = ParseDirection(request.Direction ?? changed?.Direction, TrafficDirection.Outbound);
        EnsureInstalled();
        var networks = engine.ListFilters().FirstOrDefault(f => !f.Managed && f.Rule is not null
            && string.Equals(f.Rule.AppPath, app, StringComparison.OrdinalIgnoreCase))?.Rule!.Networks ?? NetworkProfiles.Any;
        var ids = engine.SetAppRule(app, RuleAction.Allow, direction, networks);   // on the same networks as before
        identities.Record(app, DateTime.UtcNow);
        return new ApiResponse { Ok = true, Count = ids.Count };
    }

    /// <summary>
    /// importRules / restoreBackup: compares or applies a rules file. A backup of the rules in
    /// force is saved first, so any import can be undone with restoreBackup.
    /// </summary>
    private ApiResponse Import(RuleSet set, ApiRequest request)
    {
        if (RuleBackup.Validate(set) is { } invalid)
        {
            throw new ArgumentException(invalid);
        }

        var mode = request.ImportMode?.ToLowerInvariant() switch
        {
            null or "" or "merge" => ImportMode.Merge,
            "replace" => ImportMode.Replace,
            _ => throw new ArgumentException("importMode must be merge or replace."),
        };
        var now = DateTime.UtcNow;
        var withMode = request.WithMode == true;
        if (request.DryRun == true)
        {
            return new ApiResponse { Ok = true, Plan = RuleBackup.Plan(RuleBackup.Export(engine, temporaryRules, now, domainRules), set, mode, File.Exists, withMode) };
        }

        EnsureInstalled();
        Backup("before-import");
        var plan = RuleBackup.Apply(engine, set, mode, temporaryRules, withMode, now, domainRules);
        return new ApiResponse { Ok = true, Plan = plan };
    }

    /// <summary>usage: each program's data from the service's counts (which reach the file within seconds).</summary>
    private ApiResponse Usage(ApiRequest request, DateOnly today)
    {
        var from = DataUsageStore.PeriodStart(request.Period, today);
        var period = from == today ? "today" : $"{today.DayNumber - from.DayNumber + 1}d";
        var apps = usage is null || usage.ResetRequested ? [] : DataUsageStore.Totals(usage.Load(), from);
        return new ApiResponse
        {
            Ok = true,
            Usage = new UsageInfo(period, DataUsageStore.DayText(from), apps.Sum(a => a.Sent), apps.Sum(a => a.Received), apps),
        };
    }

    /// <summary>
    /// logs: the history settings and sizes. setLogs: new settings (the service applies them within
    /// a minute, removing lines older than the new limit). clearLogs: forget every connection.
    /// </summary>
    private ApiResponse Logs(ApiRequest request)
    {
        var store = logSettings ?? throw new InvalidOperationException("History settings need the criofire service.");
        if (request.Op == ApiOps.SetLogs)
        {
            store.Save(request.LogSettings ?? throw new ArgumentException("No history settings given."));
        }
        else if (request.Op == ApiOps.ClearLogs)
        {
            foreach (var log in new[] { trafficLog, allowedLog })
            {
                if (log is not null)
                {
                    LogRetention.Clear(log);
                }
            }

            _index.Clear();
            lock (_answers)
            {
                _answers.Clear();
            }
        }

        DateTime? oldest = new[] { trafficLog, allowedLog }
            .Select(l => l is null ? null : LogRetention.OldestUtc(l))
            .Where(t => t is not null)
            .DefaultIfEmpty()
            .Min();
        return new ApiResponse
        {
            Ok = true,
            Logs = new LogsInfo(
                store.Load(),
                trafficLog is null ? 0 : LogRetention.Bytes(trafficLog),
                allowedLog is null ? 0 : LogRetention.Bytes(allowedLog),
                oldest),
        };
    }

    /// <summary>resetUsage: the service clears its counts within a few seconds.</summary>
    private ApiResponse ResetUsage()
    {
        (usage ?? throw new InvalidOperationException("Data counts need the criofire service.")).RequestReset();
        return new ApiResponse { Ok = true };
    }

    /// <summary>What the organization's policy does not let users change, whoever asks; null when the request may go ahead.</summary>
    private DomainRuleStore DomainStore => domainRules ?? throw new InvalidOperationException("Domain rules need the criofire service.");

    private ApiResponse Domains()
    {
        var counts = engine.IsInstalled()
            ? engine.ListDomainAddresses().GroupBy(d => d.Address.RuleId).ToDictionary(g => g.Key, g => g.Select(d => d.Address.Address).Distinct().Count())
            : [];
        return new ApiResponse
        {
            Ok = true,
            Domains = (domainRules?.List() ?? []).Select(r => DomainRuleInfo.From(r, counts.GetValueOrDefault(r.Id))).ToList(),
        };
    }

    /// <summary>Adds or replaces a domain rule. The service adds its address filters within a few seconds.</summary>
    private ApiResponse SetDomainRule(ApiRequest request)
    {
        var action = request.Action?.ToLowerInvariant() switch
        {
            "block" => RuleAction.Block,
            "allow" => RuleAction.Allow,
            _ => throw new ArgumentException("action must be block or allow."),
        };
        KnownApps.RequireLocal(request.App);
        var app = string.IsNullOrWhiteSpace(request.App) ? null : Path.GetFullPath(request.App.Trim().Trim('"'));
        if (app is not null && !File.Exists(app))
        {
            throw new ArgumentException($"No program at {app}.");
        }

        EnsureInstalled();
        var rule = DomainStore.Set(Required(request.Domain, "domain"), action, app, ParseNetworks(request.Networks));
        return new ApiResponse { Ok = true, Domains = [DomainRuleInfo.From(rule, 0)] };
    }

    private ApiResponse RemoveDomainRule(ApiRequest request)
    {
        if (request.DomainRuleId is { Length: > 0 } id)
        {
            var rule = DomainStore.List().FirstOrDefault(r => r.Id == id) ?? throw new ArgumentException("No such domain rule.");
            if (rule.Managed)
            {
                throw new ArgumentException("This rule is set by your organization.");
            }

            DomainStore.RemoveById(id);
            return new ApiResponse { Ok = true, Count = 1 };
        }

        var removed = DomainStore.Remove(Required(request.Domain, "domain"));
        return removed == 0 ? ApiResponse.Failure($"No domain rule for {request.Domain}.") : new ApiResponse { Ok = true, Count = removed };
    }

    private static string? ManagedRefusal(ApiRequest request, ManagedPolicy managed)
    {
        if (!managed.AllowUserRules && request.Op is ApiOps.SetRule or ApiOps.RemoveRules or ApiOps.RemoveFilter or ApiOps.AddNetRule
            or ApiOps.SetServiceRule or ApiOps.RemoveServiceRules or ApiOps.ImportRules or ApiOps.RestoreBackup or ApiOps.SetAutoRule or ApiOps.Trust
            or ApiOps.SetDomainRule or ApiOps.RemoveDomainRule)
        {
            return ManagedPolicies.LockedMessage;
        }

        if (managed.Mode is not null && request.Op == ApiOps.SetMode)
        {
            return "The mode on this PC is set by your organization.";
        }

        return managed.RequireAdmin && request.Op == ApiOps.SetProtection && request.Enabled == false
            ? "Tamper protection on this PC is required by your organization."
            : null;
    }

    /// <summary>setLicense: stores a license key after checking it; an empty key goes back to free use.</summary>
    private ApiResponse SetLicense(ApiRequest request)
    {
        if (license is null)
        {
            throw new InvalidOperationException("License keys need the criofire service.");
        }

        var status = LicenseKeys.Check(request.LicenseKey, DateTime.UtcNow, _licenseKey.Value);
        if (status.State is LicenseStates.Invalid or LicenseStates.Unavailable)
        {
            return ApiResponse.Failure(status.Message);
        }

        license.Set(request.LicenseKey);
        return new ApiResponse { Ok = true, License = status };
    }

    private ApiResponse SetProtection(ApiRequest request)
    {
        if (protection is null)
        {
            throw new InvalidOperationException("Tamper protection needs the criofire service.");
        }

        var on = request.Enabled ?? throw new ArgumentException("enabled is required.");
        protection.SetRequireAdmin(on);
        lock (_unlocked)
        {
            _unlocked.Clear();   // whatever was allowed for a while ends with the setting
        }

        selfProtection?.ProtectionChanged?.Invoke(on);   // the service locks or unlocks itself right away
        return new ApiResponse { Ok = true };
    }

    private void Backup(string reason)
    {
        if (backups is not null && engine.IsInstalled())
        {
            var current = RuleBackup.Export(engine, temporaryRules, DateTime.UtcNow, domainRules);
            if (current.Count > 0)
            {
                backups.Save(current, reason);
            }
        }
    }

    private List<AutoRuleInfo> AutoRules() =>
        engine.GetAutoRules().Select(r => new AutoRuleInfo(r.Name, r.Enabled, r.Active)).ToList();

    /// <summary>
    /// panic with action allow (everything allowed, rules paused), block (all network traffic
    /// blocked), off (rules back in force) or remove (delete every CrioFire rule; cannot be undone).
    /// </summary>
    private ApiResponse Panic(ApiRequest request)
    {
        var action = request.Action?.Trim().ToLowerInvariant();
        if (action == "remove")
        {
            Backup("before-remove-all");
            Blocklist?.AllOff();   // or the service would put them back
            Offenders?.Save(Offenders.Settings() with { Enabled = false });
            Offenders?.Clear();
            Incoming?.Save(new IncomingSettings(), keep: true, DateTime.UtcNow);
            var count = engine.RemoveAllFilters();
            temporaryRules?.Clear();
            identities?.Store.Clear();
            return new ApiResponse { Ok = true, Count = count, Panic = FilterDescriptions.PanicText(PanicState.Off) };
        }

        if (!FilterDescriptions.TryParsePanic(action, out var state))
        {
            throw new ArgumentException("action must be allow (pause rules), block (block all network traffic), off (resume rules) or remove (delete every rule).");
        }

        if (state != PanicState.Off)
        {
            EnsureInstalled();
        }
        else if (!engine.IsInstalled())
        {
            return new ApiResponse { Ok = true, Count = 0, Panic = FilterDescriptions.PanicText(PanicState.Off) };
        }

        return new ApiResponse { Ok = true, Count = engine.SetPanic(state, StayConnected?.Wanted()), Panic = FilterDescriptions.PanicText(state) };
    }

    private ApiResponse List()
    {
        var expiries = temporaryRules?.All() ?? [];
        var rules = engine.ListFilters().Select(f =>
        {
            var info = RuleInfo.From(f);
            var expiry = f.Kind == FilterKind.AppRule
                ? expiries.FirstOrDefault(t => string.Equals(t.App, info.App, StringComparison.OrdinalIgnoreCase))
                : null;
            return expiry is null ? info : info with { ExpiresUtc = expiry.ExpiresUtc };
        });
        return new ApiResponse { Ok = true, Rules = rules.ToList(), AutoRules = AutoRules() };
    }

    private ApiResponse RemoveRules(ApiRequest request)
    {
        var app = Required(request.App, "app");
        var count = engine.RemoveAppRules(app, ParseDirection(request.Direction, TrafficDirection.Both));
        temporaryRules?.Remove(KnownApps.Normalize(app));
        identities?.Store.Forget(KnownApps.Normalize(app));
        return new ApiResponse { Ok = true, Count = count };
    }

    private ApiResponse RemoveFilter(ApiRequest request)
    {
        var removed = engine.RemoveFilter(request.FilterId ?? throw new ArgumentException("filterId is required."));
        return new ApiResponse { Ok = true, Count = removed };
    }

    /// <summary>Whether this could cut off someone who works on this PC from another one.</summary>
    internal static bool BlocksEveryone(ApiRequest request)
    {
        if (request.Op == ApiOps.Panic)
        {
            return FilterDescriptions.TryParsePanic(request.Action, out var panic) && panic == PanicState.BlockAll;
        }

        if (request.Op is not (ApiOps.AddNetRule or ApiOps.SetOffenders) || !string.Equals(request.Action, "block", StringComparison.OrdinalIgnoreCase)
            || !AddressRange.TryParseList(request.Addresses, out var addresses, out _) || (addresses.Count > 0 && addresses.All(Core.StayConnected.IsAimed)))
        {
            return false;
        }

        return request.Op == ApiOps.SetOffenders ? addresses.Count > 0
            : string.IsNullOrWhiteSpace(request.App) && request.Direction?.ToLowerInvariant() is "in" or "both"
                && PortRange.TryParseList(request.Ports, out var ports, out _)
                && (ports.Count == 0 || ports.Any(p => p.Low <= RemoteDesktop.UsualPort && p.High >= RemoteDesktop.UsualPort || RemoteDesktop.PortInUse() is { } used && p.Low <= used && p.High >= used));
    }

    private ApiResponse AddNetRule(ApiRequest request)
    {
        var action = request.Action?.ToLowerInvariant() switch
        {
            "block" => RuleAction.Block,
            "allow" => RuleAction.Allow,
            _ => throw new ArgumentException("action must be block or allow."),
        };
        if (!NetRule.TryParseProtocol(request.Protocol, out var protocol))
        {
            throw new ArgumentException("protocol must be tcp, udp or any.");
        }

        var rule = NetRule.Create(action, ParseDirection(request.Direction, TrafficDirection.Outbound), protocol, request.Ports, request.Addresses, request.App, out var error,
            ParseNetworks(request.Networks))
            ?? throw new ArgumentException(error);
        EnsureInstalled();
        var ids = engine.AddNetRule(rule);
        return new ApiResponse { Ok = true, Count = ids.Count };
    }

    private ApiResponse SetMode(ApiRequest request)
    {
        if (!FilterDescriptions.TryParseMode(request.Mode, out var mode))
        {
            throw new ArgumentException("mode must be learning, ask or allowlist.");
        }

        EnsureInstalled();
        engine.SetMode(mode, request.Apps);
        identities?.FollowMode(engine, temporaryRules);   // Learning lifts the blocks on changed programs at once; Ask puts them back
        return new ApiResponse { Ok = true, Mode = FilterDescriptions.ModeText(engine.GetMode()) };
    }

    private void EnsureInstalled()
    {
        if (!engine.IsInstalled())
        {
            engine.Install();
        }
    }

    private static string Required(string? value, string name) =>
        string.IsNullOrWhiteSpace(value) ? throw new ArgumentException($"{name} is required.") : value;

    private static NetworkProfiles ParseNetworks(string? text) =>
        NetworkScope.TryParse(text, out var networks) ? networks : throw new ArgumentException("networks must be any, or a list of domain, private and public.");

    private static TrafficDirection ParseDirection(string? text, TrafficDirection fallback) => text?.ToLowerInvariant() switch
    {
        null or "" => fallback,
        "out" => TrafficDirection.Outbound,
        "in" => TrafficDirection.Inbound,
        "both" => TrafficDirection.Both,
        _ => throw new ArgumentException("direction must be out, in or both."),
    };
}
