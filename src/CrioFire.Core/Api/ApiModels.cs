using System.Text.Json;
using System.Text.Json.Serialization;

namespace CrioFire.Core.Api;

/// <summary>
/// The local API between criofire-svc and its clients (criofire-ui.exe, criofire.exe), carried
/// over the named pipe \\.\pipe\criofire as one JSON object per line in each direction.
/// </summary>
public static class ApiOps
{
    public const string Status = "status";
    public const string List = "list";
    public const string Events = "events";
    public const string SetRule = "setRule";
    public const string RemoveRules = "removeRules";
    public const string RemoveFilter = "removeFilter";
    public const string SetMode = "setMode";
    public const string Panic = "panic";
    public const string Report = "report";
    public const string AddNetRule = "addNetRule";
    public const string Allowed = "allowed";
    public const string Traffic = "traffic";

    /// <summary>Connections and attacks of the last minutes (a day unless given) by country, or with a country's two letters as name by address.</summary>
    public const string Map = "map";
    public const string SetServiceRule = "setServiceRule";
    public const string RemoveServiceRules = "removeServiceRules";
    public const string SetAutoRule = "setAutoRule";
    public const string Changed = "changed";
    public const string Trust = "trust";
    public const string ExportRules = "exportRules";
    public const string ImportRules = "importRules";
    public const string Backups = "backups";
    public const string RestoreBackup = "restoreBackup";
    public const string SetProtection = "setProtection";
    public const string License = "license";
    public const string SetLicense = "setLicense";
    public const string Management = "management";
    public const string Domains = "domains";
    public const string SetDomainRule = "setDomainRule";
    public const string RemoveDomainRule = "removeDomainRule";
    public const string Usage = "usage";
    public const string ResetUsage = "resetUsage";
    public const string Logs = "logs";
    public const string SetLogs = "setLogs";
    public const string ClearLogs = "clearLogs";
    public const string Update = "update";
    public const string CheckUpdate = "checkUpdate";
    public const string SetUpdateCheck = "setUpdateCheck";

    /// <summary>How a newer version is installed: mode manual (an administrator starts it) or automatic (the service does).</summary>
    public const string SetUpdateMode = "setUpdateMode";

    /// <summary>Downloads the newest version, checks it and installs it. Answers at once; the status says how far it is.</summary>
    public const string InstallUpdate = "installUpdate";

    /// <summary>Are CrioFire's own files the installed ones (all: true checks again now).</summary>
    public const string Integrity = "integrity";

    /// <summary>Stops the criofire service cleanly. Elevated administrators only.</summary>
    public const string StopService = "stopService";

    /// <summary>
    /// With tamper protection on: lets the app change rules without asking, for expiresMinutes
    /// (10 unless given, 60 at most), in the Windows session of whoever asks. Elevated
    /// administrators only, so it takes one approval; the service forgets it when it restarts.
    /// </summary>
    public const string Unlock = "unlock";

    /// <summary>Ends <see cref="Unlock"/> early for the asking session: changes need approval again.</summary>
    public const string Lock = "lock";

    /// <summary>How much memory the service uses, and of what kind (all: true collects garbage first; administrators only).</summary>
    public const string Diagnostics = "diagnostics";

    /// <summary>The threat blocklists: which are on, their age and the exceptions.</summary>
    public const string Blocklist = "blocklist";

    /// <summary>
    /// Turns a built-in threat blocklist on or off (enabled, and its id as name; "drop" without one),
    /// changes the exceptions (addresses, with action add or remove), or the administrator's own
    /// lists (action addList with the location as name and direction in or both; removeList with its id).
    /// </summary>
    public const string SetBlocklist = "setBlocklist";

    /// <summary>Blocked connections that belong together, as a few entries (24 hours without a number of minutes).</summary>
    public const string Incidents = "incidents";

    /// <summary>Who changed what in the last minutes (7 days without a number).</summary>
    public const string Changes = "changes";

    /// <summary>Where blocked connections and changes are sent (Event Log, syslog), and how that goes.</summary>
    public const string LogExport = "logExport";

    /// <summary>Changes that (logExport); administrators only.</summary>
    public const string SetLogExport = "setLogExport";

    /// <summary>Attack protection: its settings and the addresses blocked now.</summary>
    public const string Offenders = "offenders";

    /// <summary>The list of blocked addresses, a page at a time (offenderFilter).</summary>
    public const string Addresses = "addresses";

    /// <summary>
    /// Changes attack protection's settings (offenderSettings, or just enabled), or with addresses the
    /// list: action unblock (the default), block (until someone unblocks them) or never (unblock, and make an exception).
    /// </summary>
    public const string SetOffenders = "setOffenders";

    /// <summary>Which ports are closed for incoming connections, and what is around this PC.</summary>
    public const string Incoming = "incoming";

    /// <summary>
    /// Changes that (incomingSettings). It is tried out for two minutes and then undone, unless
    /// keepIncoming says to keep it, or enabled is true here.
    /// </summary>
    public const string SetIncoming = "setIncoming";

    /// <summary>Who stays connected whatever is blocked, and where whoever asks is connected from.</summary>
    public const string StayConnected = "stayConnected";

    /// <summary>Turns that on or off (enabled), or gives up an address (addresses).</summary>
    public const string SetStayConnected = "setStayConnected";

    /// <summary>Ends the trial: enabled true keeps the change, false undoes it. Changes nothing else, so the app needs no approval for it.</summary>
    public const string KeepIncoming = "keepIncoming";

    /// <summary>The ports others connected to in the last minutes (default a week), and whether they would be closed with incomingSettings (default: those in force).</summary>
    public const string IncomingUse = "incomingUse";

    /// <summary>
    /// The programs Ask mode would block, from what connected in the last minutes (default a week)
    /// while no rule applied. To allow them and switch, send setMode with their paths as apps.
    /// </summary>
    public const string WouldBlock = "wouldBlock";

    /// <summary>Operations that change the firewall and need an authorized client.</summary>
    public static bool IsWrite(string op) =>
        op is SetRule or RemoveRules or RemoveFilter or SetMode or Panic or AddNetRule or SetServiceRule or RemoveServiceRules or SetAutoRule or Trust or ImportRules or RestoreBackup or SetProtection or SetLicense
            or SetDomainRule or RemoveDomainRule or SetLogs or ClearLogs or SetUpdateCheck or SetUpdateMode or InstallUpdate or SetBlocklist or SetOffenders or SetIncoming or SetStayConnected or SetLogExport or Unlock;

    /// <summary>The error code when a change needs administrator approval (tamper protection, or the setting itself).</summary>
    public const string ApprovalRequired = "approval-required";
}

/// <summary>
/// What the service process uses, to tell what kind of memory grows when it grows: .NET objects
/// (ManagedBytes, after a collection when one was asked for), memory .NET holds from Windows
/// (CommittedBytes), or memory outside .NET altogether (PrivateBytes minus CommittedBytes).
/// </summary>
public sealed record MemoryInfo(
    long UptimeSeconds,
    long PrivateBytes,
    long WorkingSetBytes,
    long ManagedBytes,
    long CommittedBytes,
    long FragmentedBytes,
    int Handles,
    int Threads,
    int Gen0Collections,
    int Gen1Collections,
    int Gen2Collections,
    bool Collected)
{
    /// <summary>How the service learns of connections: delivered by Windows, or asked for every round.</summary>
    public string? Events { get; init; }

    /// <summary>The mode, panic, and the CrioFire filters that block (those that act in Learning mode too).</summary>
    public string? Blocks { get; init; }

    /// <summary>Reads the numbers of this process; <paramref name="collect"/> runs a full, compacting collection first.</summary>
    public static MemoryInfo OfThisProcess(bool collect)
    {
        if (collect)
        {
            System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
            GC.WaitForPendingFinalizers();
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
        }

        using var process = System.Diagnostics.Process.GetCurrentProcess();
        var gc = GC.GetGCMemoryInfo();
        return new MemoryInfo(
            (long)(DateTime.Now - process.StartTime).TotalSeconds,
            process.PrivateMemorySize64,
            process.WorkingSet64,
            GC.GetTotalMemory(forceFullCollection: false),
            gc.TotalCommittedBytes,
            gc.FragmentedBytes,
            process.HandleCount,
            process.Threads.Count,
            GC.CollectionCount(0),
            GC.CollectionCount(1),
            GC.CollectionCount(2),
            collect);
    }

    /// <summary>One line, in megabytes.</summary>
    public string Describe()
    {
        static string Mb(long bytes) => (bytes / 1048576.0).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture);
        return $"up {UptimeSeconds / 60} min; private {Mb(PrivateBytes)} MB; working set {Mb(WorkingSetBytes)} MB; .NET objects {Mb(ManagedBytes)} MB; "
            + $".NET holds {Mb(CommittedBytes)} MB ({Mb(FragmentedBytes)} MB of it free); outside .NET {Mb(Math.Max(0, PrivateBytes - CommittedBytes))} MB; "
            + $"handles {Handles}; threads {Threads}; collections {Gen0Collections}/{Gen1Collections}/{Gen2Collections}" + (Collected ? " (after a full collection)" : string.Empty)
            + (Events is null ? string.Empty : $"; connection events {Events}")
            + (Blocks is null ? string.Empty : $"\n{Blocks}");
    }
}

public sealed record ApiRequest
{
    public string Op { get; init; } = string.Empty;

    /// <summary>setRule, removeRules: program path.</summary>
    public string? App { get; init; }

    /// <summary>setRule, setServiceRule: block or allow. panic: allow, block, off or remove.</summary>
    public string? Action { get; init; }

    /// <summary>setRule, removeRules: out, in or both.</summary>
    public string? Direction { get; init; }

    /// <summary>setMode: learning, ask or allowlist.</summary>
    public string? Mode { get; init; }

    /// <summary>setMode: programs to allow at the same time.</summary>
    public List<string>? Apps { get; init; }

    /// <summary>events: how far back.</summary>
    public int? Minutes { get; init; }

    /// <summary>events: include drops by other firewalls.</summary>
    public bool? All { get; init; }

    /// <summary>removeFilter: the filter ID.</summary>
    public ulong? FilterId { get; init; }

    /// <summary>setRule: make the rule temporary; CrioFire removes it after this many minutes.</summary>
    public int? ExpiresMinutes { get; init; }

    /// <summary>report: 24h, 7d or 30d. usage: today, 7d or 30d.</summary>
    public string? Period { get; init; }

    /// <summary>setRule, addNetRule, setServiceRule: the kinds of network the rule applies on (domain, private, public); empty or "any" for every network.</summary>
    public string? Networks { get; init; }

    /// <summary>setDomainRule, removeDomainRule: the domain (covers every name under it).</summary>
    public string? Domain { get; init; }

    /// <summary>removeDomainRule: the rule's id (from domains), instead of Domain.</summary>
    public string? DomainRuleId { get; init; }

    /// <summary>addNetRule: tcp, udp or any.</summary>
    public string? Protocol { get; init; }

    /// <summary>addNetRule: ports and ranges, e.g. "80,443,8000-8100" (remote port outbound, local port inbound).</summary>
    public string? Ports { get; init; }

    /// <summary>addNetRule: remote addresses, CIDR blocks or ranges, e.g. "10.0.0.0/8,203.0.113.5".</summary>
    public string? Addresses { get; init; }

    /// <summary>setServiceRule, removeServiceRules: the service's key name, e.g. "Dnscache".</summary>
    public string? Service { get; init; }

    /// <summary>importRules: the rules to import.</summary>
    public RuleSet? RuleSet { get; init; }

    /// <summary>setLogExport: the new settings.</summary>
    public LogExportSettings? LogExport { get; init; }

    /// <summary>setIncoming, incomingUse: the settings.</summary>
    public IncomingSettings? IncomingSettings { get; init; }

    /// <summary>setOffenders: the new settings.</summary>
    public OffenderSettings? OffenderSettings { get; init; }

    /// <summary>addresses: which ones, in which order.</summary>
    public OffenderFilter? OffenderFilter { get; init; }

    /// <summary>setLogs: the new history settings.</summary>
    public LogSettings? LogSettings { get; init; }

    /// <summary>importRules: merge (default) or replace.</summary>
    public string? ImportMode { get; init; }

    /// <summary>importRules, restoreBackup: only report what would change.</summary>
    public bool? DryRun { get; init; }

    /// <summary>importRules: also switch to the mode in the file.</summary>
    public bool? WithMode { get; init; }

    /// <summary>setLicense: the license key; empty removes it.</summary>
    public string? LicenseKey { get; init; }

    /// <summary>restoreBackup: a backup name from the backups operation.</summary>
    public string? Name { get; init; }

    /// <summary>setAutoRule: svchost or system.</summary>
    public string? AutoRule { get; init; }

    /// <summary>setAutoRule: switch it on or off.</summary>
    public bool? Enabled { get; init; }

    /// <summary>allowed, traffic: include traffic that stays on this PC (loopback). Default false.</summary>
    public bool? IncludeLoopback { get; init; }

    /// <summary>traffic: blocked, allowed or all.</summary>
    public string? TrafficKind { get; init; }

    /// <summary>traffic: words that must all appear (program, service, address, port, reason).</summary>
    public string? Search { get; init; }

    /// <summary>traffic: a reason group (mine, norule, automatic, loopback, panic, threats).</summary>
    public string? Why { get; init; }

    /// <summary>traffic: recent (default) or count.</summary>
    public string? Sort { get; init; }

    /// <summary>traffic: paging.</summary>
    public int? Offset { get; init; }

    public int? Limit { get; init; }

    /// <summary>traffic: leaves out what came later, so the next page continues the first one.</summary>
    public DateTime? UntilUtc { get; init; }
}

/// <summary>A domain rule as the app and command line show it.</summary>
/// <param name="Addresses">How many addresses its names resolved to have a filter now (lookups add them, an hour without one removes them).</param>
public sealed record DomainRuleInfo(string Id, string Domain, string Action, string? App, string? Networks, bool Managed, int Addresses)
{
    public static DomainRuleInfo From(DomainRule rule, int addresses)
    {
        ArgumentNullException.ThrowIfNull(rule);
        return new DomainRuleInfo(rule.Id, rule.Domain, RuleDescription.ActionText(rule.Action), rule.AppPath, NetworkScope.TextOrNull(rule.Networks), rule.Managed, addresses);
    }
}

public sealed record ApiResponse
{
    public bool Ok { get; init; }

    public string? Error { get; init; }

    public StatusInfo? Status { get; init; }

    public List<RuleInfo>? Rules { get; init; }

    public List<EventInfo>? Events { get; init; }

    /// <summary>Filters added or removed by a write operation.</summary>
    public int? Count { get; init; }

    /// <summary>The mode after setMode.</summary>
    public string? Mode { get; init; }

    public ReportInfo? Report { get; init; }

    /// <summary>panic: the panic switch afterwards (off, allow, block).</summary>
    public string? Panic { get; init; }

    /// <summary>traffic: one page of grouped blocked and/or allowed connections.</summary>
    public TrafficPage? Traffic { get; init; }

    /// <summary>map: countries, or one country's addresses (the first 500), the most hostile first.</summary>
    public List<Geo.CountryTraffic>? Map { get; init; }

    /// <summary>allowed: connections allowed in the window, grouped.</summary>
    public List<AllowedGroup>? Allowed { get; init; }

    /// <summary>wouldBlock: the programs Ask mode would stop, the busiest first.</summary>
    public List<WouldBlockProgram>? WouldBlock { get; init; }

    /// <summary>list: CrioFire's automatic permits and whether they are on.</summary>
    public List<AutoRuleInfo>? AutoRules { get; init; }

    /// <summary>exportRules: every rule in force.</summary>
    public RuleSet? RuleSet { get; init; }

    /// <summary>importRules, restoreBackup: what was (or, with dryRun, would be) done.</summary>
    public ImportPlan? Plan { get; init; }

    /// <summary>management: the CrioFire Server this PC reports to, or null when it is not managed.</summary>
    public global::CrioFire.Core.Management.ManagementInfo? Management { get; init; }

    /// <summary>license, setLicense: the license on this PC.</summary>
    public LicenseStatus? License { get; init; }

    /// <summary>backups: the saved rule backups, newest first.</summary>
    public List<BackupInfo>? Backups { get; init; }

    /// <summary>domains: the domain rules, with how many addresses each has a filter for now.</summary>
    public List<DomainRuleInfo>? Domains { get; init; }

    /// <summary>update, checkUpdate, setUpdateCheck, setUpdateMode, installUpdate: the update check's setting and what it found.</summary>
    public UpdateState? Update { get; init; }

    /// <summary>blocklist, setBlocklist: the threat blocklists.</summary>
    public BlocklistInfo? Blocklist { get; init; }

    /// <summary>incidents: the most serious first.</summary>
    public List<Incident>? Incidents { get; init; }

    /// <summary>changes: latest first.</summary>
    public List<ChangeEntry>? Changes { get; init; }

    /// <summary>logExport, setLogExport.</summary>
    public LogExportInfo? LogExport { get; init; }

    /// <summary>incoming, setIncoming, keepIncoming: closed ports.</summary>
    public IncomingInfo? Incoming { get; init; }

    /// <summary>stayConnected, setStayConnected.</summary>
    public StayConnectedInfo? StayConnected { get; init; }

    /// <summary>incomingUse.</summary>
    public List<IncomingUse>? IncomingUse { get; init; }

    /// <summary>offenders, setOffenders: attack protection.</summary>
    public OffenderInfo? Offenders { get; init; }

    /// <summary>addresses: one page of blocked addresses.</summary>
    public OffenderPage? OffenderPage { get; init; }

    /// <summary>diagnostics: the service's memory.</summary>
    public MemoryInfo? Memory { get; init; }

    /// <summary>integrity: the check of CrioFire's own files.</summary>
    public IntegrityInfo? Integrity { get; init; }

    /// <summary>logs, setLogs: how much history is kept, and how much there is.</summary>
    public LogsInfo? Logs { get; init; }

    /// <summary>usage: data used per program over the period.</summary>
    public UsageInfo? Usage { get; init; }

    /// <summary>changed: programs whose file changed since they were allowed.</summary>
    public List<ChangedProgram>? Changed { get; init; }

    /// <summary>unlock: until when the app may change rules without asking.</summary>
    public DateTime? UnlockedUntilUtc { get; init; }

    /// <summary>A machine-readable reason for a failure, e.g. <see cref="ApiOps.ApprovalRequired"/>.</summary>
    public string? Code { get; init; }

    public static ApiResponse Failure(string error, string? code = null) => new() { Ok = false, Error = error, Code = code };
}

/// <param name="Panic">The panic switch: off, allow (everything allowed, rules paused) or block (all network traffic blocked).</param>
/// <param name="ChangedPrograms">How many allowed programs changed since they were allowed (see the changed operation).</param>
/// <param name="RequireAdmin">Tamper protection: changes need administrator approval.</param>
/// <param name="NewVersion">A newer CrioFire release the daily check found; null when there is none (or the check is off).</param>
/// <param name="NewVersionUrl">Its release page.</param>
/// <param name="UpdateStage">An update is being downloaded or installed (<see cref="UpdateInstaller.Stage"/>); at "installing" the app closes.</param>
/// <param name="CanInstallUpdate">The service can install the newer version itself.</param>
/// <param name="IntegrityProblems">CrioFire's own files that are not the installed ones (see the integrity operation).</param>
/// <param name="UnlockedUntilUtc">Until when the app may change rules without asking, for the session that asks; null when every change needs approval (or tamper protection is off).</param>
/// <param name="UnexpectedStopUtc">When the service last ran before it ended without a clean stop; null if it stopped cleanly.</param>
public sealed record StatusInfo(bool Installed, string Mode, int FilterCount, string Version, string Panic = "off", int ChangedPrograms = 0, bool RequireAdmin = false,
    string? NewVersion = null, string? NewVersionUrl = null, int IntegrityProblems = 0, DateTime? UnexpectedStopUtc = null, DateTime? UnlockedUntilUtc = null,
    string? UpdateStage = null, bool CanInstallUpdate = false);

/// <param name="Kind">changed, missing, unexpected or signature (<see cref="IntegrityKinds"/>).</param>
/// <param name="Path">The file, relative to CrioFire's folder.</param>
public sealed record IntegrityFinding(string Kind, string Path);

/// <param name="State">ok, problems or unchecked (<see cref="IntegrityStates"/>).</param>
/// <param name="Files">How many files the build's list holds.</param>
/// <param name="IsSigned">The install is a signed one, so signatures were compared too.</param>
public sealed record IntegrityInfo(string State, DateTime CheckedUtc, int Files, List<IntegrityFinding> Findings,
    [property: JsonPropertyName("signed")] bool IsSigned);

/// <param name="Name">svchost or system.</param>
/// <param name="Enabled">Switched on (the saved choice).</param>
/// <param name="Active">In force right now (on, and the mode is Ask or Allow-list).</param>
public sealed record AutoRuleInfo(string Name, bool Enabled, bool Active);

/// <param name="Protocol">Network rules: tcp, udp or any.</param>
/// <param name="Ports">Network rules: ports and ranges, or null for any.</param>
/// <param name="Addresses">Network rules: remote addresses, or null for any.</param>
/// <param name="Summary">Network rules: a short description such as "TCP · port 445".</param>
/// <param name="Networks">The kinds of network the rule applies on (e.g. "public"), or null for every network.</param>
public sealed record RuleInfo(
    ulong FilterId,
    string Kind,
    string? Action,
    string? Direction,
    string? App,
    string? Layer,
    string Name,
    DateTime? ExpiresUtc = null,
    string? Protocol = null,
    string? Ports = null,
    string? Addresses = null,
    string? Summary = null,
    string? Service = null,
    bool Managed = false,
    string? Networks = null)
{
    public static RuleInfo From(CrioFireFilter f)
    {
        if (f.Service is { } s)
        {
            return new RuleInfo(
                f.FilterId, f.Kind.ToString(), RuleDescription.ActionText(s.Action), RuleDescription.DirectionText(s.Direction), null, f.Layer?.Name, f.Name,
                Service: s.ServiceName,
                Managed: f.Managed,
                Networks: NetworkScope.TextOrNull(s.Networks));
        }

        if (f.Net is { } n)
        {
            return new RuleInfo(
                f.FilterId, f.Kind.ToString(), RuleDescription.ActionText(n.Action), RuleDescription.DirectionText(n.Direction), n.AppPath, f.Layer?.Name, f.Name,
                Protocol: NetRule.ProtocolText(n.Protocol),
                Ports: n.Ports.Length == 0 ? null : n.Ports,
                Addresses: n.Addresses.Length == 0 ? null : n.Addresses,
                Summary: n.Summary(),
                Managed: f.Managed,
                Networks: NetworkScope.TextOrNull(n.Networks));
        }

        return new RuleInfo(
            f.FilterId,
            f.Kind.ToString(),
            f.Rule is null ? (f.Kind is FilterKind.DefaultBlock or FilterKind.Blocklist or FilterKind.Offender or FilterKind.Incoming ? "block" : f.Kind is FilterKind.BuiltInAllow or FilterKind.StayConnected ? "allow" : null) : RuleDescription.ActionText(f.Rule.Action),
            f.Rule is null ? null : RuleDescription.DirectionText(f.Rule.Direction),
            f.Rule?.AppPath ?? (f.Kind == FilterKind.BuiltInAllow
                ? (f.BuiltIn?.ToLowerInvariant() switch
                {
                    AutoRulePolicy.WindowsKernel => KnownApps.Kernel,
                    AutoRulePolicy.LocalNetwork => null,   // every program, to local addresses
                    KnownApps.CrioFireServiceRule => KnownApps.CrioFireService,
                    _ => "svchost.exe",
                })
                : null),
            f.Layer?.Name,
            f.Name,
            Managed: f.Managed,
            Networks: f.Rule is null ? null : NetworkScope.TextOrNull(f.Rule.Networks));
    }
}

/// <param name="Kind">The kind of CrioFire filter that blocked it (e.g. DefaultBlock in Ask mode), or null for other firewalls.</param>
public sealed record EventInfo(DateTime TimeUtc, string? App, string Protocol, string? Local, string? Remote, string? Direction, bool CrioFire, ulong FilterId, string? Kind = null)
{
    /// <summary>With "all" asked for: the filter that dropped it, and who made it ("name (provider)").</summary>
    public string? DroppedBy { get; init; }

    public static EventInfo From(BlockedConnection e) => new(
        e.TimeUtc,
        e.AppPath,
        e.ProtocolName,
        e.Local?.ToString(),
        e.Remote?.ToString(),
        e.Direction switch { TrafficDirection.Outbound => "out", TrafficDirection.Inbound => "in", _ => null },
        e.IsCrioFire,
        e.FilterId,
        e.Rule?.Kind.ToString());
}

/// <summary>The history settings, and what the logs hold now.</summary>
/// <param name="OldestUtc">The oldest connection kept, blocked or allowed; null when there is none.</param>
public sealed record LogsInfo(LogSettings Settings, long BlockedBytes, long AllowedBytes, DateTime? OldestUtc);

/// <summary>Data used per program, most first.</summary>
/// <param name="Period">today, 7d or 30d.</param>
/// <param name="From">The first day counted (local date, yyyy-MM-dd).</param>
public sealed record UsageInfo(string Period, string From, long Sent, long Received, List<AppUsage> Apps);

/// <summary>One-line JSON encoding for the pipe protocol (source-generated, no reflection).</summary>
public static class ApiJson
{
    public static string Serialize(ApiRequest request) => JsonSerializer.Serialize(request, ApiJsonContext.Default.ApiRequest);

    public static string Serialize(ApiResponse response) => JsonSerializer.Serialize(response, ApiJsonContext.Default.ApiResponse);

    public static ApiRequest? DeserializeRequest(string line) => JsonSerializer.Deserialize(line, ApiJsonContext.Default.ApiRequest);

    public static ApiResponse? DeserializeResponse(string line) => JsonSerializer.Deserialize(line, ApiJsonContext.Default.ApiResponse);
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(MemoryInfo))]
[JsonSerializable(typeof(ApiRequest))]
[JsonSerializable(typeof(ApiResponse))]
[JsonSerializable(typeof(DomainRuleInfo))]
internal sealed partial class ApiJsonContext : JsonSerializerContext
{
}
