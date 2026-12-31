using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Media;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.App;

/// <summary>Short-lived calls to the criofire service; failures become a message for the user.</summary>
internal static class Service
{
    /// <summary>One request. On the thread that draws the window, the window stays alive while it waits.</summary>
    public static ApiResponse? Call(ApiRequest request, out string? error)
    {
        (var response, error) = UiWait.Run(() => (CallNow(request, out var problem), problem));
        return response;
    }

    private static ApiResponse? CallNow(ApiRequest request, out string? error)
    {
        try
        {
            using var client = CrioFireClient.TryConnect(timeoutMs: 500);
            if (client is null)
            {
                error = L.T("The CrioFire service is not running. Start it with 'sc start criofire' from an administrator prompt.");
                return null;
            }

            var response = client.Send(request);
            if (!response.Ok && response.Code == ApiOps.ApprovalRequired)
            {
                return Elevated.Call(request, out error);   // tamper protection: ask Windows for approval
            }

            error = response.Ok ? null : Explain(request.Op, response.Error);
            return response.Ok ? response : null;
        }
        catch (IOException ex)
        {
            error = L.T($"Lost the connection to the CrioFire service: {ex.Message}");
            return null;
        }
    }

    /// <summary>An older service does not know the newer operations; say so plainly.</summary>
    private static string? Explain(string? op, string? error) =>
        error is not null && error.StartsWith("Unknown operation", StringComparison.Ordinal)
            ? L.T($"The CrioFire service on this PC is older than this app and can't answer '{op}' yet. Install the latest CrioFire (it updates the service too), then open this view again.")
            : error;
}

/// <summary>
/// Tamper protection is on, so a change needs administrator approval: runs CrioFire's own
/// command line elevated (Windows shows its approval prompt) with the one request on its command
/// line, and reads the answer it writes back.
/// </summary>
internal static class Elevated
{
    /// <summary>Command lines are limited to 32,767 characters; larger requests (big imports) need an administrator prompt.</summary>
    private const int MaxArgument = 30_000;

    public static ApiResponse? Call(ApiRequest request, out string? error)
    {
        var cli = Path.Combine(AppContext.BaseDirectory, "criofire.exe");
        if (!File.Exists(cli))
        {
            error = L.T("Tamper protection is on, and CrioFire's command line was not found next to the app to ask for approval.");
            return null;
        }

        var argument = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(ApiJson.Serialize(request)));
        if (argument.Length > MaxArgument)
        {
            error = L.T("Tamper protection is on and this change is too large to approve from the app. Use 'criofire import' from an administrator prompt.");
            return null;
        }

        var result = Path.Combine(Path.GetTempPath(), $"criofire-approval-{Guid.NewGuid():N}.json");
        try
        {
            var start = new System.Diagnostics.ProcessStartInfo(cli, $"request {argument} \"{result}\"")
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden,
            };
            using var process = System.Diagnostics.Process.Start(start);
            if (process is null || !process.WaitForExit(TimeSpan.FromMinutes(3)) || !File.Exists(result))
            {
                error = L.T("The change was not made: approval did not finish.");
                return null;
            }

            var response = ApiJson.DeserializeResponse(File.ReadAllText(result));
            error = response is { Ok: true } ? null : response?.Error ?? L.T("The change failed.");
            return response is { Ok: true } ? response : null;
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            error = L.T("The change was not made: it was not approved.");
            return null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or System.Text.Json.JsonException)
        {
            error = L.T($"The change was not made: {ex.Message}");
            return null;
        }
        finally
        {
            try
            {
                File.Delete(result);
            }
            catch (IOException)
            {
            }
        }
    }
}

/// <summary>A program the Ask mode stopped, waiting for the user's decision.</summary>
/// <summary>What the Activity page should show when a panel opens it.</summary>
/// <param name="Kind">blocked, allowed or all.</param>
/// <param name="Minutes">The time window: 60, 1440, 10080 or 43200.</param>
/// <param name="Why">A reason group (mine, norule, automatic, loopback, panic), or null for all.</param>
/// <param name="Sort">recent or count.</param>
internal sealed record ActivityQuery(string Kind = "blocked", int Minutes = 1440, string? Why = null, string? App = null, string? Service = null, string? Search = null, string? Sort = null);

internal sealed record PendingAlert(EventInfo Event)
{
    public string App => Event.App ?? "?";

    public string Name => Path.GetFileName(Event.App) ?? L.T("A program");

    public string Detail => $"{Event.Protocol} → {Event.Remote ?? "unknown address"} · {Event.App}";
}

/// <summary>
/// What every page shares: the latest status and rules, programs waiting for a decision, and the
/// actions that change the firewall. Pages call <see cref="RefreshCore"/> and the write methods;
/// <see cref="Changed"/> tells the shell to refresh what is on screen.
/// </summary>
internal sealed class AppModel
{
    private ActivityQuery? _activityQuery;

    public StatusInfo? Status { get; private set; }

    public IReadOnlyList<RuleInfo> Rules { get; private set; } = [];

    /// <summary>CrioFire's automatic permits (Windows services, Windows kernel) and whether they are on.</summary>
    public IReadOnlyList<AutoRuleInfo> AutoRules { get; private set; } = [];

    /// <summary>The domain rules, with how many addresses each covers now.</summary>
    public IReadOnlyList<DomainRuleInfo> DomainRules { get; private set; } = [];

    public ObservableCollection<PendingAlert> Pending { get; } = [];

    public string? Error { get; private set; }

    public string Mode => Status?.Mode ?? "learning";

    public event EventHandler? Changed;

    public event EventHandler<string?>? Message;

    /// <summary>A page asks the shell to open another page (by its sidebar name).</summary>
    public event EventHandler<string>? NavigateRequested;

    /// <summary>A program waiting for a decision got one; the shell closes its alert.</summary>
    public event EventHandler<string>? PendingResolved;

    /// <summary>App rules, one entry per program/action/direction rather than per IPv4/IPv6 filter.</summary>
    public IEnumerable<RuleInfo> AppRules => Rules
        .Where(r => r.Kind == nameof(FilterKind.AppRule))
        .GroupBy(r => (r.App?.ToUpperInvariant(), r.Action, r.Direction, r.Managed))
        .Select(g => g.First());

    /// <summary>Network rules (port/address), one entry per rule rather than per filter.</summary>
    public IEnumerable<RuleInfo> NetRules => Rules
        .Where(r => r.Kind == nameof(FilterKind.NetRule))
        .GroupBy(r => (r.Action, r.Direction, r.Protocol, r.Ports, r.Addresses, r.App?.ToUpperInvariant(), r.Managed))
        .Select(g => g.First());

    /// <summary>Service rules, one entry per service/action/direction.</summary>
    public IEnumerable<RuleInfo> ServiceRules => Rules
        .Where(r => r.Kind == nameof(FilterKind.ServiceRule))
        .GroupBy(r => (r.Service?.ToUpperInvariant(), r.Action, r.Direction, r.Managed))
        .Select(g => g.First());

    public bool SetServiceRule(string service, string action, string direction = "out", NetworkProfiles networks = NetworkProfiles.Any)
    {
        var ok = Call(new ApiRequest { Op = ApiOps.SetServiceRule, Service = service, Action = action, Direction = direction, Networks = NetworkScope.TextOrNull(networks) }) is not null;
        if (ok)
        {
            var where = NetworkScope.Normalize(networks) == NetworkProfiles.Any ? string.Empty : $" on {NetworkScope.Label(networks)}";
            Message?.Invoke(this, action == "allow" ? L.T($"Allowed the service {service}{where}.") : L.T($"Blocked the service {service}{where}."));
            NotifyChanged();
        }

        return ok;
    }

    public bool RemoveServiceRules(string service)
    {
        var ok = Call(new ApiRequest { Op = ApiOps.RemoveServiceRules, Service = service }) is not null;
        if (ok)
        {
            Message?.Invoke(this, L.T($"Removed the rules for the service {service}."));
            NotifyChanged();
        }

        return ok;
    }

    /// <summary>Switches an automatic permit on or off; turning one off is confirmed first.</summary>
    public bool SetAutoRule(Window owner, string name, bool enabled)
    {
        var what = AutoRuleName(name);
        if (!enabled && name != AutoRulePolicy.Essential)
        {
            var warning = name == AutoRulePolicy.WindowsServices
                ? L.T("Windows services such as DNS (name lookups), DHCP and Windows Update will need their own rules. Until you add them, programs without a rule may not reach anything by name.\n\nTip: block or allow single services under Rules instead.")
                : L.T("Kernel traffic such as file and printer sharing (SMB) and NetBIOS will need its own rule.");
            var choice = ChoiceDialog.Ask(owner, L.T($"Stop allowing {what} automatically?"), warning + L.T("\n\nThis applies in Ask and Allow-list modes."),
                ["Stop allowing automatically", "Cancel"], defaultIndex: 1, danger: true);
            if (choice != 0)
            {
                NotifyChanged();
                return false;
            }
        }

        var result = Call(new ApiRequest { Op = ApiOps.SetAutoRule, AutoRule = name, Enabled = enabled });
        if (result is not null)
        {
            AutoRules = result.AutoRules ?? AutoRules;
            Message?.Invoke(this, name == AutoRulePolicy.Essential ? L.T("The automatic rules were changed.") : enabled ? L.T($"{what} are allowed automatically again.") : L.T($"{what} are no longer allowed automatically."));
        }

        RefreshCore();
        NotifyChanged();
        return result is not null;
    }

    public static string AutoRuleName(string name) => name switch
    {
        AutoRulePolicy.WindowsKernel => L.T("Windows kernel connections"),
        AutoRulePolicy.LocalNetwork => L.T("Local network connections"),
        _ => L.T("Windows services"),
    };

    /// <summary>
    /// Allows or blocks whatever made a connection: a program, the Windows kernel, or one service in
    /// svchost.exe. Blocking all of svchost.exe would cut off DNS, so it is only done when asked twice.
    /// </summary>
    public bool Decide(Window owner, string? app, string? services, string action)
    {
        if (string.IsNullOrEmpty(app))
        {
            Say(L.T("CrioFire could not tell which program made this connection."));
            return false;
        }

        if (!KnownApps.IsServiceHost(app))
        {
            return SetRule(app, action);
        }

        var names = (services ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var verb = action == "allow" ? L.T("Allow") : L.T("Block");
        if (names.Length == 1)
        {
            return SetServiceRule(names[0], action);
        }

        var choices = names.Select(n => L.T($"{verb} the service {n}")).ToList();
        choices.Add("Choose a service...");
        choices.Add($"{verb} every Windows service (svchost.exe)");
        choices.Add("Cancel");
        var message = names.Length == 0
            ? "This connection came from svchost.exe, which runs many Windows services, and the socket was already closed so CrioFire could not tell which service it was. Pick the service, or look for it under Live connections while it is connected."
            : "This connection came from a svchost.exe process that runs several services. Which one?";
        var choice = ChoiceDialog.Ask(owner, L.T($"{verb} a Windows service"), message, choices, defaultIndex: 0, danger: action == "block");
        if (choice is null || choice == choices.Count - 1)
        {
            return false;
        }

        if (choice < names.Length)
        {
            return SetServiceRule(names[choice.Value], action);
        }

        if (choice == names.Length)
        {
            return ServiceRuleDialog.Ask(owner, null, action) is { } picked && SetServiceRule(picked.Service, picked.Action, picked.Direction, picked.Networks);
        }

        if (action == "block" && ChoiceDialog.Ask(owner, L.T("Block every Windows service?"),
                L.T("DNS, DHCP, Windows Update and dozens of other services will lose network access, and programs will no longer find anything by name. Undo it under Rules."),
                ["Block svchost.exe", "Cancel"], defaultIndex: 1, danger: true) != 0)
        {
            return false;
        }

        return SetRule(app, action);
    }

    public bool SetDomainRule(string domain, string action, string? app, NetworkProfiles networks)
    {
        var ok = Call(new ApiRequest { Op = ApiOps.SetDomainRule, Domain = domain, Action = action, App = app, Networks = NetworkScope.TextOrNull(networks) }) is not null;
        if (ok)
        {
            Message?.Invoke(this, L.T($"{(action == "allow" ? L.T("Allowing") : L.T("Blocking"))} {domain} and every name under it. The addresses follow name lookups and apply within a few seconds."));
            NotifyChanged();
        }

        return ok;
    }

    public bool RemoveDomainRule(DomainRuleInfo rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var ok = Call(new ApiRequest { Op = ApiOps.RemoveDomainRule, DomainRuleId = rule.Id }) is not null;
        if (ok)
        {
            Message?.Invoke(this, L.T($"Removed the rule for {rule.Domain}."));
            NotifyChanged();
        }

        return ok;
    }

    public bool AddNetRule(NetRule rule)
    {
        var ok = Call(new ApiRequest
        {
            Op = ApiOps.AddNetRule,
            Action = RuleDescription.ActionText(rule.Action),
            Direction = RuleDescription.DirectionText(rule.Direction),
            Protocol = NetRule.ProtocolText(rule.Protocol),
            Ports = rule.Ports,
            Addresses = rule.Addresses,
            App = rule.AppPath,
            Networks = NetworkScope.TextOrNull(rule.Networks),
        }) is not null;
        if (ok)
        {
            Message?.Invoke(this, $"{(rule.Action == RuleAction.Block ? "Blocking" : "Allowing")} {rule.Summary()}.");
            NotifyChanged();
        }

        return ok;
    }

    /// <summary>Removes a network rule (all its filters) by the ID of any one of its filters.</summary>
    public bool RemoveNetRule(ulong filterId, string what)
    {
        var ok = Call(new ApiRequest { Op = ApiOps.RemoveFilter, FilterId = filterId }) is not null;
        if (ok)
        {
            Message?.Invoke(this, L.T($"Removed the rule for {what}."));
            NotifyChanged();
        }

        return ok;
    }

    public bool RefreshCore() => ApplyCore(ReadCore());

    /// <summary>
    /// The same as <see cref="RefreshCore"/>, but the service calls run off the UI thread, so the
    /// window keeps responding (and can show progress) while the service answers.
    /// </summary>
    public async Task<bool> RefreshCoreAsync() => ApplyCore(await Task.Run(ReadCore));

    private sealed record CoreState(StatusInfo? Status, ApiResponse? List, string? Error, List<DomainRuleInfo>? Domains = null);

    private static CoreState ReadCore()
    {
        var status = Service.Call(new ApiRequest { Op = ApiOps.Status }, out var error);
        ApiResponse? list = null;
        List<DomainRuleInfo>? domains = null;
        if (status is not null)
        {
            list = Service.Call(new ApiRequest { Op = ApiOps.List }, out error);
            domains = Service.Call(new ApiRequest { Op = ApiOps.Domains }, out _)?.Domains;   // an older service has none
        }

        return new CoreState(status?.Status, list, error, domains);
    }

    private bool ApplyCore(CoreState state)
    {
        Status = state.Status;
        if (state.Status is not null)
        {
            Rules = state.List?.Rules ?? [];
            AutoRules = state.List?.AutoRules ?? [];
            DomainRules = state.Domains ?? [];
        }

        Error = state.Error;
        return state.Status is not null;
    }

    public ApiResponse? Call(ApiRequest request)
    {
        var result = Service.Call(request, out var error);
        if (result is null)
        {
            Message?.Invoke(this, error);
        }

        return result;
    }

    /// <summary>Said whenever one of <see cref="ScriptTools"/> is allowed.</summary>
    private static string ScriptToolNote => L.T("Careful: it runs scripts and commands for any program, and all of them can connect through it now. Allowing it for an hour is safer.");

    public bool SetRule(string app, string action, int? expiresMinutes = null)
    {
        var ok = Call(new ApiRequest { Op = ApiOps.SetRule, App = app, Action = action, ExpiresMinutes = expiresMinutes }) is not null;
        if (ok)
        {
            Resolve(app);
            var name = KnownApps.DisplayName(app);
            Message?.Invoke(this, action == "allow"
                ? (expiresMinutes is int m ? L.T($"Allowed {name} for {m} minutes.") : $"Allowed {name}.") + (ScriptTools.Is(app) ? " " + ScriptToolNote : string.Empty)
                : $"Blocked {name}.");
            NotifyChanged();
        }

        return ok;
    }

    /// <summary>
    /// Switches rules between allow and block, and/or to another direction, keeping everything else
    /// (program, ports, addresses, service). <paramref name="action"/> and <paramref name="direction"/>
    /// left null keep each rule's own.
    /// </summary>
    /// <param name="networks">The kinds of network the rules should apply on ("any", "public", "domain,private"), or null to keep them.</param>
    public void ChangeRules(IReadOnlyList<RuleInfo> rules, string? action, string? direction, string? networks = null)
    {
        if (OrganizationOnly(ref rules))
        {
            return;
        }

        int changed = 0, failed = 0;
        foreach (var r in rules)
        {
            var newAction = action ?? r.Action ?? "block";
            var newDirection = direction ?? r.Direction ?? "out";
            var newNetworks = networks is null ? r.Networks : NetworkScope.TryParse(networks, out var n) ? NetworkScope.TextOrNull(n) : r.Networks;
            if (newAction == r.Action && newDirection == r.Direction && newNetworks == r.Networks)
            {
                continue;
            }

            var ok = r.Kind switch
            {
                nameof(FilterKind.AppRule) when r.App is not null =>
                    (newDirection == r.Direction || Call(new ApiRequest { Op = ApiOps.RemoveRules, App = r.App, Direction = r.Direction }) is not null)
                    && Call(new ApiRequest { Op = ApiOps.SetRule, App = r.App, Action = newAction, Direction = newDirection, Networks = newNetworks }) is not null,
                nameof(FilterKind.ServiceRule) when r.Service is not null =>
                    (newDirection == r.Direction || Call(new ApiRequest { Op = ApiOps.RemoveServiceRules, Service = r.Service, Direction = r.Direction }) is not null)
                    && Call(new ApiRequest { Op = ApiOps.SetServiceRule, Service = r.Service, Action = newAction, Direction = newDirection, Networks = newNetworks }) is not null,
                nameof(FilterKind.NetRule) => ReplaceNetRule(r, newAction, newDirection, newNetworks ?? "any"),
                _ => false,
            };
            if (ok)
            {
                changed++;
            }
            else
            {
                failed++;
            }
        }

        var what = networks is not null ? $"to {NetworkScope.Label(NetworkScope.TryParse(networks, out var label) ? label : NetworkProfiles.Any)}"
            : action is null ? $"to {(direction == "in" ? "inbound" : direction == "both" ? "both directions" : "outbound")}" : $"to {action}";
        Message?.Invoke(this, changed == 0 && failed == 0
            ? L.T("Nothing to change.")
            : L.T($"Switched {changed} rule{(changed == 1 ? string.Empty : "s")} {what}.") + (failed > 0 ? L.T($" {failed} could not be changed.") : string.Empty));
        RefreshCore();
        NotifyChanged();
    }

    /// <summary>Adds the changed network rule first, then removes the old one, so there is no moment without a rule.</summary>
    private bool ReplaceNetRule(RuleInfo r, string action, string direction, string networks)
    {
        if (RuleViews.Changed(r, action, direction, networks) is not { } rule)
        {
            return false;
        }

        var added = Call(new ApiRequest
        {
            Op = ApiOps.AddNetRule,
            Action = action,
            Direction = direction,
            Protocol = NetRule.ProtocolText(rule.Protocol),
            Ports = rule.Ports.Length == 0 ? null : rule.Ports,
            Addresses = rule.Addresses.Length == 0 ? null : rule.Addresses,
            App = rule.AppPath,
            Networks = NetworkScope.TextOrNull(rule.Networks),
        }) is not null;
        return added && Call(new ApiRequest { Op = ApiOps.RemoveFilter, FilterId = r.FilterId }) is not null;
    }

    /// <summary>Removes rules of every kind at once.</summary>
    public void RemoveMany(IReadOnlyList<RuleInfo> rules)
    {
        if (OrganizationOnly(ref rules))
        {
            return;
        }

        var removed = 0;
        foreach (var r in rules)
        {
            var ok = r.Kind switch
            {
                nameof(FilterKind.AppRule) when r.App is not null => Call(new ApiRequest { Op = ApiOps.RemoveRules, App = r.App, Direction = r.Direction }) is not null,
                nameof(FilterKind.ServiceRule) when r.Service is not null => Call(new ApiRequest { Op = ApiOps.RemoveServiceRules, Service = r.Service, Direction = r.Direction }) is not null,
                nameof(FilterKind.NetRule) => Call(new ApiRequest { Op = ApiOps.RemoveFilter, FilterId = r.FilterId }) is not null,
                _ => false,
            };
            removed += ok ? 1 : 0;
        }

        Message?.Invoke(this, L.T($"Removed {removed} rule{(removed == 1 ? string.Empty : "s")}."));
        RefreshCore();
        NotifyChanged();
    }

    public bool RemoveRules(string app)
    {
        var ok = Call(new ApiRequest { Op = ApiOps.RemoveRules, App = app }) is not null;
        if (ok)
        {
            Message?.Invoke(this, L.T($"Removed the rules for {KnownApps.DisplayName(app)}."));
            NotifyChanged();
        }

        return ok;
    }

    /// <summary>
    /// Switches mode. Leaving Learning mode for a blocking mode first shows what it would block
    /// (the programs that connected with no rule) so the user can allow the ones they trust; with
    /// nothing to show, it offers to allow everything running. Blocking modes must then be
    /// confirmed within 60 seconds or CrioFire switches back.
    /// </summary>
    /// <param name="allow">Programs to allow while switching, already chosen (no questions asked about them).</param>
    /// <param name="learned">What the blocking mode would stop, read beforehand (see <see cref="SetModeAsync"/>).</param>
    private bool SetMode(Window owner, string mode, List<string>? allow, IReadOnlyList<WouldBlockProgram> learned)
    {
        var previous = Mode;
        if (mode == previous)
        {
            return true;
        }

        List<string>? running = allow;
        if (learned.Count > 0)
        {
            var dialog = new LearnedProgramsDialog(learned, mode) { Owner = owner };
            if (dialog.ShowDialog() != true)
            {
                NotifyChanged();
                return false;
            }

            running = dialog.Chosen;
            if (dialog.AlsoAllowRunning)
            {
                running = [.. running.Concat(RunningPrograms()).Distinct(StringComparer.OrdinalIgnoreCase)];
            }
        }
        else if (allow is null && mode != "learning")
        {
            var choice = ChoiceDialog.Ask(
                owner,
                L.T("Switch to a blocking mode"),
                L.T("Programs without an allow rule will no longer be able to connect out.\n\nAlso allow every program that is running right now? This is the easy way to start."),
                ["Allow running programs", "Don't allow them", "Cancel"],
                defaultIndex: 0);
            if (choice is null or 2)
            {
                NotifyChanged();
                return false;
            }

            if (choice == 0)
            {
                running = RunningPrograms();
            }
        }

        if (Call(new ApiRequest { Op = ApiOps.SetMode, Mode = mode, Apps = running }) is null)
        {
            NotifyChanged();
            return false;
        }

        RefreshCore();
        NotifyChanged();
        if (mode != "learning" && new ConfirmModeWindow { Owner = owner }.ShowDialog() != true)
        {
            Call(new ApiRequest { Op = ApiOps.SetMode, Mode = previous });
            Message?.Invoke(this, L.T($"Switched back to {previous} mode."));
            RefreshCore();
            NotifyChanged();
            return false;
        }

        Message?.Invoke(this, L.T($"{ModeName(mode)} mode is on."));
        OfferAutostart(owner, mode);
        return true;
    }

    /// <summary>
    /// The welcome tour. Finishing it applies its choices: starting with Windows, then the mode
    /// (through <see cref="SetMode"/>, so a blocking mode still offers to allow what is running and
    /// asks to keep it). Skipping changes nothing.
    /// </summary>
    public void ShowWelcome(Window owner)
    {
        Prefs.Current.WelcomeShown = true;
        Prefs.Save();
        var startsNow = Autostart.IsEnabled;
        var canSetMode = Status is { Installed: true };
        var tour = new WelcomeWindow(Mode, canSetMode, startsNow) { Owner = owner };
        if (tour.ShowDialog() != true)
        {
            return;
        }

        Prefs.Current.AutostartAsked = true;   // the tour asked
        Prefs.Save();
        if (tour.StartWithWindows != startsNow)
        {
            Message?.Invoke(this, Autostart.Set(tour.StartWithWindows)
                ? (tour.StartWithWindows ? L.T("CrioFire will start when you sign in to Windows.") : L.T("CrioFire won't start with Windows any more."))
                : L.T("Could not change the Windows startup setting."));
            NotifyChanged();
        }

        if (canSetMode && tour.Mode != Mode)
        {
            _ = SetModeAsync(owner, tour.Mode);
        }
    }

    /// <summary>Ask mode only works while the app runs: offer once to start it with Windows.</summary>
    private void OfferAutostart(Window owner, string mode)
    {
        if (mode != "ask" || Prefs.Current.AutostartAsked || Autostart.IsEnabled)
        {
            return;
        }

        Prefs.Current.AutostartAsked = true;
        Prefs.Save();
        var choice = ChoiceDialog.Ask(
            owner,
            L.T("Start CrioFire with Windows?"),
            L.T("In Ask mode CrioFire asks you about each new program, but it can only ask while the app is running. Start it quietly in the notification area when you sign in?"),
            ["Start with Windows", "Not now"],
            defaultIndex: 0);
        if (choice == 0)
        {
            Message?.Invoke(this, Autostart.Set(true)
                ? L.T("CrioFire will start when you sign in to Windows.")
                : L.T("Could not change the Windows startup setting."));
        }
    }

    /// <summary>The panic switch: off, allow (everything allowed, rules paused) or block (all network traffic blocked).</summary>
    public string PanicMode => Status?.Panic ?? "off";

    /// <summary>Offers the panic choices; removing every rule is confirmed a second time.</summary>
    public void ShowPanic(Window owner)
    {
        var action = PanicDialog.Ask(owner, PanicMode);
        if (action is null)
        {
            return;
        }

        if (action == "remove")
        {
            var count = Rules.Count(r => r.Kind is nameof(FilterKind.AppRule) or nameof(FilterKind.NetRule) or nameof(FilterKind.ServiceRule));
            var confirm = ChoiceDialog.Ask(
                owner,
                L.T("Delete every rule?"),
                L.T($"This deletes all {count} filters of your program, network and service rules and switches to Learning mode. It cannot be undone.\n\n'Allow everything, pause my rules' gets you connected too, and keeps them."),
                ["Delete every rule", "Pause them instead", "Cancel"],
                defaultIndex: 2,
                danger: true);
            action = confirm switch { 0 => "remove", 1 => "allow", _ => null };
            if (action is null)
            {
                return;
            }
        }

        SetPanic(action);
    }

    /// <summary>The company CrioFire Server this PC reports to, or null.</summary>
    public static CrioFire.Core.Management.ManagementInfo? Management() =>
        Service.Call(new ApiRequest { Op = ApiOps.Management }, out _)?.Management;

    /// <summary>The license on this PC, or null when the service cannot answer.</summary>
    public static LicenseStatus? License() => Service.Call(new ApiRequest { Op = ApiOps.License }, out _)?.License;

    /// <summary>Enters (or, with an empty key, removes) the license key; returns the new status, or null with a message.</summary>
    public LicenseStatus? SetLicense(string key)
    {
        var status = Call(new ApiRequest { Op = ApiOps.SetLicense, LicenseKey = key })?.License;
        if (status is not null)
        {
            Message?.Invoke(this, status.Message);
        }

        return status;
    }

    /// <summary>What the app says while it may change rules without asking.</summary>
    public static string UnlockedText(DateTime untilUtc)
    {
        var time = untilUtc.ToLocalTime().ToString("t", System.Globalization.CultureInfo.CurrentCulture);
        return L.T($"CrioFire changes rules without asking until {time}.");
    }

    /// <summary>One approval, then this app changes rules without asking for 10 minutes.</summary>
    public bool Unlock()
    {
        var response = Call(new ApiRequest { Op = ApiOps.Unlock, ExpiresMinutes = ApiHandler.DefaultUnlockMinutes });
        if (response is null)
        {
            return false;
        }

        if (response.UnlockedUntilUtc is { } until)
        {
            Message?.Invoke(this, UnlockedText(until));
        }

        RefreshCore();
        NotifyChanged();
        return true;
    }

    /// <summary>Ends <see cref="Unlock"/> early: changes ask for approval again.</summary>
    public void LockAgain()
    {
        if (Call(new ApiRequest { Op = ApiOps.Lock }) is not null)
        {
            RefreshCore();
            NotifyChanged();
        }
    }

    /// <summary>Turns tamper protection on or off (Windows asks for administrator approval).</summary>
    public bool SetProtection(bool on)
    {
        var ok = Call(new ApiRequest { Op = ApiOps.SetProtection, Enabled = on }) is not null;
        if (ok)
        {
            Message?.Invoke(this, on
                ? L.T("Tamper protection is on: rule changes ask for administrator approval.")
                : L.T("Tamper protection is off."));
            RefreshCore();
            NotifyChanged();
        }

        return ok;
    }

    /// <summary>Every rule in force, for saving to a file; null (with a message) when the service cannot answer.</summary>
    public RuleSet? ExportRules() => Call(new ApiRequest { Op = ApiOps.ExportRules })?.RuleSet;

    /// <summary>What importing a rules file would do, without changing anything.</summary>
    public ImportPlan? PlanImport(RuleSet set, string importMode) =>
        Call(new ApiRequest { Op = ApiOps.ImportRules, RuleSet = set, ImportMode = importMode, DryRun = true })?.Plan;

    /// <summary>Imports a rules file (merge or replace). A backup of the current rules is saved first.</summary>
    public bool ImportRules(RuleSet set, string importMode)
    {
        var plan = Call(new ApiRequest { Op = ApiOps.ImportRules, RuleSet = set, ImportMode = importMode })?.Plan;
        if (plan is null)
        {
            return false;
        }

        Message?.Invoke(this, $"Imported: {plan.Add} added, {plan.Change} changed, {plan.Remove} removed"
            + (plan.Missing.Count > 0 ? L.T($", {plan.Missing.Count} skipped (program not on this PC).") : "."));
        RefreshCore();
        NotifyChanged();
        return true;
    }

    /// <summary>The saved rule backups, newest first.</summary>
    /// <summary>
    /// Leaves out rules set by the organization (they cannot be changed on this PC). Returns true,
    /// after saying so, when nothing is left to change.
    /// </summary>
    private bool OrganizationOnly(ref IReadOnlyList<RuleInfo> rules)
    {
        var own = rules.Where(r => !r.Managed).ToList();
        if (own.Count < rules.Count)
        {
            Message?.Invoke(this, own.Count == 0
                ? L.T("Rules set by your organization cannot be changed on this PC.")
                : L.T("Rules set by your organization were left as they are."));
        }

        rules = own;
        return own.Count == 0;
    }

    private static bool IsThreat(TrafficItem item) => !item.Allowed && item.Why is nameof(FilterKind.Blocklist) or nameof(FilterKind.Offender);

    private void AllowThreats(Window owner, IReadOnlyList<string> addresses)
    {
        var shown = string.Join(", ", addresses.Take(8)) + (addresses.Count > 8 ? L.T($" and {addresses.Count - 8} more") : string.Empty);
        if (addresses.Count > 0 && ChoiceDialog.Ask(
            owner,
            L.T("Blocked as a threat"),
            L.T($"{shown}\n\nThis is on a threat blocklist, or it kept failing to sign in to this PC. A program that connects there may be malware. Allow it only if you are sure.\n\nIt will be allowed for every program and never be blocked as a threat again. You can undo this in Settings."),
            [L.T("Allow anyway"), L.T("Cancel")],
            defaultIndex: 1,
            danger: true) == 0)
        {
            _ = ChangeAddressesAsync("never", string.Join(',', addresses));
        }
    }

    /// <summary>The threat blocklists; null when the service is not running (or too old).</summary>
    public static BlocklistInfo? Blocklist() => Service.Call(new ApiRequest { Op = ApiOps.Blocklist }, out _)?.Blocklist;

    /// <summary>Attack protection; null when the service is not running (or too old).</summary>
    public static OffenderInfo? Offenders() => Service.Call(new ApiRequest { Op = ApiOps.Offenders }, out _)?.Offenders;

    /// <summary>Closed ports; null when the service is not running (or too old).</summary>
    public static IncomingInfo? Incoming() => Service.Call(new ApiRequest { Op = ApiOps.Incoming }, out _)?.Incoming;

    /// <summary>Who stays connected whatever is blocked; null when the service is not running (or too old).</summary>
    public static StayConnectedInfo? StayConnected() => Service.Call(new ApiRequest { Op = ApiOps.StayConnected }, out _)?.StayConnected;

    /// <param name="forget">An address to give up; then <paramref name="on"/> does not count.</param>
    public Task<bool> ChangeStayConnectedAsync(bool on, string? forget = null) =>
        ChangeAsync(new ApiRequest { Op = ApiOps.SetStayConnected, Enabled = forget is null ? on : null, Addresses = forget }, L.T("Saved."));

    /// <summary>For questions before everything is blocked: what it means for someone who works from another computer. Empty at the PC itself.</summary>
    public static string FromAfar() => !SystemParameters.IsRemoteSession ? string.Empty
        : "\n\n" + (StayConnected() is { On: true, You: { } you } ? L.T($"You are connected from {you}. This connection stays open, whatever is blocked.")
            : L.T("Careful: you are connected from another computer, and this can cut you off."));

    /// <summary>The ports others used lately, and which of them these settings would close.</summary>
    public static List<IncomingUse> IncomingUse(IncomingSettings settings) =>
        Service.Call(new ApiRequest { Op = ApiOps.IncomingUse, IncomingSettings = settings }, out _)?.IncomingUse ?? [];

    /// <summary>Closes or opens ports, and asks whether all is well. Without an answer the service undoes it by itself, also when this window is cut off.</summary>
    public async Task ChangeIncomingAsync(Window owner, IncomingSettings settings)
    {
        string? error = null;
        var answer = await Task.Run(() => Service.Call(new ApiRequest { Op = ApiOps.SetIncoming, IncomingSettings = settings }, out error));
        if (answer?.Incoming is not { } info)
        {
            Message?.Invoke(this, error);
            return;
        }

        if (info.TrialUntilUtc is not null)
        {
            var keep = new ConfirmModeWindow { Owner = owner }.ShowDialog() == true;
            var ended = await Task.Run(() => Service.Call(new ApiRequest { Op = ApiOps.KeepIncoming, Enabled = keep }, out error));
            if (ended is null || !keep)
            {
                Message?.Invoke(this, ended is null ? error : L.T("The change was undone."));
                return;
            }
        }

        Message?.Invoke(this, L.T("Who can connect to this PC was changed."));
    }

    public Task<bool> ChangeBlocklistAsync(ApiRequest request) => ChangeAsync(request, L.T("The threat blocklists were changed."));

    /// <summary>Where logs are sent; null when the service is not running (or too old).</summary>
    public static LogExportInfo? LogExport() => Service.Call(new ApiRequest { Op = ApiOps.LogExport }, out _)?.LogExport;

    public Task<bool> ChangeLogExportAsync(LogExportSettings settings) =>
        ChangeAsync(new ApiRequest { Op = ApiOps.SetLogExport, LogExport = settings }, L.T("Where logs are sent was changed."));

    /// <param name="action">unblock, never (block again) or block.</param>
    public Task<bool> ChangeAddressesAsync(string action, string addresses) =>
        ChangeAsync(new ApiRequest { Op = ApiOps.SetOffenders, Action = action, Addresses = addresses }, action == "block" ? L.T("Blocked until you unblock it.") : L.T("Unblocked."));

    public Task<bool> ChangeOffendersAsync(ApiRequest request) => ChangeAsync(request, L.T("Attack protection was changed."));

    /// <summary>Off the UI thread: Windows' approval prompt can stay open for a while.</summary>
    private async Task<bool> ChangeAsync(ApiRequest request, string done)
    {
        string? error = null;
        var ok = await Task.Run(() => Service.Call(request, out error)) is not null;
        Message?.Invoke(this, ok ? done : error);
        return ok;
    }

    /// <summary>The update check's setting and last result; null when the service is not running (or too old).</summary>
    public static UpdateState? UpdateState() => Service.Call(new ApiRequest { Op = ApiOps.Update }, out _)?.Update;

    /// <summary>Asks GitHub now, through the service (whose connections are always allowed). Any thread: raises no events.</summary>
    public static (UpdateState? State, string? Error) CheckUpdate()
    {
        var state = Service.Call(new ApiRequest { Op = ApiOps.CheckUpdate }, out var error)?.Update;
        return (state, state is null ? error : null);
    }

    public bool SetUpdateCheck(bool enabled)
    {
        var ok = Call(new ApiRequest { Op = ApiOps.SetUpdateCheck, Enabled = enabled }) is not null;
        if (ok)
        {
            Message?.Invoke(this, enabled ? L.T("CrioFire will look for a newer version once a day.") : L.T("CrioFire will not look for newer versions."));
        }

        return ok;
    }

    public bool SetUpdateMode(bool automatic)
    {
        var ok = Call(new ApiRequest { Op = ApiOps.SetUpdateMode, Mode = automatic ? "automatic" : "manual" }) is not null;
        if (ok)
        {
            Message?.Invoke(this, automatic ? L.T("New versions of CrioFire will be installed automatically.") : L.T("New versions of CrioFire will be installed only when you say so."));
        }

        return ok;
    }

    /// <summary>Has the service download, check and install the newest version (Windows asks for approval first).</summary>
    public async Task InstallUpdateAsync()
    {
        // Off the UI thread: the approval prompt can stay open for a while.
        string? error = null;
        var started = await Task.Run(() => Service.Call(new ApiRequest { Op = ApiOps.InstallUpdate }, out error)) is not null;
        Message?.Invoke(this, started ? L.T("Downloading the new CrioFire...") : error);
        RefreshCore();
        NotifyChanged();
    }

    /// <summary>The history settings and sizes; null when the service is not running (or too old).</summary>
    public static LogsInfo? Logs() => Service.Call(new ApiRequest { Op = ApiOps.Logs }, out _)?.Logs;

    public bool SetLogs(LogSettings settings)
    {
        var ok = Call(new ApiRequest { Op = ApiOps.SetLogs, LogSettings = settings }) is not null;
        if (ok)
        {
            Message?.Invoke(this, L.T("History settings saved; they apply within a minute."));
        }

        return ok;
    }

    public bool ClearLogs()
    {
        var ok = Call(new ApiRequest { Op = ApiOps.ClearLogs }) is not null;
        if (ok)
        {
            Message?.Invoke(this, L.T("Connection history cleared."));
            NotifyChanged();
        }

        return ok;
    }

    public static IReadOnlyList<BackupInfo> Backups() =>
        Service.Call(new ApiRequest { Op = ApiOps.Backups }, out _)?.Backups ?? [];

    public ImportPlan? PlanRestore(string name) =>
        Call(new ApiRequest { Op = ApiOps.RestoreBackup, Name = name, DryRun = true })?.Plan;

    /// <summary>Puts the rules back exactly as in a backup (the current ones are backed up first).</summary>
    public bool RestoreBackup(string name)
    {
        var plan = Call(new ApiRequest { Op = ApiOps.RestoreBackup, Name = name })?.Plan;
        if (plan is null)
        {
            return false;
        }

        Message?.Invoke(this, L.T($"Restored the backup: {plan.Add} added, {plan.Change} changed, {plan.Remove} removed."));
        RefreshCore();
        NotifyChanged();
        return true;
    }

    /// <summary>The service's last check of CrioFire's own files.</summary>
    public static IntegrityInfo? Integrity() =>
        Service.Call(new ApiRequest { Op = ApiOps.Integrity }, out _)?.Integrity;

    /// <summary>Allowed programs whose file changed since they were allowed.</summary>
    /// <summary>
    /// Switches mode (see <see cref="SetMode"/>). What a blocking mode would stop is worked out
    /// from a week of history, off the UI thread: with a long history that takes a while.
    /// </summary>
    public async Task SetModeAsync(Window owner, string mode)
    {
        if (_readingLearned)
        {
            return;
        }

        IReadOnlyList<WouldBlockProgram> learned = Mode == "learning" && mode != "learning" ? await ReadLearnedAsync() : [];
        SetMode(owner, mode, null, learned);
    }

    /// <summary>Set by the window: shows its progress note until disposed.</summary>
    internal Func<string, IDisposable>? Progress { get; set; }

    private bool _readingLearned;

    private async Task<IReadOnlyList<WouldBlockProgram>> ReadLearnedAsync()
    {
        _readingLearned = true;
        try
        {
            using (Progress?.Invoke(L.T("Updating…")))
            {
                return await Task.Run(WouldBlockPrograms);
            }
        }
        finally
        {
            _readingLearned = false;
        }
    }

    /// <summary>What a blocking mode would stop: programs that connected in the last week with no rule.</summary>
    public static IReadOnlyList<WouldBlockProgram> WouldBlockPrograms() =>
        Service.Call(new ApiRequest { Op = ApiOps.WouldBlock }, out _)?.WouldBlock ?? [];

    /// <summary>
    /// In Learning mode: shows what Ask mode would block, and lets the user allow those programs,
    /// and switch to Ask mode if they like.
    /// </summary>
    public async Task PreviewAskAsync(Window owner)
    {
        if (_readingLearned)
        {
            return;
        }

        var programs = await ReadLearnedAsync();
        if (programs.Count == 0)
        {
            Say(L.T("Nothing that connected in the last 7 days would be blocked in Ask mode: every program has a rule or is covered by an automatic rule."));
            return;
        }

        var dialog = new LearnedProgramsDialog(programs, null) { Owner = owner };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        var chosen = dialog.Chosen;
        if (dialog.Choice == LearnedChoice.Switch)
        {
            SetMode(owner, "ask", chosen, []);
            return;
        }

        if (chosen.Count > 0 && Call(new ApiRequest { Op = ApiOps.SetMode, Mode = "learning", Apps = chosen }) is not null)
        {
            Say(L.T($"Allowed {Fmt.Count(chosen.Count)} programs."));
            RefreshCore();
            NotifyChanged();
        }
    }

    public static IReadOnlyList<ChangedProgram> ChangedPrograms() =>
        Service.Call(new ApiRequest { Op = ApiOps.Changed }, out _)?.Changed ?? [];

    /// <summary>The user checked the changed program: allow it again as it is now.</summary>
    public bool TrustChanged(ChangedProgram program)
    {
        ArgumentNullException.ThrowIfNull(program);
        var ok = Call(new ApiRequest { Op = ApiOps.Trust, App = program.App, Direction = program.Direction }) is not null;
        if (ok)
        {
            Message?.Invoke(this, L.T($"Allowed {KnownApps.DisplayName(program.App)} again as it is now."));
            RefreshCore();
            NotifyChanged();
        }

        return ok;
    }

    /// <summary>The user does not trust the changed program: block it (in the direction it was allowed).</summary>
    public bool BlockChanged(ChangedProgram program)
    {
        ArgumentNullException.ThrowIfNull(program);
        var ok = Call(new ApiRequest { Op = ApiOps.SetRule, App = program.App, Action = "block", Direction = program.Direction }) is not null;
        if (ok)
        {
            Resolve(program.App);
            Message?.Invoke(this, $"Blocked {KnownApps.DisplayName(program.App)}.");
            RefreshCore();
            NotifyChanged();
        }

        return ok;
    }

    /// <summary>Ends panic: rules and mode apply again.</summary>
    public void Resume() => SetPanic("off");

    /// <summary>Allow everything (rules paused) or block all traffic; never removes rules.</summary>
    public void Panic(string action)
    {
        if (action is "allow" or "block")
        {
            SetPanic(action);
        }
    }

    private void SetPanic(string action)
    {
        if (Call(new ApiRequest { Op = ApiOps.Panic, Action = action }) is not { } result)
        {
            return;
        }

        if (action is "remove" or "block")
        {
            Pending.Clear();
        }

        Message?.Invoke(this, action switch
        {
            "remove" => L.T($"Removed {result.Count} filters. Every rule is gone and CrioFire is in Learning mode."),
            "block" => L.T("Panic: all network traffic is blocked. Your rules are kept; Resume brings them back."),
            "allow" => L.T("Panic: everything is allowed and your rules are paused. Resume brings them back."),
            _ => L.T("Panic is off. Your rules apply again."),
        });
        RefreshCore();
        NotifyChanged();
    }

    public void AddPending(EventInfo blocked) => Pending.Add(new PendingAlert(blocked));

    public void Resolve(string app)
    {
        foreach (var p in Pending.Where(p => string.Equals(p.App, app, StringComparison.OrdinalIgnoreCase)).ToList())
        {
            Pending.Remove(p);
        }

        PendingResolved?.Invoke(this, app);
    }

    public void GoTo(string page) => NavigateRequested?.Invoke(this, page);

    /// <summary>Opens the Activity page with a filter, e.g. from a dashboard panel.</summary>
    public void OpenActivity(ActivityQuery query)
    {
        _activityQuery = query;
        GoTo("Activity");
    }

    /// <summary>Opens the Activity page on its list of allowed connections.</summary>
    public void ShowAllowed() => OpenActivity(new ActivityQuery("allowed"));

    /// <summary>The filter a panel asked for, once: the Activity page applies it.</summary>
    public ActivityQuery? TakeActivityQuery()
    {
        var value = _activityQuery;
        _activityQuery = null;
        return value;
    }

    /// <summary>
    /// Allows (optionally for a while) or blocks what made the selected connections, in one go: a
    /// rule per program and direction, a service rule for a known service in svchost.exe, and for
    /// blocked traffic stopped by a port/address rule, that rule is removed. Confirmed when it
    /// affects more than one thing; svchost.exe connections whose service is unknown are skipped.
    /// </summary>
    public void ApplyToMany(Window owner, IReadOnlyList<TrafficItem> items, string action, int? minutes = null)
    {
        if (items.Count == 0)
        {
            Say(L.T("Select one or more rows first (Ctrl or Shift to select several)."));
            return;
        }

        if (action == "allow" && items.Any(IsThreat))
        {
            // No rule opens a listed address: only an exception does, and that deserves a question of its own.
            AllowThreats(owner, [.. items.Where(IsThreat).Select(i => i.Remote).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase)]);
            items = [.. items.Where(i => !IsThreat(i))];
            if (items.Count == 0)
            {
                return;
            }
        }

        if (items.Count == 1 && KnownApps.IsServiceHost(items[0].App)
            && (items[0].Service ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries).Length != 1
            && !(action == "allow" && items[0] is { Allowed: false, Why: nameof(FilterKind.NetRule) or nameof(FilterKind.ServiceRule) }))
        {
            Decide(owner, items[0].App, items[0].Service, action);   // asks which service
            return;
        }

        var apps = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var services = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var netRules = new HashSet<ulong>();
        int panic = 0, unknownService = 0, unknown = 0;
        foreach (var item in items)
        {
            var direction = item.Direction == "in" ? "in" : "out";
            if (!item.Allowed && item.Why == nameof(FilterKind.Panic))
            {
                panic++;
                continue;
            }

            if (action == "allow" && !item.Allowed && item.Why == nameof(FilterKind.NetRule) && item.FilterId != 0)
            {
                netRules.Add(item.FilterId);
                continue;
            }

            if (action == "allow" && !item.Allowed && item.Why == nameof(FilterKind.ServiceRule))
            {
                if (Rules.FirstOrDefault(r => r.FilterId == item.FilterId)?.Service is { } blockedService)
                {
                    Add(services, blockedService, direction);
                }
                else
                {
                    unknown++;
                }

                continue;
            }

            if (string.IsNullOrEmpty(item.App))
            {
                unknown++;
                continue;
            }

            if (KnownApps.IsServiceHost(item.App))
            {
                var names = (item.Service ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (names.Length == 1)
                {
                    Add(services, names[0], direction);
                }
                else
                {
                    unknownService++;
                }

                continue;
            }

            Add(apps, item.App, direction);
        }

        var verb = action == "allow" ? (minutes is int m ? L.T($"Allow for {m} minutes") : L.T("Allow")) : L.T("Block");
        var notes = new List<string>();
        if (panic > 0)
        {
            notes.Add($"{panic} rows were blocked by panic: resume your rules instead.");
        }

        if (unknownService > 0)
        {
            notes.Add($"{unknownService} rows came from svchost.exe without a known service; open one on its own to pick the service.");
        }

        if (unknown > 0)
        {
            notes.Add($"{unknown} rows have no program CrioFire can make a rule for.");
        }

        // Windows itself takes the connections of IIS websites and file sharing: one click here can take a server's websites off the internet.
        if (action == "block" && apps.TryGetValue(KnownApps.Kernel, out var ways) && ways.Contains("in"))
        {
            var addresses = items.Where(i => KnownApps.IsKernel(i.App) && i.Direction == "in" && i.Remote is not null && NetworkFacts.AddressScope(i.Remote) == "internet")
                .Select(i => i.Remote!).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            List<string> choices = [L.T("Cancel"), L.T("Block Windows for everyone")];
            if (addresses.Count > 0)
            {
                choices.Insert(0, addresses.Count == 1 ? L.T($"Block only {addresses[0]}") : L.T($"Block only these {addresses.Count} addresses"));
            }

            var choice = ChoiceDialog.Ask(owner, L.T("Block incoming connections to Windows itself?"),
                L.T("On a server, nobody could reach its websites (IIS) or shared folders any more, from any address.\n\nTo stop one visitor, block only the address. If your website is behind a service such as Cloudflare, the address belongs to that service and not to the visitor: do not block it."),
                choices, defaultIndex: choices.Count - 2, danger: true);
            if (choice != choices.Count - 1)
            {
                apps.Remove(KnownApps.Kernel);
                if (choice != 0 || addresses.Count == 0)
                {
                    return;
                }

                _ = ChangeAddressesAsync("block", string.Join(',', addresses));
                if (apps.Count + services.Count == 0)
                {
                    return;
                }
            }
        }

        var count = apps.Count + services.Count + netRules.Count;
        if (count == 0)
        {
            Say(notes.Count > 0 ? string.Join(" ", notes) : L.T("Nothing to change."));
            return;
        }

        if (count > 1 || netRules.Count > 0)
        {
            var names = apps.Keys.Select(KnownApps.DisplayName).Concat(services.Keys.Select(s => $"service {s}")).ToList();
            var text = names.Count == 0 ? string.Empty
                : string.Join(", ", names.Take(8)) + (names.Count > 8 ? L.T($" and {names.Count - 8} more") : string.Empty) + ".";
            if (netRules.Count > 0)
            {
                text += L.T($"{(text.Length > 0 ? "\n\n" : string.Empty)}Also remove {netRules.Count} port/address rule{(netRules.Count == 1 ? string.Empty : "s")} that blocked them. They may cover other programs too.");
            }

            if (minutes is not null && services.Count > 0)
            {
                text += L.T("\n\nService rules have no time limit: services are allowed until you change it.");
            }

            if (notes.Count > 0)
            {
                text += "\n\n" + string.Join("\n", notes);
            }

            var title = L.T($"{verb}: {apps.Count + services.Count} program{(apps.Count + services.Count == 1 ? string.Empty : "s")} and services");
            if (ChoiceDialog.Ask(owner, title, text, [verb, L.T("Cancel")], defaultIndex: 0, danger: action == "block") != 0)
            {
                return;
            }
        }

        var done = 0;
        foreach (var (app, directions) in apps)
        {
            if (Call(new ApiRequest { Op = ApiOps.SetRule, App = app, Action = action, Direction = Both(directions), ExpiresMinutes = action == "allow" ? minutes : null }) is not null)
            {
                done++;
                if (action == "allow" && ScriptTools.Is(app) && !notes.Contains(ScriptToolNote))
                {
                    notes.Add(ScriptToolNote);
                }

                if (action == "allow")
                {
                    Resolve(app);
                }
            }
        }

        foreach (var (service, directions) in services)
        {
            done += Call(new ApiRequest { Op = ApiOps.SetServiceRule, Service = service, Action = action, Direction = Both(directions) }) is not null ? 1 : 0;
        }

        foreach (var id in netRules)
        {
            done += Call(new ApiRequest { Op = ApiOps.RemoveFilter, FilterId = id }) is not null ? 1 : 0;
        }

        Message?.Invoke(this, L.T($"{(action == "allow" ? L.T("Allowed") : L.T("Blocked"))}: {done} of {count} done.") + (notes.Count > 0 ? " " + string.Join(" ", notes) : string.Empty));
        RefreshCore();
        NotifyChanged();

        static void Add(Dictionary<string, HashSet<string>> map, string key, string direction)
        {
            if (!map.TryGetValue(key, out var set))
            {
                set = [];
                map[key] = set;
            }

            set.Add(direction);
        }

        static string Both(HashSet<string> directions) => directions.Count > 1 ? "both" : directions.First();
    }

    public void NotifyChanged() => Changed?.Invoke(this, EventArgs.Empty);

    public void Say(string? message) => Message?.Invoke(this, message);

    public static string ModeName(string mode) => mode switch
    {
        "ask" => L.T("Ask"),
        "allowlist" => L.T("Allow-list"),
        _ => L.T("Learning"),
    };

    private static List<string> RunningPrograms()
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var process in System.Diagnostics.Process.GetProcesses())
        {
            using (process)
            {
                try
                {
                    if (process.MainModule?.FileName is { Length: > 0 } path && !ScriptTools.Is(path))
                    {
                        paths.Add(path);
                    }
                }
                catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
                {
                }
            }
        }

        return [.. paths];
    }
}

/// <summary>Arc geometry for the protection ring and the direction donut.</summary>
internal static class Arcs
{
    public static Geometry Arc(double fraction, double center, double radius)
    {
        fraction = Math.Clamp(fraction, 0, 0.9999);
        var angle = fraction * 2 * Math.PI;
        var start = new Point(center, center - radius);
        var end = new Point(center + (radius * Math.Sin(angle)), center - (radius * Math.Cos(angle)));
        var figure = new PathFigure { StartPoint = start, IsClosed = false, IsFilled = false };
        figure.Segments.Add(new ArcSegment(end, new Size(radius, radius), 0, fraction > 0.5, SweepDirection.Clockwise, isStroked: true));
        var geometry = new PathGeometry();
        geometry.Figures.Add(figure);
        geometry.Freeze();
        return geometry;
    }
}

internal static class Fmt
{
    public static string Count(int n) => n.ToString("N0", CultureInfo.CurrentCulture);

    /// <summary>Which rows of a long list are shown: "Rows 51–100 of 312".</summary>
    public static string Rows(int from, int to, int total) => L.T($"Rows {Count(from)}–{Count(to)} of {Count(total)}");

    public static string Time(DateTime utc) => utc.ToLocalTime().ToString("HH:mm", CultureInfo.CurrentCulture);

    public static string Ago(DateTime utc)
    {
        var span = DateTime.UtcNow - utc;
        return span.TotalMinutes < 1 ? L.T("just now")
            : span.TotalHours < 1 ? L.T($"{(int)span.TotalMinutes} min ago")
            : span.TotalDays < 1 ? L.T($"{(int)span.TotalHours} h ago")
            : utc.ToLocalTime().ToString("ddd d MMM", CultureInfo.CurrentCulture);
    }
}
