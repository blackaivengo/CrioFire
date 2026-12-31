using System.Globalization;
using System.Reflection;
using System.Security.Principal;
using CrioFire.Cli;
using CrioFire.Core;
using CrioFire.Core.Api;

var command = CommandLine.Parse(args, out var parseError);
if (parseError is not null)
{
    Console.Error.WriteLine(parseError);
    Console.Error.WriteLine();
    Console.Error.WriteLine(CommandLine.Usage);
    return 2;
}

switch (command.Kind)
{
    case CommandKind.Help:
        Console.WriteLine(CommandLine.Usage);
        return 0;
    case CommandKind.Version when !command.All:
        var version = Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
        Console.WriteLine($"criofire {version}");
        return 0;
}

try
{
    // install, uninstall and setup always talk to the filtering engine directly (administrator only).
    if (command.Kind is CommandKind.Install or CommandKind.Uninstall or CommandKind.Setup)
    {
        using (var engine = WfpEngine.Open())
        {
            if (command.Kind == CommandKind.Uninstall)
            {
                LastChange.Default.Note();
                engine.Uninstall();
                Console.WriteLine("All CrioFire rules removed and CrioFire unregistered.");
                if (command.RemoveData)
                {
                    RemoveDataFolder();
                }

                return 0;
            }

            engine.Install();
            Console.WriteLine("CrioFire is registered with the Windows Filtering Platform.");
            if (command.Kind == CommandKind.Install)
            {
                return 0;
            }
        }

        // setup (a fresh install): the folders become the administrators' alone. An ordinary user
        // could have made the data folder beforehand, with settings of their own in it: those are
        // set aside, before the service reads anything.
        foreach (var (folder, access, setAside) in new[]
        {
            (Path.GetDirectoryName(TrafficLog.DefaultPath)!, FolderAccess.UsersRead, true),
            (AppContext.BaseDirectory, FolderAccess.ProgramFolder, false),
        })
        {
            try
            {
                var repair = FolderGuard.Secure(folder, access, setAside);
                if (repair.Any)
                {
                    Console.WriteLine($"{folder}: took over {repair.OwnersReset} files or folders of other accounts, set aside {repair.SetAside.Count}, removed {repair.LinksRemoved.Count} links.");
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or System.Security.SecurityException)
            {
                Console.Error.WriteLine($"Could not secure {folder}: {ex.Message}");
            }
        }

        // setup: also the starting mode chosen in the installer (no confirmation: nobody is at a prompt).
        using var setupApi = Backend.Connect() ?? throw new InvalidOperationException("setup needs an administrator prompt.");
        return SetMode(setupApi, command with { Kind = CommandKind.ModeSet, Yes = true });
    }

    // Joining or leaving a CrioFire Server writes this PC's secret for it: administrators only.
    if (command.Kind is CommandKind.Enroll or CommandKind.Unenroll)
    {
        if (!Backend.IsElevated())
        {
            Console.Error.WriteLine($"'{(command.Kind == CommandKind.Enroll ? "enroll" : "unenroll")}' needs an administrator prompt.");
            return 5;
        }

        return command.Kind == CommandKind.Enroll ? Enroll(command) : Unenroll();
    }

    // Everything else goes through the API: in-process when elevated (works even if the service
    // is stopped, e.g. for recovery), otherwise through the criofire service.
    using var api = Backend.Connect();
    if (api is null)
    {
        Console.Error.WriteLine("The CrioFire service is not running. Start it (sc start criofire) or use an administrator terminal.");
        return 3;
    }

    return Run(api, command);
}
catch (WfpException ex)
{
    Console.Error.WriteLine(ex.Message);
    return ex.IsAccessDenied ? 5 : 1;
}
catch (Exception ex) when (ex is IOException or InvalidOperationException or PlatformNotSupportedException or ArgumentException)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}

static int Run(Backend api, Command command)
{
    switch (command.Kind)
    {
        case CommandKind.Status:
        {
            // From the service when it runs: only it knows about its own files and its last stop.
            var status = api.CallPreferService(new ApiRequest { Op = ApiOps.Status }).Status!;
            if (!status.Installed)
            {
                Console.WriteLine("CrioFire is not installed. Run: criofire install");
                return 1;
            }

            Console.WriteLine($"CrioFire is installed ({api.Description}). Mode: {status.Mode}. Active filters: {status.FilterCount}");
            if (status.ChangedPrograms > 0)
            {
                Console.WriteLine($"{status.ChangedPrograms} allowed program(s) changed since you allowed them. See: criofire changed");
            }

            if (status.Panic != "off")
            {
                Console.WriteLine(status.Panic == "block"
                    ? "PANIC: all network traffic is blocked. Your rules are kept. End it with: criofire resume"
                    : "PANIC: everything is allowed, your rules are paused. End it with: criofire resume");
            }

            if (status.IntegrityProblems > 0)
            {
                Console.WriteLine($"WARNING: {status.IntegrityProblems} of CrioFire's own files are not the installed ones. See: criofire verify");
            }

            if (status.UnexpectedStopUtc is { } lastAlive)
            {
                Console.WriteLine($"The service ended without being stopped (killed, crashed, or the PC lost power); it was last running at {lastAlive.ToLocalTime():g}. The rules stayed in force.");
            }

            return 0;
        }

        case CommandKind.Diagnostics:
        {
            // The service's memory, not this command's: only the service can say.
            using var service = CrioFireClient.TryConnect();
            if (service is null)
            {
                Console.Error.WriteLine("The criofire service is not running.");
                return 1;
            }

            var response = service.Send(new ApiRequest { Op = ApiOps.Diagnostics, All = command.All });
            Console.WriteLine(response.Memory?.Describe() ?? response.Error ?? "The service gave no answer.");
            return response.Ok ? 0 : 1;
        }

        case CommandKind.Verify:
        {
            var result = api.Call(new ApiRequest { Op = ApiOps.Integrity, All = true }).Integrity!;
            if (result.State == IntegrityStates.Unchecked)
            {
                Console.WriteLine($"Not checked: there is no {IntegrityManifest.FileName} in CrioFire's folder (a build from source). Installers and release ZIPs include it.");
                return 0;
            }

            foreach (var finding in result.Findings)
            {
                Console.WriteLine($"{finding.Path}: {IntegrityText(finding.Kind)}");
            }

            if (result.Findings.Count > 0)
            {
                Console.WriteLine($"{result.Findings.Count} of CrioFire's files are not the installed ones. Repair CrioFire (Settings > Apps > Installed apps > CrioFire Private Firewall > Modify), or install it again; your rules are kept.");
                return 1;
            }

            Console.WriteLine($"All {result.Files} files are the installed ones{(result.IsSigned ? ", and CrioFire's programs carry the publisher's signature" : " (this build is not signed, so signatures were not compared)")}.");
            return 0;
        }

        case CommandKind.ServiceStop:
        {
            // Through the service itself: with tamper protection on, Windows refuses "sc stop" even to administrators.
            api.CallPreferService(new ApiRequest { Op = ApiOps.StopService });
            Console.WriteLine("The criofire service is stopping. Your rules stay in force; alerts, history and temporary rules wait until it runs again.");
            Console.WriteLine("Start it with: criofire service start");
            return 0;
        }

        case CommandKind.ServiceStart:
        {
            using var sc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
                Path.Combine(Environment.SystemDirectory, "sc.exe"), $"start {ServiceGuard.ServiceName}")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                CreateNoWindow = true,
            }) ?? throw new InvalidOperationException("Could not run sc.exe.");
            sc.StandardOutput.ReadToEnd();
            sc.WaitForExit();
            // 1056: already running.
            if (sc.ExitCode is not (0 or 1056))
            {
                Console.Error.WriteLine(sc.ExitCode == 5
                    ? "Starting the criofire service needs an administrator prompt."
                    : $"The criofire service did not start (error {sc.ExitCode}).");
                return 1;
            }

            Console.WriteLine(sc.ExitCode == 0 ? "The criofire service is starting." : "The criofire service is already running.");
            return 0;
        }

        case CommandKind.List:
        {
            var rules = api.Call(new ApiRequest { Op = ApiOps.List }).Rules!;
            if (rules.Count == 0)
            {
                Console.WriteLine("No CrioFire rules.");
                return 0;
            }

            Console.WriteLine($"{"Filter ID",-12} {"Action",-7} {"Kind",-13} {"Layer",-14} Rule");
            foreach (var r in rules.OrderBy(r => r.Kind, StringComparer.Ordinal).ThenBy(r => r.App, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.FilterId))
            {
                var until = r.ExpiresUtc is DateTime t ? $"  (until {t.ToLocalTime():HH:mm})" : string.Empty;
                var what = r.Summary ?? r.App ?? r.Name;
                var where = r.Networks is not null && r.Summary is null && NetworkScope.TryParse(r.Networks, out var scope) ? $"  (on {NetworkScope.Label(scope)})" : string.Empty;
                Console.WriteLine($"{r.FilterId,-12} {r.Action ?? "?",-7} {r.Kind,-13} {r.Layer ?? "?",-14} {what}{where}{until}");
            }

            return 0;
        }

        case CommandKind.Block or CommandKind.Allow when command.Domain is { } domain:
        {
            var action = command.Kind == CommandKind.Block ? "block" : "allow";
            api.Call(new ApiRequest { Op = ApiOps.SetDomainRule, Domain = domain, Action = action, App = command.AppPath, Networks = NetworkScope.TextOrNull(command.Networks) });
            var who = command.AppPath is null ? string.Empty : $" for {command.AppPath}";
            Console.WriteLine($"{(action == "block" ? "Blocking" : "Allowing")} {domain} and every name under it{who}{OnNetworks(command.Networks)}.");
            Console.WriteLine("The addresses follow Windows' name lookups and apply within a few seconds. Undo with: criofire unblock --domain " + domain);
            return 0;
        }

        case CommandKind.Unblock when command.Domain is { } domain:
        {
            var result = api.Call(new ApiRequest { Op = ApiOps.RemoveDomainRule, Domain = domain });
            Console.WriteLine($"Removed {result.Count} rule(s) for {domain}.");
            return 0;
        }

        case CommandKind.Version:
        case CommandKind.Updates:
        {
            if (command.UpdateAction == "install")
            {
                return InstallUpdate(api);
            }

            if (command.UpdateAction is { } mode)
            {
                var set = api.Call(new ApiRequest { Op = ApiOps.SetUpdateMode, Mode = mode }).Update;
                Console.WriteLine(mode == "automatic"
                    ? "New CrioFire versions are installed automatically, after their signature is checked."
                    : "New CrioFire versions are installed only when an administrator says so (criofire updates install).");
                if (set is { Enabled: false } or { TurnedOffByPolicy: true })
                {
                    Console.WriteLine("Note: the daily check is off, so nothing will be found. Turn it on with: criofire updates on");
                }

                return 0;
            }

            var state = command.Kind == CommandKind.Updates
                ? api.Call(new ApiRequest { Op = ApiOps.SetUpdateCheck, Enabled = command.Enabled }).Update
                : api.CallPreferService(new ApiRequest { Op = ApiOps.CheckUpdate }).Update;
            if (state is null)
            {
                return 0;
            }

            Console.WriteLine($"This version: {state.Current}");
            if (command.Kind == CommandKind.Updates)
            {
                Console.WriteLine(command.Enabled ? "CrioFire will look for a newer version once a day." : "CrioFire will not look for newer versions (criofire version --check still asks once).");
            }
            else if (state.Last?.Error is { } problem)
            {
                Console.WriteLine(problem);
                return 1;
            }
            else
            {
                Console.WriteLine(state.Newer && state.Last?.Latest is { } latest
                    ? $"CrioFire {latest.Version} is available: {latest.Url}"
                    : state.Last?.Latest is null ? "No CrioFire release is published yet." : "This is the latest version.");
                if (state.Newer)
                {
                    Console.WriteLine(state.Automatic ? "It will be installed automatically." : "Install it with: criofire updates install");
                }
            }

            if (state.LastInstall is { FinishedUtc: { } finished } installed)
            {
                Console.WriteLine(installed.Error is null
                    ? $"Updated from {installed.From} to {installed.Version} on {finished.ToLocalTime():g}."
                    : $"The update to {installed.Version} failed on {finished.ToLocalTime():g}: {installed.Error}");
            }

            if (state.TurnedOffByPolicy)
            {
                Console.WriteLine("Note: an administrator turned the daily check off for this PC (group policy).");
            }

            return 0;
        }

        case CommandKind.Logs:
        {
            LogsInfo? logs;
            if (command.RemoveData)
            {
                logs = api.Call(new ApiRequest { Op = ApiOps.ClearLogs }).Logs;
                Console.WriteLine("Connection history cleared.");
            }
            else if (command.KeepDays is not null || command.MaxMegabytes is not null || command.RecordAllowed is not null)
            {
                var current = api.Call(new ApiRequest { Op = ApiOps.Logs }).Logs?.Settings ?? new LogSettings();
                var changed = current with
                {
                    KeepDays = command.KeepDays ?? current.KeepDays,
                    MaxMegabytes = command.MaxMegabytes ?? current.MaxMegabytes,
                    RecordAllowed = command.RecordAllowed ?? current.RecordAllowed,
                };
                logs = api.Call(new ApiRequest { Op = ApiOps.SetLogs, LogSettings = changed }).Logs;
                Console.WriteLine("History settings saved; the service applies them within a minute.");
            }
            else
            {
                logs = api.Call(new ApiRequest { Op = ApiOps.Logs }).Logs;
            }

            if (logs is not null)
            {
                var culture = CultureInfo.CurrentCulture;
                var s = logs.Settings;
                Console.WriteLine($"Keep:             {LogSettings.KeepText(s.KeepDays)}");
                Console.WriteLine($"Size limit:       up to {s.MaxMegabytes} MB per log");
                Console.WriteLine($"Record allowed:   {(s.RecordAllowed ? "yes" : "no (reports show blocked connections only)")}");
                Console.WriteLine($"Blocked log:      {DataSize.Text(logs.BlockedBytes, culture)} now");
                Console.WriteLine($"Allowed log:      {DataSize.Text(logs.AllowedBytes, culture)} now");
                Console.WriteLine($"Oldest kept:      {(logs.OldestUtc is { } oldest ? oldest.ToLocalTime().ToString("g", culture) : "nothing kept yet")}");
            }

            return 0;
        }

        case CommandKind.Blocklist:
        {
            var change = command.UpdateAction switch
            {
                "on" or "off" => new ApiRequest { Op = ApiOps.SetBlocklist, Enabled = command.UpdateAction == "on", Name = command.FilePath },
                "except" => new ApiRequest { Op = ApiOps.SetBlocklist, Addresses = command.FilePath, Action = "add" },
                "unexcept" => new ApiRequest { Op = ApiOps.SetBlocklist, Addresses = command.FilePath, Action = "remove" },
                "add" => new ApiRequest { Op = ApiOps.SetBlocklist, Name = command.FilePath, Action = "addList", Direction = command.Direction == TrafficDirection.Inbound ? "in" : "both" },
                "remove" => new ApiRequest { Op = ApiOps.SetBlocklist, Name = command.FilePath, Action = "removeList" },
                _ => new ApiRequest { Op = ApiOps.Blocklist },
            };
            if (api.Call(change).Blocklist is not { } info)
            {
                return 0;
            }

            var culture = CultureInfo.CurrentCulture;
            foreach (var list in info.Lists)
            {
                Console.WriteLine($"{list.Id,-18} {list.Location ?? list.Name}{(list.InboundOnly ? " (incoming only)" : string.Empty)}");
                Console.WriteLine($"{string.Empty,-18} {(!list.On ? "off" : list.State.UpdatedUtc is { } updated
                    ? $"on: {list.State.Ranges.ToString("N0", culture)} address ranges blocked; updated {updated.ToLocalTime().ToString("g", culture)}"
                        + (list.State.IssuedUtc is { } issued ? $", published {issued.ToLocalTime().ToString("g", culture)}" : string.Empty)
                    : "on: not loaded yet (takes a few seconds; the criofire service must be running)")}");
                if (list.State.Error is { } problem)
                {
                    Console.WriteLine($"{string.Empty,-18} last try failed: {problem}");
                }

                if (list.State.Copyright is { } copyright)
                {
                    Console.WriteLine($"{string.Empty,-18} {copyright}");
                }
            }

            Console.WriteLine($"{"Exceptions",-18} {(info.Exceptions.Count == 0 ? "none" : string.Join(", ", info.Exceptions))}");
            return 0;
        }

        case CommandKind.Incidents:
        {
            var incidents = api.Call(new ApiRequest { Op = ApiOps.Incidents, Minutes = (command.OffenderHours ?? 24) * 60 }).Incidents ?? [];
            foreach (var i in incidents)
            {
                Console.WriteLine($"{i.LastUtc.ToLocalTime():yyyy-MM-dd HH:mm}  {i.Severity,-6}  {i.Title}");
                Console.WriteLine($"{string.Empty,-26}{i.Count} blocked since {i.FirstUtc.ToLocalTime():HH:mm}, {i.Addresses} address(es), {i.Ports} port(s)");
            }

            Console.WriteLine(incidents.Count == 0 ? "No incidents in that time." : $"{incidents.Count} incidents.");
            return 0;
        }

        case CommandKind.Changes:
        {
            var changes = api.Call(new ApiRequest { Op = ApiOps.Changes, Minutes = (command.OffenderHours ?? 7 * 24) * 60 }).Changes ?? [];
            foreach (var c in Enumerable.Reverse(changes))
            {
                Console.WriteLine($"{c.TimeUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}  {c.User,-24} {c.Via,-13} {c.Text}");
            }

            Console.WriteLine(changes.Count == 0 ? "No changes in that time." : $"{changes.Count} changes.");
            return 0;
        }

        case CommandKind.LogExport:
        {
            var info = api.Call(new ApiRequest { Op = ApiOps.LogExport }).LogExport!;
            if (command.LogExport is { } edit)
            {
                info = api.Call(new ApiRequest { Op = ApiOps.SetLogExport, LogExport = edit(info.Settings) }).LogExport!;
            }

            var to = info.Settings;
            Console.WriteLine($"Windows Event Log:  {(to.EventLog ? "on (Application log, source criofire)" : "off")}");
            Console.WriteLine($"Syslog server:      {(to.Host is null ? "none" : $"{to.Host}, port {to.Port}, {to.Protocol}")}");
            Console.WriteLine($"Blocked connections {(to.Blocked ? "are" : "are not")} sent, changes {(to.Changes ? "are" : "are not")} sent.");
            if (to.Host is not null)
            {
                Console.WriteLine(info.State.Error is { } problem ? $"Last try failed:    {problem}" : $"Last sent:          {(info.State.LastSentUtc is { } sent ? sent.ToLocalTime().ToString("g", CultureInfo.CurrentCulture) : "nothing yet")}");
                if (info.State.Lost > 0)
                {
                    Console.WriteLine($"Lost while the server could not be reached: {info.State.Lost}");
                }
            }

            return 0;
        }

        case CommandKind.Wsl:
        {
            if (command.UpdateAction is { } wsl)
            {
                bool there;
                try
                {
                    there = WslFirewall.Set(wsl == "block");
                }
                catch (InvalidOperationException ex)
                {
                    Console.Error.WriteLine(ex.Message + " (This needs an administrator prompt.)");
                    return 1;
                }

                if (!there)
                {
                    Console.Error.WriteLine("This Windows has no firewall for WSL: that needs Windows 11 22H2 or later. Remove WSL if you don't use it (wsl --uninstall).");
                    return 1;
                }

                Console.WriteLine(wsl == "block" ? "Linux under Windows (WSL) can no longer connect to other computers." : "Linux under Windows (WSL) may connect again.");
                return 0;
            }

            Console.WriteLine(WslFirewall.Blocked() switch
            {
                null => "This Windows has no firewall for WSL (Windows 11 22H2 or later has): Linux under Windows and virtual machines are not covered by CrioFire's rules.",
                true => "Linux under Windows (WSL) is blocked from connecting out.",
                _ => "Linux under Windows (WSL) may connect out, past CrioFire's rules. To block it: criofire wsl block",
            });
            return 0;
        }

        case CommandKind.StayConnected:
        {
            var info = api.Call(command.UpdateAction switch
            {
                "on" or "off" => new ApiRequest { Op = ApiOps.SetStayConnected, Enabled = command.UpdateAction == "on" },
                "forget" => new ApiRequest { Op = ApiOps.SetStayConnected, Addresses = command.IncomingFrom },
                _ => new ApiRequest { Op = ApiOps.StayConnected },
            }).StayConnected;
            if (info is null)
            {
                return 0;
            }

            Console.WriteLine(info.On
                ? "Whoever changes CrioFire from another computer stays connected, whatever is blocked."
                : "OFF: whoever blocks everything from another computer locks themselves out. Turn it on: criofire connected on");
            Console.WriteLine(info.You is not null ? $"You are connected from {info.You}." : info.Unknown
                ? "WARNING: you are connected from another computer, but Windows does not say from where. Your connection cannot be kept open." : "You are not connected through Remote Desktop or SSH.");
            foreach (var k in info.Kept)
            {
                Console.WriteLine($"  {k.Address,-24} {k.How}, port {k.Ports}, last {k.LastUtc.ToLocalTime():g}  {k.User}");
            }

            return 0;
        }

        case CommandKind.Incoming:
        {
            var action = command.UpdateAction;
            if (action is "keep" or "undo")
            {
                api.Call(new ApiRequest { Op = ApiOps.KeepIncoming, Enabled = action == "keep" });
                Console.WriteLine(action == "keep" ? "Kept." : "Undone.");
                return 0;
            }

            var info = api.Call(new ApiRequest { Op = ApiOps.Incoming }).Incoming;
            if (info is null)
            {
                return 0;
            }

            if (action is not null)
            {
                string? problem = null;
                var wanted = action is "off" or "local" or "all" ? info.Settings with { Scope = action }
                    : CommandLine.ChangePorts(info.Settings, action == "open", command.IncomingPorts!, command.IncomingFrom, out problem);
                if (wanted is null)
                {
                    Console.Error.WriteLine(problem);
                    return 1;
                }

                var keep = command.Yes || wanted.Scope == IncomingSettings.Off || (action == "open" && info.TrialUntilUtc is null);   // opening more cuts nobody off
                info = api.Call(new ApiRequest { Op = ApiOps.SetIncoming, IncomingSettings = wanted, Enabled = keep ? true : null }).Incoming ?? info;
            }

            var s = info.Settings;
            Console.WriteLine(s.Scope switch
            {
                IncomingSettings.LocalNetwork => "Incoming connections: closed to the local network, open to the internet as Windows Firewall allows.",
                IncomingSettings.Everyone => "Incoming connections: closed to everyone.",
                _ => "Incoming connections: left to Windows Firewall.",
            });
            foreach (var (ports, to) in new[] { (s.Anyone, "everyone"), (s.Vpn, "the VPN"), (s.Local, "the local network"), (s.AddressPorts, s.Addresses) })
            {
                if (ports is not null)
                {
                    Console.WriteLine($"  open to {to}: {ports}");
                }
            }

            Console.WriteLine($"Local network: private addresses{string.Concat(info.Networks.Select(n => ", " + n))}. VPN: {(info.HasVpn ? "found" : "none found")}.");
            if (s.Scope != IncomingSettings.Everyone && info.FirewallOff is { Count: > 0 } off)
            {
                Console.WriteLine($"WARNING: Windows Firewall is off on {string.Join(", ", off)} networks. Whoever is not kept out here reaches every open port.");
            }

            if (info.TrialUntilUtc is { } until)
            {
                Console.WriteLine($"This is tried out until {until.ToLocalTime():T}. Check that you can still connect (open a second Remote Desktop connection), then: criofire incoming keep");
                return 0;
            }

            if (action is null)
            {
                Console.WriteLine("Used in the last 7 days:");
                foreach (var u in api.Call(new ApiRequest { Op = ApiOps.IncomingUse }).IncomingUse ?? [])
                {
                    Console.WriteLine($"  {u.Port + (u.Udp ? "/udp" : "/tcp"),-10} {u.Program,-28} internet {u.Internet}, local network {u.Local}, VPN {u.Vpn}{(u.Closed ? "   closed now" : string.Empty)}");
                }
            }

            return 0;
        }

        case CommandKind.Offenders:
        {
            var request = new ApiRequest { Op = ApiOps.Offenders };
            if (command.UpdateAction is "block" or "unblock" or "never")
            {
                request = new ApiRequest { Op = ApiOps.SetOffenders, Addresses = command.FilePath, Action = command.UpdateAction };
            }
            else if (command.UpdateAction is { } change && api.Call(request).Offenders?.Settings is { } now)
            {
                request = new ApiRequest
                {
                    Op = ApiOps.SetOffenders,
                    OffenderSettings = change switch
                    {
                        "on" or "off" => now with { Enabled = change == "on" },
                        "networks" => now with { Networks = command.Enabled },
                        "accounts" => now with { Accounts = command.Enabled },
                        "steps" => now with { Steps = command.OffenderSteps },
                        "mail-logs" => now with { MailLogs = command.MailLogs!.Equals("default", StringComparison.OrdinalIgnoreCase) ? null : command.MailLogs },
                        _ => Defense.All.Where(d => command.FilePath == "all" || d.Id == command.FilePath).Aggregate(now, (s, d) => s.With(s.For(d) with
                        {
                            On = command.All && (d.On || !command.Enabled || command.FilePath == d.Id) ? command.Enabled : s.For(d).On,   // "all on" leaves out what needs a decision of its own
                            Failures = command.OffenderFailures ?? s.For(d).Failures,
                            Minutes = command.OffenderMinutes ?? s.For(d).Minutes,
                        })) with { RdpPorts = command.RdpPorts is null ? now.RdpPorts : command.RdpPorts.Equals("default", StringComparison.OrdinalIgnoreCase) ? null : command.RdpPorts },
                    },
                };
            }

            var answer = api.Call(request);
            if (answer.Offenders is not { } offenders)
            {
                return 0;
            }

            switch (command.UpdateAction)
            {
                case "block":
                    Console.WriteLine($"Blocked until someone unblocks it: criofire offenders unblock {command.FilePath}");
                    return 0;
                case "unblock":
                    Console.WriteLine(answer.Count > 0 ? "Unblocked. To never block it again: criofire offenders never " + command.FilePath : "That address is not on the list.");
                    return 0;
                case "never":
                    Console.WriteLine($"It can connect, and is never blocked again. To undo that: criofire blocklist unexcept {command.FilePath}");
                    return 0;
            }

            static string Time(int minutes) => minutes % 1440 == 0 ? $"{minutes / 1440} d" : minutes % 60 == 0 ? $"{minutes / 60} h" : $"{minutes} min";
            var settings = offenders.Settings;
            Console.WriteLine($"Attack protection: {(settings.Enabled ? "on" : "off")}");
            foreach (var defense in Defense.All)
            {
                var d = settings.For(defense);
                Console.WriteLine($"  {defense.Id,-12} {(d.On ? $"{d.Failures} failed sign-ins in {d.Minutes} minutes" : "not protected")}{(defense.Mail && offenders.MailServers.Contains(defense.Name, StringComparer.OrdinalIgnoreCase) ? "  (its logs were found)" : defense.Id == "rdp" && d.On ? $"  (port {settings.RdpPorts ?? $"{offenders.RdpPort ?? RemoteDesktop.UsualPort}, as set in Windows"})" : string.Empty)}");
            }

            Console.WriteLine($"Blocked for {string.Join(", then ", (settings.Steps ?? OffenderSettings.DefaultSteps).Select(Time).Append("until someone unblocks it"))}.");
            Console.WriteLine($"Whole networks: {(settings.Networks ? $"blocked after {OffenderKeeper.NetworkAfter} of their addresses in a week" : "never blocked")}. Accounts many addresses attack: {(settings.Accounts ? "one failure is enough" : "no special rule")}.");
            if (settings.MailLogs is not null)
            {
                Console.WriteLine($"Mail server logs: {settings.MailLogs}");
            }

            const int most = 100;
            Console.WriteLine($"Addresses blocked now: {offenders.BlockedNow}; on the list: {offenders.Kept}.");
            foreach (var o in api.Call(new ApiRequest { Op = ApiOps.Addresses, OffenderFilter = new OffenderFilter(Limit: most) }).OffenderPage?.Items ?? [])
            {
                var state = o.UntilUtc is not { } until ? "until unblocked" : o.BlockedAt(DateTime.UtcNow) ? $"until {until.ToLocalTime():g}" : $"time was up {until.ToLocalTime():g}";
                Console.WriteLine($"  {o.Address,-28} {o.Reason,-17} {o.Times}x  {state}");
            }

            if (offenders.Kept > most)
            {
                Console.WriteLine($"  ... the latest {most}. All of them are in the app, under Blocked addresses.");
            }

            return 0;
        }

        case CommandKind.DataUsed when command.Replace:
            api.Call(new ApiRequest { Op = ApiOps.ResetUsage });
            Console.WriteLine("Data counts cleared (the service starts again from zero within a few seconds).");
            return 0;

        case CommandKind.DataUsed:
        {
            var usage = api.Call(new ApiRequest { Op = ApiOps.Usage, Period = command.FilePath }).Usage;
            if (usage is null || usage.Apps.Count == 0)
            {
                Console.WriteLine("No data counted yet for this period.");
                return 0;
            }

            Console.WriteLine($"Data used since {usage.From}: {DataSize.Text(usage.Sent, CultureInfo.CurrentCulture)} sent, {DataSize.Text(usage.Received, CultureInfo.CurrentCulture)} received.");
            Console.WriteLine($"{"Sent",10} {"Received",10} {"Total",10}  Program");
            foreach (var a in usage.Apps)
            {
                Console.WriteLine($"{DataSize.Text(a.Sent, CultureInfo.CurrentCulture),10} {DataSize.Text(a.Received, CultureInfo.CurrentCulture),10} {DataSize.Text(a.Total, CultureInfo.CurrentCulture),10}  {DataSize.ProgramName(a.App)}");
            }

            return 0;
        }

        case CommandKind.Domains:
        {
            var list = api.Call(new ApiRequest { Op = ApiOps.Domains }).Domains ?? [];
            if (list.Count == 0)
            {
                Console.WriteLine("No domain rules. Add one with: criofire block --domain example.com");
                return 0;
            }

            foreach (var d in list)
            {
                var app = d.App is null ? "every program" : d.App;
                var where = d.Networks is not null && NetworkScope.TryParse(d.Networks, out var scope) ? $", on {NetworkScope.Label(scope)}" : string.Empty;
                var owner = d.Managed ? " (set by your organization)" : string.Empty;
                Console.WriteLine($"{d.Action,-6} {d.Domain,-40} {app}{where}  {d.Addresses} address(es) now{owner}");
            }

            return 0;
        }

        case CommandKind.Block or CommandKind.Allow when command.Service is { } service:
        {
            var action = command.Kind == CommandKind.Block ? "block" : "allow";
            var result = api.Call(new ApiRequest { Op = ApiOps.SetServiceRule, Service = service, Action = action, Direction = RuleDescription.DirectionText(command.Direction),
                Networks = NetworkScope.TextOrNull(command.Networks) });
            Console.WriteLine($"{(action == "block" ? "Blocked" : "Allowed")} {RuleDescription.DirectionText(command.Direction)} traffic for the service {service}{OnNetworks(command.Networks)} ({result.Count} filters).");
            Console.WriteLine($"Undo with: criofire unblock --service {service}");
            return 0;
        }

        case CommandKind.Unblock when command.Service is { } service:
        {
            var result = api.Call(new ApiRequest { Op = ApiOps.RemoveServiceRules, Service = service, Direction = RuleDescription.DirectionText(command.Direction) });
            Console.WriteLine(result.Count == 0 ? "No CrioFire rules matched that service." : $"Removed {result.Count} filters.");
            return 0;
        }

        case CommandKind.WouldBlock:
        {
            var answer = api.Call(new ApiRequest { Op = ApiOps.WouldBlock, Minutes = command.Minutes });
            var programs = answer.WouldBlock!;
            var days = command.Minutes / (24 * 60);
            if (programs.Count == 0)
            {
                Console.WriteLine($"Nothing in the last {days} days that Ask mode would block: every program that connected has a rule or is covered by an automatic rule.");
                return 0;
            }

            Console.WriteLine($"In the last {days} days, {programs.Count} programs connected with no rule. Ask mode would block them:");
            Console.WriteLine($"{"Connections",11} {"Last (local)",-20} Program   (destinations)");
            foreach (var p in programs)
            {
                var more = p.DestinationCount > p.Destinations.Count ? $", +{p.DestinationCount - p.Destinations.Count} more" : string.Empty;
                Console.WriteLine($"{p.Connections,11} {p.LastUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} {p.App}{(p.Exists ? string.Empty : "  [no longer on disk]")}");
                Console.WriteLine($"{string.Empty,33}{string.Join(", ", p.Destinations)}{more}");
            }

            Console.WriteLine();
            Console.WriteLine("To allow them all and switch:  criofire mode ask --allow-learned");
            return 0;
        }

        case CommandKind.Allowed:
        {
            var groups = api.Call(new ApiRequest { Op = ApiOps.Allowed, Minutes = command.Minutes, IncludeLoopback = command.All }).Allowed!;
            if (groups.Count == 0)
            {
                Console.WriteLine($"No allowed connections recorded in the last {command.Minutes} minutes (the criofire service records them).");
                return 0;
            }

            Console.WriteLine($"{"Last (local)",-20} {"Count",6} {"Dir",-4} {"Proto",-6} {"Remote",-40} {"Why",-34} Program");
            foreach (var g in groups)
            {
                var remote = g.Port > 0 ? $"{g.Remote}:{g.Port}" : g.Remote ?? "?";
                var who = g.Service is null ? g.App ?? "?" : $"{g.App} (service: {g.Service})";
                Console.WriteLine($"{g.LastUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} {g.Count,6} {g.Direction ?? "?",-4} {g.Protocol ?? "?",-6} {remote,-40} {AllowReasons.Label(g.Reason, g.Direction),-34} {who}");
            }

            return 0;
        }

        case CommandKind.Server:
        {
            var info = api.Call(new ApiRequest { Op = ApiOps.Management }).Management;
            if (info is null)
            {
                Console.WriteLine("This PC is not managed by a CrioFire Server. Join one with: criofire enroll <server> <code>");
                return 0;
            }

            Console.WriteLine($"Managed by {info.Url} as {info.DeviceId} since {info.EnrolledUtc.ToLocalTime():g}.");
            Console.WriteLine(info.LastCheckinUtc is { } last ? $"Last check-in: {last.ToLocalTime():g}" : "Not checked in yet.");
            if (info.LastError is { } error)
            {
                Console.WriteLine($"Last problem: {error}");
            }

            if (info.Policy is { } p)
            {
                Console.WriteLine($"Policy: {p.Name} ({p.Rules} rules; mode {p.Mode ?? "your choice"}; "
                    + $"{(p.AllowUserRules ? "you may add your own rules" : "your own rules are not allowed")}"
                    + $"{(p.RequireAdmin ? "; tamper protection required" : string.Empty)})");
            }

            return 0;
        }

        case CommandKind.License:
        {
            var status = command.All
                ? api.Call(new ApiRequest { Op = ApiOps.SetLicense, LicenseKey = command.FilePath }).License!
                : api.Call(new ApiRequest { Op = ApiOps.License }).License!;
            Console.WriteLine(status.Message);
            if (status.LicenseId is { } id)
            {
                Console.WriteLine($"License ID: {id}");
            }

            return status.State is LicenseStates.Invalid or LicenseStates.Expired ? 1 : 0;
        }

        case CommandKind.Protection:
        {
            if (command.All)
            {
                // Through the service when it runs, so it locks or unlocks itself at once.
                api.CallPreferService(new ApiRequest { Op = ApiOps.SetProtection, Enabled = command.Enabled });
            }

            var on = api.Call(new ApiRequest { Op = ApiOps.Status }).Status!.RequireAdmin;
            Console.WriteLine(on
                ? "Tamper protection is on: changing rules needs administrator approval, and the criofire service can only be stopped with: criofire service stop"
                : "Tamper protection is off: the CrioFire app may change rules for any signed-in user without asking, and administrators can stop the service.");
            return 0;
        }

        case CommandKind.Request:
        {
            // The app could not change something because it needs approval; the user approved this
            // elevated copy. Windows' prompt only said "CrioFire", and any program can start this
            // command, so the change is shown here and must be confirmed. The answer goes to the
            // file the app named: a new file with the app's own kind of name, never an existing one.
            if (!ApprovalPrompt.IsAnswerFile(command.FilePath))
            {
                Console.Error.WriteLine("'request' is used by the CrioFire app; it is not a command to run by hand.");
                return 2;
            }

            ApiResponse response;
            try
            {
                var request = ApiJson.DeserializeRequest(System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(command.AppPath!)))
                    ?? throw new ArgumentException("Malformed request.");
                response = !ApiOps.IsWrite(request.Op) && request.Op is not (ApiOps.StopService or ApiOps.ResetUsage)
                    ? ApiResponse.Failure("Nothing to approve.")
                    : !ApprovalPrompt.Confirm(ApprovalText.Describe(request))
                        ? ApiResponse.Failure("The change was not made: it was not approved.")
                        : request.Op is ApiOps.Unlock or ApiOps.InstallUpdate
                            ? ThroughService(api, request)   // the service is what remembers it, or does it
                            : api.Handle(request);
            }
            catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException)
            {
                response = ApiResponse.Failure("Malformed request.");
            }

            using (var answer = new FileStream(command.FilePath!, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
            using (var writer = new StreamWriter(answer, new System.Text.UTF8Encoding(false)))
            {
                writer.Write(ApiJson.Serialize(response));
            }

            return response.Ok ? 0 : 1;
        }

        case CommandKind.Export:
        {
            var set = api.Call(new ApiRequest { Op = ApiOps.ExportRules }).RuleSet!;
            File.WriteAllText(command.FilePath!, RuleBackup.ToJson(set));
            Console.WriteLine($"Saved {set.Count} rules to {Path.GetFullPath(command.FilePath!)}.");
            return 0;
        }

        case CommandKind.Import or CommandKind.Restore:
        {
            var request = command.Kind == CommandKind.Import
                ? new ApiRequest
                {
                    Op = ApiOps.ImportRules,
                    RuleSet = RuleBackup.FromJson(File.ReadAllText(command.FilePath!)),
                    ImportMode = command.Replace ? "replace" : "merge",
                    DryRun = command.DryRun,
                    WithMode = command.WithMode,
                }
                : new ApiRequest { Op = ApiOps.RestoreBackup, Name = command.FilePath, DryRun = command.DryRun };
            var plan = api.Call(request).Plan!;
            var verb = command.DryRun ? "Would" : "Done:";
            Console.WriteLine($"{verb} add {plan.Add}, change {plan.Change}, remove {plan.Remove}; {plan.Same} already as in the file.");
            if (plan.ModeChange is { } mode)
            {
                Console.WriteLine($"{(command.DryRun ? "Would switch" : "Switched")} to {mode} mode.");
            }

            foreach (var app in plan.Missing)
            {
                Console.WriteLine($"Skipped (not on this PC): {app}");
            }

            if (!command.DryRun)
            {
                Console.WriteLine("The rules from before were saved as a backup. See: criofire backups");
            }

            return 0;
        }

        case CommandKind.Backups:
        {
            var list = api.Call(new ApiRequest { Op = ApiOps.Backups }).Backups ?? [];
            if (list.Count == 0)
            {
                Console.WriteLine("No backups yet. They are made automatically when the rules change.");
                return 0;
            }

            foreach (var b in list)
            {
                Console.WriteLine($"{b.Name,-48} {b.CreatedUtc.ToLocalTime():g}  {b.Rules} rules  ({b.Reason})");
            }

            Console.WriteLine("Restore one with: criofire restore <name>");
            return 0;
        }

        case CommandKind.Changed:
        {
            var changed = api.Call(new ApiRequest { Op = ApiOps.Changed }).Changed ?? [];
            if (changed.Count == 0)
            {
                Console.WriteLine("Every allowed program is still the file you allowed.");
                return 0;
            }

            foreach (var c in changed.OrderByDescending(c => c.DetectedUtc))
            {
                Console.WriteLine(c.App);
                Console.WriteLine($"  publisher: {c.WasPublisher ?? "unsigned"} -> {c.NowPublisher ?? "unsigned"}; noticed {c.DetectedUtc.ToLocalTime():g}");
                Console.WriteLine(c.Blocked
                    ? "  blocked until you allow it again"
                    : "  not blocked (learning mode lets programs without a rule connect)");
            }

            Console.WriteLine("If you trust the new file: criofire trust <app.exe>. To keep it blocked: criofire block <app.exe>");
            return 0;
        }

        case CommandKind.Trust:
        {
            var path = KnownApps.Normalize(command.AppPath!);
            var result = api.Call(new ApiRequest { Op = ApiOps.Trust, App = path });
            Console.WriteLine($"Allowed {path} again as it is now ({result.Count} filters).");
            return 0;
        }

        case CommandKind.AutoShow or CommandKind.AutoSet:
        {
            var autoRules = command.Kind == CommandKind.AutoSet
                ? api.Call(new ApiRequest { Op = ApiOps.SetAutoRule, AutoRule = command.AutoRule, Enabled = command.Enabled }).AutoRules!
                : api.Call(new ApiRequest { Op = ApiOps.List }).AutoRules ?? [];
            foreach (var r in autoRules)
            {
                var what = AutoRulePolicy.Label(r.Name);
                var state = r.Enabled ? (r.Active ? "on, in force" : "on (applies in ask/allowlist mode)") : "off";
                Console.WriteLine($"{r.Name,-10} {what,-40} {state}");
            }

            Console.WriteLine("Always allowed as well: traffic that stays on this PC (loopback). Inbound traffic is left to");
            Console.WriteLine("Windows Firewall unless you add inbound rules.");
            return 0;
        }

        case CommandKind.Block or CommandKind.Allow when command.Net is { } net:
        {
            var result = api.Call(new ApiRequest
            {
                Op = ApiOps.AddNetRule,
                Action = RuleDescription.ActionText(net.Action),
                Direction = RuleDescription.DirectionText(net.Direction),
                Protocol = NetRule.ProtocolText(net.Protocol),
                Ports = net.Ports,
                Addresses = net.Addresses,
                App = net.AppPath,
                Networks = NetworkScope.TextOrNull(net.Networks),
            });
            Console.WriteLine($"{(net.Action == RuleAction.Block ? "Blocked" : "Allowed")} {RuleDescription.DirectionText(net.Direction)}: {net.Summary()} ({result.Count} filters).");
            Console.WriteLine("Remove it with: criofire remove <filter-id>   (see criofire list)");
            return 0;
        }

        case CommandKind.Block or CommandKind.Allow:
        {
            var path = KnownApps.Normalize(command.AppPath!);
            var action = command.Kind == CommandKind.Block ? "block" : "allow";
            var result = api.Call(new ApiRequest { Op = ApiOps.SetRule, App = path, Action = action, Direction = RuleDescription.DirectionText(command.Direction), ExpiresMinutes = command.ExpiresMinutes,
                Networks = NetworkScope.TextOrNull(command.Networks) });
            var until = command.ExpiresMinutes is int m ? $" for {m} minutes" : string.Empty;
            Console.WriteLine($"{(action == "block" ? "Blocked" : "Allowed")} {RuleDescription.DirectionText(command.Direction)} traffic for {path}{OnNetworks(command.Networks)}{until} ({result.Count} filters).");
            if (action == "block")
            {
                Console.WriteLine($"Undo with: criofire unblock \"{path}\"");
            }

            return 0;
        }

        case CommandKind.Unblock:
        {
            var result = api.Call(new ApiRequest { Op = ApiOps.RemoveRules, App = KnownApps.Normalize(command.AppPath!), Direction = RuleDescription.DirectionText(command.Direction) });
            Console.WriteLine(result.Count == 0 ? "No CrioFire rules matched that program." : $"Removed {result.Count} filters.");
            return 0;
        }

        case CommandKind.Remove:
        {
            var removed = api.Call(new ApiRequest { Op = ApiOps.RemoveFilter, FilterId = command.FilterId }).Count ?? 1;
            Console.WriteLine(removed > 1 ? $"Removed the rule with filter {command.FilterId} ({removed} filters)." : $"Removed filter {command.FilterId}.");
            return 0;
        }

        case CommandKind.Events:
        {
            var events = api.Call(new ApiRequest { Op = ApiOps.Events, Minutes = command.Minutes, All = command.All }).Events!;
            if (events.Count == 0)
            {
                Console.WriteLine($"No blocked connections in the last {command.Minutes} minutes.");
                return 0;
            }

            Console.WriteLine($"{"Time (local)",-20} {"By",-9} {"Dir",-4} {"Proto",-6} {"Remote",-40} Program");
            foreach (var e in events)
            {
                Console.WriteLine($"{e.TimeUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} {(e.CrioFire ? "CrioFire" : "other"),-9} {e.Direction ?? "?",-4} {e.Protocol,-6} {e.Remote ?? "?",-40} {e.App ?? "?"}");
                if (e.DroppedBy is { } by)
                {
                    Console.WriteLine($"{string.Empty,20} dropped by {by}");
                }
            }

            return 0;
        }

        case CommandKind.ModeShow:
            Console.WriteLine($"Mode: {api.Call(new ApiRequest { Op = ApiOps.Status }).Status!.Mode}");
            return 0;

        case CommandKind.ModeSet:
            return SetMode(api, command);

        case CommandKind.Panic:
        {
            var result = api.Call(new ApiRequest { Op = ApiOps.Panic, Action = command.PanicAction });
            Console.WriteLine(command.PanicAction switch
            {
                "remove" => $"Removed {result.Count} CrioFire filters: every rule is gone and the mode is Learning. Network access is back to Windows' own rules.",
                "block" => "PANIC: all network traffic is blocked, in and out (traffic that stays on this PC still works).\nYour rules and mode are kept. End it with: criofire resume",
                "off" => "Panic is off: your rules and mode apply again.",
                _ => "PANIC: every connection is allowed. Your rules and mode are kept, just paused.\nEnd it with: criofire resume   (to delete every rule instead: criofire panic remove)",
            });
            return 0;
        }

        default:
            Console.Error.WriteLine(CommandLine.Usage);
            return 2;
    }
}

static string IntegrityText(string kind) => kind switch
{
    IntegrityKinds.Missing => "missing",
    IntegrityKinds.Unexpected => "a program file that is not part of CrioFire",
    IntegrityKinds.Signature => "not signed by CrioFire's publisher",
    _ => "changed since it was installed",
};

static string OnNetworks(NetworkProfiles networks) =>
    NetworkScope.Normalize(networks) == NetworkProfiles.Any ? string.Empty : $" on {NetworkScope.Label(networks)}";

static int Enroll(Command command)
{
    var url = CrioFire.Core.Management.ManagementClient.NormalizeUrl(command.Server!);
    using var client = new CrioFire.Core.Management.ManagementClient(url, command.Fingerprint);
    CrioFire.Core.Management.EnrollResponse enrolled;
    try
    {
        enrolled = client.EnrollAsync(new CrioFire.Core.Management.EnrollRequest(
            command.Token!, Environment.MachineName, Environment.OSVersion.VersionString,
            Assembly.GetExecutingAssembly().GetName().Version?.ToString())).GetAwaiter().GetResult();
    }
    catch (HttpRequestException ex) when (ex.InnerException is System.Security.Authentication.AuthenticationException)
    {
        Console.Error.WriteLine(command.Fingerprint is null
            ? $"The server's certificate is not trusted by this PC. Add --fingerprint (shown by 'criofire-server token' on the server)."
            : "The server's certificate does not match the fingerprint. Check the address and the fingerprint.");
        return 1;
    }
    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
    {
        Console.Error.WriteLine($"Could not enroll with {url}: {ex.Message}");
        return 1;
    }

    new CrioFire.Core.Management.ServerLinkStore(CrioFire.Core.Management.ServerLinkStore.DefaultPath).Save(
        new CrioFire.Core.Management.ServerLink(url, enrolled.DeviceId, enrolled.Secret, command.Fingerprint, DateTime.UtcNow));

    // In Ask and Allow-list mode, write the built-in permit that lets CrioFire's service reach the server.
    using (var engine = WfpEngine.Open())
    {
        if (engine.IsInstalled() && engine.GetMode() is var mode && mode != FirewallMode.Learning)
        {
            engine.SetMode(mode);
        }
    }

    Console.WriteLine($"This PC is now managed by the CrioFire Server {enrolled.ServerName} ({url}) as {enrolled.DeviceId}.");
    Console.WriteLine("It sends a small state report every few minutes; connections only when an administrator asks. Leave with: criofire unenroll");
    return 0;
}

static int Unenroll()
{
    var store = new CrioFire.Core.Management.ServerLinkStore(CrioFire.Core.Management.ServerLinkStore.DefaultPath);
    if (store.Load() is null)
    {
        Console.WriteLine("This PC is not managed by a CrioFire Server.");
        return 0;
    }

    store.Delete();
    using (var engine = WfpEngine.Open())
    {
        var removed = ManagedPolicies.Clear(engine, new ManagedPolicyStore(ManagedPolicyStore.DefaultPath), new DomainRuleStore(DomainRuleStore.DefaultPath));
        if (removed > 0)
        {
            Console.WriteLine($"Removed the organization's rules ({removed} filters).");
        }
    }

    Console.WriteLine("This PC no longer reports to the CrioFire Server. Your own rules stay as they are.");
    return 0;
}

/// Starts the update in the service and waits until Windows Installer takes over (which ends the service) or it fails.
static int InstallUpdate(Backend api)
{
    var state = api.CallPreferService(new ApiRequest { Op = ApiOps.InstallUpdate }).Update;
    Console.WriteLine("Downloading and checking the newest CrioFire...");
    while (state?.Stage is not null)
    {
        if (state.Stage == UpdateInstaller.Installing)
        {
            Console.WriteLine("Checked: signed by CrioSoft LLC. Windows Installer is replacing CrioFire now; the rules stay in force.");
            return 0;   // criofire.exe is one of the files being replaced
        }

        Thread.Sleep(500);
        state = api.CallPreferService(new ApiRequest { Op = ApiOps.Update }).Update;
    }

    Console.Error.WriteLine(state?.LastInstall?.Error ?? "The update did not start.");
    return 1;
}

static ApiResponse ThroughService(Backend api, ApiRequest request)
{
    try
    {
        return api.CallPreferService(request);
    }
    catch (InvalidOperationException ex)
    {
        return ApiResponse.Failure(ex.Message);
    }
}

static void RemoveDataFolder()
{
    var folder = Path.GetDirectoryName(TrafficLog.DefaultPath)!;
    try
    {
        if (Directory.Exists(folder))
        {
            Directory.Delete(folder, recursive: true);
            Console.WriteLine($"Deleted {folder}.");
        }
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
    {
        Console.Error.WriteLine($"Could not delete {folder}: {ex.Message}");
    }
}

static int SetMode(Backend api, Command command)
{
    var previous = api.Call(new ApiRequest { Op = ApiOps.Status }).Status!.Mode;
    var running = command.AllowRunning ? RunningPrograms.Paths() : [];
    if (command.AllowLearned)
    {
        // What connected with no rule in the last week, and is still on disk.
        var learned = api.Call(new ApiRequest { Op = ApiOps.WouldBlock }).WouldBlock!.Where(p => p.Exists).Select(p => p.App).ToList();
        Console.WriteLine($"Allowing {learned.Count} programs that connected in Learning mode.");
        running = [.. running.Concat(learned).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    var text = FilterDescriptions.ModeText(command.Mode);
    api.Call(new ApiRequest { Op = ApiOps.SetMode, Mode = text, Apps = running });
    if (running.Count > 0)
    {
        Console.WriteLine($"Allowed the running programs that had no rule yet ({running.Count} checked).");
    }

    if (command.Mode == FirewallMode.Learning || command.Yes)
    {
        Console.WriteLine($"Mode: {text}");
        return 0;
    }

    // Blocking mode: keep it only if the user confirms the network still works.
    if (Console.IsInputRedirected)
    {
        api.Call(new ApiRequest { Op = ApiOps.SetMode, Mode = previous });
        Console.Error.WriteLine($"Switched back to {previous}: confirm interactively, or pass --yes.");
        return 1;
    }

    Console.WriteLine($"Mode is now {text}. Programs without an allow rule can no longer connect out.");
    Console.Write("Is your network still working? Type 'yes' within 60 seconds to keep it: ");
    var answer = Task.Run(Console.ReadLine);
    if (answer.Wait(TimeSpan.FromSeconds(60)) && string.Equals(answer.Result?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
    {
        Console.WriteLine($"Keeping {text}. To undo: criofire mode learning   (or criofire panic)");
        return 0;
    }

    api.Call(new ApiRequest { Op = ApiOps.SetMode, Mode = previous });
    Console.WriteLine();
    Console.WriteLine($"No confirmation: switched back to {previous}.");
    return 1;
}

/// <summary>Either the in-process API (elevated) or the service's pipe (not elevated).</summary>
internal sealed class Backend : IDisposable
{
    private readonly WfpEngine? _engine;
    private readonly ApiHandler? _handler;
    private readonly CrioFireClient? _client;

    private Backend(WfpEngine engine)
    {
        _engine = engine;
        // Same store as the service, which removes the rules when they expire.
        _handler = new ApiHandler(
            engine,
            new TemporaryRuleStore(TemporaryRuleStore.DefaultPath),
            new TrafficLog(TrafficLog.DefaultPath),
            new TrafficLog(TrafficLog.AllowedPath),
            new IdentityGuard(new ProgramIdentityStore(ProgramIdentityStore.DefaultPath), new AuthenticodeSignatures()),
            new RuleBackupStore(RuleBackupStore.DefaultFolder),
            new TamperProtection(TamperProtection.DefaultPath),
            new LicenseStore(LicenseStore.DefaultPath),
            new CrioFire.Core.Management.ServerLinkStore(CrioFire.Core.Management.ServerLinkStore.DefaultPath),
            new ManagedPolicyStore(ManagedPolicyStore.DefaultPath),
            new DomainRuleStore(DomainRuleStore.DefaultPath),
            new DataUsageStore(DataUsageStore.DefaultPath),
            new LogSettingsStore(LogSettingsStore.DefaultPath),
            new UpdateStore(UpdateStore.DefaultFolder),
            new SelfProtection(AppContext.BaseDirectory, AuthenticodeSignatures.Describe))
        {
            Blocklist = new BlocklistStore(BlocklistStore.DefaultFolder),
            Offenders = OffenderStore.Default,
            Changed = LastChange.Default,
            Incoming = new IncomingStore(IncomingStore.DefaultFolder),
            StayConnected = new StayConnectedKeeper(new StayConnectedStore(StayConnectedStore.DefaultFolder), RemoteSessions.Find),
            Journal = new ChangeJournal(ChangeJournal.DefaultPath),
            LogExport = new LogExportStore(LogExportStore.DefaultFolder),
        };
        Description = "direct, administrator";
    }

    private Backend(CrioFireClient client)
    {
        _client = client;
        Description = "through the criofire service";
    }

    public string Description { get; }

    public static Backend? Connect()
    {
        if (IsElevated())
        {
            return new Backend(WfpEngine.Open());
        }

        var client = CrioFireClient.TryConnect();
        return client is null ? null : new Backend(client);
    }

    /// <summary>Sends a request; throws <see cref="InvalidOperationException"/> with the service's message on failure.</summary>
    /// <summary>Sends a request and returns the response as it is, failures included.</summary>
    public ApiResponse Handle(ApiRequest request) =>
        _handler is not null ? _handler.Handle(request, canWrite: true) : _client!.Send(request);

    public ApiResponse Call(ApiRequest request)
    {
        var response = _handler is not null ? _handler.Handle(request, canWrite: true) : _client!.Send(request);
        return response.Ok ? response : throw new InvalidOperationException(response.Error ?? "The request failed.");
    }

    /// <summary>
    /// Through the service whenever it runs, also from an administrator prompt: for requests that go
    /// online, because the service's own connections are allowed in every mode and criofire.exe's may not be.
    /// </summary>
    public ApiResponse CallPreferService(ApiRequest request)
    {
        if (_client is null && CrioFireClient.TryConnect() is { } service)
        {
            using (service)
            {
                var response = service.Send(request);
                return response.Ok ? response : throw new InvalidOperationException(response.Error ?? "The request failed.");
            }
        }

        return Call(request);
    }

    public void Dispose()
    {
        _engine?.Dispose();
        _client?.Dispose();
    }

    internal static bool IsElevated()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
