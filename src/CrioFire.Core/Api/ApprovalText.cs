namespace CrioFire.Core.Api;

/// <summary>
/// Says in plain words what a request would change. Windows' own approval prompt only names the
/// program ("CrioFire"), so any program could start CrioFire's command line with a request of its
/// own and get it approved unseen. The elevated command line shows this text and asks before it
/// does anything.
/// </summary>
public static class ApprovalText
{
    /// <summary>One or two short sentences describing the change.</summary>
    public static string Describe(ApiRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var direction = request.Direction?.ToLowerInvariant() switch
        {
            "in" => " (incoming)",
            "both" => " (incoming and outgoing)",
            _ => string.Empty,
        };
        var verb = string.Equals(request.Action, "allow", StringComparison.OrdinalIgnoreCase) ? "Allow" : "Block";
        return request.Op switch
        {
            ApiOps.SetRule when request.ExpiresMinutes is int minutes => $"{verb} {Clip(request.App)}{direction} for {minutes} minutes.",
            ApiOps.SetRule => $"{verb} {Clip(request.App)}{direction}.",
            ApiOps.Trust => $"Allow {Clip(request.App)} again as the file is now.",
            ApiOps.RemoveRules => $"Remove the rules for {Clip(request.App)}.",
            ApiOps.RemoveFilter => $"Remove rule number {request.FilterId}.",
            ApiOps.SetMode => $"Switch to the {Clip(request.Mode)} mode" + (request.Apps is { Count: > 0 } apps ? $" and allow {apps.Count} programs." : "."),
            ApiOps.Panic => request.Action?.Trim().ToLowerInvariant() switch
            {
                "allow" => "Pause all rules: every program may connect.",
                "block" => "Block all network traffic.",
                "off" => "Put the rules back in force.",
                "remove" => "Delete every CrioFire rule.",
                _ => "Change the panic setting.",
            },
            ApiOps.AddNetRule => $"{verb} {Clip(request.Protocol ?? "any")} traffic{direction}: ports {Clip(request.Ports ?? "any")}, addresses {Clip(request.Addresses ?? "any")}"
                + (string.IsNullOrWhiteSpace(request.App) ? "." : $", for {Clip(request.App)}."),
            ApiOps.SetServiceRule => $"{verb} the Windows service {Clip(request.Service)}{direction}.",
            ApiOps.RemoveServiceRules => $"Remove the rules for the Windows service {Clip(request.Service)}.",
            ApiOps.SetAutoRule => $"Turn the automatic rule '{Clip(request.AutoRule)}' {(request.Enabled == true ? "on" : "off")}.",
            ApiOps.SetDomainRule => $"{verb} the domain {Clip(request.Domain)}" + (string.IsNullOrWhiteSpace(request.App) ? "." : $" for {Clip(request.App)}."),
            ApiOps.RemoveDomainRule => $"Remove the domain rule {Clip(request.Domain ?? request.DomainRuleId)}.",
            ApiOps.ImportRules => $"Import {request.RuleSet?.Count ?? 0} rules"
                + (string.Equals(request.ImportMode, "replace", StringComparison.OrdinalIgnoreCase) ? ", replacing the rules in force." : "."),
            ApiOps.RestoreBackup => $"Replace the rules in force with the backup {Clip(request.Name)}.",
            ApiOps.SetProtection => request.Enabled == true ? "Turn tamper protection on." : "Turn tamper protection OFF: programs could then change the rules through the CrioFire app.",
            ApiOps.SetLicense => string.IsNullOrWhiteSpace(request.LicenseKey) ? "Remove the license key." : "Enter a license key.",
            ApiOps.SetLogs => "Change how much connection history is kept.",
            ApiOps.ClearLogs => "Delete the connection history.",
            ApiOps.ResetUsage => "Clear the data counts.",
            ApiOps.SetUpdateCheck => request.Enabled == true ? "Turn the daily update check on." : "Turn the daily update check off.",
            ApiOps.SetUpdateMode => string.Equals(request.Mode, "automatic", StringComparison.OrdinalIgnoreCase)
                ? "Install new CrioFire versions automatically." : "Install new CrioFire versions only when an administrator says so.",
            ApiOps.InstallUpdate => "Download the newest CrioFire, check that CrioSoft LLC signed it, and install it.",
            ApiOps.SetBlocklist when request.Enabled is { } on => on
                ? $"Turn the threat blocklist {Clip(request.Name ?? BlocklistSource.DropId)} on." : $"Turn the threat blocklist {Clip(request.Name ?? BlocklistSource.DropId)} OFF: the addresses on it can then be reached.",
            ApiOps.SetBlocklist => request.Action?.ToLowerInvariant() switch
            {
                "addlist" => $"Block every address on the list {Clip(request.Name is null ? null : BlocklistSource.Shown(request.Name))}, for every program.",
                "removelist" => $"Remove your own blocklist {Clip(request.Name)}: the addresses on it can then be reached.",
                "remove" => $"Block {Clip(request.Addresses)} again if a threat blocklist names it.",
                _ => $"Allow {Clip(request.Addresses)} although a threat blocklist may name it, or it kept failing to sign in.",
            },
            ApiOps.SetStayConnected => request.Enabled switch
            {
                true => "Keep whoever changes CrioFire from another computer connected, whatever is blocked.",
                false => "STOP keeping administrators connected: whoever blocks everything from another computer locks themselves out.",
                _ => $"No longer keep {Clip(request.Addresses)} connected whatever is blocked.",
            },
            ApiOps.SetIncoming => request.IncomingSettings is { Scope: not IncomingSettings.Off } s
                ? $"Close this PC to {(s.Scope == IncomingSettings.LocalNetwork ? "the local network" : "all incoming connections")}, except ports {string.Join(", ", new[] { (s.Anyone, "open to everyone"), (s.Vpn, "open to the VPN"), (s.Local, "open to the local network"), (s.AddressPorts, $"open to {Clip(s.Addresses)}") }.Where(o => !string.IsNullOrWhiteSpace(o.Item1)).Select(o => $"{Clip(o.Item1)} ({o.Item2})").DefaultIfEmpty("none"))}."
                : "OPEN every port again: incoming connections are left to Windows Firewall.",
            ApiOps.SetOffenders => request.Addresses is not null ? request.Action?.ToLowerInvariant() switch
                {
                    "block" => $"Block {Clip(request.Addresses)} until someone unblocks it.",
                    "never" => $"Let {Clip(request.Addresses)} connect again, and never block it for failed sign-ins or for being on a threat blocklist.",
                    _ => $"Let {Clip(request.Addresses)} connect again.",
                }
                : (request.OffenderSettings?.Enabled ?? request.Enabled) == false ? "Turn attack protection OFF: addresses that keep failing to sign in are no longer blocked."
                : request.OffenderSettings is { } o ? $"Block addresses that keep failing to sign in to: {string.Join(", ", Defense.All.Where(d => o.For(d).On).Select(d => $"{d.Name} ({o.For(d).Failures} in {o.For(d).Minutes} min)"))}. Minutes blocked: {string.Join(", then ", (o.Steps ?? OffenderSettings.DefaultSteps).Select(m => m.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append("until unblocked"))}."
                : "Block addresses that keep failing to sign in to this PC.",
            ApiOps.SetLogExport => request.LogExport is { Any: true } to
                ? $"Send {(to.Blocked ? "blocked connections" : string.Empty)}{(to is { Blocked: true, Changes: true } ? " and " : string.Empty)}{(to.Changes ? "changes" : string.Empty)} to {(to.EventLog ? "the Windows Event Log" : string.Empty)}{(to is { EventLog: true, Host: not null } ? " and " : string.Empty)}{(to.Host is null ? string.Empty : $"the syslog server {Clip(to.Host)}, port {to.Port}")}."
                : "Stop sending blocked connections and changes to other logs.",
            ApiOps.StopService => "Stop the CrioFire service.",
            ApiOps.Unlock => $"Let the CrioFire app change rules WITHOUT asking for {Math.Clamp(request.ExpiresMinutes ?? ApiHandler.DefaultUnlockMinutes, 1, ApiHandler.MaxUnlockMinutes)} minutes. During that time a program that steers the app could change them too.",
            _ => $"Carry out '{Clip(request.Op)}'.",
        };
    }

    /// <summary>Keeps what is shown readable, and to what really is in the request: no line breaks or hidden direction marks.</summary>
    private static string Clip(string? text)
    {
        var clean = new string((text ?? "?").Where(c => !char.IsControl(c) && c is not ('‪' or '‫' or '‬' or '‭' or '‮' or '⁦' or '⁧' or '⁨' or '⁩' or '‎' or '‏')).ToArray());
        return clean.Length > 160 ? clean[..80] + "…" + clean[^70..] : clean;
    }
}

/// <summary>Asks the person at the PC to confirm a change, in a window other programs cannot click (it belongs to an elevated process).</summary>
public static partial class ApprovalPrompt
{
    private const uint YesNo = 0x4;
    private const uint IconWarning = 0x30;
    private const uint DefaultNo = 0x100;
    private const uint SetForeground = 0x10000;
    private const uint TopMost = 0x40000;
    private const int Yes = 6;

    /// <summary>The name the app gives the file for the answer: criofire-approval-, 32 hex digits, .json.</summary>
    public static bool IsAnswerFile(string? path)
    {
        var name = (path ?? string.Empty)[((path ?? string.Empty).LastIndexOfAny(['\\', '/']) + 1)..];
        const string prefix = "criofire-approval-", suffix = ".json";
        return name.Length == prefix.Length + 32 + suffix.Length
            && name.StartsWith(prefix, StringComparison.Ordinal) && name.EndsWith(suffix, StringComparison.Ordinal)
            && name.Skip(prefix.Length).Take(32).All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));
    }

    /// <summary>
    /// True when the person chose Yes within a minute and a half. "No" is the default button, so a
    /// stray Enter refuses. Windows itself shows the message in the person's session, so it appears
    /// whatever window state this process was started with, and no other program can press its buttons.
    /// </summary>
    public static bool Confirm(string change)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        const string title = "CrioFire Private Firewall";
        var text = "A program asked CrioFire to make this change with administrator rights:\n\n" + change
            + "\n\nIf you did not just ask for this in the CrioFire app, choose No.";
        var session = (uint)System.Diagnostics.Process.GetCurrentProcess().SessionId;
        return WTSSendMessageW(IntPtr.Zero, session, title, (uint)(title.Length * 2), text, (uint)(text.Length * 2),
                   YesNo | IconWarning | DefaultNo | SetForeground | TopMost, 90, out var answer, wait: true)
               && answer == Yes;
    }

    [System.Runtime.InteropServices.LibraryImport("wtsapi32.dll", SetLastError = true, StringMarshalling = System.Runtime.InteropServices.StringMarshalling.Utf16)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static partial bool WTSSendMessageW(IntPtr server, uint sessionId, string title, uint titleBytes, string message, uint messageBytes,
        uint style, uint timeoutSeconds, out int response, [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)] bool wait);
}
