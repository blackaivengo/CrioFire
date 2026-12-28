using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace CrioFire.Core;

/// <summary>
/// One program Ask mode would stop, from what it did in Learning mode: how many connections, when,
/// and to where (the busiest destinations first).
/// </summary>
/// <param name="Exists">Whether the program is still on disk: an allow rule can only be made for one that is.</param>
public sealed record WouldBlockProgram(
    string App,
    int Connections,
    DateTime FirstUtc,
    DateTime LastUtc,
    IReadOnlyList<string> Destinations,
    int DestinationCount,
    bool Exists);

/// <summary>
/// What Ask (and Allow-list) mode would block, worked out from the connections Learning mode let
/// through. In Ask mode the catch-all block stops outbound connections that leave the PC from a
/// program no allow rule covers, unless one of CrioFire's automatic rules (Windows services, the
/// kernel, the local network) lets them through. Each allowed connection is checked against the
/// rules and automatic rules as they are now, so a rule made since takes the program off the list.
/// </summary>
public static class AskPreview
{
    /// <summary>The destinations listed per program; the rest are counted.</summary>
    public const int MaxDestinations = 5;

    /// <summary>At most this many programs, the busiest first.</summary>
    public const int MaxPrograms = 500;

    public static bool WouldBlock(LoggedEvent e, IReadOnlyList<CrioFireFilter> filters, AutoRulePolicy policy)
    {
        ArgumentNullException.ThrowIfNull(e);
        ArgumentNullException.ThrowIfNull(filters);
        ArgumentNullException.ThrowIfNull(policy);

        // Only outbound connections that left the PC, let through because no CrioFire rule applied.
        if (!e.Allowed || e.Direction != "out" || e.Reason != nameof(AllowReason.NoRule) || string.IsNullOrWhiteSpace(e.App))
        {
            return false;
        }

        var address = IPAddress.TryParse(e.Remote, out var remote) ? remote : null;
        if (address is not null && IPAddress.IsLoopback(address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address))
        {
            return false;
        }

        // CrioFire's automatic rules, as Ask mode would add them. The local network rule applies on
        // home and work networks only; the history does not say which network it was, so it counts.
        if ((policy.IsEnabled(AutoRulePolicy.WindowsServices) && KnownApps.IsServiceHost(e.App)
                && (!policy.IsEnabled(AutoRulePolicy.Essential) || (e.Service ?? string.Empty).Split(',', StringSplitOptions.TrimEntries).Any(s => AutoRulePolicy.EssentialServices.Contains(s, StringComparer.OrdinalIgnoreCase))))
            || (policy.IsEnabled(AutoRulePolicy.WindowsKernel) && KnownApps.IsKernel(e.App) && LocalNetwork.CoversKernel(address))
            || (policy.IsEnabled(AutoRulePolicy.LocalNetwork) && LocalNetwork.Covers(address))
            || e.App.EndsWith(@"\" + KnownApps.CrioFireService, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // A rule made since that covers it.
        var connection = new AllowedConnection(
            e.TimeUtc,
            e.App,
            ProtocolOf(e.Protocol),
            null,
            address is null ? null : new IPEndPoint(address, e.Port is >= 0 and <= 65535 ? e.Port : 0),
            TrafficDirection.Outbound,
            IsLoopback: false,
            FilterId: 0,
            Rule: null,
            Service: e.Service);
        return AllowReasons.Resolve(filters, connection) is null;
    }

    /// <summary>The programs Ask mode would stop, the busiest first.</summary>
    /// <param name="exists">Whether a program is on disk (File.Exists unless given).</param>
    public static List<WouldBlockProgram> Programs(IEnumerable<LoggedEvent> events, IReadOnlyList<CrioFireFilter> filters, AutoRulePolicy policy, Func<string, bool>? exists = null)
    {
        ArgumentNullException.ThrowIfNull(events);
        exists ??= File.Exists;
        return events
            .Where(e => WouldBlock(e, filters, policy))
            .GroupBy(e => KnownApps.Normalize(e.App!), StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var destinations = g
                    .GroupBy(e => e.Port > 0 ? $"{e.Remote}:{e.Port.ToString(CultureInfo.InvariantCulture)}" : e.Remote ?? "?", StringComparer.OrdinalIgnoreCase)
                    .OrderByDescending(d => d.Sum(e => e.Count))
                    .Select(d => d.Key)
                    .ToList();
                return new WouldBlockProgram(
                    g.Key,
                    g.Sum(e => e.Count),
                    g.Min(e => e.TimeUtc),
                    g.Max(e => e.TimeUtc),
                    [.. destinations.Take(MaxDestinations)],
                    destinations.Count,
                    exists(g.Key));
            })
            .OrderByDescending(p => p.Connections)
            .ThenBy(p => p.App, StringComparer.OrdinalIgnoreCase)
            .Take(MaxPrograms)
            .ToList();
    }

    private static ProtocolType ProtocolOf(string? text) => text?.ToUpperInvariant() switch
    {
        "TCP" => ProtocolType.Tcp,
        "UDP" => ProtocolType.Udp,
        "ICMP" => ProtocolType.Icmp,
        "ICMPV6" => ProtocolType.IcmpV6,
        _ => int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? (ProtocolType)n : ProtocolType.Unknown,
    };
}
