using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using CrioFire.Core;

namespace CrioFire.IntegrationTests;

/// <summary>
/// End-to-end tests against the real Windows Filtering Platform. Each test starts from a clean
/// CrioFire install and removes everything it added. They skip unless run as administrator with
/// CRIOFIRE_INTEGRATION=1, because they change the machine's firewall.
/// </summary>
public sealed class FirewallTests : IDisposable
{
    public static readonly TheoryData<string> Loopbacks = new() { "127.0.0.1", "::1" };

    private WfpEngine? _engine;

    private WfpEngine Engine
    {
        get
        {
            Assert.SkipUnless(Environment.GetEnvironmentVariable("CRIOFIRE_INTEGRATION") == "1",
                "Set CRIOFIRE_INTEGRATION=1 to run tests that change the firewall.");

            // Opted in but not elevated is a mistake (in CI it would silently test nothing): fail loudly.
            Assert.True(IsAdministrator(), "CRIOFIRE_INTEGRATION=1 is set, but firewall tests need an administrator terminal.");

            if (_engine is null)
            {
                _engine = WfpEngine.Open();
                _engine.Uninstall();   // start clean even if an earlier run was interrupted
                _engine.Install();
            }

            return _engine;
        }
    }

    public void Dispose()
    {
        if (_engine is not null)
        {
            _engine.Uninstall();
            _engine.Dispose();
        }
    }

    [Fact]
    public void InstallIsIdempotentAndUninstallRemovesEverything()
    {
        var engine = Engine;
        Assert.True(engine.IsInstalled());
        engine.Install();
        Assert.True(engine.IsInstalled());

        engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Both);
        engine.Uninstall();

        Assert.False(engine.IsInstalled());
        Assert.Empty(engine.ListFilters());
        engine.Install();   // leave it installed for Dispose
    }

    [Theory]
    [MemberData(nameof(Loopbacks))]
    public async Task OutboundBlockStopsTheAppAndUnblockRestoresIt(string loopback)
    {
        var engine = Engine;
        var address = IPAddress.Parse(loopback);
        SkipIfNoIPv6(address);
        using var listener = new LocalListener(address);

        var before = await Peer.ConnectAsync(address, listener.Port);
        Assert.True(before.ExitCode == 0, $"Baseline connection failed before any rule: {before.Output}");

        engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Outbound);
        var blocked = await Peer.ConnectAsync(address, listener.Port);
        Assert.True(blocked.ExitCode != 0, $"Connection should be blocked but got: {blocked.Output}");

        Assert.Equal(2, engine.RemoveAppRules(Peer.ExePath));
        var after = await Peer.ConnectAsync(address, listener.Port);
        Assert.True(after.ExitCode == 0, $"Connection should work again after unblocking: {after.Output}");
    }

    [Fact]
    public void RulesThatSomethingElseRemovedComeBack()
    {
        var engine = Engine;
        engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Both);
        engine.AddNetRule(NetRule.Create(RuleAction.Block, TrafficDirection.Inbound, NetProtocol.Tcp, "445", null, null, out _)!);
        engine.SetServiceRule("DiagTrack", RuleAction.Block, TrafficDirection.Outbound);
        engine.Managed(() => engine.AddNetRule(NetRule.Create(RuleAction.Block, TrafficDirection.Outbound, NetProtocol.Tcp, "6667", null, null, out _)!));
        var before = engine.ListFilters();
        var watch = new RuleWatch();
        var now = DateTime.UtcNow;
        Assert.Empty(watch.Look(before, null, now));

        engine.RemoveFilters(before.Select(f => f.FilterId));
        Assert.Empty(watch.Look(engine.ListFilters(), null, now.AddSeconds(2)));
        var gone = watch.Look(engine.ListFilters(), null, now.AddSeconds(4));
        Assert.Equal(before.Count, gone.Count);
        Assert.Equal(4, RuleWatch.Restore(engine, gone));
        static IEnumerable<string> Shown(IEnumerable<CrioFireFilter> filters) => filters.Select(f => $"{f.Managed} {f.Layer?.Name} {f.Rule?.Format()}{f.Net?.Format()}{f.Service?.Format()}").Order(StringComparer.Ordinal);
        Assert.Equal(Shown(before), Shown(engine.ListFilters()));
        engine.ClearManaged();
    }

    [Fact]
    public void ClosedPortsAndPanicHoldWhileWindowsStarts()
    {
        var engine = Engine;
        Assert.Equal(0, engine.CountBootFilters());
        var blocks = IncomingPlan.Build(new IncomingSettings(IncomingSettings.Everyone, Anyone: "80", Vpn: "3389"), Surroundings.From([]));
        engine.SetIncoming(blocks);
        engine.SetIncoming(blocks);
        Assert.Equal(blocks.Count, engine.CountBootFilters());
        Assert.Equal(blocks.Count, engine.ListFilters().Count(f => f.Kind == FilterKind.Incoming));   // listed once
        engine.SetIncoming([]);
        Assert.Equal(0, engine.CountBootFilters());
        engine.SetPanic(PanicState.BlockAll);
        Assert.Equal(4, engine.CountBootFilters());
        engine.SetPanic(PanicState.Off);
        Assert.Equal(0, engine.CountBootFilters());
        engine.SetIncoming(blocks);
        engine.RemoveAllFilters();
        Assert.Equal(0, engine.CountBootFilters());
        engine.SetIncoming(blocks);
        engine.Uninstall();
        Assert.False(engine.IsInstalled());
        engine.Install();   // leave it installed for Dispose
    }

    [Fact]
    public void OnlyTheServicesWindowsNeeds()
    {
        var engine = Engine;
        var policy = new AutoRulePolicy();
        policy.Set(AutoRulePolicy.Essential, true);
        engine.SetMode(FirewallMode.Ask, [], policy);
        try
        {
            var allowed = engine.ListFilters().Where(f => f is { Kind: FilterKind.BuiltInAllow, BuiltIn: AutoRulePolicy.WindowsServices }).ToList();
            Assert.Equal(2 * AutoRulePolicy.EssentialServices.Count, allowed.Count);
            policy.Set(AutoRulePolicy.Essential, false);
            Assert.True(engine.RefreshAutoRules(policy));
            Assert.Equal(2, engine.ListFilters().Count(f => f is { Kind: FilterKind.BuiltInAllow, BuiltIn: AutoRulePolicy.WindowsServices }));
        }
        finally
        {
            engine.SetMode(FirewallMode.Learning);
        }

        Assert.False(engine.RefreshAutoRules(policy));
    }

    [Theory]
    [MemberData(nameof(Loopbacks))]
    public async Task WhoStaysConnectedGetsInWhateverIsBlocked(string loopback)
    {
        var engine = Engine;
        var address = IPAddress.Parse(loopback);
        SkipIfNoIPv6(address);
        using var remoteDesktop = new LocalListener(address);
        using var other = new LocalListener(address);
        KeptAccess[] keep = [new(address.ToString(), remoteDesktop.Port.ToString(System.Globalization.CultureInfo.InvariantCulture), "Remote Desktop", DateTime.UtcNow)];
        engine.SetIncoming(IncomingPlan.Build(new IncomingSettings(IncomingSettings.Everyone), Surroundings.From([])));
        engine.AddNetRule(NetRule.Create(RuleAction.Block, TrafficDirection.Inbound, NetProtocol.Tcp, keep[0].Ports, null, null, out _)!);
        engine.SetAppRule(Environment.ProcessPath!, RuleAction.Block, TrafficDirection.Inbound);
        var before = await Peer.ConnectAsync(address, remoteDesktop.Port);
        Assert.True(before.ExitCode != 0, $"The port should be blocked: {before.Output}");

        engine.SetStayConnected(keep, _ => null);
        var ids = engine.ListFilters().Where(f => f.Kind == FilterKind.StayConnected).Select(f => f.FilterId).ToList();
        Assert.Single(ids);
        engine.SetStayConnected(keep, _ => null);   // there already
        Assert.Equal(ids, engine.ListFilters().Where(f => f.Kind == FilterKind.StayConnected).Select(f => f.FilterId));

        var kept = await Peer.ConnectAsync(address, remoteDesktop.Port);
        Assert.True(kept.ExitCode == 0, $"The administrator should get in: {kept.Output}");
        var elsewhere = await Peer.ConnectAsync(address, other.Port);
        Assert.True(elsewhere.ExitCode != 0, $"But only on that port: {elsewhere.Output}");

        engine.SetStayConnected([], _ => null);
        Assert.DoesNotContain(engine.ListFilters(), f => f.Kind == FilterKind.StayConnected);
        engine.SetIncoming([]);
    }

    [Theory]
    [MemberData(nameof(Loopbacks))]
    public async Task AClosedPortStaysClosedForAnAllowedProgramButNotForAPortRule(string loopback)
    {
        var engine = Engine;
        var address = IPAddress.Parse(loopback);
        SkipIfNoIPv6(address);
        using var open = new LocalListener(address);
        using var closed = new LocalListener(address);
        var listening = Environment.ProcessPath!;
        engine.SetAppRule(listening, RuleAction.Allow, TrafficDirection.Inbound);
        var blocks = IncomingPlan.Build(new IncomingSettings(IncomingSettings.Everyone, Anyone: open.Port.ToString(System.Globalization.CultureInfo.InvariantCulture)), Surroundings.From([]));
        engine.SetIncoming(blocks);
        engine.SetIncoming(blocks);   // replaced, not added again
        Assert.Equal(blocks.Count, engine.ListFilters().Count(f => f is { Kind: FilterKind.Incoming, Blocks: true }));

        var first = await Peer.ConnectAsync(address, open.Port);
        Assert.True(first.ExitCode == 0, $"The open port should answer: {first.Output}");
        var second = await Peer.ConnectAsync(address, closed.Port);
        Assert.True(second.ExitCode != 0, $"The closed port should not answer, though the program is allowed: {second.Output}");

        engine.AddNetRule(NetRule.Create(RuleAction.Allow, TrafficDirection.Inbound, NetProtocol.Tcp, closed.Port.ToString(System.Globalization.CultureInfo.InvariantCulture), null, null, out _)!);
        var ruled = await Peer.ConnectAsync(address, closed.Port);
        Assert.True(ruled.ExitCode == 0, $"A rule for the port should open it: {ruled.Output}");
        engine.SetIncoming([]);
        Assert.DoesNotContain(engine.ListFilters(), f => f.Kind == FilterKind.Incoming);
    }

    [Theory]
    [MemberData(nameof(Loopbacks))]
    public async Task TheThreatBlocklistBeatsAnAllowRuleInLearningMode(string loopback)
    {
        // The size of the real list, with this PC's own address standing in for a listed one.
        var engine = Engine;
        var address = IPAddress.Parse(loopback);
        SkipIfNoIPv6(address);
        using var listener = new LocalListener(address);
        var ranges = Enumerable.Range(0, 2000).Select(i => $"203.{i / 256}.{i % 256}.0/25")
            .Concat(Enumerable.Range(0, 100).Select(i => $"2001:db8:{i:x}::/48"))
            .Append(loopback)
            .Select(text => AddressRange.TryParse(text, out var range) ? range! : throw new InvalidOperationException(text))
            .ToList();

        engine.SetAppRule(Peer.ExePath, RuleAction.Allow, TrafficDirection.Both);
        BlocklistPart[] lists = [new("test", "Test", InboundOnly: false, ranges)];
        engine.SetBlocklist(lists);
        engine.SetBlocklist(lists);   // replaced, not added again
        var perDirection = (address.AddressFamily == AddressFamily.InterNetwork ? 5 : 4) + 1;   // 500 ranges per IPv4 filter, plus one filter for IPv6
        Assert.Equal(2 * perDirection, engine.ListFilters().Count(f => f is { Kind: FilterKind.Blocklist, Blocks: true }));
        var blocked = await Peer.ConnectAsync(address, listener.Port);
        Assert.True(blocked.ExitCode != 0, $"A listed address should be blocked but got: {blocked.Output}");

        engine.SetPanic(PanicState.AllowAll);
        var paused = await Peer.ConnectAsync(address, listener.Port);
        Assert.True(paused.ExitCode == 0, $"Panic 'allow everything' should pause the list too: {paused.Output}");
        engine.SetPanic(PanicState.Off);

        engine.SetBlocklist([]);
        Assert.DoesNotContain(engine.ListFilters(), f => f.Kind == FilterKind.Blocklist);
        var after = await Peer.ConnectAsync(address, listener.Port);
        Assert.True(after.ExitCode == 0, $"Connection should work again without the list: {after.Output}");

        // An address that kept failing to sign in: incoming connections only.
        engine.SetOffenders(ranges, []);
        Assert.Equal(perDirection, engine.ListFilters().Count(f => f is { Kind: FilterKind.Offender, Blocks: true }));
        Assert.All(engine.ListFilters().Where(f => f.Kind == FilterKind.Offender), f => Assert.Equal(TrafficDirection.Inbound, f.Layer!.Direction));
        var attack = await Peer.ConnectAsync(address, listener.Port);
        Assert.True(attack.ExitCode != 0, $"An offender's connection should be blocked but got: {attack.Output}");
        engine.SetOffenders([], ranges);   // blocked by hand: both ways
        Assert.Equal(2 * perDirection, engine.ListFilters().Count(f => f is { Kind: FilterKind.Offender, Blocks: true }));
        engine.SetOffenders([], []);
        var forgiven = await Peer.ConnectAsync(address, listener.Port);
        Assert.True(forgiven.ExitCode == 0, $"Connection should work again when the time is up: {forgiven.Output}");
    }

    [Theory]
    [MemberData(nameof(Loopbacks))]
    public async Task ABlockRuleSparesConnectionsInsideThisPc(string loopback)
    {
        // As the product runs: blocking a program from the network must not cut it off from the
        // programs it works with on the same PC.
        var engine = Engine;
        var address = IPAddress.Parse(loopback);
        SkipIfNoIPv6(address);
        using var listener = new LocalListener(address);
        engine.BlockLocal = false;
        try
        {
            engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Both);
            var local = await Peer.ConnectAsync(address, listener.Port);
            Assert.True(local.ExitCode == 0, $"A blocked program should still reach this PC itself: {local.Output}");
            Assert.Equal(4, engine.ListFilters().Count(f => f.Rule is { Action: RuleAction.Block } rule && string.Equals(rule.AppPath, Peer.ExePath, StringComparison.OrdinalIgnoreCase)));
        }
        finally
        {
            engine.BlockLocal = true;
            engine.RemoveAppRules(Peer.ExePath);
        }
    }

    [Fact]
    public async Task BlockRulesFromAnEarlierVersionAreGivenTheSameException()
    {
        var engine = Engine;
        using var listener = new LocalListener(IPAddress.Loopback);
        var internet = (await Dns.GetHostAddressesAsync("github.com", TestContext.Current.CancellationToken))
            .FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
        var online = internet is not null && (await Peer.ConnectAsync(internet, 443)).ExitCode == 0;

        engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Outbound);   // the old kind: stops local connections too
        var before = await Peer.ConnectAsync(IPAddress.Loopback, listener.Port);
        Assert.True(before.ExitCode != 0, $"The old kind of block should stop a local connection: {before.Output}");

        engine.BlockLocal = false;
        try
        {
            Assert.Equal(2, engine.SpareLocalInExistingBlocks());
            Assert.Equal(0, engine.SpareLocalInExistingBlocks());   // nothing left to do the second time

            var local = await Peer.ConnectAsync(IPAddress.Loopback, listener.Port);
            Assert.True(local.ExitCode == 0, $"After the change a blocked program should reach this PC itself: {local.Output}");

            // Still the same rule, and still a block for everything that leaves the PC.
            var rules = engine.ListFilters().Where(f => f.Rule is { Action: RuleAction.Block } rule && string.Equals(rule.AppPath, Peer.ExePath, StringComparison.OrdinalIgnoreCase)).ToList();
            Assert.Equal(2, rules.Count);
            if (online)
            {
                var away = await Peer.ConnectAsync(internet!, 443);
                Assert.True(away.ExitCode != 0, $"The internet connection should still be blocked but got: {away.Output}");
            }
        }
        finally
        {
            engine.BlockLocal = true;
        }

        Assert.Equal(2, engine.RemoveAppRules(Peer.ExePath));
    }

    [Fact]
    public async Task OutboundBlockStopsInternetTraffic()
    {
        var engine = Engine;
        var addresses = await Dns.GetHostAddressesAsync("github.com", TestContext.Current.CancellationToken);
        var address = addresses.First(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);

        var before = await Peer.ConnectAsync(address, 443);
        Assert.SkipUnless(before.ExitCode == 0, $"No internet access from this machine ({before.Output}).");

        engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Outbound);
        var blocked = await Peer.ConnectAsync(address, 443);
        Assert.True(blocked.ExitCode != 0, $"Internet connection should be blocked but got: {blocked.Output}");

        engine.RemoveAppRules(Peer.ExePath);
        var after = await Peer.ConnectAsync(address, 443);
        Assert.True(after.ExitCode == 0, $"Internet connection should work again: {after.Output}");
    }

    [Theory]
    [MemberData(nameof(Loopbacks))]
    public async Task InboundBlockStopsConnectionsToTheApp(string loopback)
    {
        var engine = Engine;
        var address = IPAddress.Parse(loopback);
        SkipIfNoIPv6(address);

        var before = await Peer.ListenAndConnectAsync(address);
        Assert.True(before.Connected && before.PeerExitCode == 0, "Baseline inbound connection failed before any rule.");

        engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Inbound);
        var blocked = await Peer.ListenAndConnectAsync(address);
        Assert.False(blocked.Connected, "Inbound connection should be blocked.");
        Assert.NotEqual(0, blocked.PeerExitCode);

        engine.RemoveAppRules(Peer.ExePath);
        var after = await Peer.ListenAndConnectAsync(address);
        Assert.True(after.Connected && after.PeerExitCode == 0, "Inbound connection should work again after unblocking.");
    }

    [Fact]
    public async Task OutboundRuleDoesNotAffectInbound()
    {
        var engine = Engine;
        engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Outbound);

        var inbound = await Peer.ListenAndConnectAsync(IPAddress.Loopback);
        Assert.True(inbound.Connected, "An outbound-only rule must not block inbound connections.");
    }

    [Fact]
    public void ListShowsParsedRulesAndSetReplacesEarlierRules()
    {
        var engine = Engine;
        engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Both);
        var filters = engine.ListFilters();
        Assert.Equal(4, filters.Count);
        Assert.All(filters, f =>
        {
            Assert.NotNull(f.Rule);
            Assert.Equal(Peer.ExePath, f.Rule!.AppPath, ignoreCase: true);
            Assert.Equal(RuleAction.Block, f.Rule.Action);
            Assert.NotNull(f.Layer);
        });

        engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Both);
        Assert.Equal(4, engine.ListFilters().Count);
    }

    [Fact]
    public void RemoveFilterRefusesFiltersCrioFireDoesNotOwn()
    {
        var engine = Engine;
        Assert.Throws<InvalidOperationException>(() => engine.RemoveFilter(ulong.MaxValue));

        var ids = engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Outbound);
        engine.RemoveFilter(ids[0]);
        Assert.Single(engine.ListFilters());
    }

    [Fact]
    public async Task PanicRemovesEveryRule()
    {
        var engine = Engine;
        var address = IPAddress.Loopback;
        using var listener = new LocalListener(address);

        engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Both);
        Assert.Equal(4, engine.RemoveAllFilters());
        Assert.Empty(engine.ListFilters());
        Assert.True(engine.IsInstalled());

        var after = await Peer.ConnectAsync(address, listener.Port);
        Assert.True(after.ExitCode == 0, $"Connection should work after panic: {after.Output}");
    }

    [Fact]
    public async Task RulesPersistAcrossEngineSessions()
    {
        var engine = Engine;
        var address = IPAddress.Loopback;
        using var listener = new LocalListener(address);

        engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Outbound);

        // A different session (like the service restarting) still sees and enforces the rule.
        using (var other = WfpEngine.Open())
        {
            Assert.Equal(2, other.ListFilters().Count);
        }

        var blocked = await Peer.ConnectAsync(address, listener.Port);
        Assert.True(blocked.ExitCode != 0, $"Rule should still be enforced: {blocked.Output}");
    }

    [Fact]
    public async Task BlockedOutboundAttemptIsReportedWithAppAndRule()
    {
        var engine = Engine;
        var start = DateTime.UtcNow.AddSeconds(-2);
        var address = IPAddress.Loopback;
        using var listener = new LocalListener(address);

        var ids = engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Outbound);
        var attempt = await Peer.ConnectAsync(address, listener.Port);
        Assert.True(attempt.ExitCode != 0, $"Connection should be blocked: {attempt.Output}");

        var hit = await WaitForEventAsync(engine, start, e => e.Remote?.Port == listener.Port);
        Assert.Contains(hit.FilterId, ids);
        Assert.Equal(Peer.ExePath, hit.AppPath, ignoreCase: true);
        Assert.Equal(ProtocolType.Tcp, hit.Protocol);
        Assert.Equal(TrafficDirection.Outbound, hit.Direction);
        Assert.Equal(address, hit.Remote!.Address);
        Assert.InRange(hit.TimeUtc, start, DateTime.UtcNow.AddSeconds(5));
    }

    [Fact]
    public async Task BlockedInboundAttemptIsReportedWithAppAndRule()
    {
        var engine = Engine;
        var start = DateTime.UtcNow.AddSeconds(-2);

        var ids = engine.SetAppRule(Peer.ExePath, RuleAction.Block, TrafficDirection.Inbound);
        var attempt = await Peer.ListenAndConnectAsync(IPAddress.Loopback);
        Assert.False(attempt.Connected, "Inbound connection should be blocked.");

        var hit = await WaitForEventAsync(engine, start, e => e.Local?.Port == attempt.Port);
        Assert.Contains(hit.FilterId, ids);
        Assert.Equal(Peer.ExePath, hit.AppPath, ignoreCase: true);
        Assert.Equal(TrafficDirection.Inbound, hit.Direction);
    }

    [Fact]
    public void BlockingAMissingProgramFailsCleanly()
    {
        var engine = Engine;
        Assert.Throws<FileNotFoundException>(() =>
            engine.SetAppRule(@"C:\does-not-exist\nothing.exe", RuleAction.Block, TrafficDirection.Outbound));
        Assert.Empty(engine.ListFilters());
    }

    /// <summary>The engine records drops asynchronously; poll for up to 10 seconds.</summary>
    private static async Task<BlockedConnection> WaitForEventAsync(WfpEngine engine, DateTime since, Func<BlockedConnection, bool> match)
    {
        for (var i = 0; i < 40; i++)
        {
            var hit = engine.ReadBlockedConnections(since).FirstOrDefault(match);
            if (hit is not null)
            {
                return hit;
            }

            await Task.Delay(250, TestContext.Current.CancellationToken);
        }

        var all = engine.ReadBlockedConnections(since, crioFireOnly: false);
        Assert.Fail($"No matching blocked-connection event. Saw {all.Count} drop events in total: "
            + string.Join("; ", all.Take(10).Select(e => $"{e.AppPath} {e.Local}->{e.Remote} filter {e.FilterId}")));
        throw new InvalidOperationException("unreachable");
    }

    private static void SkipIfNoIPv6(IPAddress address) =>
        Assert.SkipWhen(address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && !System.Net.Sockets.Socket.OSSupportsIPv6,
            "IPv6 is not available on this machine.");

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
