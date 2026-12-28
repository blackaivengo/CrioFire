using System.Net;
using CrioFire.Cli;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.Tests;

/// <summary>Closed ports: who is stopped, and that nobody locks himself out.</summary>
public class IncomingTests
{
    private static readonly DateTime Now = new(2026, 12, 28, 12, 0, 0, DateTimeKind.Utc);

    /// <summary>A rented server: a public address in the provider's subnet, a private one, and Tailscale.</summary>
    private static readonly Surroundings Rented = Surroundings.From(
    [
        new(IPAddress.Parse("203.0.113.10"), 24, false, false),
        new(IPAddress.Parse("10.20.0.5"), 16, false, false),
        new(IPAddress.Parse("2001:db8:1:2::10"), 64, false, false),
        new(IPAddress.Parse("100.101.102.103"), 32, true, true),
        new(IPAddress.Parse("10.99.0.2"), 24, true, false),
    ]);

    private static bool Stopped(IncomingSettings s, string from, int port, bool udp = false) =>
        IncomingPlan.Build(s, Rented).Any(b => b.Stops(udp, port, IPAddress.Parse(from)));

    [Fact]
    public void TheProvidersOtherCustomersAreStopped()
    {
        var s = new IncomingSettings(IncomingSettings.LocalNetwork, Anyone: "80, 443");
        foreach (var neighbour in new[] { "10.20.0.77", "203.0.113.99", "192.168.5.5", "172.16.1.1", "169.254.7.7", "10.64.0.9", "2001:db8:1:2::99", "fe80::1", "fd00::5", "::ffff:10.20.0.77" })
        {
            Assert.True(Stopped(s, neighbour, 445), neighbour);
            Assert.True(Stopped(s, neighbour, 3389), neighbour);
            Assert.True(Stopped(s, neighbour, 137, udp: true), neighbour);
            Assert.True(Stopped(s, neighbour, 5355, udp: true), neighbour);
            Assert.False(Stopped(s, neighbour, 443), neighbour);
            Assert.True(Stopped(s, neighbour, 443, udp: true), neighbour);
        }

        foreach (var other in new[] { "198.51.100.7", "203.0.112.255", "203.0.114.0", "2001:db8:1:3::1", "100.90.1.1", "fd7a:115c:a1e0::5", "10.99.0.7", "127.0.0.1", "::1" })
        {
            Assert.False(Stopped(s, other, 445), other);
        }

        Assert.False(Stopped(s, "10.20.0.1", 68, udp: true));                 // the DHCP server's answer
        Assert.False(Stopped(s, "fe80::1", 546, udp: true));
    }

    [Fact]
    public void ClosedToEveryoneButTheOpenPorts()
    {
        var s = new IncomingSettings(IncomingSettings.Everyone, Anyone: "80,443,443/udp,8000-8100", Vpn: "3389", Local: "9000", Addresses: "198.51.100.0/28", AddressPorts: "1433,8050-8200");
        Assert.False(Stopped(s, "198.51.100.200", 443));
        Assert.False(Stopped(s, "198.51.100.200", 443, udp: true));
        Assert.True(Stopped(s, "198.51.100.200", 80, udp: true));
        Assert.True(Stopped(s, "198.51.100.200", 3389));
        Assert.True(Stopped(s, "10.20.0.77", 3389));
        Assert.False(Stopped(s, "100.90.1.1", 3389));
        Assert.True(Stopped(s, "100.90.1.1", 445));
        Assert.False(Stopped(s, "10.20.0.77", 9000));
        Assert.True(Stopped(s, "100.90.1.1", 9000));
        Assert.False(Stopped(s, "198.51.100.5", 1433));
        Assert.True(Stopped(s, "198.51.100.16", 1433));
        Assert.False(Stopped(s, "198.51.100.5", 8150));
        Assert.True(Stopped(s, "198.51.100.200", 8101));
        Assert.False(Stopped(s, "198.51.100.200", 8100));
        Assert.True(Stopped(s, "2001:db8:9::1", 1));
        Assert.True(Stopped(s, "2001:db8:9::1", 65535));
        Assert.False(Stopped(s, "127.0.0.1", 445));

        // Loopback is never inside a range: Windows would take that as "local connections too".
        Assert.DoesNotContain(IncomingPlan.Build(s, Rented), b => b.From?.Any(r => r.Contains(IPAddress.Loopback) || r.Contains(IPAddress.IPv6Loopback)) == true);
        Assert.Empty(IncomingPlan.Build(s with { Scope = IncomingSettings.Off }, Rented));
        Assert.DoesNotContain(IncomingPlan.Build(s with { Anyone = "*" }, Rented), b => b.Stops(b.Udp, 445, IPAddress.Parse("198.51.100.7")) || b.Ports is null);
        Assert.True(IncomingPlan.Build(s, Rented).Count < 40);
    }

    [Fact]
    public void WhatIsNotALocalNetworkIsNotTakenForOne()
    {
        var odd = Surroundings.From([new(IPAddress.Parse("198.51.100.4"), 0, false, false), new(IPAddress.Parse("2001:0:1::1"), 32, true, false)]);
        Assert.False(odd.IsLocal(IPAddress.Parse("8.8.8.8")));
        Assert.Empty(odd.Vpn);                                                  // Teredo is the internet
        Assert.Equal("203.0.113.0/24", Rented.OwnSubnets.Single(n => n.StartsWith("203.", StringComparison.Ordinal)));
        Assert.True(Surroundings.From([]).IsLocal(IPAddress.Parse("100.90.1.1")));   // without Tailscale it may be the provider's
    }

    [Fact]
    public void NonsenseIsRefused()
    {
        Assert.Null(new IncomingSettings(IncomingSettings.Everyone, "80, 443", "3389").Problem());
        foreach (var bad in new[] { "http", "0", "70000", "90-80", "80/icmp", "1-2-3" })
        {
            Assert.NotNull(new IncomingSettings(IncomingSettings.Everyone, bad).Problem());
        }

        Assert.NotNull(new IncomingSettings("some").Problem());
        Assert.NotNull(new IncomingSettings(Addresses: "10.0.0.1").Problem());
        Assert.NotNull(new IncomingSettings(AddressPorts: "80").Problem());
        Assert.NotNull(new IncomingSettings(Addresses: "example.com", AddressPorts: "80").Problem());
    }

    [Fact]
    public void AChangeNobodyKeepsIsUndone()
    {
        var folder = Directory.CreateTempSubdirectory("criofire-incoming-").FullName;
        try
        {
            var store = new IncomingStore(folder);
            var good = new IncomingSettings(IncomingSettings.LocalNetwork);
            store.Save(good, keep: true, Now);
            store.Save(new IncomingSettings(IncomingSettings.Everyone), keep: false, Now);
            Assert.Equal(IncomingSettings.Everyone, store.State().At(Now.AddSeconds(30)).Scope);
            store.Save(new IncomingSettings(IncomingSettings.Everyone, "80"), keep: false, Now.AddSeconds(60));   // again, in the same trial
            Assert.Equal(good, store.State().At(Now.AddSeconds(60) + IncomingStore.Trial));
            Assert.False(store.EndTrial(keep: true, Now.AddMinutes(10)));                                         // too late
            Assert.Equal(good, store.State().Settings);
            Assert.False(store.EndTrial(keep: true, Now.AddMinutes(11)));                                         // the service undid it: not "kept"

            store.Save(new IncomingSettings(IncomingSettings.Everyone, "80"), keep: false, Now);
            Assert.True(store.EndTrial(keep: true, Now.AddSeconds(50)));
            Assert.Equal("80", store.State().At(Now.AddDays(1)).Anyone);
            Assert.True(store.EndTrial(keep: false, Now.AddDays(1)));                                              // no trial: nothing to undo
            Assert.Equal("80", store.State().Settings.Anyone);
            Assert.Null(store.Save(new IncomingSettings(), keep: false, Now).TrialUntilUtc);                       // opening cuts nobody off
            Assert.Throws<ArgumentException>(() => store.Save(new IncomingSettings("x"), keep: true, Now));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void WhatWasUsedIsCounted()
    {
        static LoggedEvent In(string from, int port, int count, string app = @"C:\Windows\System32\svchost.exe") => new(Now, app, "TCP", from, "in", null, true, count, nameof(AllowReason.NoRule), Port: port);
        var used = IncomingUse.From(
            [In("198.51.100.1", 3389, 5), In("10.20.0.9", 3389, 2), In("100.90.1.1", 3389, 1), In("198.51.100.1", 443, 100, "System"), In("127.0.0.1", 5, 1), In("198.51.100.1", 80, 1) with { Direction = "out" }],
            new IncomingSettings(IncomingSettings.LocalNetwork, "443"), Rented);
        Assert.Equal([443, 3389], used.Select(u => u.Port));
        Assert.Equal((5, 2, 1, true, "svchost.exe"), (used[1].Internet, used[1].Local, used[1].Vpn, used[1].Closed, used[1].Program));
        Assert.False(used[0].Closed);
    }

    [Fact]
    public void TheCommandLineOpensAndClosesPorts()
    {
        var c = CommandLine.Parse(["incoming", "open", "3389", "--from", "vpn", "--yes"], out var error);
        Assert.Null(error);
        Assert.Equal((CommandKind.Incoming, "open", "3389", "vpn", true), (c.Kind, c.UpdateAction, c.IncomingPorts, c.IncomingFrom, c.Yes));
        Assert.Equal("local", CommandLine.Parse(["incoming", "local"], out _).UpdateAction);
        Assert.Equal(CommandKind.Help, CommandLine.Parse(["incoming", "open", "http"], out _).Kind);
        Assert.Equal(CommandKind.Help, CommandLine.Parse(["incoming", "everything"], out _).Kind);

        var s = CommandLine.ChangePorts(new IncomingSettings(), open: true, "80,443", null, out _)!;
        s = CommandLine.ChangePorts(s, open: true, "443,25", "anyone", out _)!;
        Assert.Equal("80, 443, 25", s.Anyone);
        s = CommandLine.ChangePorts(s, open: false, "80", null, out _)!;
        Assert.Equal("443, 25", s.Anyone);
        s = CommandLine.ChangePorts(s, open: true, "1433", "10.0.0.5", out _)!;
        Assert.Equal(("10.0.0.5", "1433"), (s.Addresses, s.AddressPorts));
        Assert.Null(CommandLine.ChangePorts(s, open: true, "1433", "10.0.0.6", out error));
        Assert.NotNull(error);
        s = CommandLine.ChangePorts(s, open: false, "1433", "10.0.0.5", out _)!;
        Assert.Equal((null, null), (s.Addresses, s.AddressPorts));
        Assert.Null(CommandLine.ChangePorts(s, open: true, "1433", "somewhere", out error));
        Assert.NotNull(error);
    }

    [Fact]
    public void TheApprovalSaysWhatIsClosed()
    {
        var text = ApprovalText.Describe(new ApiRequest { Op = ApiOps.SetIncoming, IncomingSettings = new IncomingSettings(IncomingSettings.LocalNetwork, "80", "3389") });
        Assert.Equal("Close this PC to the local network, except ports 80 (open to everyone), 3389 (open to the VPN).", text);
        Assert.StartsWith("OPEN every port", ApprovalText.Describe(new ApiRequest { Op = ApiOps.SetIncoming, IncomingSettings = new IncomingSettings() }), StringComparison.Ordinal);
        Assert.True(ApiOps.IsWrite(ApiOps.SetIncoming));
        Assert.Equal(FilterKind.Incoming, FilterDescriptions.Classify(FilterDescriptions.Incoming).Kind);
    }
}
