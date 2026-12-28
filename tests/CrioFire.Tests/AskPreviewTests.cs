using CrioFire.Core;

namespace CrioFire.Tests;

public class AskPreviewTests
{
    private static readonly DateTime Now = new(2026, 12, 26, 20, 0, 0, DateTimeKind.Utc);

    private static LoggedEvent Out(string app, string remote, int port = 443, string reason = nameof(AllowReason.NoRule), int count = 1, int minutesAgo = 0) =>
        new(Now.AddMinutes(-minutesAgo), app, "TCP", remote, "out", null, Allowed: true, Count: count, Reason: reason, Port: port);

    [Fact]
    public void AProgramWithNoRuleThatLeftThePcWouldBeBlocked()
    {
        var policy = new AutoRulePolicy();
        Assert.True(AskPreview.WouldBlock(Out(@"C:\Tools\chat.exe", "140.82.112.3"), [], policy));

        // Not: traffic that stayed on the PC, inbound traffic, or traffic a rule already let through.
        Assert.False(AskPreview.WouldBlock(Out(@"C:\Tools\chat.exe", "127.0.0.1", reason: nameof(AllowReason.Loopback)), [], policy));
        Assert.False(AskPreview.WouldBlock(Out(@"C:\Tools\chat.exe", "127.0.0.1"), [], policy));
        Assert.False(AskPreview.WouldBlock(Out(@"C:\Tools\chat.exe", "140.82.112.3") with { Direction = "in" }, [], policy));
        Assert.False(AskPreview.WouldBlock(Out(@"C:\Tools\chat.exe", "140.82.112.3", reason: nameof(AllowReason.Rule)), [], policy));
        Assert.False(AskPreview.WouldBlock(Out(@"C:\Tools\chat.exe", "140.82.112.3") with { App = null }, [], policy));
    }

    [Fact]
    public void ARuleMadeSinceTakesTheProgramOffTheList()
    {
        var rule = new CrioFireFilter(1, "allow chat", FilterLayers.ConnectV4, new RuleDescription(RuleAction.Allow, TrafficDirection.Outbound, @"C:\Tools\chat.exe"));
        Assert.False(AskPreview.WouldBlock(Out(@"C:\Tools\chat.exe", "140.82.112.3"), [rule], new AutoRulePolicy()));
        Assert.True(AskPreview.WouldBlock(Out(@"C:\Tools\other.exe", "140.82.112.3"), [rule], new AutoRulePolicy()));
    }

    [Fact]
    public void TheAutomaticRulesAskModeWouldAddAreTakenIntoAccount()
    {
        var policy = new AutoRulePolicy();
        policy.Set(AutoRulePolicy.LocalNetwork, true);
        Assert.False(AskPreview.WouldBlock(Out(@"C:\Tools\printer.exe", "192.168.1.20", 9100), [], policy));

        policy.Set(AutoRulePolicy.LocalNetwork, false);
        Assert.True(AskPreview.WouldBlock(Out(@"C:\Tools\printer.exe", "192.168.1.20", 9100), [], policy));
        Assert.False(AskPreview.WouldBlock(Out(KnownApps.Kernel, "192.168.1.20"), [], new AutoRulePolicy()));
        Assert.True(AskPreview.WouldBlock(Out(KnownApps.Kernel, "140.82.112.3"), [], new AutoRulePolicy()));   // file sharing on the internet
    }

    [Fact]
    public void ProgramsAreSummedWithTheirBusiestDestinationsFirst()
    {
        var events = new[]
        {
            Out(@"C:\Tools\chat.exe", "140.82.112.3", count: 5, minutesAgo: 30),
            Out(@"C:\Tools\chat.exe", "140.82.112.4", count: 9, minutesAgo: 10),
            Out(@"C:\Tools\gone.exe", "1.1.1.1"),
            Out(@"C:\Tools\chat.exe", "127.0.0.1", reason: nameof(AllowReason.Loopback), count: 100),
        };
        events = [.. events, .. Enumerable.Range(0, 7).Select(i => Out(@"C:\Tools\chat.exe", $"10.20.0.{i}", 80))];

        var programs = AskPreview.Programs(events, [], new AutoRulePolicy(), path => !path.EndsWith("gone.exe", StringComparison.Ordinal));

        Assert.Equal(2, programs.Count);
        var chat = programs[0];
        Assert.Equal(@"C:\Tools\chat.exe", chat.App, ignoreCase: true);
        Assert.Equal(21, chat.Connections);
        Assert.Equal("140.82.112.4:443", chat.Destinations[0]);
        Assert.Equal(AskPreview.MaxDestinations, chat.Destinations.Count);
        Assert.Equal(9, chat.DestinationCount);
        Assert.Equal(Now.AddMinutes(-30), chat.FirstUtc);
        Assert.True(chat.Exists);
        Assert.False(programs[1].Exists);
    }
}
