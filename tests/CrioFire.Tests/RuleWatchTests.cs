using System.Net;
using CrioFire.Core;

namespace CrioFire.Tests;

/// <summary>Rules that vanish without CrioFire are put back; rules someone removed stay removed.</summary>
public class RuleWatchTests
{
    private static readonly DateTime Now = new(2026, 12, 28, 12, 0, 0, DateTimeKind.Utc);

    private static CrioFireFilter Rule(string app, ulong id = 1) =>
        new(id, "x", FilterLayers.ConnectV4, new RuleDescription(RuleAction.Block, TrafficDirection.Outbound, app), FilterKind.AppRule, Blocks: true);

    private static readonly CrioFireFilter Ask = new(9, "x", FilterLayers.ConnectV4, null, FilterKind.DefaultBlock, FirewallMode.Ask, Blocks: true);
    private static readonly CrioFireFilter Listed = new(8, "x", FilterLayers.ConnectV4, null, FilterKind.Blocklist, Blocks: true);

    [Fact]
    public void WhatVanishedIsPutBackAfterTwoLooks()
    {
        var watch = new RuleWatch();
        Assert.Empty(watch.Look([Rule("a.exe"), Rule("b.exe"), Ask, Listed], null, Now));
        Assert.Empty(watch.Look([Rule("b.exe", 77), Listed], null, Now.AddSeconds(2)));      // another number is the same rule
        var gone = watch.Look([Rule("b.exe", 77)], null, Now.AddSeconds(4));
        Assert.Equal(["a.exe", null], gone.Select(g => g.Rule?.AppPath));                     // and the mode; lists look after themselves
        Assert.Equal(FirewallMode.Ask, gone[1].Mode);
        Assert.Empty(watch.Look([Rule("a.exe"), Rule("b.exe"), Ask], null, Now.AddSeconds(6)));
    }

    [Fact]
    public void AChangeThroughCrioFireIsNoTampering()
    {
        var watch = new RuleWatch();
        watch.Look([Rule("a.exe"), Rule("b.exe")], null, Now);
        Assert.Empty(watch.Look([Rule("b.exe")], Now.AddSeconds(1), Now.AddSeconds(2)));
        Assert.Empty(watch.Look([Rule("b.exe")], Now.AddSeconds(1), Now.AddSeconds(4)));
        Assert.Empty(watch.Look([Rule("b.exe")], Now.AddSeconds(1), Now.AddSeconds(60)));
        Assert.Empty(watch.Look([Rule("b.exe")], Now.AddSeconds(1), Now.AddSeconds(62)));

        // Its note came a moment after the first look.
        Assert.Empty(watch.Look([], Now.AddSeconds(1), Now.AddSeconds(64)));
        Assert.Empty(watch.Look([], Now.AddSeconds(65), Now.AddSeconds(66)));
        watch.Look([Rule("c.exe")], Now.AddSeconds(65), Now.AddSeconds(200));
        watch.Forget();                                                                      // the service ended a temporary rule
        Assert.Empty(watch.Look([], Now.AddSeconds(65), Now.AddSeconds(202)));
        Assert.Empty(watch.Look([], Now.AddSeconds(65), Now.AddSeconds(204)));

        // A note from the future (the clock was set back) does not switch this off.
        watch.Look([Rule("a.exe")], Now.AddDays(1), Now.AddSeconds(300));
        watch.Look([], Now.AddDays(1), Now.AddSeconds(302));
        Assert.Single(watch.Look([], Now.AddDays(1), Now.AddSeconds(304)));
    }

    [Fact]
    public void TwoProgramsDoNotFightForEver()
    {
        var watch = new RuleWatch();
        var time = Now;
        var restored = 0;
        for (var i = 0; i < 20; i++)
        {
            watch.Look([Rule("a.exe")], null, time = time.AddSeconds(2));
            watch.Look([], null, time = time.AddSeconds(2));
            restored += watch.Look([], null, time = time.AddSeconds(2)).Count;
        }

        Assert.Equal(RuleWatch.MostRestores, restored);
        Assert.True(watch.GaveUp);
    }

    [Fact]
    public void TheKernelReachesTheLocalNetworkOnly()
    {
        foreach (var near in new[] { "192.168.1.5", "10.0.0.1", "100.101.1.1", "fe80::1", "255.255.255.255" })
        {
            Assert.True(LocalNetwork.CoversKernel(IPAddress.Parse(near)), near);
        }

        Assert.False(LocalNetwork.CoversKernel(IPAddress.Parse("203.0.113.5")));
        Assert.False(LocalNetwork.CoversKernel(IPAddress.Parse("2001:db8::1")));
        Assert.DoesNotContain("BITS", AutoRulePolicy.EssentialServices);
        Assert.False(new AutoRulePolicy().IsEnabled(AutoRulePolicy.Essential));
        Assert.True(new AutoRulePolicy().IsEnabled(AutoRulePolicy.WindowsServices));
        Assert.Equal(SignatureState.Revoked, SignatureInfo.StateOf(unchecked((int)0x800B010C)));
    }
}
