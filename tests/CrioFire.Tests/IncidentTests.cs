using CrioFire.Cli;
using CrioFire.Core;
using CrioFire.Core.Management;

namespace CrioFire.Tests;

/// <summary>Bursts of blocked connections become single incidents.</summary>
public class IncidentTests
{
    private static readonly DateTime Start = new(2026, 12, 27, 12, 0, 0, DateTimeKind.Utc);
    private const string App = @"C:\Apps\chat.exe";

    private static LoggedEvent Out(double minute, string remote, string kind = nameof(FilterKind.DefaultBlock), string app = App) =>
        new(Start.AddMinutes(minute), app, "TCP", remote, "out", kind, Local: "192.168.1.10:50000");

    private static LoggedEvent In(double minute, string remote, int port, string kind = nameof(FilterKind.DefaultBlock)) =>
        new(Start.AddMinutes(minute), @"C:\Apps\server.exe", "TCP", remote + ":51000", "in", kind, Local: "192.168.1.10:" + port);

    private static List<Incident> Find(IEnumerable<LoggedEvent> events) => Incidents.Find(events, Start.AddHours(-1));

    [Fact]
    public void OneContactWithAKnownBadAddressIsSerious()
    {
        var i = Assert.Single(Find([Out(0, "203.0.113.5:443", nameof(FilterKind.Blocklist))]));
        Assert.Equal((Incidents.Threat, "high", 1, "203.0.113.5"), (i.Kind, i.Severity, i.Count, i.Remote));
        Assert.Contains("known bad address", i.Title, StringComparison.Ordinal);
    }

    [Fact]
    public void ManyPortsFromOneAddressAreAScan()
    {
        var i = Assert.Single(Find(Enumerable.Range(1, 12).Select(p => In(p * 0.1, "198.51.100.7", p))));
        Assert.Equal((Incidents.Scan, "medium", 12, 12, 1), (i.Kind, i.Severity, i.Count, i.Ports, i.Addresses));
        Assert.Null(i.App);
    }

    [Fact]
    public void AFewOrdinaryBlocksAreNoIncident()
    {
        Assert.Empty(Find(Enumerable.Range(0, 49).Select(n => Out(n * 0.1, "203.0.113.5:443"))));
        Assert.Empty(Find(Enumerable.Range(0, 19).Select(n => In(n * 0.1, "198.51.100.7", 3389))));
        Assert.Empty(Find(Enumerable.Range(0, 4).Select(n => In(n * 0.1, "198.51.100.7", 25, nameof(FilterKind.Offender)))));
    }

    [Fact]
    public void ALongPauseStartsAnotherIncident()
    {
        var first = Enumerable.Range(0, 60).Select(n => Out(n * 0.1, "203.0.113.5:443"));
        var second = Enumerable.Range(0, 70).Select(n => Out(30 + n * 0.1, $"203.0.113.{n}:443"));
        var found = Find(first.Concat(second));
        Assert.Equal([70, 60], found.Select(i => i.Count));   // the latest first
        Assert.Equal([70, 1], found.Select(i => i.Addresses));
        Assert.All(found, i => Assert.Equal(Incidents.Program, i.Kind));
    }

    [Fact]
    public void TheMostSeriousComesFirst()
    {
        var found = Find(
        [
            Out(0, "203.0.113.5:443", nameof(FilterKind.Blocklist)),
            .. Enumerable.Range(0, 5).Select(n => In(1 + n, "198.51.100.7", 25, nameof(FilterKind.Offender))),
            .. Enumerable.Range(0, 20).Select(n => In(20 + n * 0.1, "198.51.100.8", 3389)),
        ]);
        Assert.Equal([Incidents.Threat, Incidents.Attacker, Incidents.Knocking], found.Select(i => i.Kind));
    }

    [Fact]
    public void ReachingAnAddressThatFailedToSignInIsNotMalware() =>
        Assert.Empty(Find([Out(0, "203.0.113.5:443", nameof(FilterKind.Offender))]));

    [Fact]
    public void LoopbackAllowedAndOldConnectionsDoNotCount()
    {
        Assert.Empty(Find(Enumerable.Range(0, 100).Select(n => Out(n * 0.01, "127.0.0.1:80"))));
        Assert.Empty(Find([Out(-120, "203.0.113.5:443", nameof(FilterKind.Blocklist)), Out(0, "203.0.113.5:443", nameof(FilterKind.Blocklist)) with { Allowed = true }]));
    }

    [Fact]
    public void MemoryStaysBoundedAndTheListShort()
    {
        var many = Enumerable.Range(0, 5000).Select(n => Out(n * 0.001, $"10.{n / 65536}.{n / 256 % 256}.{n % 256}:{1 + n}"));
        var i = Assert.Single(Find(many));
        Assert.Equal((5000, Incidents.MostCounted, Incidents.MostCounted), (i.Count, i.Addresses, i.Ports));
        Assert.Equal(Incidents.MaxShown, Find(Enumerable.Range(0, 500).Select(n => Out(n * 0.001, "203.0.113.5:443", nameof(FilterKind.Blocklist), $@"C:\Apps\{n}.exe"))).Count);
    }

    [Fact]
    public void WithoutAHistoryACheckInReportsNone() => Assert.Equal(0, CheckinReports.SeriousIncidents(null, Start));

    [Fact]
    public void TheCommandTakesDays()
    {
        Assert.Equal(CommandKind.Incidents, CommandLine.Parse(["incidents"], out _).Kind);
        Assert.Equal(48, CommandLine.Parse(["incidents", "--days", "2"], out _).OffenderHours);
        Assert.Equal(CommandKind.Help, CommandLine.Parse(["incidents", "--days", "31"], out var error).Kind);
        Assert.NotNull(error);
    }
}
