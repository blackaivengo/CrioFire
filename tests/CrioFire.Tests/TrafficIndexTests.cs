using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.Tests;

/// <summary>The history in memory answers exactly as reading the files does, and follows them.</summary>
public sealed class TrafficIndexTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("criofire-index-").FullName;
    private readonly TrafficLog _blocked;
    private readonly TrafficLog _allowed;
    private DateTime _now = DateTime.UtcNow;

    public TrafficIndexTests()
    {
        _blocked = new TrafficLog(Path.Combine(_folder, "blocked.log"));
        _allowed = new TrafficLog(Path.Combine(_folder, "allowed.log"));
    }

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private TrafficIndex Index() => new(_blocked, _allowed, () => _now);

    private static string BlockedLine(DateTime time, string app, string remote, string direction = "out", string local = "192.168.1.10:50000", string kind = "DefaultBlock", ulong filter = 7) =>
        System.Text.Json.JsonSerializer.Serialize(new { time = time.ToString("O"), app, protocol = "TCP", local, remote, direction, kind, filterId = filter });

    private void Allow(DateTime time, string app, string remote, int count = 1, string? service = null, string reason = "Rule") =>
        _allowed.AppendSummaries([new AllowedSummary(time, app, service, "TCP", "out", remote, 443, reason, count)]);

    private void FillAtRandom(int lines)
    {
        var random = new Random(5);
        var kinds = new[] { "DefaultBlock", "AppRule", "Blocklist", "Panic" };
        _blocked.AppendLines(Enumerable.Range(0, lines).Select(i => BlockedLine(_now.AddMinutes(-2000 + (2000.0 * i / lines)), $@"C:\Apps\{random.Next(9)}.exe",
            random.Next(5) == 0 ? $"[2001:db8::{random.Next(1, 9)}]:443" : $"203.0.113.{random.Next(20)}:{(random.Next(2) == 0 ? 443 : 80)}",
            random.Next(3) == 0 ? "in" : "out", random.Next(6) == 0 ? "[fe80::1%5]:5353" : $"192.168.1.10:{random.Next(1, 60000)}", kinds[random.Next(4)], (ulong)random.Next(1, 4))));
        foreach (var i in Enumerable.Range(0, lines / 4))
        {
            Allow(_now.AddMinutes(-2000 + (2000.0 * i / (lines / 4))), $@"C:\Apps\{random.Next(9)}.exe", $"198.51.100.{random.Next(20)}", random.Next(1, 9), random.Next(3) == 0 ? "Dnscache" : null, random.Next(4) == 0 ? "Loopback" : "Rule");
        }
    }

    [Fact]
    public void ConnectionsAreAddedUpByAddress()
    {
        _blocked.AppendLines(
        [
            BlockedLine(_now.AddMinutes(-5), @"C:\Apps\1.exe", "203.0.113.5:4000", "in"),
            BlockedLine(_now.AddMinutes(-4), @"C:\Apps\2.exe", "203.0.113.5:4001", "in", kind: "Offender"),
            BlockedLine(_now.AddMinutes(-3), @"C:\Apps\1.exe", "203.0.113.5:443", kind: "Blocklist"),
            BlockedLine(_now.AddMinutes(-2), @"C:\Apps\1.exe", "[2001:db8::1]:443"),
            BlockedLine(_now.AddDays(-3), @"C:\Apps\1.exe", "203.0.113.9:443"),
        ]);
        Allow(_now.AddMinutes(-1), @"C:\Apps\1.exe", "203.0.113.5", 7);
        using var index = Index();
        var remotes = index.Remotes(_now.AddDays(-1)).OrderBy(r => r.Name, StringComparer.Ordinal).ToList();
        Assert.Equal(["2001:db8::1", "203.0.113.5"], remotes.Select(r => r.Name));
        Assert.Equal((2, 1, 1, 7, 3), ((int)remotes[1].BlockedIn, (int)remotes[1].BlockedOut, (int)remotes[1].Threats, (int)remotes[1].AllowedOut, (int)remotes[1].Hostile));
        Assert.Equal(_now.AddMinutes(-1), remotes[1].LastUtc);
        Assert.Equal((0, 1), ((int)remotes[0].BlockedIn, (int)remotes[0].BlockedOut));
    }

    [Fact]
    public void EveryQuestionIsAnsweredAsFromTheFiles()
    {
        FillAtRandom(2000);
        using var index = Index();
        foreach (var kind in new[] { "blocked", "allowed", "all" })
        {
            foreach (var minutes in new[] { 60, 1440, 10080 })
            {
                foreach (var filter in new[]
                {
                    new TrafficFilter(kind, _now.AddMinutes(-minutes)),
                    new TrafficFilter(kind, _now.AddMinutes(-minutes), Sort: "count", Offset: 20, Limit: 20),
                    new TrafficFilter(kind, _now.AddMinutes(-minutes), Search: "3.exe 443"),
                    new TrafficFilter(kind, _now.AddMinutes(-minutes), Search: "2001:db8"),
                    new TrafficFilter(kind, _now.AddMinutes(-minutes), Why: "threats", Direction: "in"),
                    new TrafficFilter(kind, _now.AddMinutes(-minutes), Service: "dnscache", IncludeLoopback: true),
                    new TrafficFilter(kind, _now.AddMinutes(-minutes), App: @"c:\apps\2.EXE"),
                })
                {
                    var expected = TrafficQuery.Run(TrafficHistory.Read([_blocked, _allowed], filter.FromUtc), filter);
                    var found = index.Page(filter);
                    Assert.Equal((expected.Total, expected.Connections, expected.Offset), (found.Total, found.Connections, found.Offset));
                    Assert.Equal(expected.Items.Select(i => (i.LastUtc, i.Count)), found.Items.Select(i => (i.LastUtc, i.Count)));
                    if (filter.Sort is null)
                    {
                        Assert.Equal(expected.Items.Count, expected.Items.Intersect(found.Items).Count());   // every field of every row
                    }
                }
            }
        }
    }

    [Fact]
    public void ReportsAndIncidentsAreTheSameAsFromTheFiles()
    {
        FillAtRandom(3000);
        using var index = Index();
        var from = _now.AddDays(-2);
        foreach (var period in new[] { ReportBuilder.Day, ReportBuilder.Week })
        {
            Assert.Equal(
                ApiJson.Serialize(new ApiResponse { Report = ReportBuilder.Build(TrafficHistory.Read([_blocked, _allowed], from), period, _now, TimeZoneInfo.Utc) }),
                ApiJson.Serialize(new ApiResponse { Report = ReportBuilder.Build(index.Events(true, true, from), period, _now, TimeZoneInfo.Utc) }));
        }

        var expected = Incidents.Find(TrafficHistory.Read(_blocked, from), from);
        Assert.NotEmpty(expected);
        Assert.Equal(expected, Incidents.Find(index.Events(true, false, from), from));
    }

    [Fact]
    public void NewLinesAreAddedAndOldOnesNotReadAgain()
    {
        using var index = Index();
        var all = new TrafficFilter("all", _now.AddHours(-1));
        Assert.Equal(0, index.Page(all).Total);   // no files yet
        _blocked.AppendLines([BlockedLine(_now.AddMinutes(-3), "a", "203.0.113.1:443")]);
        Assert.Equal(1, index.Page(all).Total);
        Allow(_now.AddMinutes(-2), "b", "198.51.100.1");
        _blocked.AppendLines([BlockedLine(_now.AddMinutes(-1), "a", "203.0.113.1:443")]);
        var page = index.Page(all);
        Assert.Equal((2, 3), (page.Total, page.Connections));
        Assert.Equal(3, index.Loaded);
    }

    [Fact]
    public void ALineStillBeingWrittenWaits()
    {
        using var index = Index();
        var line = BlockedLine(_now.AddMinutes(-3), "a", "203.0.113.1:443");
        File.WriteAllText(_blocked.Path, line + "\n" + line[..60]);
        var all = new TrafficFilter("all", _now.AddHours(-1));
        Assert.Equal(1, index.Page(all).Connections);
        File.AppendAllText(_blocked.Path, line[60..] + "\nnot a line of ours\n");
        Assert.Equal(2, index.Page(all).Connections);
    }

    [Fact]
    public void RotatedAndClearedLogsAreReadFromTheStart()
    {
        using var index = Index();
        var all = new TrafficFilter("all", _now.AddHours(-1));
        _blocked.AppendLines([BlockedLine(_now.AddMinutes(-9), "old", "203.0.113.1:443")]);
        Assert.Equal(1, index.Page(all).Connections);
        _blocked.MaxBytes = 1;   // the next line starts another file
        _blocked.AppendLines([BlockedLine(_now.AddMinutes(-8), "new", "203.0.113.1:443")]);
        Assert.Equal(2, index.Page(all).Connections);
        _blocked.AppendLines([BlockedLine(_now.AddMinutes(-7), "newer", "203.0.113.1:443")]);   // the oldest file is gone now
        Assert.Equal(["newer", "new"], index.Page(all).Items.Select(i => i.App));
        File.Delete(_blocked.Path);
        File.Delete(_blocked.RotatedPath);
        Assert.Equal(0, index.Page(all).Total);
    }

    [Fact]
    public void TheNextPageContinuesTheFirstWhileConnectionsComeIn()
    {
        using var index = Index();
        _blocked.AppendLines(Enumerable.Range(1, 4).Select(i => BlockedLine(_now.AddMinutes(-10 + i), $"app{i}", "203.0.113.1:443")));
        var page = new TrafficFilter("all", _now.AddHours(-1), Limit: 2);
        Assert.Equal(["app4", "app3"], index.Page(page).Items.Select(i => i.App));
        var shown = _now.AddMinutes(-5);
        _blocked.AppendLines([BlockedLine(_now.AddMinutes(-1), "late", "203.0.113.1:443")]);
        Assert.Equal(["app2", "app1"], index.Page(page with { Offset = 2 }, shown).Items.Select(i => i.App));
        Assert.Equal("late", index.Page(page).Items[0].App);
    }

    [Fact]
    public void AClockSetBackHidesNothing()
    {
        using var index = Index();
        _blocked.AppendLines(Enumerable.Range(0, 3000).Select(i => BlockedLine(_now.AddMinutes(-30).AddSeconds(i % 600), "now", "203.0.113.1:443")));
        _blocked.AppendLines(Enumerable.Range(0, 3000).Select(i => BlockedLine(_now.AddDays(-3).AddSeconds(i), "wrong clock", "203.0.113.1:443")));
        Assert.Equal(3000, index.Page(new TrafficFilter("all", _now.AddHours(-1))).Connections);
        Assert.Equal(3000, index.Events(true, true, _now.AddHours(-1)).Count());
        Assert.Equal(6000, index.Events(true, true, _now.AddDays(-7)).Count());
    }

    [Fact]
    public void MemoryIsGivenBackWhenNobodyAsks()
    {
        using var index = Index();
        _blocked.AppendLines([BlockedLine(_now.AddMinutes(-3), "a", "203.0.113.1:443")]);
        index.Page(new TrafficFilter("all", _now.AddHours(-1)));
        index.Sweep();
        Assert.Equal(1, index.Loaded);
        _now += TrafficIndex.KeepFor;
        index.Sweep();
        Assert.Equal(0, index.Loaded);
    }
}
