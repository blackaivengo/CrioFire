using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.Tests;

public class TrafficViewsTests
{
    private DateTime _now = new(2026, 12, 27, 12, 0, 0, DateTimeKind.Utc);
    private int _reads;

    private List<TrafficItem> Read()
    {
        _reads++;
        return [];
    }

    [Fact]
    public void AnotherPageIsAnsweredFromTheSameRowsWhileTheHistoryGrows()
    {
        using var views = new TrafficViews(() => _now);
        var first = views.Rows("all", 60, "page 1", "a", Read);
        _now = _now.AddSeconds(5);
        Assert.True(ReferenceEquals(first, views.Rows("all", 60, "page 2", "b", Read)));
        Assert.True(ReferenceEquals(first, views.Rows("all", 60, "page 1", "c", Read)));
        Assert.Equal(1, _reads);
    }

    [Fact]
    public void TheSameQuestionAgainReadsWhatIsNew()
    {
        using var views = new TrafficViews(() => _now);
        views.Rows("all", 60, "page 1", "a", Read);
        views.Rows("all", 60, "page 1", "a", Read);
        Assert.Equal(1, _reads);   // nothing new
        views.Rows("all", 60, "page 1", "b", Read);
        Assert.Equal(2, _reads);
    }

    [Fact]
    public void OldRowsAndOtherWindowsAreReadAgain()
    {
        using var views = new TrafficViews(() => _now);
        views.Rows("all", 60, "page 1", "a", Read);
        views.Rows("all", 1440, "page 1", "a", Read);
        views.Rows("blocked", 60, "page 1", "a", Read);
        Assert.Equal(3, _reads);
        Assert.Equal(2, views.Kept);   // never more than two sets of rows in memory
        _now = _now + TrafficViews.ReuseFor;
        views.Rows("blocked", 60, "page 2", "a", Read);
        Assert.Equal(4, _reads);
    }

    [Fact]
    public void RowsNobodyAsksForAreLetGo()
    {
        using var views = new TrafficViews(() => _now);
        views.Rows("all", 60, "page 1", "a", Read);
        views.Sweep();
        Assert.Equal(1, views.Kept);
        _now = _now + TrafficViews.KeepFor;
        views.Sweep();
        Assert.Equal(0, views.Kept);
    }

    [Fact]
    public void NewConnectionsShowOnRefreshAndClearingForgetsThem()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"criofire-views-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var allowed = new TrafficLog(Path.Combine(dir, "allowed.log"));
            var handler = new ApiHandler(null!, null, new TrafficLog(Path.Combine(dir, "blocked.log")), allowed);
            int Total(int offset)
            {
                var answer = handler.Handle(new ApiRequest { Op = ApiOps.Traffic, TrafficKind = "all", Minutes = 10, Offset = offset, Limit = 1 }, canWrite: false);
                Assert.True(answer.Ok, answer.Error);
                return answer.Traffic!.Total;
            }

            void Connect(string remote) => allowed.AppendSummaries([new AllowedSummary(DateTime.UtcNow, @"C:\Apps\b.exe", null, "TCP", "out", remote, 443, "Rule", 3)]);

            Connect("5.6.7.8");
            Connect("5.6.7.9");
            Assert.Equal(2, Total(0));
            Connect("5.6.7.10");
            Assert.Equal(2, Total(1));   // the next page belongs to the same list
            Assert.Equal(3, Total(1));   // asked again: the new connection is there
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
