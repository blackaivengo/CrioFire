using System.Net;
using System.Net.Sockets;
using CrioFire.Cli;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.Tests;

/// <summary>The threat blocklist: reading Spamhaus' files, exceptions, and when it is fetched and applied.</summary>
public sealed class ThreatBlocklistTests : IDisposable
{
    private static readonly DateTime Now = new(2026, 12, 27, 12, 0, 0, DateTimeKind.Utc);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "criofire-drop-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private static string List(params string[] cidrs) =>
        string.Concat(cidrs.Select(c => $$"""{"cidr":"{{c}}","sblid":"SBL1","rir":"apnic"}""" + "\n")) + End(cidrs.Length);

    private static string End(int records) => $$"""{"type":"metadata","timestamp":1798381604,"size":1,"records":{{records}},"copyright":"(c) 2026 The Spamhaus Project SLU","terms":"https://www.spamhaus.org/drop/terms/"}""" + "\n";

    private static AddressRange Range(string text) => AddressRange.TryParse(text, out var r) ? r! : throw new ArgumentException(text);

    [Fact]
    public void TheListIsRead()
    {
        var (ranges, issued, copyright) = DropList.Parse(List("1.10.16.0/20", "1.19.0.0/16"), AddressFamily.InterNetwork);
        Assert.Equal(2, ranges.Count);
        Assert.True(ranges[0].Contains(IPAddress.Parse("1.10.31.255")));
        Assert.Equal(2026, issued.Year);
        Assert.Equal("(c) 2026 The Spamhaus Project SLU", copyright);
        Assert.Single(DropList.Parse(List("2a06:e480::/29"), AddressFamily.InterNetworkV6).Ranges);
    }

    [Theory]
    [InlineData("")]
    [InlineData("<html>Too many requests</html>")]
    [InlineData("""{"cidr":"1.10.16.0/20"}""")]                               // cut off: no last line
    [InlineData("""{"type":"metadata","timestamp":1,"records":0}""")]         // empty
    [InlineData("[1]")]
    [InlineData("""{"cidr":"example.com"}""")]
    [InlineData("""{"cidr":5}""")]
    public void AnythingElseIsRefused(string text) =>
        Assert.Throws<InvalidDataException>(() => DropList.Parse(text, AddressFamily.InterNetwork));

    [Fact]
    public void AListThatCountsWrongOrBlocksTheInternetIsRefused()
    {
        Assert.Throws<InvalidDataException>(() => DropList.Parse(List("1.10.16.0/20").Replace("\"records\":1", "\"records\":2", StringComparison.Ordinal), AddressFamily.InterNetwork));
        Assert.Throws<InvalidDataException>(() => DropList.Parse(List("32.0.0.0/3"), AddressFamily.InterNetwork));
        Assert.Throws<InvalidDataException>(() => DropList.Parse(List("1.10.16.0/20"), AddressFamily.InterNetworkV6));
    }

    [Fact]
    public void TheOwnNetworkIsNeverBlocked()
    {
        var ranges = DropList.Parse(List("192.168.0.0/16", "10.1.0.0/16", "127.0.0.1/32", "224.0.0.0/4", "1.10.16.0/20"), AddressFamily.InterNetwork).Ranges;
        Assert.Equal("1.10.16.0/20", Assert.Single(ranges).Text);
        Assert.Empty(DropList.Parse(List("fe80::/10", "::1/128", "::/0"), AddressFamily.InterNetworkV6).Ranges);
    }

    [Fact]
    public void NeighboursAreJoinedAndExceptionsCutOut()
    {
        var joined = DropList.ToBlock([Range("1.2.1.0/24"), Range("1.2.0.0/24"), Range("1.2.0.128/25"), Range("2a06::/32")], []);
        Assert.Equal(["1.2.0.0-1.2.1.255", "2a06::/32"], joined.Select(r => r.Text));

        var cut = DropList.ToBlock([Range("1.2.0.0/24")], [Range("1.2.0.5")]);
        Assert.Equal(["1.2.0.0-1.2.0.4", "1.2.0.6-1.2.0.255"], cut.Select(r => r.Text));
        Assert.Equal(["1.2.0.1-1.2.0.255"], DropList.ToBlock([Range("1.2.0.0/24")], [Range("1.2.0.0")]).Select(r => r.Text));
        Assert.Empty(DropList.ToBlock([Range("1.2.0.0/24")], [Range("1.0.0.0/8")]));
    }

    [Fact]
    public async Task ItIsFetchedOnceADayAndAppliedOnlyWhenOn()
    {
        var store = new BlocklistStore(_dir);
        var fetches = 0;
        var fail = false;
        var applied = new List<int>();
        var keeper = new BlocklistKeeper(
            store,
            (url, _) =>
            {
                fetches++;
                return fail ? throw new HttpRequestException("No network.") : Task.FromResult(url == DropList.UrlV4 ? List("1.10.16.0/20", "1.19.0.0/16") : List("2a06:e480::/29"));
            },
            ranges => applied.Add(ranges.Count));

        await keeper.TickAsync(Now, CancellationToken.None);
        await keeper.TickAsync(Now, CancellationToken.None);
        Assert.Equal(0, fetches);              // off: Spamhaus is never asked
        Assert.Equal([0], applied);            // and what an earlier run left is removed, once

        store.SetEnabled(true);
        Assert.Equal(3, (await keeper.TickAsync(Now, CancellationToken.None))!.Ranges);
        Assert.Null(await keeper.TickAsync(Now.AddHours(23), CancellationToken.None));
        Assert.Equal(2, fetches);
        Assert.Equal([0, 3], applied);

        store.ChangeExceptions("1.10.16.0/20", add: true);
        await keeper.TickAsync(Now.AddHours(23), CancellationToken.None);
        Assert.Equal([0, 3, 2], applied);
        Assert.Equal(2, fetches);

        // A failed update keeps the last list, and is tried again after an hour, not at once.
        fail = true;
        Assert.Equal("No network.", (await keeper.TickAsync(Now.AddHours(25), CancellationToken.None))!.Error);
        await keeper.TickAsync(Now.AddHours(25.5), CancellationToken.None);
        Assert.Equal(3, fetches);
        Assert.Equal([0, 3, 2], applied);

        await keeper.TickAsync(Now.AddDays(15), CancellationToken.None);
        Assert.Equal([0, 3, 2, 0], applied);   // too old to go on blocking

        fail = false;
        await keeper.TickAsync(Now.AddDays(15).AddHours(2), CancellationToken.None);
        Assert.Equal([0, 3, 2, 0, 2], applied);
        store.SetEnabled(false);
        await keeper.TickAsync(Now.AddDays(15).AddHours(2), CancellationToken.None);
        Assert.Equal(0, applied[^1]);
    }

    [Fact]
    public async Task ADamagedListIsNotAppliedAndIsFetchedAgain()
    {
        var store = new BlocklistStore(_dir);
        store.SetEnabled(true);
        Task<string> Fetch(string url, CancellationToken token) => Task.FromResult(url == DropList.UrlV4 ? List("1.10.16.0/20") : List("2a06:e480::/29"));
        await new BlocklistKeeper(store, Fetch, _ => { }).TickAsync(Now, CancellationToken.None);
        File.WriteAllText(store.ListPath(AddressFamily.InterNetwork), "damaged");

        var applied = -1;
        var restarted = new BlocklistKeeper(store, Fetch, r => applied = r.Count);
        await restarted.TickAsync(Now.AddMinutes(1), CancellationToken.None);
        Assert.Equal(0, applied);
        await restarted.TickAsync(Now.AddHours(1), CancellationToken.None);
        Assert.Equal(2, applied);
    }

    [Fact]
    public void TheApiChangesItForThoseWhoMay()
    {
        var store = new BlocklistStore(_dir);
        var handler = new ApiHandler(null!) { Blocklist = store };
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.Blocklist }, ClientRights.ReadOnly).Blocklist!.Settings.Enabled);   // off by default
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist, Enabled = true }, ClientRights.ReadOnly).Ok);
        Assert.True(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist, Enabled = true }, ClientRights.Administrator).Blocklist!.Settings.Enabled);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist, Addresses = "example.com", Action = "add" }, ClientRights.Administrator).Ok);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist }, ClientRights.Administrator).Ok);

        Assert.True(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist, Addresses = "1.2.3.4,1.2.4.0/24", Action = "add" }, ClientRights.Administrator).Ok);
        Assert.True(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist, Addresses = "1.2.3.4", Action = "remove" }, ClientRights.Administrator).Ok);
        Assert.Equal("1.2.4.0/24", Assert.Single(store.Settings().Exceptions));
        Assert.True(store.Settings().Enabled);
    }

    [Fact]
    public void BlockedThreatsHaveAReasonOfTheirOwn()
    {
        Assert.Equal(FilterKind.Blocklist, FilterDescriptions.Classify(FilterDescriptions.Blocklist).Kind);
        Assert.Equal("Threat blocklist", TrafficItem.BlockedLabel(nameof(FilterKind.Blocklist)));
        Assert.Contains("threats", TrafficQuery.WhyGroups);
    }

    [Fact]
    public void TheCommandLineKnowsTheBlocklist()
    {
        Assert.Equal(CommandKind.Blocklist, CommandLine.Parse(["blocklist"], out _).Kind);
        Assert.Equal("on", CommandLine.Parse(["blocklist", "on"], out _).UpdateAction);
        Assert.Equal("1.2.3.4", CommandLine.Parse(["blocklist", "except", "1.2.3.4"], out _).FilePath);
        Assert.Equal(CommandKind.Help, CommandLine.Parse(["blocklist", "maybe"], out var error).Kind);
        Assert.NotNull(error);
    }
}
