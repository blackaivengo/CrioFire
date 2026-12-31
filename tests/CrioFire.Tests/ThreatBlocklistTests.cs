using System.Net;
using System.Net.Sockets;
using CrioFire.Cli;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.Tests;

/// <summary>The threat blocklist: reading Spamhaus' files, exceptions, and when they are fetched and applied.</summary>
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

    private const string V6 = "2a06:e480::/29";

    private static List<AddressRange> Drop(string v4) => BlocklistParser.Drop([v4, List(V6)]).Ranges;

    [Fact]
    public void SpamhausListsAreRead()
    {
        var list = BlocklistParser.Drop([List("1.10.16.0/20", "1.19.0.0/16"), List(V6)]);
        Assert.Equal(3, list.Ranges.Count);
        Assert.True(list.Ranges[0].Contains(IPAddress.Parse("1.10.31.255")));
        Assert.Equal(2026, list.IssuedUtc!.Value.Year);
        Assert.Equal("(c) 2026 The Spamhaus Project SLU", list.Copyright);
    }

    [Theory]
    [InlineData("")]
    [InlineData("<html>Too many requests</html>")]
    [InlineData("""{"cidr":"1.10.16.0/20"}""")]                               // cut off: no last line
    [InlineData("""{"type":"metadata","timestamp":1,"records":0}""")]         // empty
    [InlineData("[1]")]
    [InlineData("""{"cidr":"example.com"}""")]
    [InlineData("""{"cidr":5}""")]
    public void AnythingElseIsRefused(string text) => Assert.Throws<InvalidDataException>(() => Drop(text));

    [Fact]
    public void AListThatCountsWrongOrBlocksTheInternetIsRefused()
    {
        Assert.Throws<InvalidDataException>(() => Drop(List("1.10.16.0/20").Replace("\"records\":1", "\"records\":2", StringComparison.Ordinal)));
        Assert.Throws<InvalidDataException>(() => Drop(List("32.0.0.0/3")));
        Assert.Throws<InvalidDataException>(() => Drop(List(V6)));
        Assert.Throws<InvalidDataException>(() => BlocklistParser.Plain("32.0.0.0/3"));
    }

    [Fact]
    public void TheOwnNetworkIsNeverBlocked()
    {
        var ranges = Drop(List("192.168.0.0/16", "10.1.0.0/16", "127.0.0.1/32", "224.0.0.0/4", "1.10.16.0/20"));
        Assert.Equal(["1.10.16.0/20", V6], ranges.Select(r => r.Text));
        Assert.Equal("1.2.3.4", Assert.Single(BlocklistParser.Plain("fe80::/10\n::1\n::/0\n10.0.0.1\n1.2.3.4").Ranges).Text);
    }

    [Fact]
    public void FeodoIsReadAlsoWhenEmpty()
    {
        const string head = "################\n# abuse.ch Feodo Tracker Botnet C2 IP Blocklist (recommended)  #\n# Last updated: 2026-03-04 14:28:39 UTC                        #\n#\n# DstIP\n";
        var list = BlocklistParser.Feodo([head + "50.16.16.211\n# END 1 entries\n"]);
        Assert.Equal("50.16.16.211", Assert.Single(list.Ranges).Text);
        Assert.Equal(new DateTime(2026, 3, 4, 14, 28, 39, DateTimeKind.Utc), list.IssuedUtc);
        Assert.Empty(BlocklistParser.Feodo([head + "# END 0 entries\n"]).Ranges);
        Assert.Throws<InvalidDataException>(() => BlocklistParser.Feodo([head + "50.16.16.211\n"]));
        Assert.Throws<InvalidDataException>(() => BlocklistParser.Feodo([head + "50.16.16.211\n# END 2 entries\n"]));
        Assert.Throws<InvalidDataException>(() => BlocklistParser.Feodo(["<html></html>"]));
    }

    [Fact]
    public void PlainListsAreReadWithCommentsAndStartAndEnd()
    {
        var ranges = BlocklistParser.Plain("# mine\r\n1.2.3.4 ; bad\r\n5.6.0.0/16\t# worse\n\nStart\tEnd\n156.225.1.0\t156.225.1.255\t24\t351\tOCTL\tHK\tabuse@example.com\n7.7.7.7,2026-12-27\n8.8.8.8 25\n").Ranges;
        Assert.Equal(["1.2.3.4", "5.6.0.0/16", "156.225.1.0-156.225.1.255", "7.7.7.7", "8.8.8.8"], ranges.Select(r => r.Text));
        Assert.Throws<InvalidDataException>(() => BlocklistParser.Plain("<html>\n<body>\n1.2.3.4\n</html>"));
        Assert.Throws<InvalidDataException>(() => BlocklistParser.Plain("# nothing"));
    }

    [Fact]
    public void NeighboursAreJoinedAndExceptionsCutOut()
    {
        var joined = BlocklistParser.ToBlock([Range("1.2.1.0/24"), Range("1.2.0.0/24"), Range("1.2.0.128/25"), Range("2a06::/32")], []);
        Assert.Equal(["1.2.0.0-1.2.1.255", "2a06::/32"], joined.Select(r => r.Text));

        var cut = BlocklistParser.ToBlock([Range("1.2.0.0/24")], [Range("1.2.0.5")]);
        Assert.Equal(["1.2.0.0-1.2.0.4", "1.2.0.6-1.2.0.255"], cut.Select(r => r.Text));
        Assert.Equal(["1.2.0.1-1.2.0.255"], BlocklistParser.ToBlock([Range("1.2.0.0/24")], [Range("1.2.0.0")]).Select(r => r.Text));
        Assert.Empty(BlocklistParser.ToBlock([Range("1.2.0.0/24")], [Range("1.0.0.0/8")]));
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
                return fail ? throw new HttpRequestException("No network.") : Task.FromResult(url.Contains("v4", StringComparison.Ordinal) ? List("1.10.16.0/20", "1.19.0.0/16") : List(V6));
            },
            lists => applied.Add(lists.Sum(l => l.Ranges.Count)));

        async Task<BlocklistState?> Tick(DateTime at) => await keeper.TickAsync(at, CancellationToken.None) is { } states ? states.GetValueOrDefault("drop") ?? new BlocklistState() : null;

        await Tick(Now);
        await Tick(Now);
        Assert.Equal(0, fetches);              // off: the publisher is never asked
        Assert.Equal([0], applied);            // and what an earlier run left is removed, once

        store.SetEnabled("drop", true);
        Assert.Equal(3, (await Tick(Now))!.Ranges);
        Assert.Null(await Tick(Now.AddHours(23)));
        Assert.Equal(2, fetches);
        Assert.Equal([0, 3], applied);

        store.ChangeExceptions("1.10.16.0/20", add: true);
        await Tick(Now.AddHours(23));
        Assert.Equal([0, 3, 2], applied);
        Assert.Equal(2, fetches);

        // A failed update keeps the last list, and is tried again after an hour, not at once.
        fail = true;
        Assert.Equal("No network.", (await Tick(Now.AddHours(25)))!.Error);
        await Tick(Now.AddHours(25.5));
        Assert.Equal(3, fetches);
        Assert.Equal([0, 3, 2], applied);

        await Tick(Now.AddDays(15));
        Assert.Equal([0, 3, 2, 0], applied);   // too old to go on blocking

        fail = false;
        await Tick(Now.AddDays(15).AddHours(2));
        Assert.Equal([0, 3, 2, 0, 2], applied);
        store.SetEnabled("drop", false);
        await Tick(Now.AddDays(15).AddHours(2));
        Assert.Equal(0, applied[^1]);
        Assert.Empty(store.States());
    }

    [Fact]
    public async Task AListItsPublisherNoLongerKeepsUpIsNotUsed()
    {
        var store = new BlocklistStore(_dir);
        store.SetEnabled("feodo", true);
        var issued = Now.AddDays(-30);
        var applied = -1;
        var keeper = new BlocklistKeeper(store, (_, _) => Task.FromResult($"# Last updated: {issued:yyyy-MM-dd HH:mm:ss} UTC #\n50.16.16.211\n# END 1 entries\n"), l => applied = l.Count);
        await keeper.TickAsync(Now, CancellationToken.None);
        Assert.Equal(0, applied);
        issued = Now;
        await keeper.TickAsync(Now.AddHours(6), CancellationToken.None);
        Assert.Equal(1, applied);
    }

    [Fact]
    public async Task CloudflareIsCutOutOfAList()
    {
        var store = new BlocklistStore(_dir);
        store.SetEnabled("drop", true);
        List<AddressRange> applied = [];
        await new BlocklistKeeper(store, (url, _) => Task.FromResult(url.Contains("v4", StringComparison.Ordinal) ? List("172.64.0.0/12", "104.16.5.0/24") : List(V6)),
            l => applied = [.. l.SelectMany(x => x.Ranges)]).TickAsync(Now, CancellationToken.None);
        Assert.Contains(applied, r => r.Text == "172.72.0.0-172.79.255.255");
        Assert.DoesNotContain(applied, SharedAddresses.Contain);
    }

    [Fact]
    public async Task ADamagedListIsNotAppliedAndIsFetchedAgain()
    {
        var store = new BlocklistStore(_dir);
        store.SetEnabled("drop", true);
        Task<string> Fetch(string url, CancellationToken token) => Task.FromResult(url.Contains("v4", StringComparison.Ordinal) ? List("1.10.16.0/20") : List(V6));
        await new BlocklistKeeper(store, Fetch, _ => { }).TickAsync(Now, CancellationToken.None);
        File.WriteAllText(store.ListPath("drop", 0), "damaged");

        var applied = -1;
        var restarted = new BlocklistKeeper(store, Fetch, l => applied = l.Sum(x => x.Ranges.Count));
        await restarted.TickAsync(Now.AddMinutes(1), CancellationToken.None);
        Assert.Equal(0, applied);
        await restarted.TickAsync(Now.AddHours(1), CancellationToken.None);
        Assert.Equal(2, applied);
    }

    [Fact]
    public async Task OwnListsAreUsedNextToTheBuiltInOnes()
    {
        var store = new BlocklistStore(_dir);
        store.AddList("https://lists.example.com/block.txt?key=secret", inboundOnly: true);
        store.AddList(@"C:\Lists\mine.txt", inboundOnly: false);
        IReadOnlyList<BlocklistPart> applied = [];
        var keeper = new BlocklistKeeper(store, (l, _) => l.StartsWith("https", StringComparison.Ordinal) ? Task.FromResult("1.2.3.4") : throw new FileNotFoundException(), l => applied = l);
        var states = (await keeper.TickAsync(Now, CancellationToken.None))!;
        var part = Assert.Single(applied);
        Assert.True(part.InboundOnly);
        Assert.Equal("lists.example.com", part.Name);
        Assert.Equal("The file was not found.", states.Values.Single(s => s.Error is not null).Error);   // one broken list does not stop the others

        // Only administrators see what may be a key.
        Assert.DoesNotContain(store.Info(full: false).Lists, l => l.Location?.Contains("secret", StringComparison.Ordinal) == true);
        Assert.Contains(store.Info(full: true).Lists, l => l.Location?.Contains("secret", StringComparison.Ordinal) == true);
        store.RemoveList(part.Id);
        Assert.Single(store.Settings().Custom!);
        Assert.Throws<ArgumentException>(() => store.RemoveList("nothing"));
    }

    [Theory]
    [InlineData("https://lists.example.com/a.txt", true)]
    [InlineData(@"D:\Lists\a.txt", true)]
    [InlineData("http://lists.example.com/a.txt", false)]
    [InlineData("https://user:pass@lists.example.com/a.txt", false)]
    [InlineData("file:///C:/a.txt", false)]
    [InlineData(@"\\server\share\a.txt", false)]
    [InlineData("a.txt", false)]
    [InlineData("", false)]
    public void OwnListsComeFromHttpsOrThisPc(string location, bool good) => Assert.Equal(good, BlocklistSource.Problem(location) is null);

    [Fact]
    public void TheFirstVersionsSettingIsKept()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(Path.Combine(_dir, "settings.json"), """{"enabled":true,"exceptions":["1.2.3.4"]}""");
        var settings = new BlocklistStore(_dir).Settings();
        Assert.Equal("drop", Assert.Single(settings.On!));
        Assert.Equal("1.2.3.4", Assert.Single(settings.Exceptions!));
    }

    [Fact]
    public void TheApiChangesItForThoseWhoMay()
    {
        var store = new BlocklistStore(_dir);
        var handler = new ApiHandler(null!) { Blocklist = store };
        Assert.All(handler.Handle(new ApiRequest { Op = ApiOps.Blocklist }, ClientRights.ReadOnly).Blocklist!.Lists, l => Assert.False(l.On));   // all off by default
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist, Enabled = true }, ClientRights.ReadOnly).Ok);
        Assert.True(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist, Enabled = true }, ClientRights.Administrator).Ok);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist, Enabled = true, Name = "other" }, ClientRights.Administrator).Ok);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist, Addresses = "example.com", Action = "add" }, ClientRights.Administrator).Ok);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist }, ClientRights.Administrator).Ok);

        Assert.True(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist, Addresses = "1.2.3.4,1.2.4.0/24", Action = "add" }, ClientRights.Administrator).Ok);
        Assert.True(handler.Handle(new ApiRequest { Op = ApiOps.SetBlocklist, Addresses = "1.2.3.4", Action = "remove" }, ClientRights.Administrator).Ok);
        Assert.Equal("1.2.4.0/24", Assert.Single(store.Settings().Exceptions!));
        Assert.Equal("drop", Assert.Single(store.Settings().On!));

        // The service reads what it is told to read: only an administrator says where.
        var own = new ApiRequest { Op = ApiOps.SetBlocklist, Name = "https://lists.example.com/a.txt", Action = "addList", Direction = "in" };
        Assert.Equal(ApiOps.ApprovalRequired, handler.Handle(own, ClientRights.CrioFireApp).Code);
        Assert.True(handler.Handle(own, ClientRights.Administrator).Ok);
        Assert.True(Assert.Single(store.Settings().Custom!).InboundOnly);
    }

    [Fact]
    public void BlockedThreatsHaveAReasonOfTheirOwn()
    {
        Assert.Equal(FilterKind.Blocklist, FilterDescriptions.Classify(FilterDescriptions.Blocklist("drop")).Kind);
        Assert.Equal(FilterKind.Offender, FilterDescriptions.Classify(FilterDescriptions.Offender).Kind);
        Assert.Equal("Threat blocklist", TrafficItem.BlockedLabel(nameof(FilterKind.Blocklist)));
        Assert.Contains("threats", TrafficQuery.WhyGroups);
    }

    [Fact]
    public void TheCommandLineKnowsTheBlocklist()
    {
        Assert.Equal(CommandKind.Blocklist, CommandLine.Parse(["blocklist"], out _).Kind);
        Assert.Equal("on", CommandLine.Parse(["blocklist", "on"], out _).UpdateAction);
        Assert.Equal("feodo", CommandLine.Parse(["blocklist", "off", "feodo"], out _).FilePath);
        Assert.Equal("1.2.3.4", CommandLine.Parse(["blocklist", "except", "1.2.3.4"], out _).FilePath);
        Assert.Equal(TrafficDirection.Inbound, CommandLine.Parse(["blocklist", "add", "https://a.example/b", "--in"], out _).Direction);
        Assert.Equal(CommandKind.Help, CommandLine.Parse(["blocklist", "maybe"], out var error).Kind);
        Assert.NotNull(error);
    }
}
