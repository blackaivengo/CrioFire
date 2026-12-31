using System.Net;
using System.Net.Sockets;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.Tests;

public sealed class StayConnectedTests : IDisposable
{
    private static readonly DateTime Now = new(2027, 1, 2, 12, 0, 0, DateTimeKind.Utc);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "criofire-connected-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private static string SignIn(int session, string address) =>
        $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-TerminalServices-LocalSessionManager'/><EventID>25</EventID></System>"
        + $"<UserData><EventXML xmlns='Event_NS'><User>PC\\Admin</User><SessionID>{session}</SessionID><Address>{address}</Address></EventXML></UserData></Event>";

    private static LiveConnection Open(int port, string remote, string program = @"C:\Windows\System32\svchost.exe") =>
        new(ProtocolType.Tcp, new IPEndPoint(IPAddress.Parse("192.0.2.1"), port), new IPEndPoint(IPAddress.Parse(remote), 50000), "Established", 1000, program);

    private static RemoteCaller From(string address, params int[] ports) => new(IPAddress.Parse(address), ports.Length == 0 ? [3389] : ports, "Remote Desktop");

    private static StayConnectedSettings Kept(params string[] addresses) =>
        addresses.Reverse().Aggregate(new StayConnectedSettings(), (s, a) => StayConnected.Note(s, From(a), null, Now));

    private static string[] Addresses(StayConnectedSettings s) => [.. (s.Kept ?? []).Select(k => k.Address)];

    [Fact]
    public void FindsWhereASessionComesFrom()
    {
        // Latest first: the session was somebody else's before, and others are there too.
        string[] log = [SignIn(3, "203.0.113.9"), SignIn(2, "100.96.1.2"), SignIn(2, "203.0.113.5"), SignIn(1, "LOCAL"), "<broken"];
        LiveConnection[] open = [Open(33898, "100.96.1.2"), Open(443, "100.96.1.2", "System"), Open(445, "100.96.1.2"), Open(33898, "203.0.113.9")];
        var caller = StayConnected.FromSession(2, log, open, usual: 33898);
        Assert.Equal("100.96.1.2", caller.Address!.ToString());
        Assert.Equal(33898, Assert.Single(caller.Ports));

        // Reached on another port than the one that is set: both.
        Assert.Equal("3389,33898", string.Join(',', StayConnected.FromSession(2, log, open, usual: 3389).Ports));

        // From afar, but nobody knows from where.
        Assert.Null(StayConnected.FromSession(1, log, open, 3389).Address);
        Assert.Null(StayConnected.FromSession(7, log, open, 3389).Address);

        var ssh = StayConnected.FromSsh("203.0.113.5 51000 192.0.2.1 2222")!;
        Assert.Equal(("203.0.113.5", 2222, "SSH"), (ssh.Address!.ToString(), ssh.Ports[0], ssh.How));
        Assert.Null(StayConnected.FromSsh(null));
        Assert.Null(StayConnected.FromSsh("nonsense"));
    }

    [Fact]
    public void TheLatestStayAndAnIPv6PcKeepsItsNetwork()
    {
        var s = Kept("203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5");
        s = StayConnected.Note(s, From("2001:db9:1:2:3:4:5:6"), "PC\\Admin", Now);
        Assert.Equal(["2001:db9:1:2::/64", "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"], Addresses(s));
        Assert.Equal("203.0.113.3", Addresses(StayConnected.Note(s, From("::ffff:203.0.113.3"), null, Now))[0]);

        Assert.Empty(Addresses(StayConnected.Note(new StayConnectedSettings(), From("127.0.0.1"), null, Now)));
        Assert.Empty(Addresses(StayConnected.Note(new StayConnectedSettings(On: false), From("203.0.113.1"), null, Now)));
        Assert.Empty(Addresses(StayConnected.Note(new StayConnectedSettings(), new RemoteCaller(null, [], "Remote Desktop"), null, Now)));
    }

    [Fact]
    public void ABlockThatAimsAtAnIntruderWinsButNotOneOfEverybody()
    {
        var s = Kept("203.0.113.5", "198.51.100.7");
        string[] After(string blocked, string? own)
        {
            Assert.True(AddressRange.TryParseList(blocked, out var ranges, out _));
            return Addresses(StayConnected.GiveUp(s, ranges, own is null ? null : IPAddress.Parse(own)));
        }

        Assert.Equal(["203.0.113.5"], After("198.51.100.7", "203.0.113.5"));
        Assert.Equal(["203.0.113.5"], After("198.51.100.0/24", null));
        Assert.Equal(["203.0.113.5", "198.51.100.7"], After("0.0.0.0/0", "203.0.113.5"));                   // everybody, themselves too
        Assert.Equal(["203.0.113.5", "198.51.100.7"], After("192.169.0.0-223.255.255.255", null));
        Assert.Equal(["203.0.113.5", "198.51.100.7"], After("203.0.113.5", "203.0.113.5"));                  // one's own by mistake
    }

    [Fact]
    public void AnAddressNobodyUsesIsForgottenAPrivateOneIsNot()
    {
        var s = Kept("203.0.113.5", "198.51.100.7", "100.96.1.2");
        var later = Now + StayConnected.Forgotten - TimeSpan.FromDays(1);
        Assert.Equal(s, StayConnected.Look(s, [], Now.AddMinutes(5)));
        s = StayConnected.Look(s, [Open(3389, "203.0.113.5"), Open(80, "198.51.100.7")], later);
        Assert.Equal(["203.0.113.5", "100.96.1.2"], Addresses(StayConnected.Look(s, [], later.AddDays(2))));
    }

    [Fact]
    public void PanicIsRefusedWhenTheConnectionCannotBeKept()
    {
        var store = new StayConnectedStore(_dir);
        var handler = new ApiHandler(null!) { StayConnected = new StayConnectedKeeper(store, _ => throw new IOException("No log.")) };
        var response = handler.Handle(new ApiRequest { Op = ApiOps.Panic, Action = "block" }, canWrite: true);
        Assert.False(response.Ok);
        Assert.Contains("your own connection", response.Error, StringComparison.Ordinal);

        static bool Everyone(string action, string direction, string? addresses, string? ports = null, string op = ApiOps.AddNetRule) =>
            ApiHandler.BlocksEveryone(new ApiRequest { Op = op, Action = action, Direction = direction, Addresses = addresses, Ports = ports });
        Assert.True(Everyone("block", "in", "0.0.0.0/0"));
        Assert.True(Everyone("block", "both", null));
        Assert.True(Everyone("block", "in", null, "3000-4000"));
        Assert.True(Everyone("block", "in", "0.0.0.0/0", op: ApiOps.SetOffenders));
        Assert.False(Everyone("allow", "in", null));
        Assert.False(Everyone("block", "out", null));
        Assert.False(Everyone("block", "in", "203.0.113.5"));
        Assert.False(Everyone("block", "in", null, "80,443"));

        store.Save(Kept("203.0.113.5"));
        Assert.Equal("203.0.113.5", Assert.Single(new StayConnectedKeeper(store, _ => null).Wanted()).Address);
        Assert.Equal((FilterKind.StayConnected, null), FilterDescriptions.Classify(FilterDescriptions.StayConnected));
        Assert.Contains("locks themselves out", ApprovalText.Describe(new ApiRequest { Op = ApiOps.SetStayConnected, Enabled = false }), StringComparison.Ordinal);
    }
}
