using System.Net;
using CrioFire.Cli;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.Tests;

/// <summary>Attack protection: which log entries count, when an address is blocked, and when it is let in again.</summary>
public sealed class OffenderTests : IDisposable
{
    private static readonly DateTime Now = new(2026, 12, 27, 12, 0, 0, DateTimeKind.Utc);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "criofire-offenders-" + Guid.NewGuid().ToString("N"));

    public OffenderTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string Event(string provider, int id, string data) =>
        $"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/><EventID Qualifiers="1">{id}</EventID></System><EventData>{data}</EventData></Event>""";

    private const string Security = "Microsoft-Windows-Security-Auditing";
    private const string Rdp = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS";

    [Theory]
    [InlineData(Security, 4625, """<Data Name="TargetUserName">admin</Data><Data Name="LogonType">3</Data><Data Name="IpAddress">203.0.113.5</Data>""", "203.0.113.5", "Windows")]
    [InlineData(Security, 4625, """<Data Name="LogonType">10</Data><Data Name="IpAddress">::ffff:203.0.113.5</Data>""", "203.0.113.5", "Remote Desktop")]
    [InlineData(Security, 4625, """<Data Name="TargetUserName">203.0.113.9</Data><Data Name="IpAddress">-</Data>""", null, null)]
    [InlineData(Security, 4624, """<Data Name="IpAddress">203.0.113.5</Data>""", null, null)]
    [InlineData("Somebody else", 4625, """<Data Name="IpAddress">203.0.113.5</Data>""", null, null)]
    [InlineData(Rdp, 140, """<Data Name="IPString">203.0.113.6</Data>""", "203.0.113.6", "Remote Desktop")]
    [InlineData("OpenSSH", 4, """<Data Name="process">sshd</Data><Data Name="payload">Failed password for root from 203.0.113.7 port 5555 ssh2</Data>""", "203.0.113.7", "SSH")]
    [InlineData("OpenSSH", 4, """<Data Name="process">sshd</Data><Data Name="payload">Accepted password for root from 203.0.113.7 port 5555 ssh2</Data>""", null, null)]
    [InlineData("MSSQLSERVER", 18456, """<Data>sa</Data><Data> Reason: Password did not match.</Data><Data> [CLIENT: 203.0.113.8]</Data>""", "203.0.113.8", "SQL Server")]
    [InlineData("MSSQL$WEB", 18456, """<Data>sa</Data><Data> Reason.</Data><Data> [CLIENT: &lt;local machine&gt;]</Data>""", null, null)]
    [InlineData("MSExchangeFrontEndTransport", 1035, """<Data>LogonDenied</Data><Data>Client Frontend MAIL</Data><Data>Login</Data><Data>203.0.113.9</Data>""", "203.0.113.9", "Mail")]
    [InlineData("MSExchangeTransport", 1035, """<Data>UnexpectedExchangeAuthBlob</Data><Data>Default</Data><Data>ExchangeAuth</Data><Data>203.0.113.9</Data>""", null, null)]
    public void FailedSignInsAreFoundInTheEventLogs(string provider, int id, string data, string? address, string? target)
    {
        var failure = SignInFailure.Parse(Event(provider, id, data));
        Assert.Equal(address, failure?.Address.ToString());
        Assert.Equal(target, failure?.Target);
    }

    [Fact]
    public void AUserNameCannotHaveSomebodyElseBlocked()
    {
        var ssh = SignInFailure.Parse(Event("OpenSSH", 4, """<Data Name="payload">Failed password for invalid user x from 8.8.8.8 port 22 ssh2 from 203.0.113.7 port 5555 ssh2</Data>"""));
        Assert.Equal("203.0.113.7", ssh!.Address.ToString());
        var sql = SignInFailure.Parse(Event("MSSQLSERVER", 18456, """<Data>x [CLIENT: 8.8.8.8]</Data><Data> Reason.</Data><Data> [CLIENT: 203.0.113.8]</Data>"""));
        Assert.Equal("203.0.113.8", sql!.Address.ToString());
        Assert.Null(SignInFailure.Parse("not xml"));
        Assert.Null(MailLogs.Parse("[2026.12.27] 12:00:00.123 [203.0.113.5][1] cmd: EHLO 12:00:00 [8.8.8.8][1] rsp: 535 Authentication failed"));
        Assert.Null(MailLogs.Parse("\"SMTPD\"\t4120\t37\t\"2026-12-27 12:00:00.123\"\t\"203.0.113.5\"\t\"RECEIVED: SENT: 535 \""));
    }

    [Theory]
    [InlineData("\"SMTPD\"\t4120\t37\t\"2026-12-27 12:00:00.123\"\t\"203.0.113.5\"\t\"SENT: 535 Authentication failed. Restarting authentication process.\"")]
    [InlineData("\"POP3D\"\t4120\t37\t\"2026-12-27 12:00:00.123\"\t\"203.0.113.5\"\t\"SENT: -ERR Invalid user name or password.\"")]
    [InlineData("\"IMAPD\"\t4120\t37\t\"2026-12-27 12:00:00.123\"\t\"203.0.113.5\"\t\"SENT: A01 NO Invalid user name or password.\"")]
    [InlineData("[2026.01.21] 00:06:28.942 [203.0.113.5][19826035] rsp: 535 Authentication failed")]
    [InlineData("08:34:54 [203.0.113.5][34836979] rsp: 535 Authentication failed")]
    [InlineData("09/01/20 00:00:19\tSMTP-IN\t6468E5679CDC4F53AFB8064FA9FA29E6.MAI\t2816\t203.0.113.5\tAUTH\tdmNjMjAxOQ==\t535 Invalid Username or Password\t34\t14\tuser.name@domain.com")]
    public void FailedSignInsAreFoundInMailServersLogs(string line) => Assert.Equal("203.0.113.5", MailLogs.Parse(line)?.Address.ToString());

    [Theory]
    [InlineData("\"SMTPD\"\t4120\t37\t\"2026-12-27 12:00:00.123\"\t\"203.0.113.5\"\t\"SENT: 235 authenticated.\"")]
    [InlineData("[2026.01.21] 00:06:28.942 [203.0.113.5][19826035] rsp: 250 OK")]
    [InlineData("10/21/20 00:00:52\tSMTP-IN\tABDE.MAI\t1748\t203.0.113.5\tQUIT\tQUIT\t221 Service closing TLS SSL")]
    [InlineData("")]
    public void OtherLinesAreNot(string line) => Assert.Null(MailLogs.Parse(line));

    [Fact]
    public void ALogIsFollowedFromNowOnAndIntoTheNextFile()
    {
        var first = Path.Combine(_dir, "a-1.log");
        File.WriteAllText(first, "old\r\n");
        File.SetCreationTimeUtc(first, Now.AddDays(-1));
        var tail = new LogTail(_dir, "a-*.log");
        Assert.Empty(tail.Read(Now));
        File.AppendAllText(first, "one\r\ntw");
        Assert.Equal("one", Assert.Single(tail.Read(Now)));
        File.AppendAllText(first, "o\r\n");
        Assert.Equal("two", Assert.Single(tail.Read(Now)));
        Assert.Empty(tail.Read(Now));

        File.WriteAllText(Path.Combine(_dir, "a-2.log"), "three\n");
        Assert.Equal("three", Assert.Single(tail.Read(Now.AddMinutes(1))));
        File.WriteAllText(first, "x\n");   // started over
        Assert.Equal("x", Assert.Single(tail.Read(Now.AddMinutes(1))));
        Assert.Empty(new LogTail(Path.Combine(_dir, "nowhere"), "*.log").Read(Now));
    }

    [Fact]
    public void TooManyFailuresInTheTimeBlock()
    {
        var tracker = new OffenderTracker();
        var settings = new OffenderSettings(true, Failures: 3, Minutes: 10, Hours: 2);
        var failure = new SignInFailure(IPAddress.Parse("203.0.113.5"), "Mail");
        Assert.Null(tracker.Observe(failure, settings, Now));
        Assert.Null(tracker.Observe(failure, settings, Now.AddMinutes(1)));
        Assert.Null(tracker.Observe(failure, settings, Now.AddMinutes(10.5)));   // the first one is too long ago
        var offender = tracker.Observe(failure, settings, Now.AddMinutes(10.6))!;
        Assert.Equal("203.0.113.5", offender.Address);
        Assert.Equal(Now.AddMinutes(10.6).AddHours(2), offender.UntilUtc);

        // Never one's own network; and an IPv6 attacker's whole network, not one of its addresses.
        for (var i = 0; i < 5; i++)
        {
            Assert.Null(tracker.Observe(new SignInFailure(IPAddress.Parse("192.168.1.5"), "Windows"), settings, Now));
            Assert.Null(tracker.Observe(new SignInFailure(IPAddress.Loopback, "Windows"), settings, Now));
        }

        Assert.Null(tracker.Observe(new SignInFailure(IPAddress.Parse("2a06:1:2:3::1"), "SSH"), settings, Now));
        Assert.Null(tracker.Observe(new SignInFailure(IPAddress.Parse("2a06:1:2:3::2"), "SSH"), settings, Now));
        Assert.Equal("2a06:1:2:3::/64", tracker.Observe(new SignInFailure(IPAddress.Parse("2a06:1:2:3:9::"), "SSH"), settings, Now)!.Address);

        tracker.Observe(failure, settings, Now);
        tracker.Forget(Now);
        Assert.Equal(0, tracker.Tracked);
    }

    [Fact]
    public void OffendersAreBlockedUntilTheirTimeIsUpOrSomeoneLetsThemIn()
    {
        var store = new OffenderStore(_dir);
        store.Save(new OffenderSettings(true, Failures: 3, Minutes: 10, Hours: 1));
        List<AddressRange> exceptions = [];
        var applied = new List<int>();
        var keeper = new OffenderKeeper(store, () => exceptions, r => applied.Add(r.Count));
        SignInFailure[] Attack(string from) => [.. Enumerable.Repeat(new SignInFailure(IPAddress.Parse(from), "Mail"), 3)];

        Assert.Empty(keeper.Tick([], Now));
        Assert.Equal(2, keeper.Tick([.. Attack("203.0.113.5"), .. Attack("203.0.113.99")], Now).Count);
        Assert.Empty(keeper.Tick(Attack("203.0.113.5"), Now));   // already blocked
        Assert.Equal([0, 2], applied);

        Assert.Equal(1, store.Unblock("203.0.113.99"));
        Assert.Equal(0, store.Unblock("203.0.113.99"));
        keeper.Tick([], Now);
        Assert.Equal([0, 2, 1], applied);

        AddressRange.TryParse("203.0.113.0/24", out var trusted);
        exceptions.Add(trusted!);
        keeper.Tick(Attack("203.0.113.6"), Now);
        Assert.Equal([0, 2, 1, 0], applied);
        exceptions.Clear();

        keeper.Tick(Attack("203.0.113.7"), Now);
        var restarted = new OffenderKeeper(store, () => exceptions, r => applied.Add(r.Count));
        restarted.Tick([], Now.AddMinutes(59));
        Assert.Equal(1, applied[^1]);   // kept across a restart
        restarted.Tick([], Now.AddMinutes(61));
        Assert.Equal(0, applied[^1]);

        restarted.Tick(Attack("203.0.113.8"), Now);
        store.Save(store.Settings() with { Enabled = false });
        restarted.Tick(Attack("203.0.113.9"), Now);
        Assert.Equal(0, applied[^1]);
        Assert.Empty(store.Blocked());
    }

    [Fact]
    public void TheApiAndTheCommandLineChangeIt()
    {
        var store = new OffenderStore(_dir);
        var handler = new ApiHandler(null!) { Offenders = store };
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.Offenders }, ClientRights.ReadOnly).Offenders!.Settings.Enabled);   // off by default
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetOffenders, Enabled = true }, ClientRights.ReadOnly).Ok);
        Assert.True(handler.Handle(new ApiRequest { Op = ApiOps.SetOffenders, Enabled = true }, ClientRights.Administrator).Offenders!.Settings.Enabled);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetOffenders, OffenderSettings = new OffenderSettings(true, Failures: 1) }, ClientRights.Administrator).Ok);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetOffenders, OffenderSettings = new OffenderSettings(true, MailLogs: @"\\server\logs") }, ClientRights.Administrator).Ok);
        Assert.Equal(0, handler.Handle(new ApiRequest { Op = ApiOps.SetOffenders, Addresses = "203.0.113.5" }, ClientRights.Administrator).Count);

        var command = CommandLine.Parse(["offenders", "on", "--failures", "5", "--hours", "48", "--mail-logs", @"D:\Mail\Logs"], out var error);
        Assert.Null(error);
        Assert.Equal("on", command.UpdateAction);
        Assert.Equal(5, command.OffenderFailures);
        Assert.Equal(48, command.OffenderHours);
        Assert.Equal(@"D:\Mail\Logs", command.MailLogs);
        Assert.Equal("203.0.113.5", CommandLine.Parse(["offenders", "unblock", "203.0.113.5"], out _).FilePath);
        Assert.Equal(CommandKind.Help, CommandLine.Parse(["offenders", "--failures", "many"], out error).Kind);
        Assert.NotNull(error);
    }
}
