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
    [InlineData("MSExchangeFrontEndTransport", 1035, """<Data>LogonDenied</Data><Data>Client Frontend MAIL</Data><Data>Login</Data><Data>203.0.113.9</Data>""", "203.0.113.9", "Exchange")]
    [InlineData("MSExchangeTransport", 1035, """<Data>UnexpectedExchangeAuthBlob</Data><Data>Default</Data><Data>ExchangeAuth</Data><Data>203.0.113.9</Data>""", null, null)]
    public void FailedSignInsAreFoundInTheEventLogs(string provider, int id, string data, string? address, string? target)
    {
        var failure = SignInFailure.Parse(Event(provider, id, data));
        Assert.Equal(address, failure?.Address.ToString());
        Assert.Equal(target, failure?.Target);
    }

    private static OffenderKeeper Keeper(OffenderStore store, string exceptions, List<string> blocked) => new(store,
        () => AddressRange.TryParseList(exceptions, out var r, out _) ? r : [],
        (signIns, _) =>
        {
            blocked.Clear();
            blocked.AddRange(signIns.SelectMany(r => new[] { r.Low.ToString(), r.High.ToString() }));
        });

    [Fact]
    public void AWholeNetworkIsBlockedAfterSeveralOfItsAddresses()
    {
        var store = new OffenderStore(_dir);
        store.Save(new OffenderSettings(Enabled: true, Failures: 2));
        List<string> blocked = [];
        var keeper = Keeper(store, "198.51.100.200", blocked);
        SignInFailure[] Fail(string address) => [new(IPAddress.Parse(address), "SSH"), new(IPAddress.Parse(address), "SSH")];
        for (var i = 1; i < OffenderKeeper.NetworkAfter; i++)
        {
            Assert.Single(keeper.Tick(Fail($"203.0.113.{i}"), Now));
            Assert.Single(keeper.Tick(Fail($"198.51.100.{i}"), Now));
        }

        var added = keeper.Tick(Fail("203.0.113.99"), Now.AddHours(1));
        Assert.Equal(["203.0.113.99", "203.0.113.0/24"], added.Select(o => o.Address));
        Assert.Equal(Now.AddHours(25), added[1].UntilUtc);
        Assert.Contains("203.0.113.255", blocked);
        Assert.Single(keeper.Tick(Fail("198.51.100.99"), Now.AddHours(1)));                  // an exception is in that network

        // It comes back after a day: until someone unblocks it.
        Assert.Null(keeper.Tick(Fail("203.0.113.50"), Now.AddHours(30)).Single(o => o.Address == "203.0.113.0/24").UntilUtc);
        store.Unblock("203.0.113.0/24");
        Assert.DoesNotContain(store.All(), o => o.Address.StartsWith("203.", StringComparison.Ordinal));
        Assert.Equal("2001:db8:1::/48", OffenderKeeper.NetworkOf("2001:db8:1:2::/64"));
        Assert.Null(OffenderKeeper.NetworkOf("203.0.113.0/24"));
    }

    [Fact]
    public void OneFailureIsEnoughOnAnAccountThatManyAttack()
    {
        var store = new OffenderStore(_dir);
        store.Save(new OffenderSettings(Enabled: true, Networks: false));
        var keeper = Keeper(store, string.Empty, []);
        SignInFailure Fail(int i, string account) => new(IPAddress.Parse($"203.0.{i}.5"), "MailEnable") { Account = account };
        for (var i = 1; i < TargetedAccounts.Attackers; i++)
        {
            Assert.Empty(keeper.Tick([Fail(i, i % 2 == 0 ? "info@example.com" : "INFO")], Now));
        }

        Assert.Equal("203.0.40.5", keeper.Tick([Fail(40, "info")], Now).Single().Address);
        Assert.Empty(keeper.Tick([Fail(41, "someone.else")], Now));
        Assert.Empty(keeper.Tick([Fail(42, "info")], Now.AddDays(2)));                       // the attack is over
        for (var i = 1; i < TargetedAccounts.Attackers; i++)
        {
            Assert.Empty(keeper.Tick([Fail(100 + i, string.Empty)], Now.AddDays(4)));        // the server did not say whose account
            Assert.Empty(keeper.Tick([Fail(100 + i, string.Empty) with { Target = RemoteDesktop.Name }], Now.AddDays(4)));
        }

        Assert.Single(keeper.Tick([Fail(150, string.Empty)], Now.AddDays(4)));
        Assert.Empty(keeper.Tick([Fail(151, string.Empty) with { Target = RemoteDesktop.Name }], Now.AddDays(4)));
        store.Save(store.Settings() with { Accounts = false });
        Assert.Empty(keeper.Tick([.. Enumerable.Range(50, 15).Select(i => Fail(i, "sales"))], Now.AddDays(2)));
    }

    [Fact]
    public void TheAccountIsReadFromTheLogs()
    {
        Assert.Equal("user.name@domain.com", MailLogs.Parse("09/01/20 00:00:19\tSMTP-IN\t6468.MAI\t2816\t203.0.113.5\tAUTH\tdmNj\t535 Invalid Username or Password\t34\t14\tuser.name@domain.com")!.Account);
        Assert.Equal("user@example.com", MailLogs.Parse("12/28/26 00:06:56\tIMAP-IN\t\t3520\t203.0.113.5\tLOGIN\tLOGIN user@example.com **********\t4 NO LOGIN Failed - Invalid username or password.\t51\t39\t\t")!.Account);
        Assert.Null(MailLogs.Parse("12/28/26 00:06:54\tIMAP-IN\t\t3520\t203.0.113.5\tAUTHENTICATE\tc2VjcmV0\t2 NO AUTHENTICATE LOGIN failed - Invalid username or password.\t64\t0\texample.com\t")!.Account);
        Assert.Equal("admin", SignInFailure.Parse(Event(Security, 4625, """<Data Name="TargetUserName">admin</Data><Data Name="LogonType">3</Data><Data Name="IpAddress">203.0.113.5</Data>"""))!.Account);
        Assert.Equal("root", SignInFailure.Parse(Event("OpenSSH", 4, """<Data Name="payload">Failed password for invalid user root from 203.0.113.7 port 5555 ssh2</Data>"""))!.Account);
        Assert.Equal("203.0.113.5", MailLogs.Parse("12/28/26 00:06:56\tPOP-IN\t\t3520\t203.0.113.5\tPASS\tPASS **********\t-ERR Unable to log on\t51\t39")!.Address.ToString());
        Assert.Null(MailLogs.Parse("12/28/26 00:06:56\tPOP-IN\t\t3520\t203.0.113.5\tPASS\tPASS **********\t+OK\t51\t39"));
    }

    [Fact]
    public void SignInsToWebsitesAndFtpAreFoundInTheLogsOfIis()
    {
        var web = IisLog.Columns("date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken");
        static string Web(string method, string page, string status, string win32) => $"2026-12-28 12:00:00 192.0.2.1 {method} {page} - 443 - 203.0.113.5 Mozilla/5.0+(8.8.8.8) - {status} 1 {win32} 15";
        foreach (var line in new[] { Web("POST", "/wp-login.php", "200", "0"), Web("POST", "/Mondo/lang/sys/login.aspx", "302", "0"), Web("POST", "/owa/auth.owa", "302", "0"), Web("POST", "/account/sign-in", "200", "0"), Web("GET", "/private/", "401", "1326") })
        {
            Assert.Equal(("203.0.113.5", "Websites"), (IisLog.Parse(line, web, ftp: false)?.Address.ToString(), IisLog.Parse(line, web, ftp: false)?.Target));
        }

        foreach (var line in new[] { Web("GET", "/wp-login.php", "200", "0"), Web("POST", "/contact", "200", "0"), Web("POST", "/login/style.css", "200", "0"), Web("GET", "/private/", "401", "5"), Web("GET", "/private/", "401", "2148074254"), "#Software: Microsoft", "x" })
        {
            Assert.Null(IisLog.Parse(line, web, ftp: false));
        }

        // A site's own columns, also when they change in the middle; nothing from before CrioFire looked.
        var folder = Directory.CreateDirectory(Path.Combine(_dir, "FTPSVC2")).FullName;
        Directory.CreateDirectory(Path.Combine(_dir, "W3SVC1"));
        var file = Path.Combine(folder, "u_ex261228.log");
        File.WriteAllText(file, "#Software: Microsoft\n#Fields: date time c-ip cs-method sc-status\n2026-12-28 11:00:00 203.0.113.9 PASS 530\n");
        var log = new IisLog(folder, ftp: true);
        Assert.Empty(log.Read(Now));
        File.AppendAllText(file, "2026-12-28 12:00:00 203.0.113.5 PASS 530\n2026-12-28 12:00:00 203.0.113.6 PASS 230\n#Fields: date time cs-method sc-status c-ip\n2026-12-28 12:00:01 PASS 530 203.0.113.7\n");
        Assert.Equal(["203.0.113.5", "203.0.113.7"], log.Read(Now.AddSeconds(2)).Select(f => f.Address.ToString()));
        Assert.Equal((folder, true), Assert.Single(IisLog.Find(web: false, ftp: true, _dir)));
        Assert.Equal(2, IisLog.Find(web: true, ftp: true, _dir).Count);
        Assert.Empty(IisLog.Find(true, true, Path.Combine(_dir, "none")));
        Assert.False(new OffenderSettings().For(Defense.All.Single(d => d.Id == "web")).On);
        Assert.True(new OffenderSettings().For(Defense.All.Single(d => d.Id == "ftp")).On);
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
    [InlineData("12/27/26 00:10:34\tSMTP-IN\t6A60354715EE4010B3BBCA1C14137273.MAI\t1668\t203.0.113.5\tAUTH\tAUTH LOGIN\t500 Syntax error, command unrecognized.\t41\t12\t\t")]
    [InlineData("12/27/26 09:54:12\tSMTP-IN\t6A60.MAI\t1668\t203.0.113.5\tMAIL\tMAIL FROM:<info@example.com>\t551 This mail server requires authentication before sending mail from a locally hosted domain. Please reconfigure your mail client to authenticate before sending mail.\t165\t30\t\t")]
    [InlineData("12/28/26 00:06:54\tIMAP-IN\t\t3520\t203.0.113.5\tAUTHENTICATE\tc2VjcmV0\t2 NO AUTHENTICATE LOGIN failed - Invalid username or password.\t64\t0\texample.com\t")]
    [InlineData("12/28/26 00:06:56\tIMAP-IN\t\t3520\t203.0.113.5\tLOGIN\tLOGIN user@example.com **********\t4 NO LOGIN Failed - Invalid username or password.\t51\t39\t\t")]
    [InlineData("12/27/26 05:21:13\tSMTP-IN\t6A60.MAI\t1668\t203.0.113.5\tRCPT\tRCPT TO:<x@example.net>\t503 This mail server requires authentication when attempting to send to a non-local e-mail address.\t241\t30\t\t")]
    public void FailedSignInsAreFoundInMailServersLogs(string line) => Assert.Equal("203.0.113.5", MailLogs.Parse(line)?.Address.ToString());

    [Theory]
    [InlineData("\"SMTPD\"\t4120\t37\t\"2026-12-27 12:00:00.123\"\t\"203.0.113.5\"\t\"SENT: 235 authenticated.\"")]
    [InlineData("[2026.01.21] 00:06:28.942 [203.0.113.5][19826035] rsp: 250 OK")]
    [InlineData("10/21/20 00:00:52\tSMTP-IN\tABDE.MAI\t1748\t203.0.113.5\tQUIT\tQUIT\t221 Service closing TLS SSL")]
    [InlineData("12/27/26 12:21:16\tSMTP-IN\tABDE.MAI\t1748\t203.0.113.5\tRCPT\tRCPT TO:<x@example.com>\t554 The IP address of the sender (203.0.113.5) was found in a DNS blacklist database and was therefore refused.\t1\t1")]
    [InlineData("12/27/26 12:21:16\tSMTP-IN\tABDE.MAI\t1748\t203.0.113.5\tAUTH\tAUTH LOGIN\t334 VXNlcm5hbWU6\t18\t12")]
    [InlineData("12/27/26 12:21:16\tSMTP-IN\tABDE.MAI\t1748\t203.0.113.5\tUNKN\tGET / HTTP/1.1\t503 Bad sequence of commands\t30\t18")]
    [InlineData("12/28/26 00:06:51\tIMAP-IN\t\t3520\t203.0.113.5\tCAPABILITY\tCAPABILITY\t* CAPABILITY IMAP4rev1 IMAP4 AUTH=LOGIN AUTH=CRAM-MD5 IDLE\t142\t14\t\t")]
    [InlineData("12/28/26 00:06:51\tIMAP-IN\t\t3520\t203.0.113.5\tAUTHENTICATE\tx\t2 OK AUTHENTICATE CRAM-MD5.\t142\t14\t\t")]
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
    public void MailServersAreToldApart()
    {
        Assert.Equal("hMailServer", MailLogs.Parse("\"SMTPD\"\t4120\t37\t\"2026-12-27 12:00:00.123\"\t\"203.0.113.5\"\t\"SENT: 535 Authentication failed.\"")!.Target);
        Assert.Equal("SmarterMail", MailLogs.Parse("08:34:54 [203.0.113.5][34836979] rsp: 535 Authentication failed")!.Target);
        Assert.Equal("MailEnable", MailLogs.Parse("09/01/20 00:00:19\tSMTP-IN\t6468.MAI\t2816\t203.0.113.5\tAUTH\tdmNj\t535 Invalid Username or Password\t34\t14\tx")!.Target);
        Assert.All(SignInFailureTargets, t => Assert.Contains(Defense.All, d => d.Name == t));
    }

    private static readonly string[] SignInFailureTargets = ["Windows", "Remote Desktop", "SSH", "SQL Server", "Exchange", "hMailServer", "SmarterMail", "MailEnable"];

    [Fact]
    public void TooManyFailuresInTheTimeCount()
    {
        var tracker = new OffenderTracker();
        var setting = new DefenseSetting("ssh", Failures: 3, Minutes: 10);
        int? Fail(double minute, string target = "SSH") => tracker.Observe("203.0.113.5", target, setting, Now.AddMinutes(minute));
        Assert.Null(Fail(0));
        Assert.Null(Fail(1));
        Assert.Null(Fail(1, "Windows"));   // counted on its own
        Assert.Null(Fail(10.5));           // the first one is too long ago
        Assert.Equal(3, Fail(10.6));
        Assert.Null(Fail(10.7));           // starts over
        tracker.Forget(Now.AddMinutes(20));
        Assert.Equal(0, tracker.Tracked);

        // Never one's own network; and an IPv6 attacker's whole network, not one of its addresses.
        Assert.Null(OffenderTracker.Subject(IPAddress.Parse("192.168.1.5")));
        Assert.Null(OffenderTracker.Subject(IPAddress.Loopback));
        Assert.Equal("2a06:1:2:3::/64", OffenderTracker.Subject(IPAddress.Parse("2a06:1:2:3:9::"))!.Text);
    }

    private static SignInFailure[] Attack(string from, int times = 3, string target = "SSH") => [.. Enumerable.Repeat(new SignInFailure(IPAddress.Parse(from), target), times)];

    private (OffenderStore Store, OffenderKeeper Keeper, List<(int In, int Both)> Applied, List<AddressRange> Exceptions) Start(OffenderSettings? settings = null)
    {
        var store = new OffenderStore(_dir);
        if (settings is not null)
        {
            store.Save(settings);
        }

        List<AddressRange> exceptions = [];
        var applied = new List<(int, int)>();
        return (store, new OffenderKeeper(store, () => exceptions, (i, b) => applied.Add((i.Count, b.Count))), applied, exceptions);
    }

    [Fact]
    public void CloudflareIsOnlyBlockedByHand()
    {
        Assert.Equal(22, SharedAddresses.Cloudflare.Count);
        Assert.True(SharedAddresses.Contain("172.71.151.137") && SharedAddresses.Contain("104.23.0.0/24") && SharedAddresses.Contain("2606:4700:1:2::/64"));
        Assert.False(SharedAddresses.Contain("172.72.0.0") || SharedAddresses.Contain("104.28.0.0") || SharedAddresses.Contain("2606:4701::/64"));

        // Blocked by an earlier version: comes off when the service starts.
        var (store, keeper, applied, _) = Start(new OffenderSettings(true, Failures: 3));
        store.Put(new Offender("104.23.1.1", Now, null, Offender.SignInReason, 3), Now);
        store.Put(new Offender("104.23.1.2", Now, null, Offender.ThreatReason, 0, Source: Offender.Threat), Now);
        store.Put(new Offender("203.0.113.9", Now, null, Offender.SignInReason, 3), Now);
        Assert.Empty(keeper.Tick([], Now));
        Assert.Equal("203.0.113.9", Assert.Single(store.All()).Address);
        Assert.Equal((1, 0), applied[^1]);

        // Failing to sign in, five of a network, and named by a threat blocklist: nothing.
        for (var i = 1; i <= 6; i++)
        {
            Assert.Empty(keeper.Tick(Attack($"172.71.151.{i}"), Now));
        }

        store.Seen(IPAddress.Parse("172.71.151.137"), threat: true);
        Assert.Empty(keeper.Tick([], Now));
        Assert.Single(store.All());

        // By hand it works, and stays after a restart.
        store.Block("172.71.151.137", Now);
        keeper.Tick([], Now);
        Assert.Equal((1, 1), applied[^1]);
        var again = new List<int>();
        new OffenderKeeper(new OffenderStore(_dir), () => [], (_, b) => again.Add(b.Count)).Tick([], Now);
        Assert.Equal(1, Assert.Single(again));
    }

    [Fact]
    public void EachBlockIsLongerAndTheFourthStays()
    {
        var (store, keeper, applied, _) = Start(new OffenderSettings(true, Failures: 3));
        var now = Now;
        foreach (var (times, minutes) in new[] { (1, 5), (2, 30), (3, 1440) })
        {
            var blocked = Assert.Single(keeper.Tick(Attack("203.0.113.5"), now));
            Assert.Equal((times, now.AddMinutes(minutes), 3 * times), (blocked.Times, blocked.UntilUtc!.Value, blocked.Failures));
            Assert.Equal((1, 0), applied[^1]);
            Assert.Empty(keeper.Tick(Attack("203.0.113.5"), now.AddMinutes(minutes - 1)));   // still blocked
            now = now.AddMinutes(minutes);
            keeper.Tick([], now);
            Assert.Equal((0, 0), applied[^1]);   // let in again, and remembered
            Assert.False(Assert.Single(store.All()).BlockedAt(now));
        }

        var last = Assert.Single(keeper.Tick(Attack("203.0.113.5"), now));
        Assert.Equal((4, null, Now), (last.Times, last.UntilUtc, last.FirstUtc));
        keeper.Tick([], now.AddYears(5));
        Assert.Equal((1, 0), applied[^1]);

        Assert.Single(store.Unblock("203.0.113.5"));
        keeper.Tick([], now.AddYears(5));
        Assert.Equal((0, 0), applied[^1]);
        Assert.Equal(1, Assert.Single(keeper.Tick(Attack("203.0.113.5"), now.AddYears(5))).Times);   // forgiven: starts over
    }

    [Fact]
    public void SlowAttacksCountAndTheLogIsReadBackAtAStart()
    {
        string Line(DateTime utc, string address) => $"{utc.ToLocalTime().ToString("MM/dd/yy HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture)}\tSMTP-IN\tX.MAI\t1668\t{address}\tAUTH\tAUTH LOGIN\t500 Syntax error, command unrecognized.\t41\t12\t\t";
        var log = Path.Combine(_dir, "SMTP-Activity-261227.log");
        File.WriteAllLines(log, [.. Enumerable.Range(1, 12).Select(i => Line(Now.AddMinutes(-12 * i), "203.0.113.5")).Reverse(), .. Enumerable.Range(0, 12).Select(i => Line(Now.AddDays(-2).AddMinutes(i), "203.0.113.6"))]);
        SignInFailure[] Read() => [.. new LogTail(_dir, "SMTP-Activity-*.log", readBack: true).Read(Now).Select(MailLogs.Parse).OfType<SignInFailure>()];
        Assert.Equal(Now.AddMinutes(-144), Read()[0].AtUtc);

        var (store, keeper, _, _) = Start(new OffenderSettings(true));   // 10 a day for mail servers, unless set
        Assert.Equal("203.0.113.5", Assert.Single(keeper.Tick(Read(), Now)).Address);   // not .6: two days ago
        var (_, restarted, _, _) = Start();
        Assert.Empty(restarted.Tick(Read(), Now.AddMinutes(6)));                        // the same lines again: dealt with
        Assert.False(store.Find("203.0.113.5")!.BlockedAt(Now.AddMinutes(6)));

        store.Unblock("203.0.113.5");
        var (_, again, _, _) = Start();
        Assert.Empty(again.Tick(Read().Where(f => f.Address.ToString() == "203.0.113.5").Select(f => f with { AtUtc = DateTime.UtcNow.AddMinutes(-1) }), DateTime.UtcNow));   // forgiven
        Assert.Equal((10, 1440), (new OffenderSettings().For(Defense.All[6]).Failures, new OffenderSettings().For(Defense.All[6]).Minutes));
        Assert.Equal(10, new OffenderSettings().For(Defense.All[1]).Minutes);
    }

    [Fact]
    public void StepsAndDefensesAreAsSet()
    {
        var settings = new OffenderSettings(true, Failures: 3, Steps: [60]).With(new DefenseSetting("rdp", Failures: 5)).With(new DefenseSetting("ssh", On: false));
        var (_, keeper, _, _) = Start(settings);
        Assert.Empty(keeper.Tick(Attack("203.0.113.5", 9, "SSH"), Now));                       // not protected
        Assert.Empty(keeper.Tick(Attack("203.0.113.6", 4, "Remote Desktop"), Now));
        Assert.Equal("203.0.113.6", Assert.Single(keeper.Tick(Attack("203.0.113.6", 1, "Remote Desktop"), Now)).Address);
        Assert.Equal(Now.AddHours(1), Assert.Single(keeper.Tick(Attack("203.0.113.7", 3, "hMailServer"), Now)).UntilUtc);
        Assert.Null(settings.Until(2, Now));
        Assert.Null(new OffenderSettings(Steps: []).Until(1, Now));   // no steps: blocked at once until unblocked
    }

    [Fact]
    public void TheListSurvivesARestartAndExceptionsWin()
    {
        var (store, keeper, applied, exceptions) = Start(new OffenderSettings(true, Failures: 3));
        keeper.Tick([.. Attack("203.0.113.5"), .. Attack("198.51.100.9")], Now);
        store.Block("203.0.113.77", Now);
        var (again, restarted, after, _) = Start();
        restarted.Tick([], Now.AddMinutes(4));
        Assert.Equal((2, 1), after[^1]);
        restarted.Tick([], Now.AddMinutes(6));
        Assert.Equal((0, 1), after[^1]);   // blocked by hand: stays
        Assert.Equal(3, again.All().Count);

        Assert.True(AddressRange.TryParse("203.0.113.0/24", out var trusted));
        exceptions.Add(trusted!);
        keeper.Tick(Attack("203.0.113.6"), Now.AddMinutes(1));
        Assert.Equal((1, 0), applied[^1]);
        Assert.Null(store.Find("203.0.113.6"));

        store.Save(store.Settings() with { Enabled = false });
        exceptions.Clear();
        Assert.Empty(keeper.Tick(Attack("203.0.113.8"), Now.AddMinutes(1)));
        Assert.Equal((0, 1), applied[^1]);   // off: only what was blocked by hand
    }

    [Fact]
    public void AddressesFromThreatListsStay()
    {
        var (store, keeper, applied, _) = Start();   // attack protection itself is off
        var listed = IPAddress.Parse("203.0.113.40");
        store.Seen(listed, threat: true);
        store.Seen(listed, threat: true);
        store.Seen(IPAddress.Parse("203.0.113.41"), threat: false);   // not on the list: nothing to count
        store.Seen(IPAddress.Parse("192.168.1.9"), threat: true);
        keeper.Tick([], Now);
        var kept = Assert.Single(store.All());
        Assert.Equal((Offender.Threat, 2, null), (kept.Source, kept.Attempts, kept.UntilUtc));
        Assert.Equal((0, 1), applied[^1]);
        store.Save(store.Settings() with { KeepThreats = false });
        keeper.Tick([], Now);
        Assert.Equal((0, 0), applied[^1]);
    }

    [Fact]
    public void AddressesBlockedBeforeTheListExistedComeFromTheHistory()
    {
        LoggedEvent Stopped(double hoursAgo, string remote, string kind) => new(Now.AddHours(-hoursAgo), "x", "TCP", remote, "in", kind);
        LoggedEvent[] history =
        [
            Stopped(9, "203.0.113.40:5000", nameof(FilterKind.Blocklist)), Stopped(2, "203.0.113.40:5001", nameof(FilterKind.Blocklist)),
            Stopped(30, "203.0.113.41:5000", nameof(FilterKind.Offender)), Stopped(3, "203.0.113.42:5000", nameof(FilterKind.Offender)),
            Stopped(1, "203.0.113.43:5000", nameof(FilterKind.DefaultBlock)), Stopped(1, "192.168.1.5:5000", nameof(FilterKind.Blocklist)),
            Stopped(1, "203.0.113.44:5000", nameof(FilterKind.Blocklist)), Stopped(1, "203.0.113.45:5000", nameof(FilterKind.Blocklist)),
        ];
        var store = new OffenderStore(_dir);
        store.Block("203.0.113.45", Now);
        Assert.Equal(3, store.AddFromHistory(() => history, a => a == "203.0.113.44", Now));
        var threat = store.Find("203.0.113.40")!;
        Assert.Equal((Offender.Threat, null, 2, Now.AddHours(-9), Now.AddHours(-2)), (threat.Source, threat.UntilUtc, threat.Attempts, threat.FirstUtc, threat.LastUtc));
        Assert.False(store.Find("203.0.113.41")!.BlockedAt(Now));
        Assert.Equal(Now.AddHours(21), store.Find("203.0.113.42")!.UntilUtc);
        Assert.Equal(Offender.Manual, store.Find("203.0.113.45")!.Source);

        store.Unblock("203.0.113.40");
        Assert.Equal(0, new OffenderStore(_dir).AddFromHistory(() => throw new InvalidOperationException("read again"), _ => false, Now));   // only once
        Assert.Equal(3, new OffenderStore(_dir).All().Count);
    }

    [Fact]
    public void AListThatCannotBeReadIsNotWrittenOver()
    {
        var path = Path.Combine(_dir, "blocked.json");
        new OffenderStore(_dir).Block("203.0.113.5", Now);
        using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Assert.ThrowsAny<IOException>(() => new OffenderStore(_dir).All());
        }

        Assert.Single(new OffenderStore(_dir).All());
        File.WriteAllText(path, "[{\"address\":");
        Assert.Empty(new OffenderStore(_dir).All());
        Assert.True(File.Exists(path + ".damaged"));
    }

    [Fact]
    public void TheListIsFilteredSortedAndPaged()
    {
        var store = new OffenderStore(_dir);
        store.Put(new Offender("203.0.113.9", Now.AddHours(-3), Now.AddHours(-2), "SSH", 10), Now);
        store.Put(new Offender("203.0.113.10", Now.AddHours(-1), Now.AddHours(1), "Exchange", 30, Times: 3), Now);
        store.Put(new Offender("2a06:1:2:3::/64", Now.AddHours(-2), null, Offender.ThreatReason, 0, Source: Offender.Threat, Attempts: 7), Now);
        string[] Find(OffenderFilter f) => [.. store.Page(f, Now).Items.Select(o => o.Address)];
        Assert.Equal(["203.0.113.10", "2a06:1:2:3::/64", "203.0.113.9"], Find(new OffenderFilter()));
        Assert.Equal(["203.0.113.9", "203.0.113.10", "2a06:1:2:3::/64"], Find(new OffenderFilter(Sort: "address", Descending: false)));   // by number, not by text
        Assert.Equal(["2a06:1:2:3::/64", "203.0.113.10", "203.0.113.9"], Find(new OffenderFilter(Sort: "until")));
        Assert.Equal("203.0.113.10", Find(new OffenderFilter(Sort: "times"))[0]);
        Assert.Equal(["203.0.113.9"], Find(new OffenderFilter(State: "ended")));
        Assert.Equal(["2a06:1:2:3::/64"], Find(new OffenderFilter(State: "forever")));
        Assert.Equal(2, Find(new OffenderFilter(State: "now")).Length);
        Assert.Equal(["2a06:1:2:3::/64"], Find(new OffenderFilter(Source: Offender.Threat)));
        Assert.Equal(["203.0.113.10"], Find(new OffenderFilter(Search: "exch 203.0")));
        var page = store.Page(new OffenderFilter(Offset: 99, Limit: 2), Now);
        Assert.Equal((3, 2, 1), (page.Total, page.Offset, page.Items.Count));
        Assert.Equal((2, 3), (store.Info(Now).BlockedNow, store.Info(Now).Kept));
    }

    [Fact]
    public void AFullListLetsGoOfThoseNotBlockedFirst()
    {
        var store = new OffenderStore(_dir);
        for (var i = 0; i < OffenderStore.MaxKept; i++)
        {
            store.Put(new Offender($"5.{i >> 16}.{(i >> 8) & 255}.{i & 255}", Now.AddMinutes(-i), i == 7 ? Now.AddMinutes(-1) : null, "SSH", 3), Now);
        }

        store.Put(new Offender("203.0.113.5", Now, null, "SSH", 3), Now);
        Assert.Equal(OffenderStore.MaxKept, store.All().Count);
        Assert.Null(store.Find("5.0.0.7"));
        Assert.NotNull(store.Find("203.0.113.5"));
    }

    [Fact]
    public void TheApiAndTheCommandLineChangeIt()
    {
        var store = new OffenderStore(_dir);
        var lists = new BlocklistStore(Path.Combine(_dir, "lists"));
        var handler = new ApiHandler(null!) { Offenders = store, Blocklist = lists };
        ApiResponse Set(ApiRequest request, ClientRights rights = ClientRights.Administrator) => handler.Handle(request with { Op = ApiOps.SetOffenders }, rights);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.Offenders }, ClientRights.ReadOnly).Offenders!.Settings.Enabled);   // off by default
        Assert.False(Set(new ApiRequest { Enabled = true }, ClientRights.ReadOnly).Ok);
        Assert.True(Set(new ApiRequest { Enabled = true }).Offenders!.Settings.Enabled);
        foreach (var bad in new[]
        {
            new OffenderSettings(Failures: 1), new OffenderSettings(MailLogs: @"\\server\logs"), new OffenderSettings(Steps: [5, 0]),
            new OffenderSettings(Defenses: [new DefenseSetting("gopher")]), new OffenderSettings(Defenses: [new DefenseSetting("ssh", Minutes: 0)]),
        })
        {
            Assert.False(Set(new ApiRequest { OffenderSettings = bad }).Ok);
        }

        Assert.Equal(0, Set(new ApiRequest { Addresses = "203.0.113.5" }).Count);
        Assert.Equal(1, Set(new ApiRequest { Addresses = "203.0.113.5", Action = "block" }).Count);
        Assert.False(Set(new ApiRequest { Addresses = "192.168.1.0/24", Action = "block" }).Ok);
        Assert.Equal(1, handler.Handle(new ApiRequest { Op = ApiOps.Addresses, OffenderFilter = new OffenderFilter(Search: "113.5") }, ClientRights.ReadOnly).OffenderPage!.Total);
        Assert.Equal(1, Set(new ApiRequest { Addresses = "203.0.113.5", Action = "never" }).Count);
        Assert.Equal(["203.0.113.5"], lists.Info(full: true).Exceptions);
        Set(new ApiRequest { Addresses = "203.0.113.5", Action = "block" });
        Assert.Empty(lists.Info(full: true).Exceptions);   // blocking it takes the exception back

        store.Put(new Offender("203.0.113.40", Now, null, Offender.ThreatReason, 0, Source: Offender.Threat), Now);
        Set(new ApiRequest { Addresses = "203.0.113.40" });
        Assert.Equal(["203.0.113.40"], lists.Info(full: true).Exceptions);   // or its list would block it again

        var set = CommandLine.Parse(["offenders", "set", "hmailserver", "on", "--failures", "5"], out var error);
        Assert.Null(error);
        Assert.Equal(("set", "hmailserver", 5, null, true, true), (set.UpdateAction, set.FilePath, set.OffenderFailures, set.OffenderMinutes, set.Enabled, set.All));
        Assert.Equal([5, 30, 1440], CommandLine.Parse(["offenders", "steps", "default"], out _).OffenderSteps);
        Assert.Equal([10, 60], CommandLine.Parse(["offenders", "steps", "10,60"], out _).OffenderSteps);
        Assert.Equal(@"D:\Mail\Logs", CommandLine.Parse(["offenders", "--mail-logs", @"D:\Mail\Logs"], out _).MailLogs);
        Assert.Equal("203.0.113.5", CommandLine.Parse(["offenders", "never", "203.0.113.5"], out _).FilePath);
        foreach (var bad in new string[][] { ["set", "gopher", "on"], ["set", "ssh"], ["set", "ssh", "--failures", "many"], ["steps", "5,x"], ["--hours", "4"] })
        {
            Assert.Equal(CommandKind.Help, CommandLine.Parse(["offenders", .. bad], out error).Kind);
            Assert.NotNull(error);
        }
    }

    [Fact]
    public void SettingsAndAddressesOfTheVersionBeforeAreRead()
    {
        File.WriteAllText(Path.Combine(_dir, "settings.json"), """{"enabled":true,"failures":4,"minutes":7,"hours":24,"mailLogs":null}""");
        File.WriteAllText(Path.Combine(_dir, "blocked.json"), """[{"address":"203.0.113.5","sinceUtc":"2026-12-27T11:00:00Z","untilUtc":"2026-12-28T11:00:00Z","reason":"Mail","failures":10}]""");
        var store = new OffenderStore(_dir);
        var settings = store.Settings();
        Assert.True(settings is { Enabled: true, KeepThreats: true });
        Assert.All(Defense.All, d => Assert.Equal(new DefenseSetting(d.Id, d.On, 4, 7), settings.For(d)));
        Assert.Equal((1, Offender.SignIn), (store.All()[0].Times, store.All()[0].Source));
    }
}
