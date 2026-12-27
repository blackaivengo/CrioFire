using System.Net;
using System.Net.Sockets;
using CrioFire.Cli;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.Tests;

/// <summary>The record of changes, and sending it and blocked connections to other systems.</summary>
public sealed class LogExportTests : IDisposable
{
    private static readonly DateTime Now = new(2026, 12, 27, 12, 0, 0, DateTimeKind.Utc);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "criofire-export-" + Guid.NewGuid().ToString("N"));

    public LogExportTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static BlockedConnection Blocked(int port, string app = @"C:\Apps\a.exe") =>
        new(Now, app, ProtocolType.Tcp, new IPEndPoint(IPAddress.Parse("192.168.1.2"), 50000), new IPEndPoint(IPAddress.Parse("203.0.113.5"), port), 1, null);

    [Fact]
    public void ChangesAreRecordedWithWhoMadeThem()
    {
        var journal = new ChangeJournal(Path.Combine(_dir, "changes.log"));
        var handler = new ApiHandler(null!) { Journal = journal, UserName = _ => @"PC\Zoë", Offenders = new OffenderStore(Path.Combine(_dir, "o")) };
        Assert.True(handler.Handle(new ApiRequest { Op = ApiOps.SetOffenders, Enabled = true }, ClientRights.Administrator).Ok);
        Assert.True(handler.Handle(new ApiRequest { Op = ApiOps.Offenders }, ClientRights.Administrator).Ok);                       // only reads
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetOffenders, Enabled = false }, ClientRights.ReadOnly).Ok);        // was refused

        var change = Assert.Single(handler.Handle(new ApiRequest { Op = ApiOps.Changes }, ClientRights.CrioFireApp).Changes!);
        Assert.Equal(@"PC\Zoë", change.User);
        Assert.Equal(ApiOps.SetOffenders, change.Op);
        Assert.Equal("Block addresses that keep failing to sign in to this PC.", change.Text);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.Changes }, ClientRights.ReadOnly).Ok);
        Assert.Empty(journal.Read(DateTime.UtcNow.AddMinutes(1)));

        // What the service follows to send it on.
        var tail = new LogTail(_dir, "changes.log");
        tail.Read(Now);
        journal.Add(new ChangeEntry(Now, "a", "b", "c", "one\ntwo"));
        Assert.Equal("one\ntwo", ChangeJournal.Parse(Assert.Single(tail.Read(Now)))!.Text);
        Assert.Null(ChangeJournal.Parse("{}"));
        Assert.Null(ChangeJournal.Parse("half a li"));
    }

    [Fact]
    public void RepeatsAreOneEventAndAFloodIsSummed()
    {
        var e = Assert.Single(SecurityEvent.From([Blocked(443), Blocked(443), Blocked(443)]));
        Assert.Equal(SecurityEvent.BlockedId, e.Id);
        Assert.Contains(("cnt", (string?)"3"), e.Fields);
        Assert.Contains(("dst", (string?)"203.0.113.5"), e.Fields);
        Assert.Contains(("dpt", (string?)"443"), e.Fields);

        var many = SecurityEvent.From(Enumerable.Range(1, 50).Select(p => Blocked(p)), max: 10);
        Assert.Equal(11, many.Count);
        Assert.Equal(SecurityEvent.LostId, many[^1].Id);
        Assert.Contains(("cnt", (string?)"40"), many[^1].Fields);
    }

    [Fact]
    public void WhatEventsHoldCannotForgeOthers()
    {
        var e = SecurityEvent.From(new ChangeEntry(Now, @"PC\a|b", "app", "setRule", "Block x=1\n<109>1 forged"));
        var cef = e.ToCef();
        Assert.StartsWith("CEF:0|CrioSoft|CrioFire|", cef, StringComparison.Ordinal);
        Assert.Contains(@"suser=PC\\a|b act=setRule sourceServiceName=app msg=Block x\=1 <109>1 forged", cef, StringComparison.Ordinal);
        Assert.DoesNotContain("\n", cef, StringComparison.Ordinal);
        Assert.StartsWith("<109>1 2026-12-27T12:00:00.000Z PC-1 CrioFire ", e.ToSyslog("PC-1"), StringComparison.Ordinal);
        Assert.Contains("msg: Block x=1 <109>1 forged", e.ToText(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task EventsReachATcpServerAlsoAfterItWasAway()
    {
        using var sender = new SyslogSender();
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        var settings = new LogExportSettings(Host: "127.0.0.1", Port: port, Protocol: "tcp");
        sender.Add("one");
        await Assert.ThrowsAsync<SocketException>(() => sender.SendAsync(settings, CancellationToken.None));
        Assert.Equal(1, sender.Waiting);   // kept

        var server = new TcpListener(IPAddress.Loopback, port);
        server.Start();
        try
        {
            sender.Add("two");
            Assert.Equal(2, await sender.SendAsync(settings, CancellationToken.None));
            using var client = await server.AcceptTcpClientAsync(CancellationToken.None);
            using var reader = new StreamReader(client.GetStream());
            Assert.Equal("one", await reader.ReadLineAsync(CancellationToken.None));
            Assert.Equal("two", await reader.ReadLineAsync(CancellationToken.None));
        }
        finally
        {
            server.Stop();
        }
    }

    [Fact]
    public async Task EventsReachAUdpServer()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var sender = new SyslogSender();
        sender.Add(new string('x', 5000));
        await sender.SendAsync(new LogExportSettings(Host: "127.0.0.1", Port: ((IPEndPoint)server.Client.LocalEndPoint!).Port), CancellationToken.None);
        Assert.Equal(2048, (await server.ReceiveAsync(CancellationToken.None)).Buffer.Length);
    }

    [Fact]
    public void AServerThatStaysAwayCostsNoMoreThanItsLimit()
    {
        using var sender = new SyslogSender();
        for (var i = 0; i < SyslogSender.MaxWaiting + 5; i++)
        {
            sender.Add("x");
        }

        Assert.Equal(SyslogSender.MaxWaiting, sender.Waiting);
        Assert.Equal(5L, sender.Lost);
    }

    [Theory]
    [InlineData("siem.example.com", "udp", true, "siem.example.com", 514)]
    [InlineData("siem.example.com", "tls", true, "siem.example.com", 6514)]
    [InlineData("10.0.0.5:1514", "tcp", true, "10.0.0.5", 1514)]
    [InlineData("2001:db8::5", "udp", true, "2001:db8::5", 514)]
    [InlineData("[2001:db8::5]:99", "udp", true, "2001:db8::5", 99)]
    [InlineData("siem.example.com:0", "udp", false, null, 0)]
    [InlineData("siem example", "udp", false, null, 0)]
    [InlineData("", "udp", false, null, 0)]
    public void ServersAreReadWithTheirPort(string text, string protocol, bool good, string? host, int port)
    {
        Assert.Equal(good, LogExportSettings.TryParseServer(text, protocol, out var h, out var p));
        if (good)
        {
            Assert.Equal(host, h);
            Assert.Equal(port, p);
        }
    }

    [Fact]
    public void OnlyAnAdministratorSendsLogsElsewhere()
    {
        var handler = new ApiHandler(null!) { LogExport = new LogExportStore(_dir) };
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.LogExport }, ClientRights.ReadOnly).LogExport!.Settings.Any);   // off by default
        var set = new ApiRequest { Op = ApiOps.SetLogExport, LogExport = new LogExportSettings(true, "siem.example.com") };
        Assert.Equal(ApiOps.ApprovalRequired, handler.Handle(set, ClientRights.CrioFireApp).Code);
        Assert.Equal("siem.example.com", handler.Handle(set, ClientRights.Administrator).LogExport!.Settings.Host);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetLogExport, LogExport = new LogExportSettings(Protocol: "smoke") }, ClientRights.Administrator).Ok);
        Assert.Equal("Send blocked connections and changes to the Windows Event Log and the syslog server siem.example.com, port 514.", ApprovalText.Describe(set));
    }

    [Fact]
    public void TheCommandLineChangesOnlyWhatIsNamed()
    {
        var before = new LogExportSettings(EventLog: true, Blocked: false);
        var after = CommandLine.Parse(["siem", "--syslog", "siem.example.com", "--protocol", "tls"], out var error).LogExport!(before);
        Assert.Null(error);
        Assert.Equal(before with { Host = "siem.example.com", Port = 6514, Protocol = "tls" }, after);
        Assert.False(CommandLine.Parse(["siem", "off"], out _).LogExport!(after).Any);
        Assert.Null(CommandLine.Parse(["siem"], out _).LogExport);
        Assert.Equal(CommandKind.Help, CommandLine.Parse(["siem", "--syslog"], out error).Kind);
        Assert.NotNull(error);
        Assert.Equal(CommandKind.Changes, CommandLine.Parse(["changes", "--days", "30"], out _).Kind);
    }
}
