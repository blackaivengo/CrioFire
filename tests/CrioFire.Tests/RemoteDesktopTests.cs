using System.Net;
using System.Net.Sockets;
using CrioFire.Cli;
using CrioFire.Core;

namespace CrioFire.Tests;

/// <summary>Attacks on Remote Desktop are found by its port: connections that no sign-in follows.</summary>
public class RemoteDesktopTests
{
    private static readonly DateTime Now = new(2026, 12, 28, 12, 0, 0, DateTimeKind.Utc);

    private static int _client = 40_000;

    /// <summary>A first packet, and the connection that follows when the sender is real.</summary>
    private static void Connect(RemoteDesktop rdp, AllowedConnection connection)
    {
        rdp.Connected(connection);
        rdp.Established([new LiveConnection(ProtocolType.Tcp, connection.Local!, connection.Remote, "Established", 1, null)]);
    }

    private static AllowedConnection To(int port, string from, double minutesAgo, TrafficDirection direction = TrafficDirection.Inbound, ProtocolType protocol = ProtocolType.Tcp) =>
        new(Now.AddMinutes(-minutesAgo), "svchost.exe", protocol, new IPEndPoint(IPAddress.Parse("192.168.1.2"), port), new IPEndPoint(IPAddress.Parse(from), Interlocked.Increment(ref _client)), direction, false, 1, null);

    private static RemoteDesktop Watching(params int[] ports)
    {
        var rdp = new RemoteDesktop();
        rdp.Watch(ports);
        return rdp;
    }

    private static List<string> Take(RemoteDesktop rdp, DateTime now, params SignInFailure[] recorded) => [.. rdp.Take(recorded, now, out _).Select(f => f.Address.ToString())];

    [Fact]
    public void ConnectionsWithoutASignInCount()
    {
        var rdp = Watching(3390);
        Connect(rdp, To(3390, "203.0.113.5", 5));
        Connect(rdp, To(3390, "203.0.113.5", 4));
        Connect(rdp, To(3390, "203.0.113.6", 1));                                    // may still be typing the password
        Connect(rdp, To(3389, "203.0.113.7", 5));                                    // another port
        Connect(rdp, To(3390, "192.168.1.9", 5));                                    // the own network
        Connect(rdp, To(3390, "203.0.113.8", 5, TrafficDirection.Outbound));
        Connect(rdp, To(3390, "203.0.113.8", 5, protocol: ProtocolType.Udp));
        var found = rdp.Take([], Now, out _);
        Assert.Equal(["203.0.113.5", "203.0.113.5"], found.Select(f => f.Address.ToString()));
        Assert.All(found, f => Assert.Equal((RemoteDesktop.Name, true), (f.Target, f.AtUtc < Now)));
        Assert.Contains(Defense.All, d => d.Name == RemoteDesktop.Name);
        Assert.Equal(["203.0.113.6"], Take(rdp, Now.AddMinutes(3)));
        rdp.Watch([]);
        Connect(rdp, To(3390, "203.0.113.5", 5));
        Assert.Empty(Take(rdp, Now));
    }

    [Fact]
    public void AForgedPacketBlocksNobody()
    {
        var rdp = Watching(3390);
        for (var i = 0; i < 50; i++)
        {
            rdp.Connected(To(3390, "203.0.113.5", 0));
        }

        Assert.True(rdp.Knocking);
        rdp.Established([new LiveConnection(ProtocolType.Tcp, new IPEndPoint(IPAddress.Parse("192.168.1.2"), 3390), new IPEndPoint(IPAddress.Parse("203.0.113.5"), _client), "SynReceived", 1, null)]);
        Assert.Empty(Take(rdp, Now));
        Assert.Empty(Take(rdp, Now.AddMinutes(4)));
        Assert.False(rdp.Knocking);
    }

    [Fact]
    public void ABurstCountsAtOnce()
    {
        var rdp = Watching(3390);
        for (var i = 1; i < RemoteDesktop.Burst; i++)
        {
            rdp.Accepted(new IPEndPoint(IPAddress.Parse("203.0.113.5"), i), Now);
        }

        Assert.Empty(Take(rdp, Now.AddSeconds(2)));
        rdp.Accepted(new IPEndPoint(IPAddress.Parse("203.0.113.5"), 100), Now);
        rdp.Accepted(new IPEndPoint(IPAddress.Parse("203.0.113.6"), 100), Now);
        Assert.Equal(RemoteDesktop.Burst, Take(rdp, Now.AddSeconds(4)).Count);
        Assert.Empty(Take(rdp, Now.AddSeconds(6)));                                    // each one once
        Assert.Equal(["203.0.113.6"], Take(rdp, Now.AddMinutes(4)));
    }

    [Fact]
    public void AConnectionReportedTwiceCountsOnce()
    {
        var rdp = Watching(3390);
        var connection = To(3390, "203.0.113.5", 0);
        rdp.Accepted(connection.Remote!, Now);
        Connect(rdp, connection);
        rdp.Accepted(new IPEndPoint(connection.Remote!.Address.MapToIPv6(), connection.Remote.Port), Now);
        Assert.Single(Take(rdp, Now.AddMinutes(4)));
        rdp.Watch([]);
        rdp.Accepted(connection.Remote, Now);
        Assert.Empty(Take(rdp, Now.AddMinutes(8)));
    }

    [Fact]
    public void AcceptedConnectionsAreReadFromTheEventLog()
    {
        static string Event(int id, string type, string client, string provider = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS") =>
            $"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/><EventID>{id}</EventID></System><EventData><Data Name="ConnType">{type}</Data><Data Name="ClientIP">{client}</Data></EventData></Event>""";
        Assert.Equal("203.0.113.5:50123", RemoteDesktop.ParseConnection(Event(131, "TCP", "203.0.113.5:50123"))?.ToString());
        Assert.Equal("[2001:db8::5]:50123", RemoteDesktop.ParseConnection(Event(131, "TCP", "[2001:db8::5]:50123"))?.ToString());
        Assert.Null(RemoteDesktop.ParseConnection(Event(131, "UDP", "203.0.113.5:50123")));
        Assert.Null(RemoteDesktop.ParseConnection(Event(131, "TCP", "203.0.113.5")));
        Assert.Null(RemoteDesktop.ParseConnection(Event(140, "TCP", "203.0.113.5:50123")));
        Assert.Null(RemoteDesktop.ParseConnection(Event(131, "TCP", "203.0.113.5:50123", "Somebody else")));
        Assert.Null(RemoteDesktop.ParseConnection("not xml"));
        Assert.Null(SignInFailure.Parse(Event(131, "TCP", "203.0.113.5:50123")));
    }

    [Fact]
    public void WhoSignsInIsNotAnAttacker()
    {
        var rdp = Watching(3390);
        Connect(rdp, To(3390, "203.0.113.5", 5));
        Connect(rdp, To(3390, "203.0.113.5", 4));
        rdp.SignedIn(IPAddress.Parse("203.0.113.5"), Now);
        Assert.Empty(rdp.Take([], Now, out var signedIn));
        Assert.Equal(["203.0.113.5"], signedIn);
        Connect(rdp, To(3390, "203.0.113.5", -600));   // the connection dropped, ten hours later
        Assert.Empty(Take(rdp, Now.AddHours(11)));
        Connect(rdp, To(3390, "203.0.113.5", -2880));
        Assert.Single(Take(rdp, Now.AddHours(49)));
    }

    [Fact]
    public void AFailureWindowsRecordedIsNotCountedTwice()
    {
        var rdp = Watching(3390);
        Connect(rdp, To(3390, "203.0.113.5", 5));
        Connect(rdp, To(3390, "203.0.113.5", 4));
        Assert.Single(Take(rdp, Now, new SignInFailure(IPAddress.Parse("203.0.113.5"), RemoteDesktop.Name)));
    }

    [Fact]
    public void SignInsAreReadFromTheEventLog()
    {
        static string Event(int id, string address, string provider = "Microsoft-Windows-TerminalServices-LocalSessionManager") =>
            $"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="{provider}"/><EventID>{id}</EventID></System><UserData><EventXML xmlns="Event_NS"><User>PC\\x</User><SessionID>2</SessionID><Address>{address}</Address></EventXML></UserData></Event>""";
        Assert.Equal("203.0.113.5", RemoteDesktop.ParseSignIn(Event(21, "203.0.113.5"))?.ToString());
        Assert.Equal("203.0.113.5", RemoteDesktop.ParseSignIn(Event(25, "203.0.113.5"))?.ToString());
        Assert.Null(RemoteDesktop.ParseSignIn(Event(21, "LOCAL")));
        Assert.Null(RemoteDesktop.ParseSignIn(Event(24, "203.0.113.5")));
        Assert.Null(RemoteDesktop.ParseSignIn(Event(21, "203.0.113.5", "Somebody else")));
        Assert.Null(RemoteDesktop.ParseSignIn("not xml"));
        Assert.Null(SignInFailure.Parse(Event(21, "203.0.113.5")));
    }

    [Fact]
    public void ThePortIsASetting()
    {
        Assert.Equal("3390 3391", string.Join(" ", new OffenderSettings(RdpPorts: "3390, 3391").PortsOfRemoteDesktop()));
        Assert.Single(new OffenderSettings().PortsOfRemoteDesktop());
        Assert.Null(new OffenderSettings(RdpPorts: "3390").Problem());
        foreach (var bad in new[] { "", "0", "70000", "rdp", "3390-3399" })
        {
            Assert.NotNull(new OffenderSettings(RdpPorts: bad).Problem());
        }

        var command = CommandLine.Parse(["offenders", "set", "rdp", "--port", "3390", "--failures", "3"], out var error);
        Assert.Null(error);
        Assert.Equal(("3390", 3), (command.RdpPorts, command.OffenderFailures));
        Assert.Equal(CommandKind.Help, CommandLine.Parse(["offenders", "set", "ssh", "--port", "22"], out _).Kind);
    }
}
