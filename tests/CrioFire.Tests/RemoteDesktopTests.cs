using System.Net;
using System.Net.Sockets;
using CrioFire.Cli;
using CrioFire.Core;

namespace CrioFire.Tests;

/// <summary>Attacks on Remote Desktop are found by its port: connections that no sign-in follows.</summary>
public class RemoteDesktopTests
{
    private static readonly DateTime Now = new(2026, 12, 28, 12, 0, 0, DateTimeKind.Utc);

    private static AllowedConnection To(int port, string from, double minutesAgo, TrafficDirection direction = TrafficDirection.Inbound, ProtocolType protocol = ProtocolType.Tcp) =>
        new(Now.AddMinutes(-minutesAgo), "svchost.exe", protocol, new IPEndPoint(IPAddress.Parse("192.168.1.2"), port), new IPEndPoint(IPAddress.Parse(from), 50000), direction, false, 1, null);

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
        rdp.Connected(To(3390, "203.0.113.5", 5));
        rdp.Connected(To(3390, "203.0.113.5", 4));
        rdp.Connected(To(3390, "203.0.113.6", 1));                                    // may still be typing the password
        rdp.Connected(To(3389, "203.0.113.7", 5));                                    // another port
        rdp.Connected(To(3390, "192.168.1.9", 5));                                    // the own network
        rdp.Connected(To(3390, "203.0.113.8", 5, TrafficDirection.Outbound));
        rdp.Connected(To(3390, "203.0.113.8", 5, protocol: ProtocolType.Udp));
        var found = rdp.Take([], Now, out _);
        Assert.Equal(["203.0.113.5", "203.0.113.5"], found.Select(f => f.Address.ToString()));
        Assert.All(found, f => Assert.Equal((RemoteDesktop.Name, true), (f.Target, f.AtUtc < Now)));
        Assert.Contains(Defense.All, d => d.Name == RemoteDesktop.Name);
        Assert.Equal(["203.0.113.6"], Take(rdp, Now.AddMinutes(3)));
        rdp.Watch([]);
        rdp.Connected(To(3390, "203.0.113.5", 5));
        Assert.Empty(Take(rdp, Now));
    }

    [Fact]
    public void WhoSignsInIsNotAnAttacker()
    {
        var rdp = Watching(3390);
        rdp.Connected(To(3390, "203.0.113.5", 5));
        rdp.Connected(To(3390, "203.0.113.5", 4));
        rdp.SignedIn(IPAddress.Parse("203.0.113.5"), Now);
        Assert.Empty(rdp.Take([], Now, out var signedIn));
        Assert.Equal(["203.0.113.5"], signedIn);
        rdp.Connected(To(3390, "203.0.113.5", -600));   // the connection dropped, ten hours later
        Assert.Empty(Take(rdp, Now.AddHours(11)));
        rdp.Connected(To(3390, "203.0.113.5", -2880));
        Assert.Single(Take(rdp, Now.AddHours(49)));
    }

    [Fact]
    public void AFailureWindowsRecordedIsNotCountedTwice()
    {
        var rdp = Watching(3390);
        rdp.Connected(To(3390, "203.0.113.5", 5));
        rdp.Connected(To(3390, "203.0.113.5", 4));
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
