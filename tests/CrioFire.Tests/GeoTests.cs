using System.Net;
using CrioFire.Core;
using CrioFire.Core.Geo;

namespace CrioFire.Tests;

public sealed class GeoTests
{
    private static readonly DateTime Now = new(2026, 12, 28, 12, 0, 0, DateTimeKind.Utc);

    [Theory]
    [InlineData("8.8.8.8", "US")]
    [InlineData("::ffff:8.8.8.8", "US")]
    [InlineData("193.0.6.139", "NL")]            // RIPE NCC
    [InlineData("2001:67c:2e8:22::c100:68b", "NL")]
    [InlineData("202.12.29.205", "AU")]          // APNIC
    [InlineData("0.0.0.0", null)]
    [InlineData("::", null)]
    [InlineData("198.18.0.1", null)]
    [InlineData("240.0.0.1", null)]
    [InlineData("239.255.255.250", null)]
    [InlineData("100.100.100.100", null)]
    [InlineData("192.168.1.10", null)]
    [InlineData("127.0.0.1", null)]
    [InlineData("fe80::1", null)]
    [InlineData("nonsense", null)]
    public void AddressesHaveACountry(string address, string? country) => Assert.Equal(country, GeoIp.Country(address));

    [Fact]
    public void EveryCountryOfTheTableIsOnTheMap()
    {
        Assert.True(GeoIp.Date.Year >= 2026);
        var random = new Random(1);
        var bytes = new byte[4];
        for (var i = 0; i < 20000; i++)
        {
            random.NextBytes(bytes);
            if (GeoIp.Country(new IPAddress(bytes)) is { } code and not GeoIp.Unknown)
            {
                Assert.True(World.Places.ContainsKey(code), code);
            }
        }
    }

    [Theory]
    [InlineData(2.35, 48.85, "FR")]
    [InlineData(-74, 42, "US")]
    [InlineData(149, -35, "AU")]
    [InlineData(28.0, -29.5, "LS")]     // all around it is South Africa
    [InlineData(25, -29, "ZA")]
    [InlineData(178, 67, "RU")]         // on both sides of the date line
    [InlineData(-175, 66.5, "RU")]
    [InlineData(20, -80, "AQ")]
    [InlineData(-30, 30, null)]         // the Atlantic
    public void ThePlaceUnderTheMouseIsFound(double longitude, double latitude, string? country)
    {
        foreach (var flat in new[] { false, true })
        {
            foreach (var view in new[] { new MapView(800, 600, longitude, latitude, 1, flat), new MapView(800, 600, longitude + 40, latitude * 0.7, 2, flat) })
            {
                var point = view.Project(longitude, latitude)!.Value;
                Assert.Equal(country, view.CountryAt(point));
                var back = view.Unproject(point)!.Value;
                Assert.InRange(back.Longitude, longitude - 0.01, longitude + 0.01);
                Assert.InRange(back.Latitude, latitude - 0.01, latitude + 0.01);
            }
        }
    }

    /// <summary>However the globe is turned, what is drawn of a country is as large as its visible part and stays on the globe.</summary>
    [Fact]
    public void OutlinesAreCutAtTheEdgeOfTheGlobe()
    {
        for (var longitude = -180; longitude < 180; longitude += 9)
        {
            for (var latitude = -84; latitude <= 84; latitude += 6)
            {
                var view = new MapView(400, 400, longitude, latitude);
                foreach (var code in new[] { "RU", "AQ", "US", "BR", "CA", "SD", "FJ" })
                {
                    var drawn = 0.0;
                    foreach (var shape in World.Places[code].Rings.SelectMany(view.Outline))
                    {
                        Assert.All(shape, p => Assert.True(double.Hypot(p.X - 200, p.Y - 200) <= view.Radius + 0.01));
                        drawn += Area(shape);
                    }

                    Assert.True(drawn >= -10, $"{code} at {longitude}, {latitude}: inside out ({drawn:0})");
                    Assert.True(drawn < Math.PI * view.Radius * view.Radius / 3, $"{code} at {longitude}, {latitude}: covers too much");
                }
            }
        }

        // Counter-clockwise on the globe is clockwise in screen coordinates' upside-down y: positive here.
        static double Area(List<MapPoint> shape)
        {
            var sum = 0.0;
            for (var i = 0; i < shape.Count; i++)
            {
                var (a, b) = (shape[i], shape[(i + 1) % shape.Count]);
                sum -= (a.X * b.Y) - (b.X * a.Y);
            }

            return sum / 2;
        }
    }

    [Fact]
    public void TheViewStaysWithinItsLimits()
    {
        var view = new MapView(500, 500, 170, 80);
        Assert.InRange(view.Moved(20, 0).Longitude, -170.001, -169.999);
        Assert.Equal(85, view.Moved(0, 40).Latitude);
        Assert.Equal(MapView.MaxZoom, view.Zoomed(100).Zoom);
        Assert.Equal(MapView.MinZoom, view.Zoomed(0.01).Zoom);
        Assert.InRange(view.Toward(-160, 0, 0.5).Longitude, -175.001, -174.999);   // the short way, over the date line
        Assert.Null(new MapView(500, 500, 0, 0).Project(180, 0));
        Assert.Null(view.Unproject(new MapPoint(1, 1)));
        Assert.Null(view.CountryAt(new MapPoint(1, 1)));

        var lines = view.Connection(World.Places["US"], World.Places["CN"]).ToList();
        Assert.NotEmpty(lines);
        Assert.Empty(view.Connection(World.Places["US"], World.Places["US"]));
    }

    [Fact]
    public void AttacksAndConnectionsAreAddedUpByCountry()
    {
        CountryTraffic[] traffic =
        [
            new("8.8.8.8", AllowedOut: 50, LastUtc: Now),
            new("8.8.4.4", AllowedOut: 7, BlockedOut: 3, Threats: 1, LastUtc: Now.AddHours(-1)),
            new("193.0.6.139", BlockedIn: 40, LastUtc: Now),
            new("192.168.1.10", BlockedIn: 999, LastUtc: Now),
        ];
        Offender[] offenders =
        [
            new("193.0.6.139", Now.AddMinutes(-5), null, "Remote Desktop", 12, FirstUtc: Now.AddMinutes(-50)),
            new("193.0.6.0/24", Now.AddMinutes(-5), null, "MailEnable", 30, Times: 3, FirstUtc: Now.AddDays(-9)),   // only part of its failures are from today
            new("8.8.8.8", Now, null, "Blocked by hand", 0, Source: Offender.Manual),
            new("202.12.29.205", Now.AddDays(-3), null, "MailEnable", 5),
        ];

        var countries = CountryTraffic.Add(traffic, offenders, Now.AddDays(-1));
        Assert.Equal(["NL", "US"], countries.Select(c => c.Name));
        Assert.Equal((40, 2, 12, 52), ((int)countries[0].BlockedIn, countries[0].Attackers, (int)countries[0].Failures, (int)countries[0].Hostile));
        Assert.Equal((57, 3, 0, 1, Now), ((int)countries[1].AllowedOut, (int)countries[1].BlockedOut, countries[1].Attackers, (int)countries[1].Hostile, countries[1].LastUtc));

        var addresses = CountryTraffic.Add(traffic, offenders, Now.AddDays(-1), "NL");
        Assert.Equal(["193.0.6.139", "193.0.6.0/24"], addresses.Select(a => a.Name));
        Assert.Equal((40, 1, 12), ((int)addresses[0].BlockedIn, addresses[0].Attackers, (int)addresses[0].Failures));
        Assert.Equal(3, CountryTraffic.Add(traffic, offenders, Now.AddDays(-7)).Count);
    }
}
