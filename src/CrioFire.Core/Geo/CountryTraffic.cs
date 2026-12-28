namespace CrioFire.Core.Geo;

/// <summary>What went on with one address on the internet, or with all of a country together.</summary>
/// <param name="Name">The address, or the country's two letters (<see cref="GeoIp.Unknown"/> when it is not known).</param>
/// <param name="BlockedIn">Connections from there that were stopped.</param>
/// <param name="BlockedOut">Connections to there that were stopped.</param>
/// <param name="Threats">Of <paramref name="BlockedOut"/>: to addresses on a threat blocklist.</param>
/// <param name="Attackers">Addresses there that were blocked for attacking (for one address: 1 when it was).</param>
/// <param name="Failures">Failed sign-ins that led to those blocks.</param>
public sealed record CountryTraffic(string Name, long BlockedIn = 0, long BlockedOut = 0, long Threats = 0, long AllowedIn = 0, long AllowedOut = 0,
    int Attackers = 0, long Failures = 0, DateTime LastUtc = default)
{
    /// <summary>Stopped connections from there, stopped connections to known bad addresses there, and failed sign-ins.</summary>
    public long Hostile => BlockedIn + Threats + Failures;

    public CountryTraffic Plus(CountryTraffic other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return new CountryTraffic(Name, BlockedIn + other.BlockedIn, BlockedOut + other.BlockedOut, Threats + other.Threats, AllowedIn + other.AllowedIn, AllowedOut + other.AllowedOut,
            Attackers + other.Attackers, Failures + other.Failures, LastUtc > other.LastUtc ? LastUtc : other.LastUtc);
    }

    /// <summary>The traffic of every country, or with <paramref name="country"/> that of its addresses, the most hostile first.</summary>
    /// <param name="traffic">By address, from the history.</param>
    /// <param name="offenders">The blocked addresses. Those someone blocked by hand, and those last active before <paramref name="fromUtc"/>, are left out.</param>
    public static List<CountryTraffic> Add(IEnumerable<CountryTraffic> traffic, IEnumerable<Offender> offenders, DateTime fromUtc, string? country = null)
    {
        ArgumentNullException.ThrowIfNull(traffic);
        ArgumentNullException.ThrowIfNull(offenders);
        var attackers = offenders
            .Where(o => o.Source != Offender.Manual && (o.SinceUtc >= fromUtc || o.LastUtc >= fromUtc))
            .Select(o => new CountryTraffic(o.Address, Attackers: 1, LastUtc: o.LastUtc is { } last && last > o.SinceUtc ? last : o.SinceUtc,
                Failures: (o.FirstUtc ?? o.SinceUtc) >= fromUtc ? o.Failures : 0));   // an older one's failures are not all from this time
        var sums = new Dictionary<string, CountryTraffic>(StringComparer.Ordinal);
        foreach (var one in traffic.Concat(attackers))
        {
            // A blocked network (203.0.113.0/24, 2001:db8::/64) is where its first address is.
            if (GeoIp.Country(one.Name.Split('/', '-')[0]) is not { } place || (country is not null && place != country))
            {
                continue;
            }

            var name = country is null ? place : one.Name;
            sums[name] = sums.TryGetValue(name, out var sum) ? sum.Plus(one) : one with { Name = name };
        }

        return [.. sums.Values.OrderByDescending(s => s.Hostile).ThenByDescending(s => s.AllowedIn + s.AllowedOut + s.BlockedOut).ThenBy(s => s.Name, StringComparer.Ordinal)];
    }
}
