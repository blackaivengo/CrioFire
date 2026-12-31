namespace CrioFire.Core;

/// <summary>
/// Addresses that stand for many people at once: Cloudflare's, which are what a server sees of
/// every visitor when its website is behind Cloudflare, and what a PC sees of a large part of the
/// web's sites. CrioFire never blocks them by itself; someone still can.
/// </summary>
public static class SharedAddresses
{
    /// <summary>As published at https://www.cloudflare.com/ips/ on December 31, 2026. They change every few years.</summary>
    public static IReadOnlyList<AddressRange> Cloudflare { get; } = Parse(
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
        "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32");

    /// <summary>Whether an address or range is, or holds, one of them.</summary>
    public static bool Contain(string address) => AddressRange.TryParse(address, out var range) && Contain(range!);

    public static bool Contain(AddressRange range) => Cloudflare.Any(c => BlocklistParser.Overlap(c, range));

    private static List<AddressRange> Parse(params string[] texts) =>
        [.. texts.Select(t => AddressRange.TryParse(t, out var r) ? r! : throw new ArgumentException(t))];
}
