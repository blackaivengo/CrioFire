using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace CrioFire.Core.Geo;

/// <summary>
/// Which country an address on the internet is in, looked up on this PC: nothing is sent anywhere.
/// The table (IP Geolocation by DB-IP, made by build/make-geo.py) is read in place in the program
/// file, so it takes no memory of its own.
/// </summary>
public static unsafe class GeoIp
{
    /// <summary>An address on the internet that the table does not place.</summary>
    public const string Unknown = "??";

    private static readonly byte* Table = Open(out Length);
    private static readonly long Length;
    private static readonly int Codes = Number(12);
    private static readonly int Count4 = Number(16);
    private static readonly int Count6 = Number(20);
    private static readonly string[] Names = ReadNames();
    private static readonly byte* Starts4 = Table + 24 + (2 * Codes);
    private static readonly byte* Codes4 = Starts4 + (4L * Count4);
    private static readonly byte* Starts6 = Codes4 + Count4;
    private static readonly byte* Codes6 = Starts6 + (8L * Count6);

    /// <summary>How old the table is.</summary>
    public static DateOnly Date { get; } = DateOnly.ParseExact(Number(8).ToString(CultureInfo.InvariantCulture), "yyyyMMdd", CultureInfo.InvariantCulture);

    /// <summary>The country's two letters, <see cref="Unknown"/>, or null for an address that is not on the internet (this PC, the local network).</summary>
    public static string? Country(string? address) => IPAddress.TryParse(address, out var ip) ? Country(ip) : null;

    public static string? Country(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (NetworkFacts.AddressScope(address.ToString()) != "internet")
        {
            return null;
        }

        Span<byte> bytes = stackalloc byte[16];
        address.TryWriteBytes(bytes, out _);
        if (address.AddressFamily == AddressFamily.InterNetwork
            ? bytes[0] is 0 or >= 224 || (bytes[0] == 198 && bytes[1] is 18 or 19)
            : (bytes[0] & 0xE0) != 0x20)
        {
            return null;   // not used on the internet: no address yet (0.0.0.0, ::), test networks (some VPN programs use them), reserved
        }

        return address.AddressFamily == AddressFamily.InterNetwork
            ? Names[Codes4[Find(Starts4, Count4, 4, BinaryPrimitives.ReadUInt32BigEndian(bytes))]]
            : Names[Codes6[Find(Starts6, Count6, 8, BinaryPrimitives.ReadUInt64BigEndian(bytes))]];
    }

    /// <summary>The last range that starts at or before the address. The first one starts at 0.</summary>
    private static int Find(byte* starts, int count, int size, ulong address)
    {
        var (low, high) = (0, count - 1);
        while (low < high)
        {
            var middle = (low + high + 1) / 2;
            var at = new ReadOnlySpan<byte>(starts + ((long)middle * size), size);
            if ((size == 4 ? BinaryPrimitives.ReadUInt32LittleEndian(at) : BinaryPrimitives.ReadUInt64LittleEndian(at)) <= address)
            {
                low = middle;
            }
            else
            {
                high = middle - 1;
            }
        }

        return low;
    }

    private static int Number(int offset) => BinaryPrimitives.ReadInt32LittleEndian(new ReadOnlySpan<byte>(Table + offset, 4));

    private static string[] ReadNames()
    {
        var names = new string[Codes + 1];
        names[0] = Unknown;
        for (var i = 0; i < Codes; i++)
        {
            names[i + 1] = Encoding.ASCII.GetString(Table + 24 + (2 * i), 2);
        }

        return names;
    }

    private static byte* Open(out long length)
    {
        // Embedded resources are part of the loaded program file and stay where they are for as long as it runs.
        var stream = (UnmanagedMemoryStream)typeof(GeoIp).Assembly.GetManifestResourceStream("CrioFire.Core.Geo.addresses.bin")!;
        length = stream.Length;
        var table = stream.PositionPointer;
        if (!new ReadOnlySpan<byte>(table, 6).SequenceEqual("CFGEO1"u8))
        {
            throw new InvalidDataException("The table of countries is not readable.");
        }

        return table;
    }
}
