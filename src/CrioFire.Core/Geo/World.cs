using System.Buffers.Binary;
using System.Numerics;
using System.Text;

namespace CrioFire.Core.Geo;

/// <summary>A country (or territory) on the map.</summary>
/// <param name="Code">Two letters (ISO 3166-1), as <see cref="GeoIp"/> gives them.</param>
/// <param name="Name">In English; the app shows Windows' name for it.</param>
/// <param name="Latitude">Where its mark goes.</param>
/// <param name="Rings">Its outlines as points on a sphere of radius 1 (x to the east, y to the north, z at 0°, 0°), with the land on
/// the left. None for places too small to draw.</param>
public sealed record MapPlace(string Code, string Name, double Latitude, double Longitude, IReadOnlyList<Vector3[]> Rings);

/// <summary>The countries of the world: Natural Earth's outlines (public domain), made by build/make-geo.py.</summary>
public static class World
{
    private static readonly Lazy<IReadOnlyDictionary<string, MapPlace>> All = new(Read);

    /// <summary>By code. <see cref="GeoIp.Unknown"/> is land without a code of its own.</summary>
    public static IReadOnlyDictionary<string, MapPlace> Places => All.Value;

    public static Vector3 Point(double longitude, double latitude)
    {
        var (sinLon, cosLon) = Math.SinCos(longitude * Math.PI / 180);
        var (sinLat, cosLat) = Math.SinCos(latitude * Math.PI / 180);
        return new Vector3((float)(cosLat * sinLon), (float)sinLat, (float)(cosLat * cosLon));
    }

    public static (double Longitude, double Latitude) Degrees(Vector3 point) =>
        (Math.Atan2(point.X, point.Z) * 180 / Math.PI, Math.Atan2(point.Y, Math.Sqrt((point.X * point.X) + (point.Z * point.Z))) * 180 / Math.PI);

    private static Dictionary<string, MapPlace> Read()
    {
        using var stream = typeof(World).Assembly.GetManifestResourceStream("CrioFire.Core.Geo.countries.bin")!;
        var bytes = new byte[stream.Length];
        stream.ReadExactly(bytes);
        var at = 8;
        int Number()
        {
            at += 2;
            return BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(at - 2));
        }

        var places = new Dictionary<string, MapPlace>(StringComparer.Ordinal);
        for (var left = Number(); left > 0; left--)
        {
            var code = Encoding.ASCII.GetString(bytes, at, 2);
            var length = bytes[at + 2];
            var name = Encoding.UTF8.GetString(bytes, at + 3, length);
            at += 3 + length;
            var latitude = BinaryPrimitives.ReadSingleLittleEndian(bytes.AsSpan(at));
            var longitude = BinaryPrimitives.ReadSingleLittleEndian(bytes.AsSpan(at + 4));
            at += 8;
            var rings = new Vector3[Number()][];
            for (var r = 0; r < rings.Length; r++)
            {
                rings[r] = new Vector3[Number()];
                for (var p = 0; p < rings[r].Length; p++, at += 4)
                {
                    rings[r][p] = Point(
                        BinaryPrimitives.ReadInt16LittleEndian(bytes.AsSpan(at)) * 180.0 / 32767,
                        BinaryPrimitives.ReadInt16LittleEndian(bytes.AsSpan(at + 2)) * 90.0 / 32767);
                }
            }

            places[code] = new MapPlace(code, name, latitude, longitude, rings);
        }

        return places;
    }
}
