using System.Numerics;

namespace CrioFire.Core.Geo;

/// <summary>A point on the screen.</summary>
public readonly record struct MapPoint(double X, double Y);

/// <summary>
/// The world as it is seen: a globe turned so that a place is in the middle, or a flat map around
/// that place. Only arithmetic; the app's GlobeControl draws what this returns.
/// </summary>
/// <param name="longitude">The place in the middle.</param>
/// <param name="zoom">1 shows the whole globe, or the whole width of the flat map.</param>
public sealed class MapView(double width, double height, double longitude = 10, double latitude = 25, double zoom = 1, bool flat = false)
{
    public const double MinZoom = 1;
    public const double MaxZoom = 8;

    private const double Margin = 14;
    private const double Step = Math.PI / 30;   // of an arc along the globe's edge

    private readonly (Vector3 Right, Vector3 Up, Vector3 Toward) _axes = Axes(longitude, latitude);

    public double Width { get; } = width;

    public double Height { get; } = height;

    public double Longitude { get; } = longitude;

    public double Latitude { get; } = latitude;

    public double Zoom { get; } = zoom;

    public bool Flat { get; } = flat;

    /// <summary>The globe's radius in pixels.</summary>
    public double Radius => Math.Max(10, (Math.Min(Width, Height) / 2) - Margin) * Zoom;

    /// <summary>Flat map: pixels per degree.</summary>
    public double Scale => Math.Max(20, Math.Min(Width, Height * 2)) / 360 * Zoom;

    public MapPoint Center => new(Width / 2, Height / 2);

    /// <summary>The view after dragging the map by so many pixels.</summary>
    public MapView Dragged(double x, double y)
    {
        var perPixel = Flat ? 1 / Scale : 180 / Math.PI / Radius;
        return Moved(-x * perPixel, y * perPixel);
    }

    /// <summary>The view with the middle moved by so many degrees; it stops at the poles.</summary>
    public MapView Moved(double longitude, double latitude) =>
        new(Width, Height, Wrap(Longitude + longitude), Math.Clamp(Latitude + latitude, -85, 85), Zoom, Flat);

    public MapView Zoomed(double factor) => new(Width, Height, Longitude, Latitude, Math.Clamp(Zoom * factor, MinZoom, MaxZoom), Flat);

    public MapView Resized(double width, double height) => new(width, height, Longitude, Latitude, Zoom, Flat);

    public MapView As(bool flat) => new(Width, Height, Longitude, Latitude, Zoom, flat);

    /// <summary>Part of the way to another place, the short way around.</summary>
    public MapView Toward(double longitude, double latitude, double part) =>
        new(Width, Height, Wrap(Longitude + (Wrap(longitude - Longitude) * part)), Latitude + ((latitude - Latitude) * part), Zoom, Flat);

    /// <summary>Where a place is on the screen; null behind the globe.</summary>
    public MapPoint? Project(double longitude, double latitude)
    {
        if (Flat)
        {
            return new MapPoint(Center.X + (Wrap(longitude - Longitude) * Scale), Center.Y - ((latitude - Latitude) * Scale));
        }

        var p = Turn(World.Point(longitude, latitude));
        return p.Z < 0 ? null : OnScreen(p);
    }

    /// <summary>The place at a point of the screen; null next to the globe.</summary>
    public (double Longitude, double Latitude)? Unproject(MapPoint point)
    {
        if (Flat)
        {
            var latitude = Latitude - ((point.Y - Center.Y) / Scale);
            return Math.Abs(latitude) > 90 ? null : (Wrap(Longitude + ((point.X - Center.X) / Scale)), latitude);
        }

        var (x, y) = ((point.X - Center.X) / Radius, (Center.Y - point.Y) / Radius);
        var rest = 1 - (x * x) - (y * y);
        return rest < 0 ? null : World.Degrees(((float)x * _axes.Right) + ((float)y * _axes.Up) + ((float)Math.Sqrt(rest) * _axes.Toward));
    }

    /// <summary>The country whose land is at a point of the screen.</summary>
    public string? CountryAt(MapPoint point)
    {
        if (Unproject(point) is not { } place)
        {
            return null;
        }

        // The sphere spread out flat around the place (seen from its far side), so every outline is a simple closed line
        // there. One that goes around the far side itself has its land on the outside, and runs the other way.
        var (right, up, toward) = Axes(place.Longitude, place.Latitude);
        (double X, double Y) Spread(Vector3 p)
        {
            var depth = Math.Max(1e-6, 1 + Vector3.Dot(p, toward));
            return (Vector3.Dot(p, right) / depth, Vector3.Dot(p, up) / depth);
        }

        foreach (var country in World.Places.Values)
        {
            var inside = false;
            foreach (var ring in country.Rings)
            {
                var (around, area) = (false, 0.0);
                var (x1, y1) = Spread(ring[^1]);
                foreach (var next in ring)
                {
                    var (x2, y2) = Spread(next);
                    around ^= (y1 > 0) != (y2 > 0) && x1 - (y1 * (x2 - x1) / (y2 - y1)) > 0;
                    area += (x1 * y2) - (x2 * y1);
                    (x1, y1) = (x2, y2);
                }

                inside ^= around != area < 0;
            }

            if (inside && country.Code != GeoIp.Unknown)
            {
                return country.Code;
            }
        }

        return null;
    }

    /// <summary>The visible parts of an outline, each closed; to be filled by the even-odd rule.</summary>
    public IEnumerable<List<MapPoint>> Outline(Vector3[] ring)
    {
        ArgumentNullException.ThrowIfNull(ring);
        return Flat ? FlatOutline(ring) : GlobeOutline(ring);
    }

    private List<List<MapPoint>> GlobeOutline(Vector3[] ring)
    {
        var points = new Vector3[ring.Length];
        var seen = 0;
        for (var i = 0; i < ring.Length; i++)
        {
            points[i] = Turn(ring[i]);
            seen += points[i].Z >= 0 ? 1 : 0;
        }

        if (seen == ring.Length)
        {
            return [[.. points.Select(OnScreen)]];
        }

        if (seen == 0)
        {
            return [];
        }

        // Cut at the edge of the globe: the stretches in front, each from where the outline comes into sight to where it leaves.
        var stretches = new List<(List<MapPoint> Points, double From, double To)>();
        var start = Array.FindIndex(points, p => p.Z < 0);
        List<MapPoint>? stretch = null;
        var from = 0.0;
        for (var i = 1; i <= points.Length; i++)
        {
            var (last, next) = (points[(start + i - 1) % points.Length], points[(start + i) % points.Length]);
            if (last.Z < 0 != next.Z < 0)
            {
                var edge = Vector3.Lerp(last, next, last.Z / (last.Z - next.Z));
                var angle = Math.Atan2(edge.Y, edge.X);
                if (stretch is null)
                {
                    (stretch, from) = ([OnEdge(angle)], angle);
                }
                else
                {
                    stretch.Add(OnEdge(angle));
                    stretches.Add((stretch, from, angle));
                    stretch = null;
                }
            }

            if (next.Z >= 0)
            {
                stretch?.Add(OnScreen(next));
            }
        }

        // The land is on the left, so where it leaves, it goes on counter-clockwise along the edge until it comes back.
        var shapes = new List<List<MapPoint>>();
        while (stretches.Count > 0)
        {
            var (shape, first, to) = stretches[0];
            stretches.RemoveAt(0);

            // An outline that only touches the edge can come back a hair before where it left: that is no way around the globe.
            while (Around(to, first) < (2 * Math.PI) - 0.1)
            {
                var (nearest, distance) = (-1, Around(to, first));
                for (var i = 0; i < stretches.Count; i++)
                {
                    if (Around(to, stretches[i].From) is var d && d < distance)
                    {
                        (nearest, distance) = (i, d);
                    }
                }

                for (var a = Step; a < distance && (nearest >= 0 || distance < 1.5 * Math.PI); a += Step)
                {
                    shape.Add(OnEdge(to + a));
                }

                if (nearest < 0)
                {
                    break;
                }

                shape.AddRange(stretches[nearest].Points);
                to = stretches[nearest].To;
                stretches.RemoveAt(nearest);
            }

            shapes.Add(shape);
        }

        return shapes;
    }

    private IEnumerable<List<MapPoint>> FlatOutline(Vector3[] ring)
    {
        // Followed around the world, so an outline that crosses the date line stays in one piece...
        var points = new List<(double Longitude, double Latitude)>(ring.Length + 2);
        var longitude = Wrap(World.Degrees(ring[0]).Longitude - Longitude);
        var first = longitude;
        foreach (var point in ring)
        {
            var (lon, lat) = World.Degrees(point);
            longitude += Wrap(lon - Longitude - longitude);
            points.Add((longitude, lat));
        }

        var end = longitude + Wrap(first - longitude);
        if (Math.Abs(end - first) > 180)   // Antarctica: around the pole, closed along the bottom of the map
        {
            points.Add((end, points[0].Latitude));
            points.Add((end, -90));
            points.Add((first, -90));
        }

        // ...and shown again on the other side where it leaves the map.
        var (left, right) = (points.Min(p => p.Longitude), points.Max(p => p.Longitude));
        var edge = Math.Min(180, Width / 2 / Scale);
        for (var turn = -720; turn <= 720; turn += 360)
        {
            if (right + turn > -edge && left + turn < edge)
            {
                yield return [.. points.Select(p => new MapPoint(Center.X + ((p.Longitude + turn) * Scale), Center.Y - ((p.Latitude - Latitude) * Scale)))];
            }
        }
    }

    /// <summary>The line of a connection between two places: it rises above the ground, and is cut where it passes behind the globe.</summary>
    public IEnumerable<List<MapPoint>> Connection(MapPlace from, MapPlace to)
    {
        ArgumentNullException.ThrowIfNull(from);
        ArgumentNullException.ThrowIfNull(to);
        const int parts = 48;
        var lines = new List<List<MapPoint>>();
        if (Flat)
        {
            var (x1, x2) = (Wrap(from.Longitude - Longitude), Wrap(to.Longitude - Longitude));
            var rise = Math.Min(30, Math.Abs(x2 - x1) * 0.2);
            var line = new List<MapPoint>();
            for (var i = 0; i <= parts; i++)
            {
                var t = (double)i / parts;
                var latitude = from.Latitude + ((to.Latitude - from.Latitude) * t) + (Math.Sin(t * Math.PI) * rise);
                line.Add(new MapPoint(Center.X + ((x1 + ((x2 - x1) * t)) * Scale), Center.Y - ((latitude - Latitude) * Scale)));
            }

            return [line];
        }

        var (a, b) = (Turn(World.Point(from.Longitude, from.Latitude)), Turn(World.Point(to.Longitude, to.Latitude)));
        var angle = Math.Acos(Math.Clamp(Vector3.Dot(a, b), -1, 1));
        if (angle is < 0.001 or > Math.PI - 0.001)
        {
            return [];
        }

        List<MapPoint>? current = null;
        for (var i = 0; i <= parts; i++)
        {
            var t = (double)i / parts;
            var ground = ((float)(Math.Sin((1 - t) * angle) / Math.Sin(angle)) * a) + ((float)(Math.Sin(t * angle) / Math.Sin(angle)) * b);
            var p = ground * (float)(1 + (0.22 * angle / Math.PI * Math.Sin(t * Math.PI)));
            if (p.Z < 0 && (p.X * p.X) + (p.Y * p.Y) < 1)
            {
                current = null;
                continue;
            }

            if (current is null)
            {
                lines.Add(current = []);
            }

            current.Add(OnScreen(p));
        }

        return lines.Where(l => l.Count > 1);
    }

    /// <summary>Lines of latitude and longitude, 30 degrees apart.</summary>
    public IEnumerable<List<MapPoint>> Grid()
    {
        for (var longitude = -180; longitude < 180; longitude += 30)
        {
            foreach (var line in Visible(Enumerable.Range(-20, 41).Select(i => ((double)longitude, i * 4.0))))
            {
                yield return line;
            }
        }

        for (var latitude = -60; latitude <= 60; latitude += 30)
        {
            foreach (var line in Visible(Enumerable.Range(0, 91).Select(i => (Flat ? Longitude - 179.99 + (i * 3.9998) : i * 4.0, (double)latitude))))
            {
                yield return line;
            }
        }
    }

    private List<List<MapPoint>> Visible(IEnumerable<(double Longitude, double Latitude)> places)
    {
        var lines = new List<List<MapPoint>>();
        List<MapPoint>? current = null;
        foreach (var (longitude, latitude) in places)
        {
            if (Project(longitude, latitude) is not { } point)
            {
                current = null;
                continue;
            }

            if (current is null)
            {
                lines.Add(current = []);
            }

            current.Add(point);
        }

        return lines;
    }

    private static (Vector3 Right, Vector3 Up, Vector3 Toward) Axes(double longitude, double latitude)
    {
        var toward = World.Point(longitude, latitude);
        var right = World.Point(longitude + 90, 0);
        return (right, Vector3.Cross(toward, right), toward);
    }

    private Vector3 Turn(Vector3 p) => new(Vector3.Dot(p, _axes.Right), Vector3.Dot(p, _axes.Up), Vector3.Dot(p, _axes.Toward));

    private MapPoint OnScreen(Vector3 p) => new(Center.X + (p.X * Radius), Center.Y - (p.Y * Radius));

    private MapPoint OnEdge(double angle) => new(Center.X + (Math.Cos(angle) * Radius), Center.Y - (Math.Sin(angle) * Radius));

    /// <summary>From one angle counter-clockwise to another.</summary>
    private static double Around(double from, double to)
    {
        var d = (to - from) % (2 * Math.PI);
        return d < 0 ? d + (2 * Math.PI) : d;
    }

    private static double Wrap(double degrees)
    {
        var d = (degrees + 180) % 360;
        return (d < 0 ? d + 360 : d) - 180;
    }
}
