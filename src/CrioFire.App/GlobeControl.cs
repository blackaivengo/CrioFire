using System.Globalization;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using CrioFire.Core.Geo;

namespace CrioFire.App;

/// <summary>
/// The world as a globe or a flat map, with countries colored by how much goes on there and lines
/// to this PC. Drag to turn it, the wheel (or + and -) to zoom, the arrow keys to turn, a click to
/// pick a country. Drawn only when something changes: it does not move by itself.
/// </summary>
internal sealed class GlobeControl : FrameworkElement
{
    private const int MostLines = 40;

    private MapView _view = new(100, 100);
    private IReadOnlyDictionary<string, double> _marks = new Dictionary<string, double>();
    private bool _fire = true;
    private string? _home;
    private string? _selected;
    private string? _hover;
    private Point _mouse;
    private Point _label;
    private Point? _pressed;
    private bool _dragging;
    private (MapView From, MapPlace To, DateTime Start)? _turn;
    private readonly DispatcherTimer _rest = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private bool _moving;

    /// <summary>On top of the map, so that it can come and go without drawing the map again.</summary>
    private readonly DrawingVisual _labelLayer = new();

    public GlobeControl()
    {
        AddVisualChild(_labelLayer);
        Focusable = true;
        ClipToBounds = true;
        FlowDirection = FlowDirection.LeftToRight;   // east stays on the right in Arabic and Urdu too
        SetResourceReference(FocusVisualStyleProperty, "FocusRing");
        Unloaded += (_, _) =>
        {
            StopTurning();
            _rest.Stop();
            _moving = false;
            RenderOptions.SetEdgeMode(this, EdgeMode.Unspecified);
        };
        _rest.Tick += (_, _) =>
        {
            _rest.Stop();
            _moving = false;
            RenderOptions.SetEdgeMode(this, EdgeMode.Unspecified);
            InvalidateVisual();
        };
    }

    /// <summary>A country was clicked; null for the sea and the space around the globe.</summary>
    public event Action<string?>? Picked;

    /// <summary>What the label at the mouse says about a country.</summary>
    public Func<string, string>? Describe { get; set; }

    public bool Flat
    {
        get => _view.Flat;
        set => Show(_view.As(value));
    }

    /// <param name="marks">Countries by code, each with its share of the busiest one (0 to 1).</param>
    /// <param name="fire">Attacks (red) or connections (blue).</param>
    /// <param name="home">The country this PC is in: the lines end there.</param>
    public void Show(IReadOnlyDictionary<string, double> marks, bool fire, string? home, string? selected)
    {
        (_marks, _fire, _home, _selected) = (marks, fire, home, selected);
        InvalidateVisual();
    }

    public void Select(string? code)
    {
        _selected = code;
        InvalidateVisual();
    }

    public void Zoom(double factor) => Show(_view.Zoomed(factor));

    /// <summary>Turns a country to the middle.</summary>
    public void TurnTo(string? code)
    {
        if (code is null || !World.Places.TryGetValue(code, out var place) || code == GeoIp.Unknown)
        {
            return;
        }

        StopTurning();
        if (SystemParameters.ClientAreaAnimation && ThemeManager.HasGlow && IsVisible)
        {
            _turn = (_view, place, DateTime.UtcNow);
            CompositionTarget.Rendering += OnTurning;
        }
        else
        {
            Show(_view.Toward(place.Longitude, place.Latitude, 1));
        }
    }

    private void OnTurning(object? sender, EventArgs e)
    {
        if (_turn is not { } turn)
        {
            return;
        }

        var part = Math.Clamp((DateTime.UtcNow - turn.Start).TotalSeconds / 0.5, 0, 1);
        var view = turn.From.Toward(turn.To.Longitude, turn.To.Latitude, part * part * (3 - (2 * part)));
        _view = view.Resized(ActualWidth, ActualHeight);
        if (part >= 1)
        {
            StopTurning();
        }

        InvalidateVisual();
    }

    private void StopTurning()
    {
        if (_turn is not null)
        {
            _turn = null;
            CompositionTarget.Rendering -= OnTurning;
        }
    }

    private void Show(MapView view)
    {
        StopTurning();
        _view = view;
        if (!ThemeManager.HasGlow)
        {
            // Windows draws on the processor (no graphics card, Remote Desktop): while the map moves, only what is quick
            // to draw and to send; all of it once it rests.
            _moving = true;
            RenderOptions.SetEdgeMode(this, EdgeMode.Aliased);
            _rest.Stop();
            _rest.Start();
        }

        InvalidateVisual();
    }

    protected override int VisualChildrenCount => 1;

    protected override Visual GetVisualChild(int index) => _labelLayer;

    protected override AutomationPeer OnCreateAutomationPeer() => new FrameworkElementAutomationPeer(this);

    protected override Size MeasureOverride(Size availableSize) => new(
        double.IsInfinity(availableSize.Width) ? 400 : availableSize.Width, double.IsInfinity(availableSize.Height) ? 400 : availableSize.Height);

    protected override void OnRenderSizeChanged(SizeChangedInfo sizeInfo)
    {
        base.OnRenderSizeChanged(sizeInfo);
        _view = _view.Resized(ActualWidth, ActualHeight);
        InvalidateVisual();
    }

    // ---- mouse and keyboard ----

    protected override void OnMouseWheel(MouseWheelEventArgs e)
    {
        base.OnMouseWheel(e);
        Zoom(Math.Pow(1.2, e.Delta / 120.0));
        e.Handled = true;
    }

    protected override void OnMouseLeftButtonDown(MouseButtonEventArgs e)
    {
        base.OnMouseLeftButtonDown(e);
        Focus();
        StopTurning();
        _pressed = _mouse = e.GetPosition(this);
        _dragging = false;
        CaptureMouse();
        e.Handled = true;
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        var now = e.GetPosition(this);
        if (_pressed is { } pressed)
        {
            _dragging |= (now - pressed).Length > 4;
            if (_dragging)
            {
                (_hover, Cursor) = (null, Cursors.SizeAll);
                ShowLabel();
                Show(_view.Dragged(now.X - _mouse.X, now.Y - _mouse.Y));
                _mouse = now;
            }

            return;
        }

        _mouse = now;
        var hover = At(now);
        Cursor = hover is null ? null : Cursors.Hand;
        if (hover != _hover)   // the label stays where it came up: drawing the map for every step of the mouse is work
        {
            (_hover, _label) = (hover, now);
            ShowLabel();
        }
    }

    protected override void OnMouseLeftButtonUp(MouseButtonEventArgs e)
    {
        base.OnMouseLeftButtonUp(e);
        var click = _pressed is not null && !_dragging;
        ReleaseMouseCapture();
        if (click)
        {
            Picked?.Invoke(At(e.GetPosition(this)));
        }

        e.Handled = true;
    }

    protected override void OnLostMouseCapture(MouseEventArgs e)
    {
        base.OnLostMouseCapture(e);
        (_pressed, _dragging, Cursor) = (null, false, null);
    }

    protected override void OnMouseLeave(MouseEventArgs e)
    {
        base.OnMouseLeave(e);
        if (_hover is not null)
        {
            _hover = null;
            ShowLabel();
        }
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (Keyboard.Modifiers is not (ModifierKeys.None or ModifierKeys.Shift))
        {
            return;
        }

        var step = 12 / _view.Zoom;
        MapView? view = e.Key switch
        {
            Key.Left => _view.Moved(-step, 0),
            Key.Right => _view.Moved(step, 0),
            Key.Up => _view.Moved(0, step),
            Key.Down => _view.Moved(0, -step),
            Key.Add or Key.OemPlus => _view.Zoomed(1.25),
            Key.Subtract or Key.OemMinus => _view.Zoomed(0.8),
            _ => null,
        };
        if (view is not null)
        {
            Show(view);
            e.Handled = true;
        }
    }

    /// <summary>The country at a point: the nearest mark, so small countries can be hit, else the land there.</summary>
    private string? At(Point point)
    {
        string? found = null;
        var nearest = double.MaxValue;
        foreach (var (code, share) in _marks)
        {
            if (Where(code) is { } mark && (mark - point).Length is var distance && distance <= Size(share) + 3 && distance < nearest)
            {
                (found, nearest) = (code, distance);
            }
        }

        return found ?? _view.CountryAt(new MapPoint(point.X, point.Y));
    }

    // ---- drawing ----

    private Point? Where(string code) =>
        code != GeoIp.Unknown && World.Places.TryGetValue(code, out var place) && _view.Project(place.Longitude, place.Latitude) is { } p ? new Point(p.X, p.Y) : null;

    private static double Size(double share) => 2.5 + (share * 7);

    protected override void OnRender(DrawingContext drawingContext)
    {
        ArgumentNullException.ThrowIfNull(drawingContext);
        var dc = drawingContext;
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(RenderSize));   // the mouse is noticed everywhere
        if (ActualWidth < 20 || ActualHeight < 20)
        {
            return;
        }

        if (_moving)
        {
            DrawMoving(dc);
            return;
        }

        var contrast = SystemParameters.HighContrast;
        var ice = Color("IceBrush");
        var text = Color("TextBrush");
        var strong = _fire ? Color("FireBrush") : ice;
        var border = Line(contrast ? text : WithAlpha(ice, 0x66), 0.6);
        if (!_view.Flat)
        {
            var sea = contrast ? null : new RadialGradientBrush(WithAlpha(ice, 0x2E), WithAlpha(ice, 0x0C)) { GradientOrigin = new Point(0.38, 0.3), Center = new Point(0.45, 0.42), RadiusX = 0.62, RadiusY = 0.62 };
            sea?.Freeze();
            dc.DrawEllipse(sea, Line(contrast ? text : WithAlpha(ice, 0x80), 1), new Point(_view.Center.X, _view.Center.Y), _view.Radius, _view.Radius);
        }

        if (!contrast)
        {
            dc.DrawGeometry(null, Line(WithAlpha(ice, 0x1C), 0.6), Lines(_view.Grid()));
        }

        dc.DrawGeometry(contrast ? null : Fill(WithAlpha(ice, 0x2B)), border, Land(World.Places.Values));
        foreach (var (code, share) in _marks)
        {
            if (code != GeoIp.Unknown && World.Places.TryGetValue(code, out var place) && place.Rings.Count > 0)
            {
                dc.DrawGeometry(Fill(WithAlpha(strong, (byte)(0x38 + (share * 0x98)))), border, Land([place]));
            }
        }

        if (_selected is not null && World.Places.TryGetValue(_selected, out var selected) && selected.Rings.Count > 0)
        {
            dc.DrawGeometry(null, Line(text, 1.8), Land([selected]));
        }

        DrawLines(dc, strong);
        foreach (var (code, share) in _marks.OrderByDescending(m => m.Value))   // the small ones on top
        {
            if (Where(code) is { } mark)
            {
                dc.DrawEllipse(Fill(WithAlpha(strong, 0xB4)), Line(code == _selected ? text : WithAlpha(text, 0x99), code == _selected ? 2 : 0.8), mark, Size(share), Size(share));
            }
        }

        if (_home is not null && Where(_home) is { } home)
        {
            dc.DrawEllipse(null, Line(text, 1.6), home, 6.5, 6.5);
            dc.DrawEllipse(Fill(text), null, home, 2.4, 2.4);
        }

        ShowLabel();
    }

    /// <summary>The map in plain, solid areas: no borders, lines, see-through colors or smooth edges.</summary>
    private void DrawMoving(DrawingContext dc)
    {
        var ground = Color("CardSolidBrush");
        var (ice, strong) = (Color("IceBrush"), Color(_fire ? "FireBrush" : "IceBrush"));
        if (!_view.Flat)
        {
            dc.DrawEllipse(Fill(Mixed(ground, ice, 0.10)), null, new Point(_view.Center.X, _view.Center.Y), _view.Radius, _view.Radius);
        }

        dc.DrawGeometry(Fill(Mixed(ground, ice, 0.30)), null, Land(World.Places.Values));

        // A few shades, each drawn in one go.
        foreach (var shade in _marks.Where(m => m.Key != GeoIp.Unknown && World.Places.ContainsKey(m.Key)).GroupBy(m => (int)(m.Value * 4)))
        {
            dc.DrawGeometry(Fill(Mixed(ground, strong, 0.35 + (shade.Key * 0.12))), null, Land(shade.Select(m => World.Places[m.Key])));
        }

        foreach (var (code, share) in _marks)
        {
            if (Where(code) is { } mark)
            {
                dc.DrawEllipse(Fill(strong), null, mark, Size(share), Size(share));
            }
        }

        if (_home is not null && Where(_home) is { } home)
        {
            dc.DrawEllipse(Fill(Color("TextBrush")), null, home, 5, 5);
        }
    }

    private static Color Mixed(Color ground, Color color, double part) => System.Windows.Media.Color.FromRgb(
        (byte)(ground.R + ((color.R - ground.R) * part)), (byte)(ground.G + ((color.G - ground.G) * part)), (byte)(ground.B + ((color.B - ground.B) * part)));

    private void DrawLines(DrawingContext dc, Color color)
    {
        if (_home is null || !World.Places.TryGetValue(_home, out var home))
        {
            return;
        }

        foreach (var (code, share) in _marks.OrderByDescending(m => m.Value).Take(MostLines))
        {
            if (code != _home && code != GeoIp.Unknown && World.Places.TryGetValue(code, out var place))
            {
                var chosen = _selected is null || _selected == code;
                dc.DrawGeometry(null, Line(WithAlpha(color, chosen ? (byte)(0x60 + (share * 0x80)) : (byte)0x26), 0.8 + (share * 1.8)), Lines(_view.Connection(place, home)));
            }
        }
    }

    private void ShowLabel()
    {
        using var dc = _labelLayer.RenderOpen();
        if (_hover is { } hover && Describe is { } describe)
        {
            DrawLabel(dc, describe(hover), Color("TextBrush"));
        }
    }

    private void DrawLabel(DrawingContext dc, string label, Color color)
    {
        var words = new FormattedText(label, CultureInfo.CurrentCulture, FlowDirection.LeftToRight,
            new Typeface((FontFamily)FindResource("BodyFont"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal), 12.5, Fill(color), VisualTreeHelper.GetDpi(this).PixelsPerDip)
        {
            MaxTextWidth = 260,
        };
        var (width, height) = (words.Width + 20, words.Height + 12);
        var x = Math.Clamp(_label.X + 16, 2, Math.Max(2, ActualWidth - width - 2));
        var y = _label.Y + 18 + height > ActualHeight ? _label.Y - height - 8 : _label.Y + 18;
        dc.DrawRoundedRectangle((Brush)FindResource("CardSolidBrush"), Line(Color("FieldBorderBrush"), 1), new Rect(x, y, width, height), 8, 8);
        dc.DrawText(words, new Point(x + 10, y + 6));
    }

    private StreamGeometry Land(IEnumerable<MapPlace> places)
    {
        var geometry = new StreamGeometry { FillRule = FillRule.EvenOdd };
        using (var context = geometry.Open())
        {
            foreach (var outline in places.SelectMany(p => p.Rings).SelectMany(_view.Outline))
            {
                Draw(context, outline, closed: true);
            }
        }

        geometry.Freeze();
        return geometry;
    }

    private static StreamGeometry Lines(IEnumerable<List<MapPoint>> lines)
    {
        var geometry = new StreamGeometry();
        using (var context = geometry.Open())
        {
            foreach (var line in lines)
            {
                Draw(context, line, closed: false);
            }
        }

        geometry.Freeze();
        return geometry;
    }

    private static void Draw(StreamGeometryContext context, List<MapPoint> points, bool closed)
    {
        context.BeginFigure(new Point(points[0].X, points[0].Y), isFilled: closed, isClosed: closed);
        context.PolyLineTo([.. points.Skip(1).Select(p => new Point(p.X, p.Y))], isStroked: true, isSmoothJoin: true);
    }

    private Color Color(string key) => TryFindResource(key) is SolidColorBrush brush ? brush.Color : Colors.Gray;

    private static Color WithAlpha(Color color, byte alpha) => System.Windows.Media.Color.FromArgb(alpha, color.R, color.G, color.B);

    private static SolidColorBrush Fill(Color color)
    {
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }

    private static Pen Line(Color color, double width)
    {
        var pen = new Pen(Fill(color), width) { LineJoin = PenLineJoin.Round, StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
        pen.Freeze();
        return pen;
    }
}
