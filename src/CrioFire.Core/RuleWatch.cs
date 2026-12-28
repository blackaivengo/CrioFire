namespace CrioFire.Core;

/// <summary>
/// Notices rules that vanish although nobody changed them through CrioFire: a program with
/// administrator rights can delete them from the filtering engine directly. The service looks every
/// round, and puts them back. (Such a program can fight on; it cannot do it quietly.)
/// </summary>
public sealed class RuleWatch
{
    /// <summary>After a change through CrioFire, what is missing is what the change removed.</summary>
    public static readonly TimeSpan Quiet = TimeSpan.FromSeconds(15);

    /// <summary>Put back this often within ten minutes, it gives up: two programs fighting help nobody.</summary>
    public const int MostRestores = 5;

    private static readonly TimeSpan CountedFor = TimeSpan.FromMinutes(10);

    private readonly Queue<DateTime> _restored = new();
    private Dictionary<string, CrioFireFilter> _known = new(StringComparer.Ordinal);
    private bool _started;
    private bool _missing;

    /// <summary>
    /// One look. Returns the filters to put back, or none. Rules count as gone when they are missing
    /// in two looks in a row and nothing was changed through CrioFire lately.
    /// </summary>
    /// <param name="changedUtc">The last change through CrioFire: <see cref="LastChange"/>.</param>
    public IReadOnlyList<CrioFireFilter> Look(IReadOnlyList<CrioFireFilter> filters, DateTime? changedUtc, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(filters);
        var now = new Dictionary<string, CrioFireFilter>(StringComparer.Ordinal);
        foreach (var f in filters)
        {
            if (Key(f) is { } key)
            {
                now.TryAdd(key, f);
            }
        }

        if (!_started || (changedUtc is { } changed && nowUtc - changed < Quiet && changed <= nowUtc.AddMinutes(1)))
        {
            (_known, _started, _missing) = (now, true, false);
            return [];
        }

        var gone = _known.Where(k => !now.ContainsKey(k.Key)).Select(k => k.Value).ToList();
        if (gone.Count == 0)
        {
            (_known, _missing) = (now, false);
            return [];
        }

        if (!_missing)
        {
            _missing = true;   // the change may be a moment old, and its note not written yet
            return [];
        }

        while (_restored.TryPeek(out var first) && nowUtc - first > CountedFor)
        {
            _restored.Dequeue();
        }

        _missing = false;
        if (_restored.Count >= MostRestores)
        {
            _known = now;
            GaveUp = true;
            return [];
        }

        _restored.Enqueue(nowUtc);
        GaveUp = false;
        return gone;
    }

    /// <summary>The rules were not put back this time: it had been done too often.</summary>
    public bool GaveUp { get; private set; }

    /// <summary>The service itself changed rules (a temporary one ended, a policy came): what is there next time is right.</summary>
    public void Forget() => _started = false;

    /// <summary>What belongs to the user or the organization, and the mode. Not what the service keeps up by itself.</summary>
    private static string? Key(CrioFireFilter f)
    {
        var what = f.Kind switch
        {
            FilterKind.AppRule => f.Rule?.Format(),
            FilterKind.NetRule => f.Net?.Format(),
            FilterKind.ServiceRule => f.Service?.Format(),
            FilterKind.DefaultBlock when f.Mode is { } mode => FilterDescriptions.ModeText(mode),
            FilterKind.Panic when f.Panic == PanicState.BlockAll => "panic",
            _ => null,
        };
        return what is null || f.Layer is null ? null : $"{f.Managed}|{f.Kind}|{f.Layer.Name}|{what}";
    }

    /// <summary>Puts rules back; returns how many. One that cannot be made any more (its program is gone) is left out.</summary>
    public static int Restore(WfpEngine engine, IReadOnlyList<CrioFireFilter> gone)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(gone);
        if (!engine.IsInstalled())
        {
            engine.Install();
        }

        var count = 0;
        foreach (var rule in gone.DistinctBy(f => $"{f.Managed}|{f.Kind}|{f.Rule?.Format()}|{f.Net?.Format()}|{f.Service?.Format()}"))
        {
            int Put()
            {
                switch (rule.Kind)
                {
                    case FilterKind.AppRule:
                        return engine.SetAppRule(rule.Rule!.AppPath, rule.Rule.Action, rule.Rule.Direction, rule.Rule.Networks).Count;
                    case FilterKind.NetRule:
                        return engine.AddNetRule(rule.Net!).Count;
                    case FilterKind.ServiceRule:
                        return engine.SetServiceRule(rule.Service!.ServiceName, rule.Service.Action, rule.Service.Direction, rule.Service.Networks).Count;
                    case FilterKind.DefaultBlock:
                        engine.SetMode(rule.Mode!.Value);
                        return 1;
                    default:
                        return engine.SetPanic(PanicState.BlockAll);
                }
            }

            try
            {
                count += (rule.Managed && rule.Kind != FilterKind.Panic ? engine.Managed(Put) : Put()) > 0 ? 1 : 0;
            }
            catch (Exception ex) when (ex is WfpException or IOException or ArgumentException or UnauthorizedAccessException)
            {
                // The program was removed meanwhile, or the like: the others still come back.
            }
        }

        return count;
    }
}

/// <summary>
/// When rules were last changed through CrioFire: %ProgramData%\criofire\last-change.txt, which only
/// administrators can write. The command line changes rules without the service, so it says so here.
/// </summary>
public sealed class LastChange(string path)
{
    public static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "criofire", "last-change.txt");

    public static LastChange Default { get; } = new(DefaultPath);

    /// <summary>Before a change and after it. Never throws.</summary>
    public void Note()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, DateTime.UtcNow.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Worst case the change is undone; the person makes it again.
        }
    }

    public DateTime? Utc()
    {
        try
        {
            return File.Exists(path) ? File.GetLastWriteTimeUtc(path) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
