using System.Net;
using System.Text.RegularExpressions;

namespace CrioFire.Core;

/// <summary>
/// Attempts to sign in, in the logs of IIS (W3C format) for one web or FTP site. FTP says plainly that a
/// password was wrong. Websites do not: a page tells a person, not the log. So what counts there is a
/// refused Windows or basic sign-in, and every time a sign-in form is sent: someone who knows the
/// password sends it once, a bot again and again.
/// </summary>
public sealed partial class IisLog(string folder, bool ftp)
{
    /// <summary>The columns IIS writes when nobody changed them.</summary>
    private const string WebFields = "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken";
    private const string FtpFields = "date time c-ip cs-username s-ip s-port cs-method cs-uri-stem sc-status sc-win32-status sc-substatus x-session x-fullpath";

    private readonly LogTail _tail = new(folder, "*.log");
    private Dictionary<string, int>? _fields;

    /// <summary>IIS's log folders on this PC: one per site.</summary>
    public static IReadOnlyList<(string Folder, bool Ftp)> Find(bool web, bool ftp, string? root = null)
    {
        root ??= Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "inetpub", "logs", "LogFiles");
        const int most = 100;
        try
        {
            return !Directory.Exists(root) ? []
                : [.. (web ? Directory.EnumerateDirectories(root, "W3SVC*") : []).Take(most).Select(f => (f, false)), .. (ftp ? Directory.EnumerateDirectories(root, "FTPSVC*") : []).Take(most).Select(f => (f, true))];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return [];
        }
    }

    /// <summary>The attempts written since the last call.</summary>
    public List<SignInFailure> Read(DateTime nowUtc)
    {
        _fields ??= Columns(Header() ?? (ftp ? FtpFields : WebFields));
        var found = new List<SignInFailure>();
        foreach (var line in _tail.Read(nowUtc))
        {
            if (line.StartsWith("#Fields:", StringComparison.Ordinal))
            {
                _fields = Columns(line[8..]);
            }
            else if (Parse(line, _fields, ftp) is { } failure)
            {
                found.Add(failure);
            }
        }

        return found;
    }

    /// <summary>Which column is where, from a "#Fields:" line.</summary>
    public static Dictionary<string, int> Columns(string fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        var columns = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, i) in fields.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select((n, i) => (n, i)))
        {
            columns.TryAdd(name, i);
        }

        return columns;
    }

    /// <summary>IIS writes a space inside a value as "+", so a visitor cannot move the columns.</summary>
    public static SignInFailure? Parse(string line, IReadOnlyDictionary<string, int> fields, bool ftp)
    {
        ArgumentNullException.ThrowIfNull(line);
        ArgumentNullException.ThrowIfNull(fields);
        if (line.Length == 0 || line[0] == '#')
        {
            return null;
        }

        var values = line.Split(' ');
        string Value(string name) => fields.TryGetValue(name, out var i) && i < values.Length ? values[i] : string.Empty;
        var counts = ftp
            ? Value("cs-method").Equals("PASS", StringComparison.OrdinalIgnoreCase) && Value("sc-status") == "530"
            : (Value("sc-status") == "401" && Value("sc-win32-status") is "1326" or "1327" or "1331" or "1909")   // wrong password, or an account that may not or is locked: not the first step of every Windows sign-in
                || (Value("cs-method") == "POST" && LoginPage().IsMatch(Value("cs-uri-stem")));
        if (!counts || !IPAddress.TryParse(Value("c-ip"), out var ip))
        {
            return null;
        }

        var user = Value("cs-username");
        return new SignInFailure(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip, ftp ? "FTP" : "Websites") { Account = user is "" or "-" ? null : user };
    }

    [GeneratedRegex(@"/(?:wp-login\.php|xmlrpc\.php|auth\.owa|[^/]*(?:login|logon|signin|sign-in)[^/]*)/?$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex LoginPage();

    private string? Header()
    {
        try
        {
            if (new DirectoryInfo(folder).EnumerateFiles("*.log").MaxBy(f => f.LastWriteTimeUtc) is not { } newest)
            {
                return null;
            }

            using var reader = new StreamReader(new FileStream(newest.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            for (var i = 0; i < 10 && reader.ReadLine() is { } line; i++)
            {
                if (line.StartsWith("#Fields:", StringComparison.Ordinal))
                {
                    return line[8..];
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The usual columns then; a new file says which.
        }

        return null;
    }
}
