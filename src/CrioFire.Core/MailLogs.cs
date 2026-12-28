using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace CrioFire.Core;

/// <summary>
/// Failed sign-ins in the text logs of mail servers (SMTP, and POP3 and IMAP where they log it), and
/// attempts to send mail through the server without signing in.
/// In each format the client's address stands in front of everything the client can write itself,
/// so nobody can have another address blocked by what they send. Exchange writes to the event log
/// instead, see <see cref="SignInFailure"/>.
/// </summary>
public static partial class MailLogs
{
    /// <summary>The mail servers whose logs are looked for: where they are usually, and which files.</summary>
    public static IReadOnlyList<(string Server, string Folder, string Files)> Find()
    {
        var found = new List<(string, string, string)>();
        void Add(string server, string files, params IEnumerable<string?> folders)
        {
            if (folders.FirstOrDefault(f => !string.IsNullOrEmpty(f) && Directory.Exists(f)) is { } folder)
            {
                found.Add((server, folder, files));
            }
        }

        var programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programs86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var drive = Path.GetPathRoot(Environment.SystemDirectory);
        Add("hMailServer", "hmailserver_*.log", InstallFolder(@"SOFTWARE\hMailServer", "InstallLocation", "Logs"), Path.Combine(programs86, "hMailServer", "Logs"), Path.Combine(programs, "hMailServer", "Logs"));
        Add("MailEnable", "SMTP-Activity-*.log", Path.Combine(programs86, "Mail Enable", "Logging", "SMTP"), Path.Combine(programs, "Mail Enable", "Logging", "SMTP"));
        Add("MailEnable", "IMAP-Activity-*.log", Path.Combine(programs86, "Mail Enable", "Logging", "IMAP"), Path.Combine(programs, "Mail Enable", "Logging", "IMAP"));
        Add("MailEnable", "POP-Activity-*.log", Path.Combine(programs86, "Mail Enable", "Logging", "POP"), Path.Combine(programs, "Mail Enable", "Logging", "POP"));
        Add("SmarterMail", "*smtpLog*.log", Path.Combine(drive ?? string.Empty, "SmarterMail", "Logs"),
            Path.Combine(programs86, "SmarterTools", "SmarterMail", "Logs"), Path.Combine(programs, "SmarterTools", "SmarterMail", "Logs"));
        return found;
    }

    /// <summary>The address in a line that says a sign-in failed; null for every other line.</summary>
    public static SignInFailure? Parse(string line)
    {
        ArgumentNullException.ThrowIfNull(line);
        foreach (var (server, format) in new[] { ("hMailServer", HMailServer()), ("SmarterMail", SmarterMail()), ("MailEnable", MailEnableSmtp()), ("MailEnable", MailEnableImap()), ("MailEnable", MailEnablePop()) })
        {
            if (format.Match(line) is { Success: true } m)
            {
                return IPAddress.TryParse(m.Groups[1].Value, out var ip) ? new SignInFailure(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip, server) { AtUtc = Time(line), Account = Account(line) } : null;
            }
        }

        return null;
    }

    // "SMTPD"	4120	37	"2026-12-27 12:00:00.123"	"203.0.113.5"	"SENT: 535 Authentication failed. Restarting authentication process."
    [GeneratedRegex("""^"(?:SMTPD|POP3D|IMAPD)"\t\d+\t\d+\t"[^"]*"\t"([0-9A-Fa-f.:]+)"\t"SENT: (?:535 |530 |-ERR Invalid user name or password|\S+ NO Invalid user name or password)""", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex HMailServer();

    // [2026.12.27] 12:00:00.123 [203.0.113.5][19826035] rsp: 535 Authentication failed
    [GeneratedRegex(@"^(?:\[[0-9.]+\] )?[0-9:.]+ \[([0-9A-Fa-f.:]+)\]\[\d+\] rsp: 535 ", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex SmarterMail();

    // 12/27/26 12:00:00	SMTP-IN	6468E567.MAI	2816	203.0.113.5	AUTH	c2VjcmV0	535 Invalid Username or Password	34	14	user@example.com
    // With signing in allowed only after STARTTLS, a bot that tries without is told "500 Syntax error, command unrecognized."
    // Mail for others, or in the name of a domain of this server, without signing in: 503, 550 or 551.
    [GeneratedRegex(@"^[0-9/]+ [0-9:]+\tSMTP-IN\t[^\t]*\t\d+\t([0-9A-Fa-f.:]+)\t(?:AUTH\t[^\t]*\t5\d\d |(?:MAIL|RCPT)\t[^\t]*\t5\d\d This mail server requires authentication)", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex MailEnableSmtp();

    // 12/27/26 12:00:00	IMAP-IN		3520	203.0.113.5	AUTHENTICATE	c2VjcmV0	2 NO AUTHENTICATE LOGIN failed - Invalid username or password.	64	0
    // 12/27/26 12:00:00	IMAP-IN		3520	203.0.113.5	LOGIN	LOGIN user@example.com **********	4 NO LOGIN Failed - Invalid username or password.	51	39
    [GeneratedRegex(@"^[0-9/]+ [0-9:]+\tIMAP-IN\t[^\t]*\t(?:\d+\t)?([0-9A-Fa-f.:]+)\t(?:LOGIN|AUTHENTICATE)\t.*NO\s+(?:LOGIN|AUTHENTICATE)\b.*Failed", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex MailEnableImap();

    // 12/27/26 12:00:00	POP-IN	...	3520	203.0.113.5	PASS	**********	-ERR ...   (built like the other two; no real sample seen yet)
    [GeneratedRegex(@"^[0-9/]+ [0-9:]+\tPOP3?-IN\t[^\t]*\t(?:\d+\t)?([0-9A-Fa-f.:]+)\t(?:PASS|APOP|AUTH)\t[^\t]*\t-ERR", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex MailEnablePop();

    /// <summary>Whose mailbox, in MailEnable's lines: the last column (SMTP), or the first word after LOGIN (IMAP).</summary>
    private static string? Account(string line)
    {
        var parts = line.Split('\t');
        return parts.Length < 9 ? null
            : parts[1] == "SMTP-IN" && parts[5] == "AUTH" && parts.Length > 10 && parts[10].Length > 0 ? parts[10]
            : parts[1] == "IMAP-IN" && Array.IndexOf(parts, "LOGIN") is > 0 and var at && at + 1 < parts.Length && parts[at + 1].Split(' ') is [_, { Length: > 0 } user, ..] ? user.Trim('"')
            : null;
    }

    /// <summary>The time a line starts with, in this PC's time zone; null when it has no date.</summary>
    private static DateTime? Time(string line)
    {
        var (text, format) = line switch
        {
            ['"', ..] => (line.Split('"') is { Length: > 3 } parts ? parts[3] : string.Empty, "yyyy-MM-dd HH:mm:ss.fff"),
            ['[', ..] when line.Length > 24 => (line[1..11] + line[12..21], "yyyy.MM.dd HH:mm:ss"),
            _ => (line.Split('\t')[0], "MM/dd/yy HH:mm:ss"),
        };
        return DateTime.TryParseExact(text, format, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal | DateTimeStyles.AdjustToUniversal, out var time) ? time : null;
    }

    private static string? InstallFolder(string key, string value, string below)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            foreach (var view in new[] { Microsoft.Win32.RegistryView.Registry32, Microsoft.Win32.RegistryView.Registry64 })
            {
                using var root = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, view);
                using var opened = root.OpenSubKey(key);
                if (opened?.GetValue(value) is string { Length: > 0 } folder)
                {
                    return Path.Combine(folder, below);
                }
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException or ArgumentException)
        {
            // Looked for in the usual place instead.
        }

        return null;
    }
}

/// <summary>
/// Follows the newest files of a log folder: what is written after the first look, or what is there too, line by line,
/// also when the server starts another file (most do at midnight).
/// </summary>
/// <param name="readBack">The first call returns what the files hold already (the last megabytes of it).</param>
public sealed class LogTail(string folder, string files, bool readBack = false)
{
    private const int MaxPerRound = 4 << 20;
    private const int MaxLine = 16 << 10;
    private static readonly TimeSpan ListEvery = TimeSpan.FromSeconds(20);

    private readonly Dictionary<string, (long Position, string Partial)> _open = new(StringComparer.OrdinalIgnoreCase);
    private bool _started;
    private DateTime _listedUtc;

    /// <summary>The folder was looked at before.</summary>
    public bool Started => _started;

    /// <summary>The lines written since the last call. The first call returns none, or with readBack what is there.</summary>
    public IReadOnlyList<string> Read(DateTime nowUtc)
    {
        var lines = new List<string>();
        try
        {
            if (!_started || nowUtc - _listedUtc >= ListEvery || nowUtc < _listedUtc)
            {
                _listedUtc = nowUtc;
                var newest = new DirectoryInfo(folder).EnumerateFiles(files).OrderByDescending(f => f.CreationTimeUtc).ThenByDescending(f => f.Name, StringComparer.OrdinalIgnoreCase).Take(3).Select(f => f.FullName).ToList();
                foreach (var gone in _open.Keys.Except(newest, StringComparer.OrdinalIgnoreCase).ToList())
                {
                    _open.Remove(gone);
                }

                foreach (var file in newest)
                {
                    // What was there before we looked is history; a file that appears later is all new.
                    _open.TryAdd(file, (_started || readBack ? 0 : -1, string.Empty));
                }

                _started = true;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return lines;
        }

        foreach (var file in _open.Keys.ToList())
        {
            try
            {
                Read(file, lines);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Being replaced, or in use for a moment: the next round reads on.
            }
        }

        return lines;
    }

    private void Read(string file, List<string> lines)
    {
        using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var (position, rest) = _open[file];
        var length = stream.Length;
        if (position < 0 || length - position > MaxPerRound)
        {
            _open[file] = (Math.Max(0, position < 0 ? length : length - MaxPerRound), string.Empty);
            if (position < 0)
            {
                return;
            }

            position = length - MaxPerRound;   // far behind: the latest is what matters
            rest = string.Empty;
        }
        else if (length < position)
        {
            (position, rest) = (0, string.Empty);   // started over
        }

        if (length == position)
        {
            return;
        }

        var bytes = new byte[length - position];
        stream.Position = position;
        var read = stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
        var text = rest + Encoding.Latin1.GetString(bytes, 0, read);
        var end = text.LastIndexOf('\n');
        if (end >= 0)
        {
            lines.AddRange(text[..end].Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.Length is > 0 and <= MaxLine));
        }

        rest = text[(end + 1)..];
        _open[file] = (position + read, rest.Length > MaxLine ? string.Empty : rest);
    }
}
