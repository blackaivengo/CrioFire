using System.Text.Json;
using System.Text.Json.Serialization;
using CrioFire.Core.Api;

namespace CrioFire.Core;

/// <summary>One change to CrioFire: who made it, how, and what it was.</summary>
/// <param name="User">DOMAIN\name; the management server's policy, or CrioFire itself, for changes nobody at this PC made.</param>
/// <param name="Via">app, command line or server.</param>
/// <param name="Op">The request's name (<see cref="ApiOps"/>), for programs that read this.</param>
public sealed record ChangeEntry(DateTime TimeUtc, string User, string Via, string Op, string Text);

/// <summary>
/// %ProgramData%\criofire\changes.log: every change to the rules and settings, one JSON object per
/// line. The service and the elevated command line both write it. Clearing the connection history
/// does not touch it. Not proof against an administrator of this PC: send the entries to another
/// computer (<see cref="LogExportSettings"/>) where that matters.
/// </summary>
public sealed class ChangeJournal(string path)
{
    private const long MaxBytes = 5 << 20;
    private static readonly Lock Gate = new();

    public static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "criofire", "changes.log");

    public string FilePath { get; } = path;

    /// <summary>What a successful request changed; null for one that only reads.</summary>
    public static ChangeEntry? For(ApiRequest request, string user, string via, DateTime nowUtc)
    {
        ArgumentNullException.ThrowIfNull(request);
        return ApiOps.IsWrite(request.Op) || request.Op == ApiOps.ResetUsage
            ? new ChangeEntry(nowUtc, user, via, request.Op!, ApprovalText.Describe(request))
            : null;
    }

    /// <summary>Never throws: a change that was made must not be reported as failed because its record was not.</summary>
    public void Add(ChangeEntry entry)
    {
        var line = JsonSerializer.Serialize(entry, ChangeJson.Default.ChangeEntry) + "\n";   // plain ASCII: other characters are escaped
        lock (Gate)
        {
            for (var attempt = 0; attempt < 5; attempt++)
            {
                try
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
                    if (new FileInfo(FilePath) is { Exists: true, Length: > MaxBytes })
                    {
                        File.Move(FilePath, FilePath + ".1", overwrite: true);
                    }

                    using var stream = new FileStream(FilePath, FileMode.Append, FileAccess.Write, FileShare.Read | FileShare.Delete);
                    stream.Write(System.Text.Encoding.ASCII.GetBytes(line));
                    return;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Thread.Sleep(20);   // the other process is writing
                }
            }
        }
    }

    /// <summary>The changes since then, latest first.</summary>
    public IReadOnlyList<ChangeEntry> Read(DateTime fromUtc, int max = 1000)
    {
        var entries = new List<ChangeEntry>();
        foreach (var file in new[] { FilePath + ".1", FilePath })
        {
            try
            {
                if (!File.Exists(file))
                {
                    continue;
                }

                using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                while (reader.ReadLine() is { } line)
                {
                    if (Parse(line) is { } entry && entry.TimeUtc >= fromUtc)
                    {
                        entries.Add(entry);
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Being replaced: what could be read is shown.
            }
        }

        return [.. entries.OrderByDescending(e => e.TimeUtc).Take(max)];
    }

    public static ChangeEntry? Parse(string line)
    {
        try
        {
            return JsonSerializer.Deserialize(line, ChangeJson.Default.ChangeEntry) is { User: not null, Text: not null } entry ? entry : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(ChangeEntry))]
internal sealed partial class ChangeJson : JsonSerializerContext;
