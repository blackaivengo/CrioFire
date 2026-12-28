using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CrioFire.Core;

/// <param name="App">The program someone blocked.</param>
public sealed record BlockedFile(string App, string Sha256, long Size, DateTime LastWriteUtc);

/// <summary>What <see cref="BlockedCopies"/> remembers.</summary>
public sealed record BlockedFiles(List<BlockedFile> Blocked, List<string> Handled);

/// <summary>
/// A block rule names a file, so a copy of the program under another name would be free to connect in
/// Learning mode. This recognizes copies by their contents when they connect. A program that changes
/// its own contents is another program to it: that is what Ask and Allow-list mode are for.
/// %ProgramData%\criofire\blocked-programs.json.
/// </summary>
public sealed class BlockedCopies(string path)
{
    private const int MaxSeen = 5_000;
    private const int MaxHandled = 1_000;

    private readonly Dictionary<string, (long Size, DateTime Written)> _seen = new(StringComparer.OrdinalIgnoreCase);
    private BlockedFiles? _files;

    public static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "criofire", "blocked-programs.json");

    private BlockedFiles Files => _files ??= JsonFile.Read(path, BlockedCopiesJson.Default.BlockedFiles) is { Blocked: not null, Handled: not null } f ? f : new BlockedFiles([], []);

    /// <summary>Which programs are blocked now. Their contents are read once, and kept when the file is gone.</summary>
    public void Follow(IReadOnlyCollection<string> blockedApps)
    {
        ArgumentNullException.ThrowIfNull(blockedApps);
        var changed = Files.Blocked.RemoveAll(b => !blockedApps.Contains(b.App, StringComparer.OrdinalIgnoreCase)) > 0;
        foreach (var app in blockedApps.Where(a => !KnownApps.IsKernel(a) && !StoreApps.IsPackage(a)))
        {
            var known = Files.Blocked.FirstOrDefault(b => b.App.Equals(app, StringComparison.OrdinalIgnoreCase));
            if (new FileInfo(app) is { Exists: true } file && (known is null || known.Size != file.Length || known.LastWriteUtc != file.LastWriteTimeUtc) && Hash(app) is { } hash)
            {
                Files.Blocked.RemoveAll(b => b.App.Equals(app, StringComparison.OrdinalIgnoreCase));
                Files.Blocked.Add(new BlockedFile(app, hash, file.Length, file.LastWriteTimeUtc));
                changed = true;
            }
        }

        if (changed)
        {
            _seen.Clear();   // a program that was fine may be a copy of one blocked since
            Save();
        }
    }

    /// <summary>The blocked program this one is a copy of; null when it is none, or was dealt with before.</summary>
    public string? OriginalOf(string app)
    {
        ArgumentNullException.ThrowIfNull(app);
        if (Files.Blocked.Count == 0 || new FileInfo(app) is not { Exists: true } file)
        {
            return null;
        }

        var now = (file.Length, file.LastWriteTimeUtc);
        if (_seen.TryGetValue(app, out var seen) && seen == now)
        {
            return null;
        }

        if (_seen.Count >= MaxSeen)
        {
            _seen.Clear();
        }

        _seen[app] = now;
        if (!Files.Blocked.Any(b => b.Size == file.Length && !b.App.Equals(app, StringComparison.OrdinalIgnoreCase)) || Hash(app) is not { } hash)
        {
            return null;
        }

        var original = Files.Blocked.FirstOrDefault(b => b.Sha256 == hash && !b.App.Equals(app, StringComparison.OrdinalIgnoreCase));
        var handled = hash + "|" + app.ToUpperInvariant();
        if (original is null || Files.Handled.Contains(handled))
        {
            return null;
        }

        // Once: when the user takes the block of the copy away again, that is the last word.
        Files.Handled.Add(handled);
        if (Files.Handled.Count > MaxHandled)
        {
            Files.Handled.RemoveAt(0);
        }

        Save();
        return original.App;
    }

    private void Save() => JsonFile.Write(path, JsonSerializer.Serialize(Files, BlockedCopiesJson.Default.BlockedFiles));

    private static string? Hash(string file)
    {
        try
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexString(SHA256.HashData(stream));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(BlockedFiles))]
internal sealed partial class BlockedCopiesJson : JsonSerializerContext;

/// <summary>
/// Programs that do what a script or a command line tells them: allowed once, every script and every
/// harmful program on the PC can connect through them.
/// </summary>
public static class ScriptTools
{
    private static readonly HashSet<string> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "powershell_ise.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "msbuild.exe", "installutil.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "tar.exe", "ftp.exe", "ssh.exe", "scp.exe", "sftp.exe", "wmic.exe", "msiexec.exe", "wsl.exe", "bash.exe",
        "python.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe", "perl.exe", "ruby.exe", "php.exe", "wget.exe",
    };

    public static bool Is(string? app) => app is not null && Names.Contains(app[(app.LastIndexOfAny(['\\', '/']) + 1)..]);
}
