using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace CrioFire.Core;

/// <summary>A file of a release.</summary>
public sealed record UpdateAsset(string Name, string Url, long Size);

/// <summary>The last time CrioFire installed (or tried to install) an update.</summary>
/// <param name="From">The version before.</param>
/// <param name="Version">The version installed.</param>
/// <param name="FinishedUtc">Null while Windows Installer is at it: it replaces the service that started it.</param>
/// <param name="Error">Why it did not work; null when it did.</param>
/// <param name="Automatic">Started by the service, not by an administrator's click.</param>
/// <param name="Sessions">Windows sessions the app was open in, to open it there again.</param>
public sealed record UpdateInstallResult(string From, string Version, DateTime StartedUtc, DateTime? FinishedUtc, string? Error, bool Automatic, List<uint>? Sessions = null);

/// <summary>What an update needs from Windows and the network; replaced in tests.</summary>
public interface IUpdateSystem
{
    /// <summary>This CrioFire was installed by its installer, so the installer can replace it.</summary>
    bool CanInstall { get; }

    /// <summary>x64 or arm64.</summary>
    string Architecture { get; }

    /// <summary>Makes the download folder, closed to everyone but administrators and the service.</summary>
    void PrepareFolder(string folder);

    string ReadText(string url, CancellationToken cancellationToken);

    Task DownloadAsync(string url, string path, long limit, CancellationToken cancellationToken);

    SignatureInfo Signature(string path);

    /// <summary>The installer's Property table (ProductName, ProductVersion, UpgradeCode...).</summary>
    IReadOnlyDictionary<string, string> InstallerProperties(string path);

    /// <summary>Waits for the app to close itself, ends what is left, and says in which sessions it was open.</summary>
    Task<List<uint>> CloseAppsAsync(CancellationToken cancellationToken);

    void ReopenApps(IReadOnlyList<uint> sessions);

    /// <summary>Runs Windows Installer without a window; returns its exit code.</summary>
    Task<int> InstallAsync(string path, string log, CancellationToken cancellationToken);
}

/// <summary>The checks a downloaded installer must pass. Nothing that fails one is ever run.</summary>
public static class UpdatePackage
{
    public const string Publisher = "CrioSoft LLC";
    public const string ProductName = "CrioFire Private Firewall";

    /// <summary>The installer's upgrade code (installer/Package.wxs): CrioFire, and not CrioFire Server.</summary>
    public const string UpgradeCode = "{198D2F7E-447B-44B2-93B5-0DA622466CAA}";

    public const string SumsName = "SHA256SUMS.txt";
    public const string DownloadPrefix = "https://github.com/blackaivengo/CrioFire/releases/download/";
    public const long MaxBytes = 500L << 20;

    /// <summary>The files in GitHub's answer for a release: only those served from CrioFire's own releases.</summary>
    public static IReadOnlyList<UpdateAsset> Assets(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("assets", out var assets) || assets.ValueKind != JsonValueKind.Array)
            {
                return [];
            }

            var found = new List<UpdateAsset>();
            foreach (var a in assets.EnumerateArray())
            {
                if (a.ValueKind == JsonValueKind.Object
                    && a.TryGetProperty("name", out var n) && n.ValueKind == JsonValueKind.String && n.GetString() is { Length: > 0 } name
                    && a.TryGetProperty("browser_download_url", out var u) && u.ValueKind == JsonValueKind.String && u.GetString() is { } url
                    && url.StartsWith(DownloadPrefix, StringComparison.OrdinalIgnoreCase)
                    && Uri.TryCreate(url, UriKind.Absolute, out _))
                {
                    found.Add(new UpdateAsset(name, url, a.TryGetProperty("size", out var s) && s.TryGetInt64(out var size) ? size : 0));
                }
            }

            return found;
        }
        catch (JsonException)
        {
            return [];
        }
    }

    /// <summary>1.2.0-rc.1 → "1.2.0", as Windows Installer knows it.</summary>
    public static string NumericVersion(string version) => UpdateCheck.Normalize(version).Split('-')[0];

    public static string InstallerName(string version, string architecture) => $"criofire-{NumericVersion(version)}-{architecture}.msi";

    /// <summary>The SHA-256 a SHA256SUMS.txt gives for a file, in upper case; null when it has none.</summary>
    public static string? ExpectedHash(string sums, string fileName)
    {
        ArgumentNullException.ThrowIfNull(sums);
        foreach (var line in sums.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var parts = line.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (parts.Length == 2 && parts[1].TrimStart('*').Equals(fileName, StringComparison.OrdinalIgnoreCase)
                && parts[0].Length == 64 && parts[0].All(char.IsAsciiHexDigit))
            {
                return parts[0].ToUpperInvariant();
            }
        }

        return null;
    }

    /// <summary>What is wrong with the installer; null when it is CrioSoft's CrioFire installer for that version.</summary>
    public static string? Problem(SignatureInfo signature, IReadOnlyDictionary<string, string> properties, string version)
    {
        ArgumentNullException.ThrowIfNull(signature);
        ArgumentNullException.ThrowIfNull(properties);
        if (signature.State != SignatureState.Valid)
        {
            return $"The installer's signature is not valid ({signature.State}).";
        }

        if (signature.Signer != Publisher || signature.Organization != Publisher)
        {
            return $"The installer is signed by {signature.Signer ?? "someone unknown"}, not by {Publisher}.";
        }

        if (!string.Equals(properties.GetValueOrDefault("UpgradeCode"), UpgradeCode, StringComparison.OrdinalIgnoreCase)
            || properties.GetValueOrDefault("ProductName") != ProductName)
        {
            return $"The download is not the {ProductName} installer.";
        }

        // An older signed installer, published again under a new number, stops here.
        return properties.GetValueOrDefault("ProductVersion") == NumericVersion(version)
            ? null
            : $"The installer is version {properties.GetValueOrDefault("ProductVersion") ?? "?"}, not {NumericVersion(version)}.";
    }
}

/// <summary>
/// Installs a newer CrioFire: downloads the installer from CrioFire's GitHub releases into a
/// folder only administrators can write to, checks its SHA-256, its signature (CrioSoft LLC) and
/// that it is CrioFire in that version, then has Windows Installer replace this one. The rules
/// stay in force meanwhile: Windows keeps them while the service is replaced.
/// </summary>
public sealed class UpdateInstaller(UpdateStore store, IUpdateSystem system, string current)
{
    public const string Downloading = "downloading";
    public const string Installing = "installing";

    /// <summary>The same version is tried on its own at most once in this time.</summary>
    public static readonly TimeSpan RetryAfter = TimeSpan.FromDays(1);

    private int _running;
    private volatile string? _stage;

    /// <summary>downloading or installing; null when nothing is going on.</summary>
    public string? Stage => _stage;

    public bool CanInstall => system.CanInstall;

    /// <summary>The setting is "automatic", a newer version is out, and it was not tried in the last day.</summary>
    public bool DueAutomatically(DateTime nowUtc)
    {
        var state = store.State(current);
        return state is { Automatic: true, Enabled: true, TurnedOffByPolicy: false, Newer: true, Last.Latest: { } latest } && CanInstall && _stage is null
            && (store.LastInstall() is not { } tried || tried.Version != latest.Version || nowUtc - tried.StartedUtc >= RetryAfter || tried.StartedUtc > nowUtc);
    }

    /// <summary>Starts in the background; false when an update is already going on.</summary>
    public bool TryStart()
    {
        if (!CanInstall)
        {
            throw new InvalidOperationException("This CrioFire was not installed by its installer. Download the new version from the release page.");
        }

        if (_stage is not null)
        {
            return false;
        }

        _stage = Downloading;   // so the next status already says so
        _ = Task.Run(() => RunAsync(automatic: false, CancellationToken.None));
        return true;
    }

    /// <summary>Downloads, checks and installs. Returns what went wrong; null when it worked, or when another run is at it.</summary>
    public async Task<string?> RunAsync(bool automatic, CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _running, 1) == 1)
        {
            return null;
        }

        var attempt = new UpdateInstallResult(current, store.Last()?.Latest?.Version ?? "?", DateTime.UtcNow, null, null, automatic);
        try
        {
            _stage = Downloading;
            var json = system.ReadText(UpdateCheck.ReleasesApi, cancellationToken);
            if (UpdateCheck.ParseLatest(json) is not { } release || !UpdateCheck.IsNewer(release.Version, current))
            {
                throw new InvalidOperationException("There is no newer CrioFire to install.");
            }

            attempt = attempt with { Version = release.Version };
            store.Save(new UpdateResult(DateTime.UtcNow, release, null));
            store.SaveInstall(attempt);

            var folder = store.DownloadFolder;
            system.PrepareFolder(folder);
            foreach (var old in Directory.EnumerateFiles(folder, "*.msi"))
            {
                File.Delete(old);
            }

            var assets = UpdatePackage.Assets(json);
            var name = UpdatePackage.InstallerName(release.Version, system.Architecture);
            var installer = Asset(assets, name);
            var expected = UpdatePackage.ExpectedHash(system.ReadText(Asset(assets, UpdatePackage.SumsName).Url, cancellationToken), name)
                ?? throw new InvalidOperationException($"{UpdatePackage.SumsName} does not list {name}.");
            var path = Path.Combine(folder, name);
            await system.DownloadAsync(installer.Url, path, UpdatePackage.MaxBytes, cancellationToken).ConfigureAwait(false);

            // Held open from the first check until Windows Installer is done, so nobody can put
            // another file in its place in between.
            using var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var hash = Convert.ToHexString(await SHA256.HashDataAsync(held, cancellationToken).ConfigureAwait(false));
            if (hash != expected)
            {
                throw new InvalidOperationException("The download is damaged or was changed: its SHA-256 is not the published one.");
            }

            if (UpdatePackage.Problem(system.Signature(path), system.InstallerProperties(path), release.Version) is { } problem)
            {
                throw new InvalidOperationException(problem);
            }

            _stage = Installing;   // the app sees this and closes itself
            attempt = attempt with { Sessions = await system.CloseAppsAsync(cancellationToken).ConfigureAwait(false) };
            store.SaveInstall(attempt);

            // Usually this never returns: the installer stops this service and starts the new one,
            // which finds the attempt in update-install.json and finishes it (FinishPrevious).
            var code = await system.InstallAsync(path, Path.Combine(folder, "install.log"), cancellationToken).ConfigureAwait(false);
            if (code is not (0 or 3010 or 1641))
            {
                throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture, $"Windows Installer stopped with error {code}. Its log is {Path.Combine(folder, "install.log")}."));
            }

            Finish(attempt, code == 0 ? null : "Restart Windows to finish the update.");
            return null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return null;   // the service is stopping: most likely for the installer
        }
#pragma warning disable CA1031 // an update that fails in whatever way must not take the firewall with it
        catch (Exception ex)
#pragma warning restore CA1031
        {
            var reason = ex is OperationCanceledException ? "The download took too long." : ex.GetBaseException().Message;
            Finish(attempt, reason);
            return reason;
        }
        finally
        {
            _stage = null;
            Volatile.Write(ref _running, 0);
        }
    }

    /// <summary>
    /// When the service starts: if an update was under way, this version tells how it ended.
    /// Opens the app again where it was open.
    /// </summary>
    public UpdateInstallResult? FinishPrevious(DateTime nowUtc)
    {
        if (store.LastInstall() is not { FinishedUtc: null } attempt)
        {
            return null;
        }

        var done = attempt with
        {
            FinishedUtc = nowUtc,
            Error = attempt.Version == current ? null : "The update was not completed; the version before it was put back.",
            Sessions = null,
        };
        store.SaveInstall(done);
        if (attempt.Sessions is { Count: > 0 } sessions && nowUtc - attempt.StartedUtc < TimeSpan.FromHours(1))
        {
            system.ReopenApps(sessions);
        }

        return done;
    }

    private void Finish(UpdateInstallResult attempt, string? error)
    {
        try
        {
            store.SaveInstall(attempt with { FinishedUtc = DateTime.UtcNow, Error = error, Sessions = null });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Not remembered; the next check starts over.
        }

        if (attempt.Sessions is { Count: > 0 } sessions)
        {
            system.ReopenApps(sessions);
        }
    }

    private static UpdateAsset Asset(IReadOnlyList<UpdateAsset> assets, string name) =>
        assets.FirstOrDefault(a => a.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"The release has no {name}.");
}

/// <summary>The real thing: GitHub, Windows Installer and the signed-in users' sessions.</summary>
public sealed partial class WindowsUpdateSystem : IUpdateSystem
{
    private const string AppProcess = "criofire-ui";

    private static readonly TimeSpan CloseWait = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan DownloadLimit = TimeSpan.FromMinutes(30);

    public string Architecture => RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.Arm64 ? "arm64" : "x64";

    public bool CanInstall
    {
        get
        {
            if (!OperatingSystem.IsWindows())
            {
                return false;
            }

            try
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"Software\CrioSoft\CrioFire");
                return key?.GetValue("InstallDir") is string folder && folder.Length > 0
                    && string.Equals(
                        Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder)),
                        Path.TrimEndingDirectorySeparator(Path.GetFullPath(AppContext.BaseDirectory)),
                        StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException or ArgumentException)
            {
                return false;
            }
        }
    }

    public void PrepareFolder(string folder) => FolderGuard.Secure(folder, FolderAccess.AdministratorsOnly, setAsideForeignFiles: true);

    public string ReadText(string url, CancellationToken cancellationToken) => UpdateCheck.ReadText(url, cancellationToken);

    public async Task DownloadAsync(string url, string path, long limit, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(DownloadLimit);
        await UpdateCheck.DownloadAsync(url, path, limit, timeout.Token).ConfigureAwait(false);
    }

    public SignatureInfo Signature(string path) => AuthenticodeSignatures.Describe(path, online: true);

    public IReadOnlyDictionary<string, string> InstallerProperties(string path) => MsiFile.Properties(path);

    public async Task<List<uint>> CloseAppsAsync(CancellationToken cancellationToken)
    {
        var sessions = new HashSet<uint>();
        var until = DateTime.UtcNow + CloseWait;
        while (true)
        {
            var open = Process.GetProcessesByName(AppProcess);
            try
            {
                foreach (var app in open)
                {
                    sessions.Add((uint)app.SessionId);
                }

                if (open.Length == 0)
                {
                    break;
                }

                if (DateTime.UtcNow >= until)
                {
                    foreach (var app in open)
                    {
                        try
                        {
                            app.Kill();
                        }
                        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
                        {
                            // Gone in the meantime, or not ours to end: Windows Installer copes.
                        }
                    }

                    break;
                }
            }
            finally
            {
                foreach (var app in open)
                {
                    app.Dispose();
                }
            }

            await Task.Delay(250, cancellationToken).ConfigureAwait(false);
        }

        sessions.Remove(0);   // services' session: no desktop
        return [.. sessions];
    }

    public void ReopenApps(IReadOnlyList<uint> sessions)
    {
        ArgumentNullException.ThrowIfNull(sessions);
        var app = Path.Combine(AppContext.BaseDirectory, AppProcess + ".exe");
        foreach (var session in sessions)
        {
            UserSession.Start(session, app, AutostartCommand.For(app));
        }
    }

    public async Task<int> InstallAsync(string path, string log, CancellationToken cancellationToken)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Environment.SystemDirectory,
        };
        foreach (var argument in new[] { "/i", path, "/qn", "/norestart", "/l*v", log })
        {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start) ?? throw new InvalidOperationException("Windows Installer did not start.");
        await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        return process.ExitCode;
    }
}

/// <summary>Reads a Windows Installer package without installing it.</summary>
internal static partial class MsiFile
{
    private const uint NoMoreItems = 259;

    public static IReadOnlyDictionary<string, string> Properties(string path)
    {
        var properties = new Dictionary<string, string>(StringComparer.Ordinal);
        Check(MsiOpenDatabase(path, 0, out var database));
        try
        {
            Check(MsiDatabaseOpenView(database, "SELECT `Property`, `Value` FROM `Property`", out var view));
            try
            {
                Check(MsiViewExecute(view, 0));
                while (true)
                {
                    var result = MsiViewFetch(view, out var record);
                    if (result == NoMoreItems)
                    {
                        return properties;
                    }

                    Check(result);
                    try
                    {
                        properties[Text(record, 1)] = Text(record, 2);
                    }
                    finally
                    {
                        _ = MsiCloseHandle(record);
                    }
                }
            }
            finally
            {
                _ = MsiCloseHandle(view);
            }
        }
        finally
        {
            _ = MsiCloseHandle(database);
        }
    }

    private static unsafe string Text(uint record, uint field)
    {
        const uint moreData = 234;
        var length = 256u;
        while (true)
        {
            var buffer = new char[length + 1];
            var size = (uint)buffer.Length;
            uint result;
            fixed (char* p = buffer)
            {
                result = MsiRecordGetString(record, field, p, ref size);
            }

            if (result != moreData)
            {
                Check(result);
                return new string(buffer, 0, (int)size);
            }

            length = size;
        }
    }

    private static void Check(uint result)
    {
        if (result != 0)
        {
            throw new IOException(string.Create(CultureInfo.InvariantCulture, $"The download is not a readable Windows Installer package (error {result})."));
        }
    }

    [LibraryImport("msi.dll", EntryPoint = "MsiOpenDatabaseW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint MsiOpenDatabase(string path, nint persist, out uint database);

    [LibraryImport("msi.dll", EntryPoint = "MsiDatabaseOpenViewW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint MsiDatabaseOpenView(uint database, string query, out uint view);

    [LibraryImport("msi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint MsiViewExecute(uint view, uint record);

    [LibraryImport("msi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint MsiViewFetch(uint view, out uint record);

    [LibraryImport("msi.dll", EntryPoint = "MsiRecordGetStringW")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial uint MsiRecordGetString(uint record, uint field, char* value, ref uint length);

    [LibraryImport("msi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint MsiCloseHandle(uint handle);
}

/// <summary>Starts a program on a signed-in user's desktop, as that user (only SYSTEM can).</summary>
public static partial class UserSession
{
    /// <summary>DOMAIN\name of the person signed in to a session; null when nobody is.</summary>
    public static string? Name(uint session)
    {
        const int userName = 5, domainName = 7;
        return OperatingSystem.IsWindows() && Query(session, userName) is { Length: > 0 } user ? $"{Query(session, domainName)}\\{user}" : null;
    }

    /// <summary>Whether a session is shown on another computer by Remote Desktop.</summary>
    internal static bool IsRemoteDesktop(uint session)
    {
        const int clientProtocol = 16;
        if (!OperatingSystem.IsWindows() || !WTSQuerySessionInformation(0, session, clientProtocol, out var data, out var bytes))
        {
            return false;
        }

        try
        {
            return bytes >= 2 && Marshal.ReadInt16(data) == 2;
        }
        finally
        {
            WTSFreeMemory(data);
        }
    }

    private static string? Query(uint session, int what)
    {
        if (!WTSQuerySessionInformation(0, session, what, out var text, out _))
        {
            return null;
        }

        try
        {
            return Marshal.PtrToStringUni(text);
        }
        finally
        {
            WTSFreeMemory(text);
        }
    }

    [LibraryImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQuerySessionInformation(nint server, uint session, int what, out nint text, out uint bytes);

    [LibraryImport("wtsapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void WTSFreeMemory(nint memory);

    private const uint CreateUnicodeEnvironment = 0x400;

    internal static unsafe bool Start(uint session, string program, string commandLine)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(program) || !WTSQueryUserToken(session, out var token))
        {
            return false;   // signed out meanwhile
        }

        nint environment = 0;
        try
        {
            if (!CreateEnvironmentBlock(out environment, token, inherit: false))
            {
                environment = 0;
            }

            var command = (commandLine + '\0').ToCharArray();   // Windows may write into it
            fixed (char* desktop = "winsta0\\default")
            fixed (char* line = command)
            {
                var startup = new StartupInfo { Size = (uint)sizeof(StartupInfo), Desktop = desktop };
                var started = CreateProcessAsUser(token, program, line, 0, 0, inheritHandles: false,
                    environment == 0 ? 0 : CreateUnicodeEnvironment, environment, Path.GetDirectoryName(program), in startup, out var process);
                if (started)
                {
                    _ = CloseHandle(process.Thread);
                    _ = CloseHandle(process.Process);
                }

                return started;
            }
        }
        finally
        {
            if (environment != 0)
            {
                _ = DestroyEnvironmentBlock(environment);
            }

            _ = CloseHandle(token);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct StartupInfo
    {
        public uint Size;
        public char* Reserved;
        public char* Desktop;
        public char* Title;
        public uint X;
        public uint Y;
        public uint XSize;
        public uint YSize;
        public uint XCountChars;
        public uint YCountChars;
        public uint FillAttribute;
        public uint Flags;
        public ushort ShowWindow;
        public ushort Reserved2Size;
        public byte* Reserved2;
        public nint StdInput;
        public nint StdOutput;
        public nint StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint Process;
        public nint Thread;
        public uint ProcessId;
        public uint ThreadId;
    }

    [LibraryImport("wtsapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSQueryUserToken(uint session, out nint token);

    [LibraryImport("userenv.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateEnvironmentBlock(out nint environment, nint token, [MarshalAs(UnmanagedType.Bool)] bool inherit);

    [LibraryImport("userenv.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyEnvironmentBlock(nint environment);

    [LibraryImport("advapi32.dll", EntryPoint = "CreateProcessAsUserW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool CreateProcessAsUser(nint token, string program, char* commandLine, nint processAttributes, nint threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint flags, nint environment, string? folder, in StartupInfo startup, out ProcessInformation process);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);
}
