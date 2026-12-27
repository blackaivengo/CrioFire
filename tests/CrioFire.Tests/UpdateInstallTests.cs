using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CrioFire.Cli;
using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.Tests;

/// <summary>Installing updates: the setting, the checks a download must pass, and how an attempt ends.</summary>
public sealed class UpdateInstallTests : IDisposable
{
    private static readonly byte[] Package = "the installer"u8.ToArray();

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "criofire-install-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    private sealed class FakeSystem : IUpdateSystem
    {
        public bool CanInstall { get; set; } = true;

        public string Architecture => "x64";

        public string Version { get; set; } = "1.1.0";

        public string Sums { get; set; } = $"{Convert.ToHexString(SHA256.HashData(Package))}  criofire-1.1.0-x64.msi\n";

        public SignatureInfo Signed { get; set; } = new(SignatureState.Valid, 0, UpdatePackage.Publisher, UpdatePackage.Publisher);

        public Dictionary<string, string> Properties { get; } = new()
        {
            ["ProductName"] = UpdatePackage.ProductName,
            ["ProductVersion"] = "1.1.0",
            ["UpgradeCode"] = UpdatePackage.UpgradeCode.ToLowerInvariant(),
        };

        public int ExitCode { get; set; }

        public bool ServiceStops { get; set; }

        public int Installs { get; private set; }

        public List<uint> Reopened { get; } = [];

        public void PrepareFolder(string folder) => Directory.CreateDirectory(folder);

        public string ReadText(string url, CancellationToken cancellationToken) => url == UpdateCheck.ReleasesApi
            ? $$"""
                {"tag_name":"v{{Version}}","html_url":"https://github.com/blackaivengo/CrioFire/releases/tag/v{{Version}}","assets":[
                 {"name":"criofire-1.1.0-x64.msi","size":13,"browser_download_url":"{{UpdatePackage.DownloadPrefix}}v{{Version}}/criofire-1.1.0-x64.msi"},
                 {"name":"SHA256SUMS.txt","size":90,"browser_download_url":"{{UpdatePackage.DownloadPrefix}}v{{Version}}/SHA256SUMS.txt"}]}
                """
            : Sums;

        public Task DownloadAsync(string url, string path, long limit, CancellationToken cancellationToken) => File.WriteAllBytesAsync(path, Package, cancellationToken);

        public SignatureInfo Signature(string path) => Signed;

        public IReadOnlyDictionary<string, string> InstallerProperties(string path) => Properties;

        public Task<List<uint>> CloseAppsAsync(CancellationToken cancellationToken) => Task.FromResult(new List<uint> { 2 });

        public void ReopenApps(IReadOnlyList<uint> sessions) => Reopened.AddRange(sessions);

        public Task<int> InstallAsync(string path, string log, CancellationToken cancellationToken)
        {
            Installs++;
            return ServiceStops ? Task.FromCanceled<int>(cancellationToken) : Task.FromResult(ExitCode);
        }
    }

    private UpdateStore Store(bool? policy = null) => new(_dir) { PolicyOverride = () => false, ModePolicyOverride = () => policy };

    private static void Found(UpdateStore store, string version = "1.1.0") =>
        store.Save(new UpdateResult(DateTime.UtcNow, new UpdateRelease(version, UpdateCheck.ReleasesPage, null), null));

    [Fact]
    public void AnAdministratorDecidesUntilAutomaticIsChosen()
    {
        var store = Store();
        Assert.False(store.Automatic);
        store.SetAutomatic(true);
        Assert.True(store.Automatic);
        File.WriteAllText(store.ModePath, "whatever");
        Assert.False(store.Automatic);

        Assert.True(Store(policy: true).Automatic);
        store.SetAutomatic(true);
        Assert.False(Store(policy: false).Automatic);
        Assert.True(Store(policy: false).State("1.0.0").ModeSetByPolicy);
    }

    [Fact]
    public void OnlyAutomaticInstallsByItselfAndOncePerDay()
    {
        var store = Store();
        var system = new FakeSystem();
        var installer = new UpdateInstaller(store, system, "1.0.0");
        var now = DateTime.UtcNow;
        Found(store);
        Assert.False(installer.DueAutomatically(now));
        store.SetAutomatic(true);
        Assert.True(installer.DueAutomatically(now));

        store.SaveInstall(new UpdateInstallResult("1.0.0", "1.1.0", now, now, "It failed.", true));
        Assert.False(installer.DueAutomatically(now.AddHours(23)));
        Assert.True(installer.DueAutomatically(now.AddHours(25)));
        Found(store, "1.2.0");
        Assert.True(installer.DueAutomatically(now));   // a later version is another matter

        system.CanInstall = false;
        Assert.False(installer.DueAutomatically(now));
        system.CanInstall = true;
        store.SetEnabled(false);
        Assert.False(installer.DueAutomatically(now));
    }

    [Fact]
    public async Task AGoodInstallerIsInstalled()
    {
        var store = Store();
        var system = new FakeSystem();
        Assert.Null(await new UpdateInstaller(store, system, "1.0.0").RunAsync(automatic: true, CancellationToken.None));
        Assert.Equal(1, system.Installs);
        var last = store.LastInstall()!;
        Assert.Equal("1.1.0", last.Version);
        Assert.Null(last.Error);
        Assert.NotNull(last.FinishedUtc);
        Assert.Equal(2u, Assert.Single(system.Reopened));
    }

    [Theory]
    [InlineData("unsigned")]
    [InlineData("tampered")]
    [InlineData("signer")]
    [InlineData("organization")]
    [InlineData("hash")]
    [InlineData("unlisted")]
    [InlineData("product")]
    [InlineData("upgradeCode")]
    [InlineData("older")]
    [InlineData("notNewer")]
    public async Task NothingElseIsEverRun(string wrong)
    {
        var store = Store();
        var system = new FakeSystem();
        var current = "1.0.0";
        switch (wrong)
        {
            case "unsigned": system.Signed = new SignatureInfo(SignatureState.NotSigned, 0); break;
            case "tampered": system.Signed = system.Signed with { State = SignatureState.Tampered }; break;
            case "signer": system.Signed = system.Signed with { Signer = "Somebody Else" }; break;
            case "organization": system.Signed = system.Signed with { Organization = "Somebody Else" }; break;
            case "hash": system.Sums = $"{new string('0', 64)}  criofire-1.1.0-x64.msi"; break;
            case "unlisted": system.Sums = "nothing"; break;
            case "product": system.Properties["ProductName"] = "CrioFire Server"; break;
            case "upgradeCode": system.Properties.Remove("UpgradeCode"); break;
            case "older": system.Properties["ProductVersion"] = "0.9.0"; break;
            default: current = "1.1.0"; break;
        }

        var installer = new UpdateInstaller(store, system, current);
        Assert.NotNull(await installer.RunAsync(automatic: false, CancellationToken.None));
        Assert.Equal(0, system.Installs);
        Assert.NotNull(store.LastInstall()!.Error);
        Assert.Null(installer.Stage);
    }

    [Fact]
    public async Task AnInstallerErrorIsReportedAndTheAppOpensAgain()
    {
        var store = Store();
        var system = new FakeSystem { ExitCode = 1603 };
        Assert.Contains("1603", (await new UpdateInstaller(store, system, "1.0.0").RunAsync(automatic: false, CancellationToken.None))!, StringComparison.Ordinal);
        Assert.Equal(2u, Assert.Single(system.Reopened));
    }

    [Fact]
    public void TheNewServiceFinishesWhatTheOldOneStarted()
    {
        var now = DateTime.UtcNow;
        var store = Store();
        var system = new FakeSystem();
        store.SaveInstall(new UpdateInstallResult("1.0.0", "1.1.0", now, null, null, true, [3]));
        Assert.Null(new UpdateInstaller(store, system, "1.1.0").FinishPrevious(now)!.Error);
        Assert.Equal(3u, Assert.Single(system.Reopened));
        Assert.Null(new UpdateInstaller(store, system, "1.1.0").FinishPrevious(now));   // only once

        store.SaveInstall(new UpdateInstallResult("1.0.0", "1.1.0", now, null, null, true, [3]));
        Assert.NotNull(new UpdateInstaller(store, system, "1.0.0").FinishPrevious(now)!.Error);   // rolled back
    }

    [Fact]
    public async Task StoppingTheServiceLeavesTheAttemptOpen()
    {
        var store = Store();
        var system = new FakeSystem { ServiceStops = true };
        using var stop = new CancellationTokenSource();
        var installer = new UpdateInstaller(store, new StoppingSystem(system, stop), "1.0.0");
        Assert.Null(await installer.RunAsync(automatic: true, stop.Token));
        Assert.Null(store.LastInstall()!.FinishedUtc);
        Assert.Equal(2u, Assert.Single(store.LastInstall()!.Sessions!));
        Assert.Empty(system.Reopened);
    }

    /// <summary>The service is told to stop once the apps are closed, as Windows Installer does.</summary>
    private sealed class StoppingSystem(FakeSystem inner, CancellationTokenSource stop) : IUpdateSystem
    {
        public bool CanInstall => true;

        public string Architecture => inner.Architecture;

        public void PrepareFolder(string folder) => inner.PrepareFolder(folder);

        public string ReadText(string url, CancellationToken cancellationToken) => inner.ReadText(url, cancellationToken);

        public Task DownloadAsync(string url, string path, long limit, CancellationToken cancellationToken) => inner.DownloadAsync(url, path, limit, cancellationToken);

        public SignatureInfo Signature(string path) => inner.Signature(path);

        public IReadOnlyDictionary<string, string> InstallerProperties(string path) => inner.InstallerProperties(path);

        public Task<List<uint>> CloseAppsAsync(CancellationToken cancellationToken) => inner.CloseAppsAsync(cancellationToken);

        public void ReopenApps(IReadOnlyList<uint> sessions) => inner.ReopenApps(sessions);

        public Task<int> InstallAsync(string path, string log, CancellationToken cancellationToken)
        {
            stop.Cancel();
            return inner.InstallAsync(path, log, cancellationToken);
        }
    }

    [Fact]
    public void OnlyFilesOfCrioFiresOwnReleasesAreDownloaded()
    {
        var assets = UpdatePackage.Assets($$"""
            {"assets":[{"name":"a.msi","browser_download_url":"https://github.com/someone/else/releases/download/v1/a.msi"},
                       {"name":"b.msi","browser_download_url":"http://github.com/blackaivengo/CrioFire/releases/download/v1/b.msi"},
                       {"name":"c.msi","browser_download_url":"{{UpdatePackage.DownloadPrefix}}v1/c.msi"}, 5, {"name":7}]}
            """);
        Assert.Equal("c.msi", Assert.Single(assets).Name);
        Assert.Empty(UpdatePackage.Assets("[]"));
        Assert.Empty(UpdatePackage.Assets("not json"));
        Assert.Equal("criofire-0.1.0-arm64.msi", UpdatePackage.InstallerName("v0.1.0-rc.2", "arm64"));
    }

    [Theory]
    [InlineData("0.1.0-rc.3", "0.1.0-rc.2", true)]
    [InlineData("0.1.0-rc.10", "0.1.0-rc.2", true)]
    [InlineData("0.1.0-rc.2", "0.1.0-rc.2", false)]
    [InlineData("0.1.0-rc.1", "0.1.0-rc.2", false)]
    [InlineData("0.1.0-rc.1", "0.1.0-beta.9", true)]
    [InlineData("0.1.0-rc.1.1", "0.1.0-rc.1", true)]
    public void LaterPreviewsAreNewer(string latest, string current, bool newer) =>
        Assert.Equal(newer, UpdateCheck.IsNewer(latest, current));

    [Fact]
    public void OnlyAnAdministratorDecidesAboutInstalling()
    {
        var store = Store();
        var handler = new ApiHandler(null!, updates: store) { Installer = new UpdateInstaller(store, new FakeSystem { CanInstall = false }, "1.0.0") };
        var automatic = new ApiRequest { Op = ApiOps.SetUpdateMode, Mode = "automatic" };
        foreach (var rights in new[] { ClientRights.ReadOnly, ClientRights.CrioFireApp })
        {
            Assert.False(handler.Handle(automatic, rights).Ok);
            Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.InstallUpdate }, rights).Ok);
        }

        Assert.Equal(ApiOps.ApprovalRequired, handler.Handle(automatic, ClientRights.CrioFireApp).Code);
        Assert.False(store.Automatic);
        Assert.True(handler.Handle(automatic, ClientRights.Administrator).Update!.Automatic);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.SetUpdateMode, Mode = "sometimes" }, ClientRights.Administrator).Ok);
        Assert.False(handler.Handle(new ApiRequest { Op = ApiOps.InstallUpdate }, ClientRights.Administrator).Ok);   // a portable copy
        Assert.False(new ApiHandler(null!, updates: Store(policy: false)).Handle(automatic, ClientRights.Administrator).Ok);
    }

    [Theory]
    [InlineData("manual")]
    [InlineData("automatic")]
    [InlineData("install")]
    public void TheCommandLineKnowsTheModes(string action)
    {
        var command = CommandLine.Parse(["updates", action], out var error);
        Assert.Null(error);
        Assert.Equal(CommandKind.Updates, command.Kind);
        Assert.Equal(action, command.UpdateAction);
    }

    [Fact]
    public void AnInstallersPropertiesAreRead()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, "test.msi");
        var longName = new string('x', 700);
        Assert.Equal(0u, MsiOpenDatabase(path, 3, out var database));   // MSIDBOPEN_CREATE
        foreach (var sql in new[]
        {
            "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)",
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.2.3')",
            $"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', '{longName}')",
        })
        {
            Assert.Equal(0u, MsiDatabaseOpenView(database, sql, out var view));
            Assert.Equal(0u, MsiViewExecute(view, 0));
            Assert.Equal(0u, MsiCloseHandle(view));
        }

        Assert.Equal(0u, MsiDatabaseCommit(database));
        Assert.Equal(0u, MsiCloseHandle(database));

        using var held = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);   // as during an update
        var properties = new WindowsUpdateSystem().InstallerProperties(path);
        Assert.Equal("1.2.3", properties["ProductVersion"]);
        Assert.Equal(longName, properties["ProductName"]);
    }

    [DllImport("msi.dll", EntryPoint = "MsiOpenDatabaseW", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint MsiOpenDatabase(string path, nint persist, out uint database);

    [DllImport("msi.dll", EntryPoint = "MsiDatabaseOpenViewW", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint MsiDatabaseOpenView(uint database, string query, out uint view);

    [DllImport("msi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint MsiViewExecute(uint view, uint record);

    [DllImport("msi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint MsiDatabaseCommit(uint database);

    [DllImport("msi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint MsiCloseHandle(uint handle);
}
