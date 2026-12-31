using CrioFire.Core;
using CrioFire.Core.Api;

namespace CrioFire.Service;

/// <summary>
/// Hosts the local API (\\.\pipe\criofire) so criofire-ui.exe and criofire.exe can work without
/// administrator rights. Uses its own filtering-engine session.
/// </summary>
internal sealed partial class ApiService(ILogger<ApiService> logger, SelfProtection selfProtection, NetEventFeed feed, UpdateStore updates, UpdateInstaller installer, StayConnectedKeeper connected) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var engine = WfpEngine.Open();
            var server = new ApiServer(new ApiHandler(
                engine,
                new TemporaryRuleStore(TemporaryRuleStore.DefaultPath),
                new TrafficLog(TrafficLog.DefaultPath),
                new TrafficLog(TrafficLog.AllowedPath),
                new IdentityGuard(new ProgramIdentityStore(ProgramIdentityStore.DefaultPath), new AuthenticodeSignatures()),
                new RuleBackupStore(RuleBackupStore.DefaultFolder),
                new TamperProtection(TamperProtection.DefaultPath),
                new LicenseStore(LicenseStore.DefaultPath),
                new CrioFire.Core.Management.ServerLinkStore(CrioFire.Core.Management.ServerLinkStore.DefaultPath),
                new ManagedPolicyStore(ManagedPolicyStore.DefaultPath),
                new DomainRuleStore(DomainRuleStore.DefaultPath),
                new DataUsageStore(DataUsageStore.DefaultPath),
                new LogSettingsStore(LogSettingsStore.DefaultPath),
                updates,
                selfProtection)
            {
                Feed = feed,
                Installer = installer,
                Journal = new ChangeJournal(ChangeJournal.DefaultPath),
                UserName = session => session is { } id && UserSession.Name(id) is { } name ? name : "unknown",
                LogExport = new LogExportStore(LogExportStore.DefaultFolder),
                Blocklist = new BlocklistStore(BlocklistStore.DefaultFolder),
                Offenders = OffenderStore.Default,
                Changed = LastChange.Default,
                Incoming = new IncomingStore(IncomingStore.DefaultFolder),
                StayConnected = connected,
            });
            // Another program may hold the pipe's name (it took it while the service was not
            // running, to pose as the service). Keep trying: the name is ours the moment it lets go,
            // and CrioFire's own programs refuse a pipe that is not the service's.
            var reported = false;
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    LogListening(logger, ApiServer.DefaultPipeName);
                    await server.RunAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (!reported)
                    {
                        LogFailed(logger, ex);
                        reported = true;
                    }
                }

                await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Service stopping.
        }
        catch (WfpException ex)
        {
            // Without this the app says that the service is not running, for as long as it runs.
            LogFailed(logger, ex);
            await Task.Delay(TimeSpan.FromMinutes(1), stoppingToken).ConfigureAwait(false);
            await ExecuteAsync(stoppingToken).ConfigureAwait(false);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Local API listening on named pipe {PipeName}.")]
    private static partial void LogListening(ILogger logger, string pipeName);

    [LoggerMessage(Level = LogLevel.Error, Message = "The local API could not start (another program may be holding the pipe's name). Trying again every few seconds.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
