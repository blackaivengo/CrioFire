using CrioFire.Core;

namespace CrioFire.Service;

/// <summary>
/// Looks for a newer CrioFire once a day, when the check is on (Settings, or criofire updates
/// on|off) and group policy does not turn it off. With updates set to automatic it then installs
/// the newer version; otherwise the app shows a banner and an administrator decides.
/// </summary>
internal sealed partial class UpdateService(ILogger<UpdateService> logger, UpdateStore store, UpdateInstaller installer) : BackgroundService
{
    private static readonly TimeSpan FirstLook = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan LookEvery = TimeSpan.FromMinutes(30);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            Finished(installer);
            await Task.Delay(FirstLook, stoppingToken).ConfigureAwait(false);   // let the PC finish starting
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    var now = DateTime.UtcNow;
                    if (store.Due(now))
                    {
                        var result = UpdateCheck.Fetch(now, stoppingToken);
                        store.Save(result);
                        if (result.Error is not null)
                        {
                            LogCheckFailed(logger, result.Error);
                        }
                        else if (result.Latest is { } latest && UpdateCheck.IsNewer(latest.Version, UpdateCheck.CurrentVersion))
                        {
                            LogNewVersion(logger, latest.Version, latest.Url);
                        }
                    }

                    if (installer.DueAutomatically(DateTime.UtcNow))
                    {
                        LogInstalling(logger);
                        if (await installer.RunAsync(automatic: true, stoppingToken).ConfigureAwait(false) is { } problem)
                        {
                            LogInstallFailed(logger, problem);
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    LogCheckFailed(logger, ex.Message);
                }

                await Task.Delay(LookEvery, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Service stopping.
        }
    }

    /// <summary>An update replaced the service that started it: this one says how it went.</summary>
    private void Finished(UpdateInstaller updates)
    {
        try
        {
            if (updates.FinishPrevious(DateTime.UtcNow) is not { } done)
            {
                return;
            }

            if (done.Error is null)
            {
                LogUpdated(logger, done.From, done.Version);
            }
            else
            {
                LogInstallFailed(logger, done.Error);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogInstallFailed(logger, ex.Message);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Installing the newer CrioFire.")]
    private static partial void LogInstalling(ILogger logger);

    [LoggerMessage(Level = LogLevel.Information, Message = "CrioFire was updated from {From} to {Version}.")]
    private static partial void LogUpdated(ILogger logger, string from, string version);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The update could not be installed: {Reason}")]
    private static partial void LogInstallFailed(ILogger logger, string reason);

    [LoggerMessage(Level = LogLevel.Information, Message = "CrioFire {Version} is available: {Url}")]
    private static partial void LogNewVersion(ILogger logger, string version, string url);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The update check failed: {Reason}")]
    private static partial void LogCheckFailed(ILogger logger, string reason);
}
