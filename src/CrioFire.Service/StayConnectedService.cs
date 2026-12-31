using CrioFire.Core;

namespace CrioFire.Service;

/// <summary>Keeps the filters of <see cref="StayConnectedKeeper"/> there, and forgets addresses nobody uses any more.</summary>
internal sealed partial class StayConnectedService(ILogger<StayConnectedService> logger, StayConnectedKeeper keeper) : BackgroundService
{
    private static readonly TimeSpan LookEvery = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        string? reported = null;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var engine = WfpEngine.Open();
                keeper.Look(engine, ConnectionTable.Read(), DateTime.UtcNow);
                reported = null;
            }
            catch (Exception ex) when (ex is WfpException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or ArgumentException)
            {
                if (ex.Message != reported)
                {
                    LogFailed(logger, ex);
                    reported = ex.Message;
                }
            }

            await Task.Delay(LookEvery, stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "The administrator's own connection could not be kept open.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
