using CrioFire.Core;

namespace CrioFire.Service;

/// <summary>
/// The threat blocklist (<see cref="DropList"/>): off by default. Turned on, its networks are
/// blocked in both directions and in every mode. Uses its own filtering-engine session.
/// </summary>
internal sealed partial class BlocklistService(ILogger<BlocklistService> logger) : BackgroundService
{
    private static readonly TimeSpan LookEvery = TimeSpan.FromSeconds(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30), MaxResponseContentBufferSize = 8 << 20 };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("CrioFire/" + UpdateCheck.CurrentVersion);
            using var engine = WfpEngine.Open();
            var keeper = new BlocklistKeeper(new BlocklistStore(BlocklistStore.DefaultFolder), (url, token) => http.GetStringAsync(new Uri(url), token), engine.SetBlocklist);
            string? reported = null;
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    if (engine.IsInstalled() && await keeper.TickAsync(DateTime.UtcNow, stoppingToken).ConfigureAwait(false) is { } state)
                    {
                        if (state.Error is null)
                        {
                            LogApplied(logger, state.Ranges);
                        }
                        else if (state.Error != reported)
                        {
                            LogNotUpdated(logger, state.Error);
                        }

                        reported = state.Error;
                    }
                }
                catch (Exception ex) when (ex is WfpException or IOException or UnauthorizedAccessException)
                {
                    if (ex.Message != reported)
                    {
                        LogFailed(logger, ex);
                        reported = ex.Message;
                    }
                }

                await Task.Delay(LookEvery, stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Service stopping.
        }
        catch (WfpException ex)
        {
            LogFailed(logger, ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Threat blocklist: {Count} address ranges are blocked.")]
    private static partial void LogApplied(ILogger logger, int count);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The threat blocklist could not be updated; trying again in an hour. {Reason}")]
    private static partial void LogNotUpdated(ILogger logger, string reason);

    [LoggerMessage(Level = LogLevel.Error, Message = "The threat blocklist could not be applied.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
