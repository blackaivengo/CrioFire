using CrioFire.Core;

namespace CrioFire.Service;

/// <summary>
/// The threat blocklists (<see cref="BlocklistSource"/>): off by default. The addresses on those
/// turned on are blocked in every mode. Uses its own filtering-engine session.
/// </summary>
internal sealed partial class BlocklistService(ILogger<BlocklistService> logger) : BackgroundService
{
    private static readonly TimeSpan LookEvery = TimeSpan.FromSeconds(5);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            // Own lists' addresses can hold a key: only administrators and the service may read them.
            FolderGuard.Secure(BlocklistStore.DefaultFolder, FolderAccess.AdministratorsOnly, setAsideForeignFiles: true);
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30), MaxResponseContentBufferSize = MaxBytes };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("CrioFire/" + UpdateCheck.CurrentVersion);
            using var engine = WfpEngine.Open();
            var keeper = new BlocklistKeeper(new BlocklistStore(BlocklistStore.DefaultFolder), (location, token) => ReadAsync(http, location, token), engine.SetBlocklist);
            var reported = string.Empty;
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    if (engine.IsInstalled() && await keeper.TickAsync(DateTime.UtcNow, stoppingToken).ConfigureAwait(false) is { } states)
                    {
                        var ranges = states.Values.Sum(s => s.Ranges);
                        LogApplied(logger, ranges);
                        var problems = string.Join(" ", states.Where(s => s.Value.Error is not null).Select(s => $"{s.Key}: {s.Value.Error}"));
                        if (problems.Length > 0 && problems != reported)
                        {
                            LogNotUpdated(logger, problems);
                        }

                        reported = problems;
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
        catch (Exception ex) when (ex is WfpException or IOException or UnauthorizedAccessException)
        {
            LogFailed(logger, ex);
        }
    }

    private const int MaxBytes = 8 << 20;

    private static Task<string> ReadAsync(HttpClient http, string location, CancellationToken cancellationToken) =>
        BlocklistSource.IsWeb(location) ? http.GetStringAsync(new Uri(location), cancellationToken)
        : new FileInfo(location) is { Exists: true, Length: > MaxBytes } ? throw new InvalidDataException("The file is too large.")
        : File.ReadAllTextAsync(location, cancellationToken);

    [LoggerMessage(Level = LogLevel.Information, Message = "Threat blocklists: {Count} address ranges are blocked.")]
    private static partial void LogApplied(ILogger logger, int count);

    [LoggerMessage(Level = LogLevel.Warning, Message = "A threat blocklist could not be updated; trying again within the hour. {Reason}")]
    private static partial void LogNotUpdated(ILogger logger, string reason);

    [LoggerMessage(Level = LogLevel.Error, Message = "The threat blocklists could not be applied.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
