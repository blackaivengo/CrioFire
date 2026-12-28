using System.Net.NetworkInformation;
using CrioFire.Core;

namespace CrioFire.Service;

/// <summary>
/// Closes ports for incoming connections as the settings say (<see cref="IncomingPlan"/>): off by
/// default. Follows the PC's networks, ends a trial nobody kept, and puts the blocks back when
/// something else removed them. Uses its own filtering-engine session.
/// </summary>
internal sealed partial class IncomingService(ILogger<IncomingService> logger) : BackgroundService
{
    private static readonly TimeSpan LookEvery = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan NetworksEvery = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan CheckEvery = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var engine = WfpEngine.Open();
            var store = new IncomingStore(IncomingStore.DefaultFolder);
            Surroundings? around = null;
            var (nextNetworks, nextCheck) = (DateTime.MinValue, DateTime.MinValue);
            string? applied = null;
            var filters = 0;
            string? reported = null;
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    var now = DateTime.UtcNow;
                    var state = store.State();
                    if (state.TrialUntilUtc is { } until && now >= until)
                    {
                        store.EndTrial(keep: false, now);
                        LogTrialOver(logger);
                        state = store.State();
                    }

                    var settings = state.At(now);
                    if (settings.Scope != IncomingSettings.Off && (around is null || now >= nextNetworks))
                    {
                        around = Surroundings.Read();
                        nextNetworks = now + NetworksEvery;
                    }

                    if (engine.IsInstalled())
                    {
                        var blocks = settings.Scope == IncomingSettings.Off ? [] : IncomingPlan.Build(settings, around!);
                        var key = string.Join('\n', blocks.Select(b => $"{b.Udp}|{b.Family}|{(b.Ports is null ? "*" : string.Join(',', b.Ports))}|{(b.From is null ? "*" : string.Join(',', b.From))}"));
                        var gone = false;
                        if (key == applied && now >= nextCheck)
                        {
                            nextCheck = now + CheckEvery;
                            gone = engine.ListFilters().Count(f => f.Kind == FilterKind.Incoming) != filters;
                        }

                        if (key != applied || gone)
                        {
                            engine.SetIncoming(blocks);
                            (applied, filters, nextCheck) = (key, blocks.Count, now + CheckEvery);
                            if (gone)
                            {
                                LogPutBack(logger);
                            }
                            else
                            {
                                LogApplied(logger, settings.Scope, blocks.Count);
                            }
                        }

                        reported = null;
                    }
                }
                catch (Exception ex) when (ex is WfpException or IOException or UnauthorizedAccessException or NetworkInformationException or ArgumentException)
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
            // Service stopping: the blocks stay, like every rule.
        }
        catch (WfpException ex)
        {
            LogFailed(logger, ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Closed for incoming connections: {Scope} ({Count} filters).")]
    private static partial void LogApplied(ILogger logger, string scope, int count);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Something removed CrioFire's closed ports; they are closed again.")]
    private static partial void LogPutBack(ILogger logger);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Nobody confirmed the change to the closed ports in time: undone.")]
    private static partial void LogTrialOver(ILogger logger);

    [LoggerMessage(Level = LogLevel.Error, Message = "The ports could not be closed.")]
    private static partial void LogFailed(ILogger logger, Exception exception);
}
