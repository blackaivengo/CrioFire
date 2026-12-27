using Microsoft.Extensions.Logging.EventLog;
using Microsoft.Extensions.Options;

namespace CrioFire.Service;

/// <summary>
/// Writes warnings and errors to the Windows Event Log, and never fails. Windows can refuse a
/// write (the log is full, being cleared, or closed off by policy); the standard logger then
/// throws inside whatever was logging, which stopped the whole firewall service over a message.
/// </summary>
[ProviderAlias("EventLog")]
internal sealed class SafeEventLogProvider(IOptions<EventLogSettings> settings) : ILoggerProvider, ISupportExternalScope
{
    private readonly EventLogLoggerProvider _inner = new(settings);

    public ILogger CreateLogger(string categoryName) => new SafeLogger(_inner.CreateLogger(categoryName));

    public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _inner.SetScopeProvider(scopeProvider);

    public void Dispose() => _inner.Dispose();

    private sealed class SafeLogger(ILogger inner) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => inner.BeginScope(state);

        public bool IsEnabled(LogLevel logLevel) => inner.IsEnabled(logLevel);

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            try
            {
                inner.Log(logLevel, eventId, state, exception, formatter);
            }
#pragma warning disable CA1031 // whatever went wrong, a lost message must not stop the firewall
            catch (Exception)
#pragma warning restore CA1031
            {
            }
        }
    }
}
