using CrioFire.Core;
using CrioFire.Service;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging.EventLog;

// criofire-svc.exe: the privileged Windows service (service name "criofire").
// FirewallWorker logs blocked connections; ApiService serves the local API on \\.\pipe\criofire;
// DomainService keeps domain rules' address filters in step with name lookups;
// UsageService counts data used per program; UpdateService looks for a newer CrioFire once a day
// and installs it if the administrator chose that; BlocklistService blocks the addresses on threat
// blocklists and OffenderService those that keep failing to sign in (both off by default);
// LogExportService sends blocked connections and changes to the Event Log or a syslog server, if wanted;
// ProtectionService guards the service itself: its files, its permissions and unexpected stops.
WfpEngine.BlockLocalByDefault = DiagnosticSwitches.Has(DiagnosticSwitches.BlockLocal);   // normally off: block rules spare connections inside this PC
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "criofire");

// Our own Event Log writer instead of the standard one, which can stop the service when a write
// is refused; the console only when someone runs the program by hand.
builder.Logging.ClearProviders();
builder.Services.Configure<EventLogSettings>(settings => settings.SourceName = "criofire");   // the name of the service, as documented; not of its program
builder.Services.AddSingleton<ILoggerProvider, SafeEventLogProvider>();
builder.Logging.AddFilter<SafeEventLogProvider>(level => level >= LogLevel.Warning);
builder.Logging.AddFilter<SafeEventLogProvider>(LogExportService.Category, LogLevel.Information);   // only written when an administrator turned it on
if (!WindowsServiceHelpers.IsWindowsService())
{
    builder.Logging.AddConsole();
}

builder.Services.AddSingleton(new SelfProtection(
    AppContext.BaseDirectory, AuthenticodeSignatures.Describe, SelfProtection.DefaultMarkerPath));
builder.Services.AddSingleton<NetEventFeed>();
builder.Services.AddSingleton<SecurityEvents>();
var updates = new UpdateStore(UpdateStore.DefaultFolder);
builder.Services.AddSingleton(updates);
builder.Services.AddSingleton(new UpdateInstaller(updates, new WindowsUpdateSystem(), UpdateCheck.CurrentVersion));
builder.Services.AddHostedService<ProtectionService>();
builder.Services.AddHostedService<FirewallWorker>();
builder.Services.AddHostedService<ApiService>();
builder.Services.AddHostedService<DomainService>();
builder.Services.AddHostedService<UsageService>();
builder.Services.AddHostedService<UpdateService>();
builder.Services.AddHostedService<BlocklistService>();
builder.Services.AddHostedService<OffenderService>();
builder.Services.AddHostedService<IncomingService>();
builder.Services.AddSingleton(new StayConnectedKeeper(new StayConnectedStore(StayConnectedStore.DefaultFolder), RemoteSessions.Find));
builder.Services.AddHostedService<StayConnectedService>();
builder.Services.AddHostedService<LogExportService>();

var host = builder.Build();

// A part of the service that fails for good stops the host, which Windows would take for a normal
// stop and leave the service off. Ending with an error makes Windows start it again.
var parts = host.Services.GetServices<IHostedService>().OfType<BackgroundService>().ToList();
host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping.Register(() =>
{
    if (parts.Any(p => p.ExecuteTask is { IsFaulted: true }))
    {
        Environment.Exit(1);
    }
});

host.Run();
