using LUAV.Core.Health;
using LUAV.Core.Lineage;
using LUAV.Core.Persistence;
using LUAV.Core.Sensors;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers;
using LUAV.Sensor.Providers.Etw;
using LUAV.Service.Hosting;
using LUAV.Storage.Sqlite;
using LUAV.Windows.Paths;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

using Serilog;
using Serilog.Formatting.Compact;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "LUAV");

builder.Services.AddOptions<LuavServiceOptions>()
    .Bind(builder.Configuration.GetSection(LuavServiceOptions.Section))
    .ValidateOnStart();
builder.Services.AddSingleton<IValidateOptions<LuavServiceOptions>, LuavServiceOptionsValidator>();

// Structured logging: console when interactive, compact JSON file always.
var dataDir = builder.Configuration.GetSection(LuavServiceOptions.Section).Get<LuavServiceOptions>()?.ResolvedDataDirectory
    ?? new LuavServiceOptions().ResolvedDataDirectory;
builder.Services.AddSerilog(lc => lc
    .ReadFrom.Configuration(builder.Configuration)
    .Enrich.FromLogContext()
    .WriteTo.Console(formatProvider: System.Globalization.CultureInfo.InvariantCulture)
    .WriteTo.File(new CompactJsonFormatter(), Path.Combine(dataDir, "logs", "service-.clef"), rollingInterval: RollingInterval.Day, retainedFileCountLimit: 14));

builder.Services.AddSingleton(TimeProvider.System);

// Storage
builder.Services.AddSingleton(sp => new LuavDatabase(Path.Combine(sp.GetRequiredService<IOptions<LuavServiceOptions>>().Value.ResolvedDataDirectory, "luav.db")));
builder.Services.AddSingleton<StorageHealth>();
builder.Services.AddSingleton<IAuditLog, SqliteAuditLog>();
builder.Services.AddSingleton<IAlertStore, SqliteAlertStore>();
builder.Services.AddSingleton<IScanHistoryStore, SqliteScanHistoryStore>();
builder.Services.AddSingleton<IHealthHistoryStore, SqliteHealthHistoryStore>();
builder.Services.AddSingleton<ISettingsStore, SqliteSettingsStore>();

// Sensors: real providers are registered as IEventSource; everything else is described, never faked.
builder.Services.AddSingleton<IEventSource>(sp => new EtwProcessEventSource(
    new EtwProcessSourceOptions { CaptureCommandLine = sp.GetRequiredService<IOptions<LuavServiceOptions>>().Value.CaptureCommandLine },
    time: sp.GetRequiredService<TimeProvider>(),
    paths: new DevicePathConverter()));
builder.Services.AddSingleton(sp => new SensorRegistry(sp.GetServices<IEventSource>(), SensorCatalog.Unavailable()));
builder.Services.AddSingleton<ProcessLineageTracker>();

// Health
builder.Services.AddSingleton<IHealthContributor>(sp => sp.GetRequiredService<SensorRegistry>());
builder.Services.AddSingleton<IHealthContributor>(sp => sp.GetRequiredService<StorageHealth>());
builder.Services.AddSingleton<IHealthContributor, RestrictedCapabilityHealth>();
builder.Services.AddSingleton<HealthAggregator>();
builder.Services.AddSingleton(sp => new HealthSnapshotWriter(sp.GetRequiredService<IOptions<LuavServiceOptions>>().Value.HealthSnapshotPath));

// Order matters: storage first, then sensors, then health.
builder.Services.AddHostedService<LifecycleService>();
builder.Services.AddHostedService<SensorHostService>();
builder.Services.AddHostedService<HealthMonitorService>();

await builder.Build().RunAsync().ConfigureAwait(false);