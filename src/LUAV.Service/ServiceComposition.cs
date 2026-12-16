using LUAV.Core.Health;
using LUAV.Core.Lineage;
using LUAV.Core.Persistence;
using LUAV.Core.Sensors;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers;
using LUAV.Sensor.Providers.Etw;
using LUAV.Service.Hosting;
using LUAV.Service.Ipc;
using LUAV.Storage.Sqlite;
using LUAV.Windows.Paths;
using LUAV.Windows.Security;

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

using Serilog;
using Serilog.Formatting.Compact;

namespace LUAV.Service;

/// <summary>The service's composition root, separate from Main so tests can build the real container.</summary>
internal static class ServiceComposition
{
    /// <summary>Registers all LUAV service components on <paramref name="builder"/>.</summary>
    public static void Configure(HostApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Services.AddWindowsService(o => o.ServiceName = "LUAV");

        builder.Services.AddOptions<LuavServiceOptions>()
            .Bind(builder.Configuration.GetSection(LuavServiceOptions.Section))
            .ValidateOnStart();
        builder.Services.AddSingleton<IValidateOptions<LuavServiceOptions>, LuavServiceOptionsValidator>();

        // Structured logging: console when interactive, compact JSON file always.
        var dataDir = builder.Configuration.GetSection(LuavServiceOptions.Section).Get<LuavServiceOptions>()?.ResolvedDataDirectory
            ?? new LuavServiceOptions().ResolvedDataDirectory;

        // As LocalSystem, restrict the data directory before anything (logs, database) is written into it.
        var hardening = DirectoryHardening.Apply(dataDir);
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
        builder.Services.AddSingleton<IInspectionStore, SqliteInspectionStore>();

        // Static inspection (M5): engine plus persistence. Capability parts are reported by the component.
        builder.Services.AddSingleton(sp => new StaticInspectionComponent(sp.GetRequiredService<IOptions<LuavServiceOptions>>().Value.Inspection));
        builder.Services.AddSingleton(sp => new LUAV.Detection.Inspection.InspectionService(sp.GetRequiredService<StaticInspectionComponent>().Inspector, sp.GetRequiredService<IInspectionStore>()));

        // Sensors: real providers run; switched-off and unimplemented ones are described, never faked.
        builder.Services.AddSingleton(sp => CreateSensors(sp.GetRequiredService<IOptions<LuavServiceOptions>>().Value, sp.GetRequiredService<TimeProvider>()));
        builder.Services.AddSingleton<ProcessLineageTracker>();

        // Intelligence (M6): correlation of real sensor events with M5 inspections; findings become persisted alerts. No enforcement.
        builder.Services.AddSingleton<LUAV.Core.Persistence.IIntelligenceStore, SqliteIntelligenceStore>();
        builder.Services.AddSingleton(_ => new LUAV.Intelligence.IntelligenceCore());
        builder.Services.AddSingleton(sp =>
        {
            var registry = sp.GetRequiredService<SensorRegistry>();
            var inspection = sp.GetRequiredService<LUAV.Detection.Inspection.InspectionService>();
            var log = sp.GetRequiredService<Microsoft.Extensions.Logging.ILoggerFactory>().CreateLogger("LUAV.Intelligence");
            return new LUAV.Intelligence.IntelligenceEngine(
                sp.GetRequiredService<LUAV.Intelligence.IntelligenceCore>(),
                sp.GetRequiredService<LUAV.Core.Persistence.IIntelligenceStore>(),
                inspection.InspectAsync,
                () => [.. registry.Sources.Select(s => s.GetHealth())],
                time: sp.GetRequiredService<TimeProvider>(),
                diagnostics: d => IntelligenceHostService.Log(log, d));
        });

        // Health
        builder.Services.AddSingleton<IHealthContributor>(sp => sp.GetRequiredService<SensorRegistry>());
        builder.Services.AddSingleton<IHealthContributor>(sp => sp.GetRequiredService<StorageHealth>());
        builder.Services.AddSingleton<IHealthContributor, RestrictedCapabilityHealth>();
        builder.Services.AddSingleton<IHealthContributor>(sp => sp.GetRequiredService<StaticInspectionComponent>());
        builder.Services.AddSingleton<IHealthContributor>(sp => sp.GetRequiredService<LUAV.Intelligence.IntelligenceEngine>());
        builder.Services.AddSingleton<IHealthContributor>(_ => new DataDirectoryHealth(dataDir, hardening));
        builder.Services.AddSingleton<HealthAggregator>();
        builder.Services.AddSingleton(sp => new HealthSnapshotWriter(sp.GetRequiredService<IOptions<LuavServiceOptions>>().Value.HealthSnapshotPath));

        // Control pipe (desktop and tools). Read-only commands in this build.
        builder.Services.AddSingleton(sp => new ControlPipeOptions { PipeName = sp.GetRequiredService<IOptions<LuavServiceOptions>>().Value.ControlPipeName });
        builder.Services.AddSingleton(sp => new IpcRequestHandler(() => sp.GetRequiredService<HealthAggregator>().Collect(), sp.GetRequiredService<SensorRegistry>(), ServiceSettingsReport.From(sp.GetRequiredService<IOptions<LuavServiceOptions>>().Value)));
        builder.Services.AddSingleton<IIpcAuditSink>(sp => new ThrottledAuditSink(sp.GetRequiredService<IAuditLog>(), () => sp.GetRequiredService<StorageHealth>().IsReady, sp.GetRequiredService<TimeProvider>()));
        builder.Services.AddSingleton<ControlPipeServer>();
        builder.Services.AddSingleton<IHealthContributor>(sp => sp.GetRequiredService<ControlPipeServer>());

        // Order matters: storage first, then sensors, then health.
        builder.Services.AddHostedService<LifecycleService>();
        builder.Services.AddHostedService<IntelligenceHostService>();
        builder.Services.AddHostedService<SensorHostService>();
        builder.Services.AddHostedService<HealthMonitorService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<ControlPipeServer>());
    }

    /// <summary>Builds the sensor set from configuration. Each ETW sensor has its own session (loss isolation).</summary>
    internal static SensorRegistry CreateSensors(LuavServiceOptions options, TimeProvider time)
    {
        var paths = new DevicePathConverter();
        var sources = new List<IEventSource>
        {
            new EtwProcessEventSource(new EtwProcessSourceOptions { CaptureCommandLine = options.CaptureCommandLine }, time, paths),
        };
        var described = new List<SensorDescriptor>(SensorCatalog.Unavailable());

        void Optional(bool enabled, string id, string key, Func<IEventSource> create)
        {
            if (enabled)
            {
                sources.Add(create());
            }
            else
            {
                described.Add(SensorCatalog.Disabled(id, $"Luav:Sensors:{key}=false"));
            }
        }

        Optional(options.Sensors.ImageLoads, EtwImageLoadEventSource.Id, nameof(SensorSwitches.ImageLoads), () => new EtwImageLoadEventSource(time: time, paths: paths));
        Optional(options.Sensors.File, EtwFileEventSource.Id, nameof(SensorSwitches.File), () => new EtwFileEventSource(time: time, paths: paths));
        Optional(options.Sensors.Registry, EtwRegistryEventSource.Id, nameof(SensorSwitches.Registry), () => new EtwRegistryEventSource(time: time));
        Optional(options.Sensors.Network, EtwNetworkEventSource.Id, nameof(SensorSwitches.Network), () => new EtwNetworkEventSource(time: time));
        return new SensorRegistry(sources, described);
    }
}