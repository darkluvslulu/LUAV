using System.Collections.ObjectModel;
using System.Globalization;

using Avalonia.Threading;

using CommunityToolkit.Mvvm.ComponentModel;

using LUAV.Contracts.Ipc;
using LUAV.Desktop.Services;
using LUAV.Domain.Health;

namespace LUAV.Desktop.ViewModels;

/// <summary>
/// Overview page. Everything shown under "Service" comes from the service over the verified control pipe;
/// when there is no verified connection the page says so and shows no health it has not received.
/// </summary>
internal sealed partial class OverviewViewModel : ObservableObject, IDisposable
{
    private readonly ServiceClient? _client;
    private readonly DispatcherTimer? _timer;
    private bool _refreshing;

    public OverviewViewModel(BuildInfo build, ServiceClient? client = null, TimeSpan? interval = null)
    {
        Build = build;
        _client = client;
        if (client is not null)
        {
            _timer = new DispatcherTimer { Interval = interval ?? TimeSpan.FromSeconds(5) };
            _timer.Tick += async (_, _) => await RefreshAsync().ConfigureAwait(true);
            _timer.Start();
            Dispatcher.UIThread.Post(async () => await RefreshAsync().ConfigureAwait(true));
        }
    }

    /// <summary>Changes how often status is requested (from Settings). No effect without a service client.</summary>
    public void SetRefreshInterval(TimeSpan interval)
    {
        if (_timer is not null)
        {
            _timer.Interval = interval;
        }
    }

    /// <summary>Current refresh interval, or null without a service client.</summary>
    public TimeSpan? RefreshInterval => _timer?.Interval;

    public BuildInfo Build { get; }

    public string ProtectionHeadline { get; } = "Not protecting";

    public string ProtectionDetail { get; } =
        "LUAV is in early development. It observes process, file, registry, network and module activity and correlates it into alerts, " +
        "but it does not block, quarantine or stop anything. Keep Microsoft Defender enabled.";

    public string ConnectionTitle { get; } = "Service connection";

    [ObservableProperty]
    private string _connectionState = "Checking…";

    [ObservableProperty]
    private string _connectionDetail = "Looking for the LUAV service.";

    [ObservableProperty]
    private string _overall = "—";

    [ObservableProperty]
    private string _lastUpdated = string.Empty;

    [ObservableProperty]
    private bool _hasServiceData;

    public ObservableCollection<StatusRow> Components { get; } = [];

    public ObservableCollection<StatusRow> Sensors { get; } = [];

    public IReadOnlyList<CapabilityRow> Capabilities { get; } =
    [
        new("Activity sensors (ETW)", "Implemented", "Process, image-load, file, registry and network events; need the service running as LocalSystem."),
        new("Static file inspection", "Implemented in service", "Hashing, PE analysis, Authenticode, archives and optional YARA-X. Not reachable from the desktop yet (scan commands are planned)."),
        new("Intelligence and correlation", "Implemented in service", "Correlates activity with inspection results into saved alerts. The desktop cannot show alerts yet."),
        new("Service connection (named pipe)", "Implemented", "Read-only status and settings. The desktop verifies the service's identity before sending anything."),
        new("Durable storage and audit log", "Implemented in service", "SQLite with migrations and a hash-chained audit log; IPC denials are audited."),
        new("Real-time blocking and quarantine", "Not implemented", "No kernel driver; user-mode response and quarantine planned M7."),
        new("ETW Threat-Intelligence, Windows Security Center", "Unavailable", "Restricted to Microsoft Virus Initiative members (ADR-0004)."),
    ];

    /// <summary>Queries the service once and updates the page.</summary>
    public async Task RefreshAsync()
    {
        if (_client is null || _refreshing)
        {
            return;
        }

        _refreshing = true;
        try
        {
            var result = await Task.Run(() => _client.QueryAsync(CancellationToken.None)).ConfigureAwait(true);
            Apply(result, DateTimeOffset.Now);
        }
        finally
        {
            _refreshing = false;
        }
    }

    internal void Apply(ServiceQueryResult result, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(result);
        ConnectionState = result.Kind switch
        {
            ConnectionKind.Connected => "Connected",
            ConnectionKind.DevelopmentUnverified => "Development service (unverified)",
            ConnectionKind.NotInstalled => "Service not installed",
            ConnectionKind.NotRunning => "Service not running",
            ConnectionKind.Refused => "Refused: not the LUAV service",
            _ => "Error",
        };
        var server = result.Server is { } s
            ? $" Service {s.Version.Split('+')[0]}, pid {s.ProcessId}{(s.RunningAsService ? string.Empty : ", console host")}."
            : string.Empty;
        ConnectionDetail = result.Detail + server;

        Components.Clear();
        Sensors.Clear();
        HasServiceData = result.Health is not null;
        if (result.Health is { } health)
        {
            Overall = Describe(health.Overall);
            foreach (var c in health.Components.Where(c => !c.Component.StartsWith("sensor:", StringComparison.Ordinal)))
            {
                Components.Add(new StatusRow(Label(c.Component), Describe(c.Status), c.Detail ?? string.Empty));
            }
        }
        else
        {
            Overall = "—";
        }

        foreach (var sensor in result.Sensors ?? [])
        {
            var stats = sensor.Delivered > 0 || sensor.Dropped > 0 || sensor.Lost is > 0
                ? string.Create(CultureInfo.InvariantCulture, $" · {sensor.Delivered:N0} events, {sensor.Dropped:N0} dropped, lost {sensor.Lost?.ToString("N0", CultureInfo.InvariantCulture) ?? "unknown"}")
                : string.Empty;
            Sensors.Add(new StatusRow(sensor.Name, sensor.State, (sensor.Reason ?? string.Empty) + stats));
        }

        LastUpdated = $"Updated {now.ToLocalTime():HH:mm:ss}";
    }

    public void Dispose() => _timer?.Stop();

    private static string Describe(HealthStatus status) => status switch
    {
        HealthStatus.Faulted => "Failed",
        _ => status.ToString(),
    };

    private static string Label(string component) => component switch
    {
        "storage" => "Storage",
        "ipc" => "Control pipe",
        "service:data-acl" => "Data folder permissions",
        _ when component.StartsWith("capability:", StringComparison.Ordinal) => "Restricted: " + component["capability:".Length..],
        _ => component,
    };
}

internal sealed record CapabilityRow(string Name, string State, string Note);

internal sealed record StatusRow(string Name, string State, string Detail);