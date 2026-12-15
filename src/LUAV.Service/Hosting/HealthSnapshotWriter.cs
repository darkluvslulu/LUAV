using System.Diagnostics;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

using LUAV.Domain.Health;

namespace LUAV.Service.Hosting;

/// <summary>Component entry in a health snapshot.</summary>
internal sealed record HealthSnapshotComponent(string Component, string Status, string? Detail);

/// <summary>
/// The service's health as written to <see cref="LuavServiceOptions.HealthSnapshotPath"/>. Carries the writer's
/// process identity so an observer can verify the snapshot came from the process it launched.
/// </summary>
internal sealed record HealthSnapshot(
    string Application,
    string Version,
    int ProcessId,
    string ProcessPath,
    DateTimeOffset ProcessStartedAt,
    DateTimeOffset GeneratedAt,
    string Overall,
    IReadOnlyList<HealthSnapshotComponent> Components);

/// <summary>
/// Writes the latest health report to a file, atomically (temp file then replace). Off by default: used by
/// LUAV Foundry until the IPC health query exists, and never enabled in production configuration, so idle
/// disk activity is unaffected.
/// </summary>
internal sealed class HealthSnapshotWriter
{
    private readonly string? _path;
    private readonly int _pid;
    private readonly string _processPath;
    private readonly DateTimeOffset _started;
    private readonly string _version;

    public HealthSnapshotWriter(string? path)
    {
        _path = path;
        using var self = Process.GetCurrentProcess();
        _pid = self.Id;
        _processPath = Environment.ProcessPath ?? string.Empty;
        _started = new DateTimeOffset(self.StartTime.ToUniversalTime(), TimeSpan.Zero);
        _version = typeof(HealthSnapshotWriter).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
    }

    public bool Enabled => _path is not null;

    public async Task WriteAsync(HealthReport report, CancellationToken ct)
    {
        if (_path is null)
        {
            return;
        }

        var snapshot = new HealthSnapshot(
            "LUAV.Service",
            _version,
            _pid,
            _processPath,
            _started,
            report.GeneratedAt,
            report.Overall.ToString(),
            [.. report.Components.Select(c => new HealthSnapshotComponent(c.Component, c.Status.ToString(), c.Detail))]);

        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var temp = _path + ".tmp";
        await File.WriteAllTextAsync(temp, JsonSerializer.Serialize(snapshot, HealthSnapshotJson.Default.HealthSnapshot), ct).ConfigureAwait(false);
        File.Move(temp, _path, overwrite: true);
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(HealthSnapshot))]
internal sealed partial class HealthSnapshotJson : JsonSerializerContext;