using System.Text.Json;
using System.Text.Json.Serialization;

namespace LUAV.Foundry;

/// <summary>Where and on what the cycle ran. No user or machine names are recorded.</summary>
internal sealed record EnvironmentInfo(string Os, string Runtime, string Architecture, int ProcessorCount, bool Elevated);

/// <summary>Summary of detected source changes.</summary>
internal sealed record ChangeSummary(bool Initial, bool Forced, int Added, int Modified, int Deleted, IReadOnlyList<string> Paths, bool AllProjects, IReadOnlyList<string> AffectedProjects);

/// <summary>A numeric measurement from an executed operation.</summary>
internal sealed record Metric(string Name, double Value, string Unit);

/// <summary>A metric that exceeded its baseline by more than its documented tolerance.</summary>
internal sealed record Regression(string Metric, double Value, double Baseline, string Rule);

/// <summary>A capability Foundry is expected to verify, with its honest current status.</summary>
internal sealed record CapabilityCheck(string Name, string Status, string Detail);

/// <summary>
/// One verification cycle. Build, tests, runtime health and protection capability are separate fields:
/// a passing build says nothing about protection.
/// </summary>
internal sealed record CycleRecord(
    string Id,
    DateTimeOffset StartedAt,
    double Seconds,
    string Revision,
    string Configuration,
    EnvironmentInfo Environment,
    ChangeSummary Changes,
    BuildResult Build,
    TestResult Tests,
    RuntimeResult Runtime,
    IReadOnlyList<Metric> Metrics,
    IReadOnlyList<Regression> Regressions,
    IReadOnlyList<CapabilityCheck> Capabilities,
    string Verdict,
    IReadOnlyList<string> FailedChecks,
    string? PromotedToLastKnownGood,
    TelemetryResult? Telemetry = null,
    InspectionStageResult? Inspection = null,
    IntelligenceStageResult? Intelligence = null);

/// <summary>Pointer to the last known-good build.</summary>
internal sealed record LkgEntry(string Revision, DateTimeOffset VerifiedAt, string CycleId, string Directory);

/// <summary>Reads and writes cycle records.</summary>
internal sealed class History(string directory)
{
    public string Directory { get; } = directory;

    public string Save(CycleRecord record)
    {
        System.IO.Directory.CreateDirectory(Directory);
        var path = Path.Combine(Directory, record.Id + ".json");
        File.WriteAllText(path, JsonSerializer.Serialize(record, FoundryJson.Default.CycleRecord));
        return path;
    }

    /// <summary>All readable cycle records, oldest first. Unreadable files are skipped and counted.</summary>
    public (IReadOnlyList<CycleRecord> Records, int Unreadable) Load()
    {
        if (!System.IO.Directory.Exists(Directory))
        {
            return ([], 0);
        }

        var list = new List<CycleRecord>();
        var bad = 0;
        foreach (var file in System.IO.Directory.EnumerateFiles(Directory, "cycle-*.json"))
        {
            try
            {
                var r = JsonSerializer.Deserialize(File.ReadAllText(file), FoundryJson.Default.CycleRecord);
                if (r is null)
                {
                    bad++;
                }
                else
                {
                    list.Add(r);
                }
            }
            catch (JsonException)
            {
                bad++;
            }
        }

        return ([.. list.OrderBy(r => r.StartedAt)], bad);
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, UseStringEnumConverter = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(FoundryRun))]
[JsonSerializable(typeof(CycleRecord))]
[JsonSerializable(typeof(LkgEntry))]
[JsonSerializable(typeof(ServiceSnapshot))]
[JsonSerializable(typeof(SourceSnapshot))]
[JsonSerializable(typeof(TelemetryResult))]
[JsonSerializable(typeof(InspectionStageResult))]
[JsonSerializable(typeof(IntelligenceStageResult))]
internal sealed partial class FoundryJson : JsonSerializerContext;