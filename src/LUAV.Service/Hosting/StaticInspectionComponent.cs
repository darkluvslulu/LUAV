using LUAV.Core.Health;
using LUAV.Detection.Inspection;
using LUAV.Detection.Rules;
using LUAV.Detection.Yara;
using LUAV.Domain.Health;
using LUAV.Windows.Security;

namespace LUAV.Service.Hosting;

/// <summary>
/// Builds the static inspection engine from configuration and reports what it can actually do. Each optional part
/// (Authenticode, local hash list, YARA-X library, YARA-X rules) is reported separately; a part that is configured but
/// fails to load makes the component Degraded with the reason, it is never shown as working.
/// </summary>
public sealed class StaticInspectionComponent : IHealthContributor, IDisposable
{
    private readonly List<string> _problems = [];
    private readonly List<string> _unavailable = [];
    private readonly YaraEngine? _yara;

    /// <summary>Creates the engine.</summary>
    public StaticInspectionComponent(InspectionSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var hashes = new HashIntelligence();
        if (settings.HashListPath is { } list)
        {
            if (File.Exists(list))
            {
                _problems.AddRange(hashes.LoadFile(list).Take(5).Select(p => $"hash list: {p}"));
            }
            else
            {
                _problems.Add($"hash list not found: {list}");
            }
        }

        if (settings.YaraLibraryPath is null)
        {
            _unavailable.Add("YARA-X (library path not configured)");
        }
        else if (YaraEngine.EnsureLibrary(settings.YaraLibraryPath) is { } loadError)
        {
            _problems.Add(loadError);
        }
        else
        {
            _yara = new YaraEngine();
            var loaded = settings.YaraRulesDirectory is null
                ? new LUAV.Domain.Results.Error("yara.rules.unconfigured", "YARA-X rules directory not configured.")
                : _yara.LoadDirectory(settings.YaraRulesDirectory).Error;
            if (loaded is not null)
            {
                _problems.Add($"YARA-X rules: {loaded.Message}");
                _yara.Dispose();
                _yara = null;
            }
        }

        Inspector = new FileInspector(settings.Options, hashes, BuiltInRules.Create(hashes), _yara, new AuthenticodeVerifier(settings.Revocation), new FileSystemInspector());
    }

    /// <summary>The configured engine.</summary>
    public FileInspector Inspector { get; }

    /// <inheritdoc/>
    public IEnumerable<ComponentHealth> CheckHealth(DateTimeOffset now)
    {
        var parts = new List<string> { $"{FileInspector.EngineVersion}; rule set {Inspector.RuleSetVersion}" };
        if (_problems.Count > 0)
        {
            parts.AddRange(_problems);
            yield return new ComponentHealth("static-inspection", HealthStatus.Degraded, string.Join("; ", parts), now);
        }
        else if (_unavailable.Count > 0)
        {
            parts.Add("not available: " + string.Join(", ", _unavailable));
            yield return new ComponentHealth("static-inspection", HealthStatus.Degraded, string.Join("; ", parts), now);
        }
        else
        {
            yield return new ComponentHealth("static-inspection", HealthStatus.Healthy, string.Join("; ", parts), now);
        }
    }

    /// <inheritdoc/>
    public void Dispose() => _yara?.Dispose();
}

/// <summary>Static inspection configuration (section <c>Luav:Inspection</c>).</summary>
public sealed class InspectionSettings
{
    /// <summary>Engine limits.</summary>
    public FileInspectorOptions Options { get; set; } = new();

    /// <summary>Authenticode revocation checking. Default: cache only (no network from the service).</summary>
    public RevocationMode Revocation { get; set; } = RevocationMode.CacheOnly;

    /// <summary>Optional local hash list (tab separated: sha256, category, name). Reviewed, local file only.</summary>
    public string? HashListPath { get; set; }

    /// <summary>Full path of the YARA-X C library (yara_x_capi.dll). Unset: YARA-X reported unavailable.</summary>
    public string? YaraLibraryPath { get; set; }

    /// <summary>Directory of reviewed .yar rule files. Rules are never downloaded.</summary>
    public string? YaraRulesDirectory { get; set; }
}