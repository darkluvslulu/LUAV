using System.Reflection;
using LUAV.Core.Sensors;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;

namespace LUAV.Tests;

/// <summary>
/// Enforces docs/architecture/DEPENDENCY_MAP.md: engine assemblies may reference only the BCL and the
/// LUAV assemblies listed for them. Fails the build's tests when a forbidden dependency creeps in.
/// </summary>
public sealed class ArchitectureTests
{
    private static readonly string[] BclPrefixes = ["System", "Microsoft.Win32.Primitives", "netstandard", "mscorlib"];

    public static TheoryData<string, string[]> Rules => new()
    {
        { typeof(SensorEvent).Assembly.GetName().Name!, [] },
        { typeof(IEventSource).Assembly.GetName().Name!, ["LUAV.Domain"] },
        { typeof(SensorHealthMonitor).Assembly.GetName().Name!, ["LUAV.Domain", "LUAV.Sensor.Contracts"] },
    };

    [Theory]
    [MemberData(nameof(Rules))]
    public void Engine_assemblies_reference_only_allowed_assemblies(string assembly, string[] allowedLuav)
    {
        var refs = Assembly.Load(assembly).GetReferencedAssemblies().Select(a => a.Name!).ToArray();

        var forbidden = refs
            .Where(r => !BclPrefixes.Any(p => r == p || r.StartsWith(p + ".", StringComparison.Ordinal)))
            .Where(r => !allowedLuav.Contains(r))
            .ToArray();

        Assert.True(forbidden.Length == 0, $"{assembly} references forbidden assemblies: {string.Join(", ", forbidden)}");
    }
}
