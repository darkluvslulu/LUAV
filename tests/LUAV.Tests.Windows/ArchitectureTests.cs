using System.Reflection;

namespace LUAV.Tests.Windows;

/// <summary>
/// Enforces docs/architecture/DEPENDENCY_MAP.md over the assemblies' actual references.
/// Engine assemblies use an allow-list; the desktop uses a deny-list of privileged assemblies.
/// </summary>
[Trait("Category", "Security")]
public sealed class ArchitectureTests
{
    private static readonly string[] Bcl = ["System", "Microsoft.Win32.Primitives", "netstandard", "mscorlib"];

    private static string[] References(string assembly) =>
        [.. Assembly.Load(assembly).GetReferencedAssemblies().Select(a => a.Name!)];

    private static bool IsBcl(string name) => Bcl.Any(p => name == p || name.StartsWith(p + ".", StringComparison.Ordinal));

    public static TheoryData<string, string[]> AllowLists => new()
    {
        { "LUAV.Domain", [] },
        { "LUAV.Sensor.Contracts", ["LUAV.Domain"] },
        { "LUAV.Core", ["LUAV.Domain", "LUAV.Sensor.Contracts"] },
        { "LUAV.Detection", ["LUAV.Domain", "LUAV.Sensor.Contracts", "LUAV.Core"] },
        { "LUAV.Contracts", ["LUAV.Domain"] },
        { "LUAV.Storage", ["LUAV.Domain", "LUAV.Core", "Microsoft.Data.Sqlite"] },
        { "LUAV.Windows", ["LUAV.Domain"] },
    };

    [Theory]
    [MemberData(nameof(AllowLists))]
    public void Assemblies_reference_only_allowed_dependencies(string assembly, string[] allowed)
    {
        var forbidden = References(assembly).Where(r => !IsBcl(r) && !allowed.Contains(r)).ToArray();
        Assert.True(forbidden.Length == 0, $"{assembly} references forbidden assemblies: {string.Join(", ", forbidden)}");
    }

    [Fact]
    public void Desktop_does_not_reference_privileged_or_engine_assemblies()
    {
        string[] denied = ["LUAV.Service", "LUAV.Sensor.Providers", "LUAV.Storage", "LUAV.Windows", "LUAV.Core", "LUAV.Detection", "Microsoft.Diagnostics.Tracing.TraceEvent", "Microsoft.Data.Sqlite"];
        Assert.Empty(References("LUAV.Desktop").Intersect(denied));
    }

    [Theory]
    [InlineData("LUAV.Domain")]
    [InlineData("LUAV.Core")]
    [InlineData("LUAV.Detection")]
    [InlineData("LUAV.Contracts")]
    [InlineData("LUAV.Sensor.Contracts")]
    public void Engine_assemblies_have_no_ui_storage_or_etw_dependency(string assembly) =>
        Assert.DoesNotContain(References(assembly), r =>
            r.StartsWith("Avalonia", StringComparison.Ordinal) ||
            r.Contains("Sqlite", StringComparison.OrdinalIgnoreCase) ||
            r.Contains("TraceEvent", StringComparison.Ordinal));
}