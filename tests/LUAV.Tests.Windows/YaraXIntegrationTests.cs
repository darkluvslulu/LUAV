using System.Text;

using LUAV.Detection.Inspection;
using LUAV.Detection.Rules;
using LUAV.Detection.Yara;
using LUAV.Domain.Inspection;

namespace LUAV.Tests.Windows;

/// <summary>
/// Real YARA-X (C API) behaviour. Needs third_party/yara-x/yara_x_capi.dll, which is downloaded separately and verified
/// by SHA-256 (docs/development/BUILDING.md); without it every test skips with that reason. Rules here are harmless
/// LUAV markers.
/// </summary>
[Trait("Category", "Integration")]
public sealed class YaraXIntegrationTests : IDisposable
{
    private static readonly string Library = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "third_party", "yara-x", "yara_x_capi.dll"));
    private static readonly string? LoadError = YaraEngine.EnsureLibrary(Library);
    private readonly string _dir = Directory.CreateTempSubdirectory("luav-yara-").FullName;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static void RequireLibrary() => Assert.SkipWhen(LoadError is not null, LoadError ?? string.Empty);

    private string RulesDir(params (string Name, string Text)[] files)
    {
        var d = Directory.CreateDirectory(Path.Combine(_dir, Guid.NewGuid().ToString("N"))).FullName;
        foreach (var (name, text) in files)
        {
            File.WriteAllText(Path.Combine(d, name), text);
        }

        return d;
    }

    private const string Rule = """
        rule luav_marker
        {
            meta:
                description = "harmless marker"
                verdict = "suspicious"
                count = 3
            strings:
                $a = "LUAV-YARA-INTEGRATION"
            condition:
                $a
        }
        """;

    [Fact]
    public void Valid_rule_compiles_and_matches_with_metadata()
    {
        RequireLibrary();
        using var engine = new YaraEngine();
        Assert.True(engine.LoadDirectory(RulesDir(("a.yar", Rule))).IsSuccess);
        Assert.StartsWith("yara-", engine.Version, StringComparison.Ordinal);
        var outcome = engine.Scan("xx LUAV-YARA-INTEGRATION xx"u8, TimeSpan.FromSeconds(5), Ct);
        Assert.Equal(StageStatus.Completed, outcome.Status);
        var m = Assert.Single(outcome.Matches);
        Assert.Equal("luav_marker", m.Rule);
        Assert.Equal("default", m.Namespace);
        Assert.Equal("harmless marker", m.Metadata["description"]);
        Assert.Equal("3", m.Metadata["count"]);
    }

    [Fact]
    public void Non_matching_data_has_no_matches()
    {
        RequireLibrary();
        using var engine = new YaraEngine();
        Assert.True(engine.LoadDirectory(RulesDir(("a.yar", Rule))).IsSuccess);
        var outcome = engine.Scan("nothing here"u8, TimeSpan.FromSeconds(5), Ct);
        Assert.Equal(StageStatus.Completed, outcome.Status);
        Assert.Empty(outcome.Matches);
    }

    [Fact]
    public void Invalid_rule_reports_compiler_errors()
    {
        RequireLibrary();
        var r = YaraEngine.Compile([("bad.yar", "rule x { condition: nope }")]);
        Assert.False(r.IsSuccess);
        Assert.Contains("bad.yar", r.Error!.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Failed_replacement_keeps_the_working_rule_set()
    {
        RequireLibrary();
        using var engine = new YaraEngine();
        Assert.True(engine.LoadDirectory(RulesDir(("a.yar", Rule))).IsSuccess);
        var before = engine.Version;
        var failed = engine.LoadDirectory(RulesDir(("b.yar", "rule broken {")));
        Assert.False(failed.IsSuccess);
        Assert.Equal(before, engine.Version);
        Assert.Single(engine.Scan("LUAV-YARA-INTEGRATION"u8, TimeSpan.FromSeconds(5), Ct).Matches);
    }

    [Fact]
    public void Missing_or_empty_rule_directory_is_an_error_not_an_empty_set()
    {
        RequireLibrary();
        using var engine = new YaraEngine();
        Assert.Equal("yara.rules.missing", engine.LoadDirectory(Path.Combine(_dir, "none")).Error?.Code);
        Assert.Equal("yara.rules.empty", engine.LoadDirectory(RulesDir()).Error?.Code);
        Assert.Equal("none", engine.Version);
    }

    [Fact]
    public void Version_identifies_rule_content()
    {
        RequireLibrary();
        using var a = new YaraEngine();
        using var b = new YaraEngine();
        a.LoadDirectory(RulesDir(("a.yar", Rule)));
        b.LoadDirectory(RulesDir(("a.yar", Rule.Replace("harmless marker", "changed", StringComparison.Ordinal))));
        Assert.NotEqual(a.Version, b.Version);
    }

    [Fact]
    public void Cancelled_scan_throws_before_scanning()
    {
        RequireLibrary();
        using var engine = new YaraEngine();
        engine.LoadDirectory(RulesDir(("a.yar", Rule)));
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.ThrowsAny<OperationCanceledException>(() => engine.Scan("x"u8, TimeSpan.FromSeconds(5), cts.Token));
    }

    [Fact]
    public async Task Inspector_scans_the_file_and_yara_metadata_sets_the_verdict()
    {
        RequireLibrary();
        using var engine = new YaraEngine();
        engine.LoadDirectory(RulesDir(("a.yar", Rule.Replace("\"suspicious\"", "\"malicious\"", StringComparison.Ordinal))));
        var hashes = new HashIntelligence();
        var inspector = new FileInspector(new FileInspectorOptions(), hashes, BuiltInRules.Create(hashes), engine);
        var path = Path.Combine(_dir, "doc.txt");
        await File.WriteAllTextAsync(path, "text LUAV-YARA-INTEGRATION text", Encoding.ASCII, Ct);
        var r = await inspector.InspectFileAsync(path, Ct);
        Assert.Equal(InspectionVerdict.Malicious, r.Verdict);
        Assert.Contains(r.Detections, d => d.RuleId == "yara:default.luav_marker");
        Assert.Contains(engine.Version, r.RuleSetVersion, StringComparison.Ordinal);
        Assert.Contains(r.Stages, s => s.Stage == InspectionStage.YaraScan && s.Status == StageStatus.Completed);
    }

    // Audit: a file held open for writing by another process is scanned from a private copy, not a mapping that a
    // truncation could turn into an in-page error inside native code.
    [Fact]
    public async Task File_open_for_writing_elsewhere_is_scanned_from_a_copy()
    {
        RequireLibrary();
        using var engine = new YaraEngine();
        engine.LoadDirectory(RulesDir(("a.yar", Rule)));
        var hashes = new HashIntelligence();
        var inspector = new FileInspector(new FileInspectorOptions(), hashes, BuiltInRules.Create(hashes), engine);
        var path = Path.Combine(_dir, "busy.txt");
        await File.WriteAllTextAsync(path, "busy LUAV-YARA-INTEGRATION busy", Encoding.ASCII, Ct);
        using var writer = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
        var r = await inspector.InspectFileAsync(path, Ct);
        Assert.Contains("open for writing elsewhere", Assert.Single(r.Stages, s => s.Stage == InspectionStage.Identity).Detail, StringComparison.Ordinal);
        Assert.Equal(StageStatus.Completed, Assert.Single(r.Stages, s => s.Stage == InspectionStage.YaraScan).Status);
        Assert.Contains(r.Detections, d => d.RuleId == "yara:default.luav_marker");
    }
}