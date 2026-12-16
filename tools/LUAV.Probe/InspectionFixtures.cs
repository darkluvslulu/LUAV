using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using LUAV.Detection.Inspection;
using LUAV.Detection.Rules;
using LUAV.Detection.Yara;
using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;
using LUAV.Tests.Unit.Fixtures;
using LUAV.Windows.Security;

namespace LUAV.Probe;

/// <summary>
/// Static inspection regression suite for Foundry. Every fixture is harmless and generated here (or is a signed system
/// binary used read-only). Each records what was expected and what the real engine produced. Results describe this
/// fixture set only, never real-world detection accuracy.
/// </summary>
internal static class InspectionFixtures
{
    private const string YaraMarker = "LUAV-FIXTURE-YARA-MATCH-7f3c9a";

    internal sealed record FixtureOutcome(
        string Name,
        string Expected,
        string Actual,
        bool Passed,
        bool Verified,
        double Milliseconds,
        string Detail,
        IReadOnlyList<string> Detections);

    internal sealed record Report(
        string EngineVersion,
        string RuleSetVersion,
        bool YaraAvailable,
        string? YaraUnavailableReason,
        IReadOnlyList<FixtureOutcome> Fixtures,
        int FalsePositives,
        int MissedDetections,
        int InspectionFailures,
        int RuleLoadFailures,
        double Sha256MBps,
        double Sha512MBps,
        double PeInspectMs,
        double SignatureVerifyMs,
        double? YaraMBps,
        double CancellationMs,
        double PeakWorkingSetMb,
        double CpuSeconds);

    public static async Task<int> RunAsync(string[] args)
    {
        string? report = null, yaraLib = null, yaraRules = null;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--report":
                    report = Path.GetFullPath(args[++i]);
                    break;
                case "--yara-lib":
                    yaraLib = Path.GetFullPath(args[++i]);
                    break;
                case "--yara-rules":
                    yaraRules = Path.GetFullPath(args[++i]);
                    break;
                default:
                    Console.Error.WriteLine($"Unknown argument {args[i]}");
                    return 2;
            }
        }

        var dir = Directory.CreateTempSubdirectory("luav-fixtures-").FullName;
        try
        {
            var r = await RunCoreAsync(dir, yaraLib, yaraRules).ConfigureAwait(false);
            foreach (var f in r.Fixtures)
            {
                Console.WriteLine($"{(f.Verified ? (f.Passed ? "PASS" : "FAIL") : "N/V "),-4}  {f.Name,-34} expected {f.Expected,-24} got {f.Actual,-24} {f.Milliseconds,8:F1} ms  {f.Detail}");
            }

            Console.WriteLine($"engine {r.EngineVersion}; rules {r.RuleSetVersion}; YARA-X {(r.YaraAvailable ? "available" : "unavailable: " + r.YaraUnavailableReason)}");
            Console.WriteLine($"false positives {r.FalsePositives}, missed {r.MissedDetections}, inspection failures {r.InspectionFailures}, rule-load failures {r.RuleLoadFailures}");
            Console.WriteLine($"SHA-256 {r.Sha256MBps:F0} MB/s, SHA-512 {r.Sha512MBps:F0} MB/s, PE inspect {r.PeInspectMs:F2} ms, signature {r.SignatureVerifyMs:F2} ms, YARA {(r.YaraMBps is { } y ? $"{y:F0} MB/s" : "n/a")}, cancel {r.CancellationMs:F1} ms, peak WS {r.PeakWorkingSetMb:F0} MB, CPU {r.CpuSeconds:F2} s");
            if (report is not null)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(report)!);
                await File.WriteAllTextAsync(report, JsonSerializer.Serialize(r, ProbeJson.Default.Report)).ConfigureAwait(false);
            }

            return r.Fixtures.Any(f => f.Verified && !f.Passed) ? 1 : 0;
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    private static async Task<Report> RunCoreAsync(string dir, string? yaraLib, string? yaraRules)
    {
        var ct = CancellationToken.None;
        var cpuStart = Process.GetCurrentProcess().TotalProcessorTime;
        var hashes = new HashIntelligence();
        var knownFixture = "LUAV-FIXTURE-KNOWN-HASH-2b81"u8.ToArray();
        hashes.Add(new KnownHash(Convert.ToHexStringLower(SHA256.HashData(knownFixture)), "LUAV known-hash fixture", "test-fixture", Malicious: true));

        // YARA-X: real library or reported unavailable.
        YaraEngine? yara = null;
        string? yaraReason = YaraEngine.EnsureLibrary(yaraLib);
        var ruleLoadFailures = 0;
        if (yaraReason is null)
        {
            yara = new YaraEngine();
            var loaded = yaraRules is null ? null : yara.LoadDirectory(yaraRules).Error;
            if (yaraRules is null || loaded is not null)
            {
                yaraReason = loaded?.Message ?? "No rules directory given.";
                ruleLoadFailures++;
                yara.Dispose();
                yara = null;
            }
        }

        var verifier = new AuthenticodeVerifier();
        var fs = new FileSystemInspector();
        FileInspector Engine(params IStaticRule[] extra) => new(new FileInspectorOptions(), hashes, [.. BuiltInRules.Create(hashes), .. extra], yara, verifier, fs);
        var engine = Engine();
        var outcomes = new List<FixtureOutcome>();

        async Task<InspectionResult> Run(string name, string expected, Func<Task<InspectionResult>> inspect, Func<InspectionResult, bool> check, bool verified = true, string? note = null)
        {
            var sw = Stopwatch.StartNew();
            var r = await inspect().ConfigureAwait(false);
            var ms = sw.Elapsed.TotalMilliseconds;
            outcomes.Add(new FixtureOutcome(name, expected, r.Verdict.ToString(), check(r), verified, Math.Round(ms, 2), note ?? Clip(r.Reason), [.. r.Detections.Select(d => d.RuleId)]));
            return r;
        }

        string Write(string name, byte[] data)
        {
            var p = Path.Combine(dir, name);
            File.WriteAllBytes(p, data);
            return p;
        }

        // 1. Known clean (generated PE with complete analysis).
        var cleanPe = Write("clean.exe", PeBuilder.Plain().Build());
        await Run("clean-pe", "Clean", () => engine.InspectFileAsync(cleanPe, ct), r => r.Verdict == InspectionVerdict.Clean).ConfigureAwait(false);

        // 2. Signed system binaries: must not be Suspicious or Malicious (false positives within this set).
        var falsePositives = 0;
        foreach (var sys in Directory.EnumerateFiles(Environment.SystemDirectory, "*.exe").Order(StringComparer.OrdinalIgnoreCase).Take(25))
        {
            var r = await engine.InspectFileAsync(sys, ct).ConfigureAwait(false);
            if (r.Verdict is InspectionVerdict.Suspicious or InspectionVerdict.Malicious)
            {
                falsePositives++;
                outcomes.Add(new FixtureOutcome($"system:{Path.GetFileName(sys)}", "not Suspicious/Malicious", r.Verdict.ToString(), false, true, 0, Clip(r.Reason), [.. r.Detections.Select(d => d.RuleId)]));
            }
        }

        outcomes.Add(new FixtureOutcome("system-binaries (25 System32 .exe)", "0 false positives", $"{falsePositives} false positives", falsePositives == 0, true, 0, "Signed Windows binaries inspected read-only.", []));

        // 3. Known suspicious (independent structural indicators).
        var odd = Write("suspicious.exe", new PeBuilder { EntryPointOverride = 0x0090_0000 }
            .Section(".text", PeBuilder.Code | PeBuilder.Execute | PeBuilder.Read | PeBuilder.Write, PeBuilder.Random(0x2000))
            .Imports("KERNEL32.dll", "LoadLibraryA", "GetProcAddress").Build());
        var missed = 0;
        var s = await Run("suspicious-pe", "Suspicious (heuristic)", () => engine.InspectFileAsync(odd, ct),
            r => r.Verdict == InspectionVerdict.Suspicious && r.Detections.Any(d => d.RuleId == "heuristic.independent-indicators")).ConfigureAwait(false);
        missed += s.Verdict == InspectionVerdict.Suspicious ? 0 : 1;

        // 4. Invalid PE.
        var broken = PeBuilder.Plain().Build();
        broken[0x40] = 0;
        var brokenPath = Write("invalid.exe", broken);
        await Run("invalid-pe", "not Clean, pe.malformed", () => engine.InspectFileAsync(brokenPath, ct),
            r => r.Verdict != InspectionVerdict.Clean && r.Findings.Any(f => f.Id == "pe.malformed")).ConfigureAwait(false);

        // 5. Signature verification: a real signed binary, and a tampered copy.
        var signed = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
        if (File.Exists(signed))
        {
            await Run("signature-valid", "Signature Valid", () => engine.InspectFileAsync(signed, ct), r => r.Signature?.Status == SignatureStatus.Valid,
                note: null).ConfigureAwait(false);
            var bytes = await File.ReadAllBytesAsync(signed, ct).ConfigureAwait(false);
            bytes[0x1000] ^= 0xFF;
            var tampered = Write("tampered.exe", bytes);
            var t = await Run("signature-tampered", "Signature Invalid, Suspicious", () => engine.InspectFileAsync(tampered, ct),
                r => r.Signature?.Status == SignatureStatus.Invalid && r.Detections.Any(d => d.RuleId == "signature.integrity")).ConfigureAwait(false);
            missed += t.Detections.Any(d => d.RuleId == "signature.integrity") ? 0 : 1;
        }
        else
        {
            outcomes.Add(new FixtureOutcome("signature-valid", "Signature Valid", "-", false, false, 0, "dotnet.exe not found; not verified.", []));
        }

        // 6. EICAR (in memory only: on-disk EICAR is quarantined by Defender, which is correct behaviour).
        var eicar = Encoding.ASCII.GetBytes(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        var e = await Run("eicar-in-memory", "Malicious (test file)", () => Task.FromResult(engine.InspectBytes("eicar.com", eicar, ct)),
            r => r.Verdict == InspectionVerdict.Malicious && r.Detections.Any(d => d.RuleId == "content.eicar-test-file")).ConfigureAwait(false);
        missed += e.Verdict == InspectionVerdict.Malicious ? 0 : 1;

        // 7. Local hash intelligence.
        var known = Write("known.bin", knownFixture);
        var k = await Run("known-hash", "Malicious (hash list)", () => engine.InspectFileAsync(known, ct),
            r => r.Verdict == InspectionVerdict.Malicious && r.Detections.Any(d => d.RuleId == "hash.known-indicator")).ConfigureAwait(false);
        missed += k.Verdict == InspectionVerdict.Malicious ? 0 : 1;

        // 8-10. YARA-X match, non-match, and failed replacement keeping the working set.
        double? yaraMBps = null;
        if (yara is not null)
        {
            var match = Write("yara-match.txt", Encoding.ASCII.GetBytes($"harmless text with {YaraMarker} inside"));
            var y = await Run("yara-match", "Suspicious (yara fixture rule)", () => engine.InspectFileAsync(match, ct),
                r => r.Detections.Any(d => d.RuleId == "yara:default.luav_fixture_marker")).ConfigureAwait(false);
            missed += y.Detections.Count == 0 ? 1 : 0;
            var nonMatch = Write("yara-nonmatch.txt", "harmless text without the marker"u8.ToArray());
            await Run("yara-nonmatch", "no YARA detection", () => engine.InspectFileAsync(nonMatch, ct), r => !r.Detections.Any(d => d.RuleId.StartsWith("yara:", StringComparison.Ordinal))).ConfigureAwait(false);

            var badDir = Directory.CreateDirectory(Path.Combine(dir, "bad-rules")).FullName;
            await File.WriteAllTextAsync(Path.Combine(badDir, "broken.yar"), "rule broken { condition: undefined_identifier }", ct).ConfigureAwait(false);
            var before = yara.Version;
            var sw = Stopwatch.StartNew();
            var replaced = yara.LoadDirectory(badDir);
            outcomes.Add(new FixtureOutcome("yara-bad-ruleset-rejected", "compile error, working set kept", replaced.IsSuccess ? "replaced" : "rejected",
                !replaced.IsSuccess && yara.Version == before, true, Math.Round(sw.Elapsed.TotalMilliseconds, 2), Clip(replaced.Error?.Message ?? "accepted"), []));

            var buffer = PeBuilder.Random(64 * 1024 * 1024);
            sw.Restart();
            yara.Scan(buffer, TimeSpan.FromSeconds(30), ct);
            yaraMBps = Math.Round(64 / sw.Elapsed.TotalSeconds, 1);
        }
        else
        {
            foreach (var name in new[] { "yara-match", "yara-nonmatch", "yara-bad-ruleset-rejected" })
            {
                outcomes.Add(new FixtureOutcome(name, "-", "-", false, false, 0, "YARA-X unavailable: " + yaraReason, []));
            }
        }

        // 11. Incomplete: archive member limit.
        var many = Write("many.zip", Zip([.. Enumerable.Range(0, 30).Select(i => ($"f{i}.txt", "x"u8.ToArray()))]));
        var limited = new FileInspector(new FileInspectorOptions { MaxArchiveEntries = 10 }, hashes, BuiltInRules.Create(hashes), yara, verifier, fs);
        await Run("incomplete-archive-entry-limit", "Incomplete", () => limited.InspectFileAsync(many, ct), r => r.Verdict == InspectionVerdict.Incomplete).ConfigureAwait(false);

        // 12. Archive resource limit: compression-ratio bomb (8 MB of zeros).
        var bomb = Write("ratio.zip", Zip(("zeros.bin", new byte[8 * 1024 * 1024])));
        await Run("archive-ratio-limit", "Incomplete, archive.compression-ratio", () => engine.InspectFileAsync(bomb, ct),
            r => r.Verdict == InspectionVerdict.Incomplete && r.Findings.Any(f => f.Id == "archive.compression-ratio")).ConfigureAwait(false);

        // 13. Failed: missing file.
        await Run("failed-missing-file", "Failed", () => engine.InspectFileAsync(Path.Combine(dir, "does-not-exist.exe"), ct), r => r.Verdict == InspectionVerdict.Failed).ConfigureAwait(false);

        // 14. Modified during inspection (a rule hook writes to the file mid-inspection).
        var changing = Write("changing.txt", "original content"u8.ToArray());
        await using (var writer = new FileStream(changing, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
        {
            var mutating = Engine(new MutatingRule(() =>
            {
                writer.Position = 0;
                writer.Write("CHANGED"u8);
                writer.Flush();
            }));
            await Run("modified-during-inspection", "Incomplete (stability check)", () => mutating.InspectFileAsync(changing, ct),
                r => r.Verdict == InspectionVerdict.Incomplete && r.Stages.Any(st => st.Stage == InspectionStage.StabilityCheck && st.Status == StageStatus.Failed)).ConfigureAwait(false);
        }

        // Performance measurements (this machine, this run).
        var big = Write("hash.bin", PeBuilder.Random(128 * 1024 * 1024, 3));
        var sha256 = Throughput(big, SHA256.Create);
        var sha512 = Throughput(big, SHA512.Create);
        var peMs = Median(20, () => engine.InspectFileAsync(cleanPe, ct).GetAwaiter().GetResult());
        var sigMs = File.Exists(signed)
            ? Median(10, () =>
            {
                using var h = File.OpenHandle(signed);
                verifier.Verify(h, signed, ct);
            })
            : 0;
        using var cts = new CancellationTokenSource();
        var cancelTask = engine.InspectFileAsync(big, cts.Token);
        await Task.Delay(20, ct).ConfigureAwait(false);
        var cancelSw = Stopwatch.StartNew();
        await cts.CancelAsync().ConfigureAwait(false);
        try
        {
            await cancelTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Expected.
        }

        var cancelMs = cancelSw.Elapsed.TotalMilliseconds;
        using var self = Process.GetCurrentProcess();
        self.Refresh();
        var failures = outcomes.Count(o => o.Verified && !o.Passed && o.Actual == nameof(InspectionVerdict.Failed) && o.Expected != nameof(InspectionVerdict.Failed));
        return new Report(
            FileInspector.EngineVersion, engine.RuleSetVersion, yara is not null, yaraReason, outcomes, falsePositives, missed, failures, ruleLoadFailures,
            Math.Round(sha256, 0), Math.Round(sha512, 0), Math.Round(peMs, 3), Math.Round(sigMs, 3), yaraMBps, Math.Round(cancelMs, 1),
            Math.Round(self.PeakWorkingSet64 / 1048576.0, 1), Math.Round((self.TotalProcessorTime - cpuStart).TotalSeconds, 2));
    }

    private static double Throughput(string path, Func<HashAlgorithm> create)
    {
        using var h = create();
        using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1024 * 1024, FileOptions.SequentialScan);
        var sw = Stopwatch.StartNew();
        h.ComputeHash(f);
        return f.Length / 1048576.0 / sw.Elapsed.TotalSeconds;
    }

    private static double Median(int runs, Action action)
    {
        action();
        var t = new double[runs];
        for (var i = 0; i < runs; i++)
        {
            var sw = Stopwatch.StartNew();
            action();
            t[i] = sw.Elapsed.TotalMilliseconds;
        }

        Array.Sort(t);
        return t[runs / 2];
    }

    private static byte[] Zip(params (string Name, byte[] Data)[] entries)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, data) in entries)
            {
                using var s = zip.CreateEntry(name, CompressionLevel.Optimal).Open();
                s.Write(data);
            }
        }

        return ms.ToArray();
    }

    private static string Clip(string s) => s.Length <= 160 ? s : s[..157] + "...";

    /// <summary>Changes the file under inspection from inside the pipeline (deterministic race).</summary>
    private sealed class MutatingRule(Action action) : IStaticRule
    {
        public RuleDescriptor Descriptor { get; } = new("fixture.mutate", "Fixture mutation hook", 1, "Writes to the file under inspection.", "test", Severity.Informational, "None.");

        public bool AppliesTo(RuleContext context) => true;

        public IEnumerable<RuleOutcome> Evaluate(RuleContext context)
        {
            action();
            return [];
        }
    }
}

/// <summary>JSON for the fixture report.</summary>
[System.Text.Json.Serialization.JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = System.Text.Json.Serialization.JsonKnownNamingPolicy.CamelCase)]
[System.Text.Json.Serialization.JsonSerializable(typeof(InspectionFixtures.Report))]
internal sealed partial class ProbeJson : System.Text.Json.Serialization.JsonSerializerContext;