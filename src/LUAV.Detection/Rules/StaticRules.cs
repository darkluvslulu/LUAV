using System.Globalization;
using System.Text;

using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;

namespace LUAV.Detection.Rules;

/// <summary>What a rule is and what it needs. Stable <see cref="Id"/>; bump <see cref="Version"/> on any logic change.</summary>
public sealed record RuleDescriptor(
    string Id,
    string Name,
    int Version,
    string Description,
    string Category,
    Severity Severity,
    string EvidenceRequirement);

/// <summary>Everything a static rule may look at. Rules never read the file themselves.</summary>
public sealed record RuleContext(
    string Sha256,
    long Size,
    FileFormat Format,
    ReadOnlyMemory<byte> Prefix,
    SignatureInfo? Signature,
    IReadOnlyList<Finding> Findings,
    IReadOnlyList<YaraMatch> YaraMatches);

/// <summary>
/// A rule's output. <see cref="Definitive"/> rules (exact hash, exact content, a YARA rule declaring
/// <c>verdict = "malicious"</c>) may make a file Malicious on their own; all others can at most make it Suspicious.
/// </summary>
public sealed record RuleOutcome(DetectionResult Detection, bool Definitive);

/// <summary>A deterministic static detection rule.</summary>
public interface IStaticRule
{
    /// <summary>Identity and metadata.</summary>
    RuleDescriptor Descriptor { get; }

    /// <summary>Execution condition: whether the rule applies to this file.</summary>
    bool AppliesTo(RuleContext context);

    /// <summary>Evaluates; returns zero or more outcomes, each with evidence.</summary>
    IEnumerable<RuleOutcome> Evaluate(RuleContext context);
}

/// <summary>A local, reviewed list of known file hashes (no network, no automatic download).</summary>
public sealed record KnownHash(string Sha256, string Name, string Category, bool Malicious);

/// <summary>Local hash intelligence. Entries are loaded from a reviewed file; the built-in list holds only the EICAR test file.</summary>
public sealed class HashIntelligence
{
    /// <summary>SHA-256 of the 68-byte EICAR test file (published by EICAR).</summary>
    public const string EicarSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    private readonly Dictionary<string, KnownHash> _entries = new(StringComparer.Ordinal);

    /// <summary>Creates the list with the built-in entries.</summary>
    public HashIntelligence()
    {
        Add(new KnownHash(EicarSha256, "EICAR anti-malware test file", "test-file", Malicious: true));
    }

    /// <summary>Version string: entry count and a digest of the entries.</summary>
    public string Version
    {
        get
        {
            var digest = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', _entries.Keys.Order(StringComparer.Ordinal))));
            return $"hashes-{_entries.Count}-{Convert.ToHexStringLower(digest)[..8]}";
        }
    }

    /// <summary>Adds an entry (lower-case hex SHA-256).</summary>
    public void Add(KnownHash entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.Sha256.Length != 64 || !entry.Sha256.All(char.IsAsciiHexDigitLower))
        {
            throw new ArgumentException("SHA-256 must be 64 lower-case hex characters.", nameof(entry));
        }

        _entries[entry.Sha256] = entry;
    }

    /// <summary>
    /// Loads a reviewed list: one entry per line, <c>sha256 [tab] category [tab] name</c>; <c>#</c> comments. Malformed
    /// lines are reported, not skipped silently.
    /// </summary>
    public IReadOnlyList<string> LoadFile(string path)
    {
        var problems = new List<string>();
        var n = 0;
        foreach (var raw in File.ReadLines(path))
        {
            n++;
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            var parts = line.Split('\t');
            var sha = parts[0].ToLowerInvariant();
            if (parts.Length < 3 || sha.Length != 64 || !sha.All(char.IsAsciiHexDigitLower))
            {
                problems.Add($"{Path.GetFileName(path)}:{n}: expected 'sha256<TAB>category<TAB>name'.");
                continue;
            }

            Add(new KnownHash(sha, parts[2], parts[1], Malicious: true));
        }

        return problems;
    }

    /// <summary>Looks up a hash.</summary>
    public KnownHash? Find(string sha256) => _entries.GetValueOrDefault(sha256);
}

/// <summary>Exact SHA-256 match against local hash intelligence.</summary>
public sealed class KnownHashRule(HashIntelligence intelligence) : IStaticRule
{
    /// <inheritdoc/>
    public RuleDescriptor Descriptor { get; } = new(
        "hash.known-indicator", "Known file hash", 1,
        "The file's SHA-256 is in LUAV's local, reviewed hash list.", "hash-intelligence", Severity.High,
        "Exact SHA-256 equality with a list entry.");

    /// <inheritdoc/>
    public bool AppliesTo(RuleContext context) => true;

    /// <inheritdoc/>
    public IEnumerable<RuleOutcome> Evaluate(RuleContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (intelligence.Find(context.Sha256) is not { } hit)
        {
            yield break;
        }

        var test = hit.Category == "test-file";
        // List entries come from a file: keep what they contribute within the evidence and explanation limits.
        var name = hit.Name.Length <= 200 ? hit.Name : hit.Name[..200] + "…";
        yield return new RuleOutcome(
            DetectionResult.Create(
                Descriptor.Id, Descriptor.Version, test ? Severity.Informational : Descriptor.Severity, Confidence.Create(1.0).Value,
                test ? $"{name} (harmless test file, detected by convention)." : $"Known file: {name}.",
                [EvidenceReference.Create(EvidenceKind.FileContent, context.Sha256, $"SHA-256 matches '{name}' ({intelligence.Version})").Value],
                test ? "test-file" : hit.Category).Value,
            Definitive: hit.Malicious);
    }
}

/// <summary>The EICAR test string (content rule; also matches EICAR with trailing whitespace, which changes the hash).</summary>
public sealed class EicarContentRule : IStaticRule
{
    // Split so this source file itself does not contain the full test string.
    private static readonly byte[] Signature = Encoding.ASCII.GetBytes(@"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");

    /// <inheritdoc/>
    public RuleDescriptor Descriptor { get; } = new(
        "content.eicar-test-file", "EICAR test file", 2,
        "File is the EICAR anti-malware test file (harmless test content).", "test-file", Severity.Informational,
        "EICAR string at offset 0 followed only by whitespace, total at most 128 bytes.");

    /// <inheritdoc/>
    public bool AppliesTo(RuleContext context) => context is { Size: <= 128 };

    /// <inheritdoc/>
    public IEnumerable<RuleOutcome> Evaluate(RuleContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var content = context.Prefix.Span;
        if (content.Length > 128 || !content.StartsWith(Signature))
        {
            yield break;
        }

        foreach (var b in content[Signature.Length..])
        {
            if (b is not ((byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n' or 0x1A))
            {
                yield break;
            }
        }

        yield return new RuleOutcome(
            DetectionResult.Create(
                Descriptor.Id, Descriptor.Version, Severity.Informational, Confidence.Create(1.0).Value, Descriptor.Description,
                [EvidenceReference.Create(EvidenceKind.FileContent, context.Sha256, "EICAR string at offset 0").Value],
                "test-file").Value,
            Definitive: true);
    }
}

/// <summary>
/// One detection per YARA-X match. Rule metadata drives the result: <c>verdict</c> ("malicious" is definitive,
/// anything else is suspicious), <c>severity</c> (informational..critical), <c>confidence</c> (0..1), <c>category</c>,
/// <c>description</c>. Rules without metadata default to suspicious, medium, 0.5.
/// </summary>
public sealed class YaraMatchRule : IStaticRule
{
    /// <inheritdoc/>
    public RuleDescriptor Descriptor { get; } = new(
        "yara.match", "YARA-X rule match", 1,
        "A rule in the active, reviewed YARA-X rule set matched the file.", "yara", Severity.Medium,
        "A YARA-X match; the rule's own metadata states verdict, severity and confidence.");

    /// <inheritdoc/>
    public bool AppliesTo(RuleContext context) => context is { YaraMatches.Count: > 0 };

    /// <inheritdoc/>
    public IEnumerable<RuleOutcome> Evaluate(RuleContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        foreach (var m in context.YaraMatches)
        {
            var meta = m.Metadata;
            var malicious = meta.TryGetValue("verdict", out var v) && v.Equals("malicious", StringComparison.OrdinalIgnoreCase);
            var severity = meta.TryGetValue("severity", out var s) && Enum.TryParse<Severity>(s, ignoreCase: true, out var sev) ? sev : (malicious ? Severity.High : Severity.Medium);
            var confidence = meta.TryGetValue("confidence", out var c) && double.TryParse(c, NumberStyles.Float, CultureInfo.InvariantCulture, out var cv) && Confidence.Create(cv) is { IsSuccess: true } ok
                ? ok.Value
                : Confidence.Create(malicious ? 0.9 : 0.5).Value;
            var id = $"yara:{m.Namespace}.{m.Rule}";
            yield return new RuleOutcome(
                DetectionResult.Create(
                    id.Length <= 128 ? id : id[..128], 1, severity, confidence,
                    meta.TryGetValue("description", out var d) && !string.IsNullOrWhiteSpace(d) ? d : $"YARA-X rule {m.Rule} matched.",
                    [EvidenceReference.Create(EvidenceKind.InspectionFinding, $"yara.{m.Rule}"[..Math.Min(128, 5 + m.Rule.Length)], RuleText.Clip($"Rule {m.Namespace}.{m.Rule} matched", 512)).Value],
                    meta.TryGetValue("category", out var cat) && cat.Length is > 0 and <= 64 ? cat : "yara").Value,
                Definitive: malicious);
        }
    }
}

internal static class RuleText
{
    public static string Clip(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";
}

/// <summary>A signed file whose signature does not verify (tampered after signing) or whose certificate was revoked.</summary>
public sealed class SignatureIntegrityRule : IStaticRule
{
    /// <inheritdoc/>
    public RuleDescriptor Descriptor { get; } = new(
        "signature.integrity", "Signature does not verify", 1,
        "The file carries an Authenticode signature that fails verification (content changed after signing) or whose certificate is revoked.",
        "signature", Severity.High,
        "Windows trust provider result Invalid or Revoked for an embedded signature.");

    /// <inheritdoc/>
    public bool AppliesTo(RuleContext context) => context is { Signature.Status: SignatureStatus.Invalid or SignatureStatus.Revoked };

    /// <inheritdoc/>
    public IEnumerable<RuleOutcome> Evaluate(RuleContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var sig = context.Signature!;
        var revoked = sig.Status == SignatureStatus.Revoked;
        yield return new RuleOutcome(
            DetectionResult.Create(
                Descriptor.Id, Descriptor.Version, Descriptor.Severity, Confidence.Create(revoked ? 0.7 : 0.6).Value,
                revoked ? $"Signing certificate is revoked ({sig.Publisher ?? "unknown publisher"})." : $"Signature present but invalid: {sig.Detail}",
                [EvidenceReference.Create(EvidenceKind.InspectionFinding, revoked ? "signature.revoked" : "signature.invalid", $"Trust provider: {sig.TrustProviderCode ?? "n/a"}").Value],
                "signature").Value,
            Definitive: false);
    }
}

/// <summary>
/// Combines independent structural indicators. See docs/architecture/STATIC_INSPECTION.md, "Confidence".
/// Counts distinct, non-weak finding groups (duplicates of one indicator count once). Two or more groups make the file
/// Suspicious with confidence 0.40 + 0.10 per additional group, capped at 0.70; a heuristic never reaches Malicious.
/// </summary>
public sealed class IndependentIndicatorsRule : IStaticRule
{
    /// <summary>Minimum number of independent indicator groups.</summary>
    public const int Threshold = 2;

    /// <inheritdoc/>
    public RuleDescriptor Descriptor { get; } = new(
        "heuristic.independent-indicators", "Multiple independent static indicators", 1,
        "Two or more independent, non-weak static indicators were observed in the same file.", "heuristic", Severity.Medium,
        "At least two findings from different independence groups, none marked weak.");

    /// <inheritdoc/>
    public bool AppliesTo(RuleContext context) => context is { Findings.Count: >= Threshold };

    /// <inheritdoc/>
    public IEnumerable<RuleOutcome> Evaluate(RuleContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var groups = StrongGroups(context.Findings);
        if (groups.Count < Threshold)
        {
            yield break;
        }

        var confidence = Math.Min(0.40 + (0.10 * (groups.Count - Threshold)), 0.70);
        var evidence = groups.Select(g => EvidenceReference.Create(EvidenceKind.InspectionFinding, g.First().Id, g.First().Description[..Math.Min(500, g.First().Description.Length)]).Value).ToList();
        yield return new RuleOutcome(
            DetectionResult.Create(
                Descriptor.Id, Descriptor.Version, Descriptor.Severity, Confidence.Create(confidence).Value,
                $"{groups.Count} independent indicators: {string.Join(", ", groups.Select(g => g.Key))}.",
                evidence, "heuristic").Value,
            Definitive: false);
    }

    /// <summary>Distinct non-weak observation groups.</summary>
    public static IReadOnlyList<IGrouping<string, Finding>> StrongGroups(IEnumerable<Finding> findings) =>
        [.. findings.Where(f => f is { Weak: false, Kind: FindingKind.Observation }).GroupBy(f => f.Group, StringComparer.Ordinal)];
}

/// <summary>The built-in rule set.</summary>
public static class BuiltInRules
{
    /// <summary>Creates the rules.</summary>
    public static IReadOnlyList<IStaticRule> Create(HashIntelligence hashes) =>
        [new KnownHashRule(hashes), new EicarContentRule(), new YaraMatchRule(), new SignatureIntegrityRule(), new IndependentIndicatorsRule()];
}