using System.Buffers;
using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.Reflection;
using System.Security.Cryptography;

using LUAV.Detection.Pe;
using LUAV.Detection.Rules;
using LUAV.Detection.Yara;
using LUAV.Domain.Detection;
using LUAV.Domain.Inspection;

using Microsoft.Win32.SafeHandles;

namespace LUAV.Detection.Inspection;

/// <summary>Resource limits and switches for inspection. Defaults are documented in STATIC_INSPECTION.md.</summary>
public sealed record FileInspectorOptions
{
    /// <summary>Files larger than this are not inspected (verdict Incomplete, reason given).</summary>
    public long MaxFileSize { get; init; } = 1L * 1024 * 1024 * 1024;

    /// <summary>Largest file or member scanned with YARA-X.</summary>
    public long MaxYaraBytes { get; init; } = 256L * 1024 * 1024;

    /// <summary>YARA-X per-scan timeout.</summary>
    public TimeSpan YaraTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Maximum archive nesting (the outer file is depth 0).</summary>
    public int MaxArchiveDepth { get; init; } = 3;

    /// <summary>Maximum members inspected per archive.</summary>
    public int MaxArchiveEntries { get; init; } = 10_000;

    /// <summary>Largest single member decompressed into memory.</summary>
    public long MaxArchiveEntryBytes { get; init; } = 64L * 1024 * 1024;

    /// <summary>Total decompressed bytes per top-level file, across all nested archives.</summary>
    public long MaxArchiveTotalBytes { get; init; } = 512L * 1024 * 1024;

    /// <summary>Uncompressed/compressed ratio above which a member is treated as a decompression bomb.</summary>
    public double MaxCompressionRatio { get; init; } = 200;

    /// <summary>Wall-clock limit for one top-level file's archive inspection.</summary>
    public TimeSpan ArchiveTimeout { get; init; } = TimeSpan.FromSeconds(60);
}

/// <summary>
/// The static inspection pipeline: validation → identity → hashing → format → PE → signature → archive members → YARA-X
/// → rules → stability check → verdict. One handle is opened and held for the whole inspection (writers denied when
/// possible), every stage records its outcome, and a failed or partial inspection is never reported as clean.
/// The engine never executes, loads or extracts content to disk.
/// </summary>
public sealed class FileInspector
{
    /// <summary>Engine identity written into every result.</summary>
    public static readonly string EngineVersion = "luav-static/1 (" +
        (typeof(FileInspector).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0] ?? "dev") + ")";

    private const int HashBuffer = 1024 * 1024;
    private const int PrefixBytes = 64 * 1024;
    private const int SharingViolation = unchecked((int)0x80070020);
    private const FileAttributes RecallOnDataAccess = (FileAttributes)0x0040_0000;

    private readonly FileInspectorOptions _options;
    private readonly IReadOnlyList<IStaticRule> _rules;
    private readonly HashIntelligence _hashes;
    private readonly YaraEngine? _yara;
    private readonly ISignatureVerifier? _signatures;
    private readonly IFileSystemInspector? _fileSystem;
    private readonly TimeProvider _time;

    /// <summary>Creates the inspector. Optional services absent → their stage is recorded as Unavailable.</summary>
    public FileInspector(
        FileInspectorOptions options,
        HashIntelligence hashes,
        IReadOnlyList<IStaticRule>? rules = null,
        YaraEngine? yara = null,
        ISignatureVerifier? signatures = null,
        IFileSystemInspector? fileSystem = null,
        TimeProvider? time = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _hashes = hashes ?? throw new ArgumentNullException(nameof(hashes));
        _rules = rules ?? BuiltInRules.Create(hashes);
        _yara = yara;
        _signatures = signatures;
        _fileSystem = fileSystem;
        _time = time ?? TimeProvider.System;
    }

    /// <summary>Version of everything that decides detections: rules, hash list, YARA-X set.</summary>
    public string RuleSetVersion =>
        $"rules-{string.Join('.', _rules.Select(r => r.Descriptor.Version))};{_hashes.Version};{_yara?.Version ?? "yara-unavailable"}";

    /// <summary>Inspects one file. Never throws for file problems; throws only <see cref="OperationCanceledException"/>.</summary>
    public Task<InspectionResult> InspectFileAsync(string path, CancellationToken ct) =>
        Task.Run(() => InspectFile(path, ct), ct);

    /// <summary>Inspects in-memory content (archive members; also used by tests). Signature verification does not apply.</summary>
    public InspectionResult InspectBytes(string name, ReadOnlyMemory<byte> data, CancellationToken ct) =>
        InspectMemory(name, data, depth: 0, new ArchiveBudget(_options.MaxArchiveTotalBytes), ct);

    private InspectionResult InspectFile(string requestedPath, CancellationToken ct)
    {
        var run = new Run(Guid.CreateVersion7(), requestedPath, _time.GetUtcNow());
        var sw = Stopwatch.StartNew();

        // 1. Validation: a fully qualified path to an existing regular file; reparse points resolved explicitly.
        string path;
        try
        {
            path = ValidatePath(requestedPath, run);
        }
        catch (InspectionStop stop)
        {
            run.Stage(InspectionStage.Validation, stop.Status, sw, stop.Message);
            return Finish(run, null, FileFormat.Unknown, null, null, [], changed: false);
        }

        run.Path = path;
        run.Stage(InspectionStage.Validation, StageStatus.Completed, sw);

        // 2. Open one handle for everything. Prefer denying writers so content cannot change under us.
        SafeFileHandle handle;
        var stable = true;
        try
        {
            try
            {
                handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read, FileOptions.SequentialScan);
            }
            catch (IOException ex) when (ex.HResult == SharingViolation)
            {
                // Someone has it open for writing: read anyway, but verify afterwards that nothing changed.
                handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, FileOptions.SequentialScan);
                stable = false;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            run.Stage(InspectionStage.Identity, StageStatus.Failed, sw, OpenFailure(ex));
            return Finish(run, null, FileFormat.Unknown, null, null, [], changed: false);
        }

        using (handle)
        {
            long length;
            FileSystemId? id = null;
            DateTimeOffset? created = null, modified = null;
            try
            {
                length = RandomAccess.GetLength(handle);
                created = File.GetCreationTimeUtc(handle);
                modified = File.GetLastWriteTimeUtc(handle);
                id = _fileSystem?.GetId(handle);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                run.Stage(InspectionStage.Identity, StageStatus.Failed, sw, $"File metadata unreadable: {ex.Message}");
                return Finish(run, null, FileFormat.Unknown, null, null, [], changed: false);
            }

            run.Stage(InspectionStage.Identity, StageStatus.Completed, sw,
                (stable ? "Opened with writers denied." : "File is open for writing elsewhere; opened shared and re-verified after inspection.")
                + (id is null ? " File id not available." : string.Empty));

            if (length > _options.MaxFileSize)
            {
                run.Stage(InspectionStage.Hashing, StageStatus.LimitReached, sw, $"File is {length} bytes; the inspection limit is {_options.MaxFileSize}.");
                return Finish(run, null, FileFormat.Unknown, null, null, [], changed: false);
            }

            // 3. Hashing (streamed; also captures the prefix).
            var src = new HandleByteSource(handle, length);
            byte[] prefix;
            string sha256, sha512;
            try
            {
                (sha256, sha512, prefix) = Hash(src, ct);
            }
            catch (IOException ex)
            {
                run.Stage(InspectionStage.Hashing, StageStatus.Failed, sw, $"Read failed: {ex.Message}");
                return Finish(run, null, FileFormat.Unknown, null, null, [], changed: false);
            }

            run.Stage(InspectionStage.Hashing, StageStatus.Completed, sw);
            var facts = new FileFacts(path, length, sha256, sha512, created, modified, id);

            var format = FormatIdentifier.Identify(prefix, length, path);
            run.Stage(InspectionStage.FormatIdentification, StageStatus.Completed, sw, format.ToString());

            // 5–9. Content analysis shared with in-memory inspection.
            var analysis = Analyze(run, src, prefix, sha256, length, format, Path.GetFileName(path), depth: 0, new ArchiveBudget(_options.MaxArchiveTotalBytes), sw,
                verifySignature: () => _signatures is null ? null : _signatures.Verify(handle, path, ct),
                yaraScan: () => ScanHandle(handle, length, stable, ct),
                ct);

            // 10. Stability: has the file changed under us?
            var changed = false;
            try
            {
                var lengthNow = RandomAccess.GetLength(handle);
                var modifiedNow = File.GetLastWriteTimeUtc(handle);
                string? why = lengthNow != length ? $"size {length} → {lengthNow}"
                    : modifiedNow != modified ? "last-write time changed"
                    : null;
                if (why is null && !stable)
                {
                    var (again, _, _) = Hash(src, ct, sha512: false);
                    why = again != sha256 ? "content changed (SHA-256 differs on re-read)" : null;
                }

                // Denying writers does not stop a parent folder being renamed and another file put at this path, so
                // the path is always re-resolved to the file that was inspected.
                if (why is null && !File.Exists(path))
                {
                    why = "the file was deleted or renamed during inspection";
                }

                if (why is null && _fileSystem is not null && id is not null && !SamePathTarget(path, id))
                {
                    why = "the path now refers to a different file (replaced)";
                }

                changed = why is not null;
                run.Stage(InspectionStage.StabilityCheck, changed ? StageStatus.Failed : StageStatus.Completed, sw, why ?? (stable ? "Writers were denied for the whole inspection." : "Re-read matched."));
            }
            catch (IOException ex)
            {
                changed = true;
                run.Stage(InspectionStage.StabilityCheck, StageStatus.Failed, sw, $"File could not be re-checked: {ex.Message}");
            }

            return Finish(run, facts, format, analysis.Signature, analysis.Pe, analysis.Outcomes, changed, children: analysis.Children);
        }
    }

    private InspectionResult InspectMemory(string name, ReadOnlyMemory<byte> data, int depth, ArchiveBudget budget, CancellationToken ct)
    {
        var run = new Run(Guid.CreateVersion7(), name, _time.GetUtcNow());
        var sw = Stopwatch.StartNew();
        run.Stage(InspectionStage.Validation, StageStatus.Completed, sw, "In-memory content.");
        run.Stage(InspectionStage.Identity, StageStatus.Completed, sw, "Archive member or buffer; no file-system identity.");
        var src = new MemoryByteSource(data);
        var (sha256, sha512, prefix) = Hash(src, ct);
        run.Stage(InspectionStage.Hashing, StageStatus.Completed, sw);
        var format = FormatIdentifier.Identify(prefix, data.Length, name);
        run.Stage(InspectionStage.FormatIdentification, StageStatus.Completed, sw, format.ToString());
        var analysis = Analyze(run, src, prefix, sha256, data.Length, format, name, depth, budget, sw,
            verifySignature: null,
            yaraScan: () => ScanMemory(data.Span, ct),
            ct);
        var facts = new FileFacts(name, data.Length, sha256, sha512, null, null, null);
        return Finish(run, facts, format, analysis.Signature, analysis.Pe, analysis.Outcomes, changed: false, children: analysis.Children);
    }

    private sealed record Analysis(SignatureInfo? Signature, PeSummary? Pe, IReadOnlyList<RuleOutcome> Outcomes, IReadOnlyList<InspectionResult> Children);

    private Analysis Analyze(
        Run run, ByteSource src, byte[] prefix, string sha256, long length, FileFormat format, string name, int depth, ArchiveBudget budget, Stopwatch sw,
        Func<SignatureInfo?>? verifySignature, Func<YaraScanOutcome> yaraScan, CancellationToken ct)
    {
        // PE.
        PeSummary? summary = null;
        if (format == FileFormat.PortableExecutable)
        {
            try
            {
                var pe = PeParser.Parse(src, ct);
                run.Findings.AddRange(PeFindings.From(pe, _time.GetUtcNow()));
                summary = pe.FatalError is null ? PeFindings.Summarize(pe) : null;
                run.Stage(InspectionStage.PeAnalysis, StageStatus.Completed, sw, pe.FatalError ?? $"{(pe.Is64Bit ? "PE32+" : "PE32")} {(pe.IsDll ? "DLL" : "image")}, {pe.Sections.Count} sections, {pe.Anomalies.Count} anomalies");
            }
            catch (IOException ex)
            {
                run.Stage(InspectionStage.PeAnalysis, StageStatus.Failed, sw, $"Read failed during PE analysis: {ex.Message}");
            }
        }
        else
        {
            run.Stage(InspectionStage.PeAnalysis, StageStatus.NotApplicable, sw);
        }

        // Signature.
        SignatureInfo? signature = null;
        if (format is FileFormat.PortableExecutable or FileFormat.PowerShellScript or FileFormat.Cab or FileFormat.OleCompoundDocument or FileFormat.VBScript or FileFormat.JavaScript)
        {
            if (verifySignature is null)
            {
                run.Stage(InspectionStage.SignatureVerification, StageStatus.Unavailable, sw, "Authenticode verification needs a file on disk (archive member).");
            }
            else if ((signature = verifySignature()) is null)
            {
                run.Stage(InspectionStage.SignatureVerification, StageStatus.Unavailable, sw, "No signature verifier on this platform.");
            }
            else
            {
                var status = signature.Status switch
                {
                    SignatureStatus.Unavailable => StageStatus.Unavailable,
                    SignatureStatus.Incomplete => StageStatus.Failed,
                    _ => StageStatus.Completed,
                };
                run.Stage(InspectionStage.SignatureVerification, status, sw, $"{signature.Status} ({signature.Location}): {signature.Detail}");
                switch (signature.Status)
                {
                    case SignatureStatus.Invalid:
                        run.Findings.Add(new Finding("signature.invalid", "signature.integrity", FindingKind.Observation, "signature", "Authenticode signature does not match the file content: " + signature.Detail));
                        break;
                    case SignatureStatus.Revoked:
                        run.Findings.Add(new Finding("signature.revoked", "signature.integrity", FindingKind.Observation, "signature", "Signing certificate is revoked."));
                        break;
                    case SignatureStatus.Untrusted:
                        run.Findings.Add(new Finding("signature.untrusted", "signature.trust", FindingKind.Observation, "signature", "Signed, but the certificate chain is not trusted on this machine: " + signature.Detail, Weak: true));
                        break;
                    case SignatureStatus.NotSigned when format == FileFormat.PortableExecutable:
                        run.Findings.Add(new Finding("signature.absent", "signature.trust", FindingKind.Observation, "signature", "Executable is not signed (common for in-house and open-source software).", Weak: true));
                        break;
                    default:
                        break;
                }
            }
        }
        else
        {
            run.Stage(InspectionStage.SignatureVerification, StageStatus.NotApplicable, sw);
        }

        // Archive members.
        var outcomes = new List<RuleOutcome>();
        var children = new List<InspectionResult>();
        if (FormatIdentifier.IsInspectableArchive(format))
        {
            if (depth >= _options.MaxArchiveDepth)
            {
                run.Stage(InspectionStage.ArchiveInspection, StageStatus.LimitReached, sw, $"Nesting depth {depth} reached the limit of {_options.MaxArchiveDepth}; members not inspected.");
            }
            else
            {
                var archive = new ArchiveInspector(_options, budget, (n, d, t) => InspectMemory(n, d, depth + 1, budget, t));
                var result = archive.Inspect(src, format, ct);
                children.AddRange(result.Children);
                run.Findings.AddRange(result.Findings);
                outcomes.AddRange(result.Outcomes);
                run.Stage(InspectionStage.ArchiveInspection, result.Status, sw, result.Detail);
            }
        }
        else
        {
            run.Stage(InspectionStage.ArchiveInspection, StageStatus.NotApplicable, sw);
        }

        // YARA-X.
        var yaraMatches = (IReadOnlyList<YaraMatch>)[];
        if (_yara is null)
        {
            run.Stage(InspectionStage.YaraScan, StageStatus.Unavailable, sw, "YARA-X is not configured.");
        }
        else if (length > Math.Min(_options.MaxYaraBytes, int.MaxValue))
        {
            run.Stage(InspectionStage.YaraScan, StageStatus.LimitReached, sw, $"{length} bytes exceeds the YARA-X limit of {_options.MaxYaraBytes}.");
        }
        else
        {
            YaraScanOutcome y;
            try
            {
                y = yaraScan();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OverflowException or ArgumentException)
            {
                // Mapping a file that shrank, or one too large to address, must fail this stage, not the inspection.
                y = new YaraScanOutcome(StageStatus.Failed, [], $"YARA-X input could not be mapped: {ex.Message}");
            }

            yaraMatches = y.Matches;
            run.Stage(InspectionStage.YaraScan, y.Status, sw, y.Detail ?? $"{y.Matches.Count} match(es) with {_yara.Version}");
            foreach (var m in y.Matches)
            {
                run.Findings.Add(new Finding($"yara.{m.Rule}", $"yara.{m.Namespace}.{m.Rule}", FindingKind.Observation, "yara", $"YARA-X rule {m.Namespace}.{m.Rule} matched.", Weak: true));
            }
        }

        // Rules.
        var context = new RuleContext(sha256, length, format, prefix, signature, run.Findings, yaraMatches);
        var failedRules = new List<string>();
        foreach (var rule in _rules)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                if (rule.AppliesTo(context))
                {
                    outcomes.AddRange(rule.Evaluate(context));
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                failedRules.Add($"{rule.Descriptor.Id}: {ex.GetType().Name}: {ex.Message}");
            }
        }

        run.Stage(InspectionStage.Rules, failedRules.Count == 0 ? StageStatus.Completed : StageStatus.Failed, sw,
            failedRules.Count == 0 ? $"{_rules.Count} rules evaluated, {outcomes.Count} detection(s)" : string.Join("; ", failedRules));
        return new Analysis(signature, summary, outcomes, children);
    }

    private InspectionResult Finish(
        Run run, FileFacts? facts, FileFormat format, SignatureInfo? signature, PeSummary? pe, IReadOnlyList<RuleOutcome> outcomes, bool changed,
        IReadOnlyList<InspectionResult>? children = null)
    {
        var (verdict, confidence, reason) = VerdictPolicy.Decide(run.Stages, outcomes, run.Findings, format, changed);
        var detections = changed ? [] : outcomes.Select(o => o.Detection).ToList();
        return new InspectionResult(
            run.Id, run.Path, facts,
            format, run.Started, _time.GetUtcNow(), EngineVersion, RuleSetVersion, verdict, confidence, reason,
            [.. run.Stages], changed ? [] : [.. run.Findings], detections, changed ? null : signature, changed ? null : pe, changed ? [] : children ?? []);
    }

    private static string ValidatePath(string requested, Run run)
    {
        if (string.IsNullOrWhiteSpace(requested) || requested.Length > 32_767 || requested.Contains('\0', StringComparison.Ordinal))
        {
            throw new InspectionStop(StageStatus.Failed, "Path is empty, too long or contains NUL.");
        }

        if (!Path.IsPathFullyQualified(requested))
        {
            throw new InspectionStop(StageStatus.Failed, "Path must be fully qualified.");
        }

        if (requested.StartsWith(@"\\.\", StringComparison.Ordinal) || requested.StartsWith(@"\\?\GLOBALROOT", StringComparison.OrdinalIgnoreCase))
        {
            throw new InspectionStop(StageStatus.Failed, "Device paths are not inspected.");
        }

        var path = Path.GetFullPath(requested);
        FileInfo info = new(path);
        if (!info.Exists)
        {
            throw new InspectionStop(StageStatus.Failed, Directory.Exists(path) ? "Path is a directory." : "File does not exist.");
        }

        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint) && info.LinkTarget is not null)
        {
            // Symbolic link or junction: inspect the final target explicitly and say so.
            var target = info.ResolveLinkTarget(returnFinalTarget: true);
            if (target is null || !target.Exists || target is DirectoryInfo)
            {
                throw new InspectionStop(StageStatus.Failed, $"Link target does not exist or is not a file ({info.LinkTarget}).");
            }

            run.Findings.Add(new Finding("file.link-followed", "file.link", FindingKind.Observation, "file", $"{path} is a link; inspected its target {target.FullName}.", Weak: true));
            path = target.FullName;
            info = new FileInfo(path);
        }

        if ((info.Attributes & RecallOnDataAccess) != 0 || info.Attributes.HasFlag(FileAttributes.Offline))
        {
            throw new InspectionStop(StageStatus.Failed, "File content is not stored locally (cloud placeholder or offline); not downloaded for inspection.");
        }

        return path;
    }

    private bool SamePathTarget(string path, FileSystemId expected)
    {
        try
        {
            using var h = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return _fileSystem!.GetId(h) is { } now && now.VolumeSerialNumber == expected.VolumeSerialNumber && now.FileId == expected.FileId;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static string OpenFailure(Exception ex) => ex switch
    {
        FileNotFoundException or DirectoryNotFoundException => "File disappeared before it could be opened.",
        UnauthorizedAccessException => "Access denied.",
        IOException io when io.HResult == SharingViolation => "File is locked by another process.",
        _ => $"Could not open: {ex.Message}",
    };

    private static (string Sha256, string Sha512, byte[] Prefix) Hash(ByteSource src, CancellationToken ct, bool sha512 = true)
    {
        using var h256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var h512 = sha512 ? IncrementalHash.CreateHash(HashAlgorithmName.SHA512) : null;
        var prefix = new byte[(int)Math.Min(src.Length, PrefixBytes)];
        var buffer = ArrayPool<byte>.Shared.Rent(HashBuffer);
        try
        {
            long offset = 0;
            while (offset < src.Length)
            {
                ct.ThrowIfCancellationRequested();
                var n = src.Read(offset, buffer.AsSpan(0, (int)Math.Min(HashBuffer, src.Length - offset)));
                if (n <= 0)
                {
                    throw new IOException($"Read returned no data at offset {offset} of {src.Length} (file truncated during inspection?).");
                }

                if (offset < prefix.Length)
                {
                    buffer.AsSpan(0, (int)Math.Min(n, prefix.Length - offset)).CopyTo(prefix.AsSpan((int)offset));
                }

                h256.AppendData(buffer, 0, n);
                h512?.AppendData(buffer, 0, n);
                offset += n;
            }

            return (Convert.ToHexStringLower(h256.GetHashAndReset()), h512 is null ? string.Empty : Convert.ToHexStringLower(h512.GetHashAndReset()), prefix);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private unsafe YaraScanOutcome ScanHandle(SafeFileHandle handle, long length, bool writersDenied, CancellationToken ct)
    {
        if (length == 0)
        {
            return _yara!.Scan([], _options.YaraTimeout, ct);
        }

        if (!writersDenied)
        {
            // Another process may truncate the file. A mapped page past the new end raises an in-page error inside
            // native code, which ends the process, so scan a bounded private copy instead of the mapping.
            if (length > MaxSharedYaraCopy)
            {
                return new YaraScanOutcome(StageStatus.LimitReached, [], $"File is open for writing elsewhere and larger than {MaxSharedYaraCopy} bytes; not mapped.");
            }

            var copy = new byte[length];
            var read = RandomAccess.Read(handle, copy, 0);
            return read != length
                ? new YaraScanOutcome(StageStatus.Failed, [], $"Read {read} of {length} bytes (file truncated during inspection?).")
                : _yara!.Scan(copy, _options.YaraTimeout, ct);
        }

        // Map the same handle read-only: no second open by path, no full copy into managed memory.
        using var map = MemoryMappedFile.CreateFromFile(handle, null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, leaveOpen: true);
        using var view = map.CreateViewAccessor(0, length, MemoryMappedFileAccess.Read);
        byte* p = null;
        view.SafeMemoryMappedViewHandle.AcquirePointer(ref p);
        try
        {
            return _yara!.Scan(new ReadOnlySpan<byte>(p + view.PointerOffset, checked((int)length)), _options.YaraTimeout, ct);
        }
        finally
        {
            view.SafeMemoryMappedViewHandle.ReleasePointer();
        }
    }

    /// <summary>Largest file copied (rather than mapped) for YARA-X when writers could not be denied.</summary>
    public const long MaxSharedYaraCopy = 64L * 1024 * 1024;

    private YaraScanOutcome ScanMemory(ReadOnlySpan<byte> data, CancellationToken ct) => _yara!.Scan(data, _options.YaraTimeout, ct);

    private sealed class Run(Guid id, string path, DateTimeOffset started)
    {
        public Guid Id { get; } = id;

        public string Path { get; set; } = path;

        public DateTimeOffset Started { get; } = started;

        public List<StageResult> Stages { get; } = [];

        public List<Finding> Findings { get; } = [];

        private double _last;

        public void Stage(InspectionStage stage, StageStatus status, Stopwatch sw, string? detail = null)
        {
            var now = sw.Elapsed.TotalMilliseconds;
            Stages.Add(new StageResult(stage, status, Math.Round(now - _last, 3), detail));
            _last = now;
        }
    }

    private sealed class InspectionStop(StageStatus status, string message) : Exception(message)
    {
        public StageStatus Status { get; } = status;
    }
}

/// <summary>Decompressed-byte budget shared by all nested archives of one top-level file.</summary>
public sealed class ArchiveBudget(long total)
{
    private long _remaining = total;

    /// <summary>Bytes left.</summary>
    public long Remaining => Interlocked.Read(ref _remaining);

    /// <summary>Takes <paramref name="bytes"/> from the budget; false (and nothing taken) if not enough remains.</summary>
    public bool TryTake(long bytes)
    {
        while (true)
        {
            var current = Interlocked.Read(ref _remaining);
            if (bytes > current)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _remaining, current - bytes, current) == current)
            {
                return true;
            }
        }
    }
}