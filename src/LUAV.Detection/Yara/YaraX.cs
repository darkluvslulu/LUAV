using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using LUAV.Domain.Inspection;
using LUAV.Domain.Results;

namespace LUAV.Detection.Yara;

/// <summary>
/// P/Invoke surface of the official YARA-X C API (<c>yara_x_capi.dll</c>, BSD-3-Clause, VirusTotal), as declared in
/// <c>capi/include/yara_x.h</c> of release v1.25.0. Only the functions LUAV uses are bound.
/// </summary>
internal static unsafe partial class YaraXNative
{
    public const string Library = "yara_x_capi";

    public enum Result
    {
        Success,
        SyntaxError,
        VariableError,
        ScanError,
        ScanTimeout,
        InvalidArgument,
        InvalidUtf8,
        InvalidState,
        SerializationError,
        NoMetadata,
        NotSupported,
    }

    public enum MetadataType
    {
        I64,
        F64,
        Boolean,
        String,
        Bytes,
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Buffer
    {
        public byte* Data;
        public nuint Length;
    }

    [StructLayout(LayoutKind.Explicit)]
    public struct Metadata
    {
        [FieldOffset(0)]
        public byte* Identifier;

        [FieldOffset(8)]
        public MetadataType Type;

        [FieldOffset(16)]
        public long I64;

        [FieldOffset(16)]
        public double F64;

        [FieldOffset(16)]
        public byte Boolean;

        [FieldOffset(16)]
        public byte* String;

        [FieldOffset(16)]
        public nuint BytesLength;

        [FieldOffset(24)]
        public byte* BytesData;
    }

    [LibraryImport(Library, EntryPoint = "yrx_last_error")]
    public static partial byte* LastError();

    [LibraryImport(Library, EntryPoint = "yrx_buffer_destroy")]
    public static partial void BufferDestroy(Buffer* buf);

    [LibraryImport(Library, EntryPoint = "yrx_compiler_create")]
    public static partial Result CompilerCreate(uint flags, out nint compiler);

    [LibraryImport(Library, EntryPoint = "yrx_compiler_destroy")]
    public static partial void CompilerDestroy(nint compiler);

    [LibraryImport(Library, EntryPoint = "yrx_compiler_add_source_with_origin")]
    public static partial Result CompilerAddSource(nint compiler, byte* src, byte* origin);

    [LibraryImport(Library, EntryPoint = "yrx_compiler_errors_json")]
    public static partial Result CompilerErrorsJson(nint compiler, out Buffer* buf);

    [LibraryImport(Library, EntryPoint = "yrx_compiler_build")]
    public static partial nint CompilerBuild(nint compiler);

    [LibraryImport(Library, EntryPoint = "yrx_rules_count")]
    public static partial int RulesCount(nint rules);

    [LibraryImport(Library, EntryPoint = "yrx_rules_destroy")]
    public static partial void RulesDestroy(nint rules);

    [LibraryImport(Library, EntryPoint = "yrx_rule_identifier")]
    public static partial Result RuleIdentifier(nint rule, out byte* ident, out nuint len);

    [LibraryImport(Library, EntryPoint = "yrx_rule_namespace")]
    public static partial Result RuleNamespace(nint rule, out byte* ns, out nuint len);

    [LibraryImport(Library, EntryPoint = "yrx_rule_iter_metadata")]
    public static partial Result RuleIterMetadata(nint rule, delegate* unmanaged<Metadata*, nint, void> callback, nint userData);

    [LibraryImport(Library, EntryPoint = "yrx_scanner_create")]
    public static partial Result ScannerCreate(nint rules, out nint scanner);

    [LibraryImport(Library, EntryPoint = "yrx_scanner_destroy")]
    public static partial void ScannerDestroy(nint scanner);

    [LibraryImport(Library, EntryPoint = "yrx_scanner_set_timeout")]
    public static partial Result ScannerSetTimeout(nint scanner, ulong seconds);

    [LibraryImport(Library, EntryPoint = "yrx_scanner_max_matches_per_pattern")]
    public static partial Result ScannerMaxMatchesPerPattern(nint scanner, nuint n);

    [LibraryImport(Library, EntryPoint = "yrx_scanner_on_matching_rule")]
    public static partial Result ScannerOnMatchingRule(nint scanner, delegate* unmanaged<nint, nint, void> callback, nint userData);

    [LibraryImport(Library, EntryPoint = "yrx_scanner_scan")]
    public static partial Result ScannerScan(nint scanner, byte* data, nuint len);

    public static string LastErrorText() => LastError() is var p && p != null ? Marshal.PtrToStringUTF8((nint)p) ?? "unknown" : "unknown";
}

/// <summary>A compiled, immutable YARA-X rule set.</summary>
public sealed class YaraRuleSet : IDisposable
{
    private nint _rules;

    internal YaraRuleSet(nint rules, string version, int count, IReadOnlyList<string> sources)
    {
        _rules = rules;
        Version = version;
        RuleCount = count;
        Sources = sources;
    }

    /// <summary>"yara-" + first 16 hex chars of SHA-256 over the sorted source names and contents.</summary>
    public string Version { get; }

    /// <summary>Number of compiled rules.</summary>
    public int RuleCount { get; }

    /// <summary>Source file names, sorted.</summary>
    public IReadOnlyList<string> Sources { get; }

    internal nint Handle => _rules;

    /// <inheritdoc/>
    public void Dispose()
    {
        var r = Interlocked.Exchange(ref _rules, 0);
        if (r != 0)
        {
            YaraXNative.RulesDestroy(r);
        }
    }
}

/// <summary>Why YARA-X could not scan, or the matches it produced.</summary>
public sealed record YaraScanOutcome(StageStatus Status, IReadOnlyList<YaraMatch> Matches, string? Detail);

/// <summary>
/// YARA-X rule management and scanning. Rules come only from a local, reviewed directory (never downloaded). A new rule
/// set is compiled completely before it replaces the active one; a compilation failure leaves the active set in place.
/// Scans run with a per-scan timeout and a cap on matches per pattern.
/// </summary>
public sealed unsafe class YaraEngine : IDisposable
{
    private static readonly Lock LoadGate = new();
    private static string? _loadError;
    private static bool _loaded;

    private readonly ReaderWriterLockSlim _swap = new();
    private YaraRuleSet? _active;

    /// <summary>Active rule-set version, or "none".</summary>
    public string Version => _active?.Version ?? "none";

    /// <summary>Active rule set, if any.</summary>
    public YaraRuleSet? Active => _active;

    /// <summary>
    /// Loads the native library from <paramref name="libraryPath"/> (exact file; no search path). Returns null on success
    /// or the reason it is unavailable.
    /// </summary>
    public static string? EnsureLibrary(string? libraryPath)
    {
        lock (LoadGate)
        {
            if (_loaded)
            {
                return null;
            }

            if (_loadError is not null)
            {
                return _loadError;
            }

            if (string.IsNullOrWhiteSpace(libraryPath) || !File.Exists(libraryPath))
            {
                return _loadError = $"YARA-X library not installed ({libraryPath ?? "no path configured"}).";
            }

            try
            {
                var handle = NativeLibrary.Load(libraryPath);
                NativeLibrary.SetDllImportResolver(typeof(YaraEngine).Assembly, (name, _, _) => name == YaraXNative.Library ? handle : 0);
                _loaded = true;
                return null;
            }
            catch (Exception ex) when (ex is DllNotFoundException or BadImageFormatException or InvalidOperationException)
            {
                return _loadError = $"YARA-X library failed to load: {ex.Message}";
            }
        }
    }

    /// <summary>
    /// Compiles every <c>*.yar</c> file in <paramref name="directory"/> into a new set and makes it active. On any error the
    /// previously active set stays active and the error (with YARA-X's diagnostics) is returned.
    /// </summary>
    public Result<YaraRuleSet> LoadDirectory(string directory)
    {
        if (!_loaded)
        {
            return new Error("yara.unavailable", _loadError ?? "YARA-X library not loaded.");
        }

        if (!Directory.Exists(directory))
        {
            return new Error("yara.rules.missing", $"Rule directory does not exist: {directory}");
        }

        var files = Directory.GetFiles(directory, "*.yar", SearchOption.TopDirectoryOnly).Order(StringComparer.Ordinal).ToList();
        if (files.Count == 0)
        {
            return new Error("yara.rules.empty", $"No .yar files in {directory}.");
        }

        var sources = files.Select(f => (Name: Path.GetFileName(f), Text: File.ReadAllText(f))).ToList();
        var compiled = Compile(sources);
        if (!compiled.IsSuccess)
        {
            return compiled.Error!;
        }

        _swap.EnterWriteLock();
        try
        {
            var old = _active;
            _active = compiled.Value;
            old?.Dispose();
        }
        finally
        {
            _swap.ExitWriteLock();
        }

        return compiled.Value;
    }

    /// <summary>Compiles sources into a rule set without activating it (validation).</summary>
    public static Result<YaraRuleSet> Compile(IReadOnlyList<(string Name, string Text)> sources)
    {
        ArgumentNullException.ThrowIfNull(sources);
        if (!_loaded)
        {
            return new Error("yara.unavailable", _loadError ?? "YARA-X library not loaded.");
        }

        if (YaraXNative.CompilerCreate(0, out var compiler) != YaraXNative.Result.Success)
        {
            return new Error("yara.compiler", YaraXNative.LastErrorText());
        }

        try
        {
            foreach (var (name, text) in sources)
            {
                var src = Encoding.UTF8.GetBytes(text + "\0");
                var origin = Encoding.UTF8.GetBytes(name + "\0");
                fixed (byte* s = src)
                fixed (byte* o = origin)
                {
                    if (YaraXNative.CompilerAddSource(compiler, s, o) != YaraXNative.Result.Success)
                    {
                        return new Error("yara.compile", $"{name}: {CompilerErrors(compiler) ?? YaraXNative.LastErrorText()}");
                    }
                }
            }

            var rules = YaraXNative.CompilerBuild(compiler);
            if (rules == 0)
            {
                return new Error("yara.build", YaraXNative.LastErrorText());
            }

            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            foreach (var (name, text) in sources.OrderBy(s => s.Name, StringComparer.Ordinal))
            {
                sha.AppendData(Encoding.UTF8.GetBytes(name + "\n" + text + "\n"));
            }

            var version = "yara-" + Convert.ToHexStringLower(sha.GetHashAndReset())[..16];
            return new YaraRuleSet(rules, version, YaraXNative.RulesCount(rules), [.. sources.Select(s => s.Name).Order(StringComparer.Ordinal)]);
        }
        finally
        {
            YaraXNative.CompilerDestroy(compiler);
        }
    }

    /// <summary>Scans a buffer with the active rule set.</summary>
    public YaraScanOutcome Scan(ReadOnlySpan<byte> data, TimeSpan timeout, CancellationToken ct)
    {
        if (!_loaded)
        {
            return new YaraScanOutcome(StageStatus.Unavailable, [], _loadError ?? "YARA-X library not loaded.");
        }

        ct.ThrowIfCancellationRequested();
        _swap.EnterReadLock();
        try
        {
            if (_active is null)
            {
                return new YaraScanOutcome(StageStatus.Unavailable, [], "No YARA-X rule set is active.");
            }

            return ScanWith(_active, data, timeout);
        }
        finally
        {
            _swap.ExitReadLock();
        }
    }

    /// <summary>Scans with a specific rule set (validation and tests).</summary>
    public static YaraScanOutcome ScanWith(YaraRuleSet rules, ReadOnlySpan<byte> data, TimeSpan timeout)
    {
        ArgumentNullException.ThrowIfNull(rules);
        if (YaraXNative.ScannerCreate(rules.Handle, out var scanner) != YaraXNative.Result.Success)
        {
            return new YaraScanOutcome(StageStatus.Failed, [], "Scanner creation failed: " + YaraXNative.LastErrorText());
        }

        var matches = new List<YaraMatch>();
        var gc = GCHandle.Alloc(matches);
        try
        {
            YaraXNative.ScannerSetTimeout(scanner, (ulong)Math.Max(1, Math.Ceiling(timeout.TotalSeconds)));
            YaraXNative.ScannerMaxMatchesPerPattern(scanner, 1000);
            YaraXNative.ScannerOnMatchingRule(scanner, &OnMatch, GCHandle.ToIntPtr(gc));
            YaraXNative.Result r;
            fixed (byte* p = data)
            {
                r = YaraXNative.ScannerScan(scanner, p, (nuint)data.Length);
            }

            return r switch
            {
                YaraXNative.Result.Success => new YaraScanOutcome(StageStatus.Completed, matches, null),
                YaraXNative.Result.ScanTimeout => new YaraScanOutcome(StageStatus.LimitReached, matches, $"YARA-X scan exceeded {timeout.TotalSeconds:0} s."),
                _ => new YaraScanOutcome(StageStatus.Failed, matches, $"YARA-X scan failed ({r}): {YaraXNative.LastErrorText()}"),
            };
        }
        finally
        {
            gc.Free();
            YaraXNative.ScannerDestroy(scanner);
        }
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _active?.Dispose();
        _swap.Dispose();
    }

    private static string? CompilerErrors(nint compiler)
    {
        if (YaraXNative.CompilerErrorsJson(compiler, out var buf) != YaraXNative.Result.Success || buf == null)
        {
            return null;
        }

        try
        {
            var json = Encoding.UTF8.GetString(buf->Data, (int)buf->Length);
            using var doc = JsonDocument.Parse(json);
            return string.Join("; ", doc.RootElement.EnumerateArray().Select(e => e.TryGetProperty("text", out var t) ? t.GetString() : e.ToString()).Take(5));
        }
        catch (JsonException)
        {
            return null;
        }
        finally
        {
            YaraXNative.BufferDestroy(buf);
        }
    }

    [UnmanagedCallersOnly]
    private static void OnMatch(nint rule, nint user)
    {
        var matches = (List<YaraMatch>)GCHandle.FromIntPtr(user).Target!;
        if (matches.Count >= 256)
        {
            return;
        }

        var meta = new Dictionary<string, string>(StringComparer.Ordinal);
        var gc = GCHandle.Alloc(meta);
        try
        {
            YaraXNative.RuleIterMetadata(rule, &OnMetadata, GCHandle.ToIntPtr(gc));
        }
        finally
        {
            gc.Free();
        }

        matches.Add(new YaraMatch(Utf8(rule, YaraXNative.RuleNamespace), Utf8(rule, YaraXNative.RuleIdentifier), meta));
    }

    [UnmanagedCallersOnly]
    private static void OnMetadata(YaraXNative.Metadata* m, nint user)
    {
        var meta = (Dictionary<string, string>)GCHandle.FromIntPtr(user).Target!;
        if (meta.Count >= 32 || m->Identifier == null)
        {
            return;
        }

        var key = Marshal.PtrToStringUTF8((nint)m->Identifier) ?? string.Empty;
        var value = m->Type switch
        {
            YaraXNative.MetadataType.I64 => m->I64.ToString(System.Globalization.CultureInfo.InvariantCulture),
            YaraXNative.MetadataType.F64 => m->F64.ToString(System.Globalization.CultureInfo.InvariantCulture),
            YaraXNative.MetadataType.Boolean => m->Boolean != 0 ? "true" : "false",
            YaraXNative.MetadataType.String => Marshal.PtrToStringUTF8((nint)m->String) ?? string.Empty,
            _ => Convert.ToHexStringLower(new ReadOnlySpan<byte>(m->BytesData, (int)Math.Min(m->BytesLength, 256))),
        };
        meta[key] = value.Length > 512 ? value[..512] : value;
    }

    private delegate YaraXNative.Result Getter(nint rule, out byte* p, out nuint len);

    private static string Utf8(nint rule, Getter get) =>
        get(rule, out var p, out var len) == YaraXNative.Result.Success && p != null ? Encoding.UTF8.GetString(p, (int)Math.Min(len, 1024)) : "?";
}