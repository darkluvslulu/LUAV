using LUAV.Detection.Inspection;

namespace LUAV.Detection.Pe;

/// <summary>A parsed section header.</summary>
public sealed record PeSection(
    string Name, uint VirtualAddress, uint VirtualSize, uint PointerToRawData, uint SizeOfRawData, uint Characteristics)
{
    /// <summary>IMAGE_SCN_MEM_EXECUTE only: CNT_CODE describes content, not the protection the loader applies.</summary>
    public bool Executable => (Characteristics & 0x2000_0000) != 0;

    /// <summary>IMAGE_SCN_MEM_WRITE.</summary>
    public bool Writable => (Characteristics & 0x8000_0000) != 0;

    /// <summary>IMAGE_SCN_MEM_READ.</summary>
    public bool Readable => (Characteristics & 0x4000_0000) != 0;

    /// <summary>"RWX"-style permissions.</summary>
    public string Permissions => $"{(Readable ? 'R' : '-')}{(Writable ? 'W' : '-')}{(Executable ? 'X' : '-')}";

    /// <summary>Entropy of the raw data in bits per byte, when measured.</summary>
    public double? Entropy { get; init; }
}

/// <summary>An imported library and the functions taken from it (names or <c>#ordinal</c>).</summary>
public sealed record PeImport(string Library, IReadOnlyList<string> Functions);

/// <summary>A structural problem found while parsing. <see cref="Code"/> is stable.</summary>
public sealed record PeAnomaly(string Code, string Description);

/// <summary>Result of parsing a PE image. Never thrown: malformed input produces anomalies or <see cref="FatalError"/>.</summary>
public sealed record PeImage
{
    /// <summary>Set when the file starts with MZ but is not a parseable PE; nothing else is meaningful then.</summary>
    public string? FatalError { get; init; }

    /// <summary>PE32+ (64-bit).</summary>
    public bool Is64Bit { get; init; }

    /// <summary>IMAGE_FILE_DLL.</summary>
    public bool IsDll { get; init; }

    /// <summary>COFF machine.</summary>
    public ushort Machine { get; init; }

    /// <summary>COFF characteristics.</summary>
    public ushort Characteristics { get; init; }

    /// <summary>Optional-header subsystem.</summary>
    public ushort Subsystem { get; init; }

    /// <summary>DllCharacteristics (ASLR, DEP, CFG...).</summary>
    public ushort DllCharacteristics { get; init; }

    /// <summary>COFF TimeDateStamp (may be a reproducible-build hash, not a time).</summary>
    public uint TimeDateStamp { get; init; }

    /// <summary>Entry point RVA (0 for many DLLs).</summary>
    public uint EntryPoint { get; init; }

    /// <summary>SizeOfHeaders.</summary>
    public uint SizeOfHeaders { get; init; }

    /// <summary>Sections in table order.</summary>
    public IReadOnlyList<PeSection> Sections { get; init; } = [];

    /// <summary>Imported libraries.</summary>
    public IReadOnlyList<PeImport> Imports { get; init; } = [];

    /// <summary>Exported names (capped).</summary>
    public IReadOnlyList<string> Exports { get; init; } = [];

    /// <summary>Export directory DLL name.</summary>
    public string? ExportName { get; init; }

    /// <summary>Resource directory present and resolvable.</summary>
    public bool HasResources { get; init; }

    /// <summary>Debug directory entry count.</summary>
    public int DebugEntries { get; init; }

    /// <summary>CodeView PDB path, if present.</summary>
    public string? PdbPath { get; init; }

    /// <summary>Certificate table file offset and size (0 when absent).</summary>
    public (uint Offset, uint Size) CertificateTable { get; init; }

    /// <summary>Bytes after the last section's raw data, excluding the certificate table.</summary>
    public long OverlaySize { get; init; }

    /// <summary>Section containing the entry point, if any.</summary>
    public PeSection? EntrySection { get; init; }

    /// <summary>Structural anomalies.</summary>
    public IReadOnlyList<PeAnomaly> Anomalies { get; init; } = [];
}

/// <summary>
/// Bounds-checked Portable Executable parser. Reads through a <see cref="ByteSource"/> (positional reads on the
/// inspected handle), never loads the image, never executes it. Every count is capped; every offset and RVA is checked
/// against the file length before use.
/// </summary>
public static class PeParser
{
    /// <summary>Cap on sections parsed (the loader accepts up to 96 on older Windows; more is itself an anomaly).</summary>
    public const int MaxSections = 96;

    /// <summary>Cap on import descriptors.</summary>
    public const int MaxImportLibraries = 1024;

    /// <summary>Cap on imported functions across all libraries.</summary>
    public const int MaxImportedFunctions = 65_536;

    /// <summary>Cap on exported names collected.</summary>
    public const int MaxExports = 4096;

    /// <summary>Cap on bytes per section used for entropy.</summary>
    public const long MaxEntropyBytes = 32L * 1024 * 1024;

    /// <summary>Most bytes read for entropy across all sections of one image (also at most twice the file size).</summary>
    public const long MaxEntropyBytesTotal = 64L * 1024 * 1024;

    /// <summary>True when the content starts with "MZ".</summary>
    public static bool LooksLikePe(ReadOnlySpan<byte> prefix) => prefix.Length >= 2 && prefix[0] == (byte)'M' && prefix[1] == (byte)'Z';

    /// <summary>Parses the image. Cancellation is honoured between sections and import descriptors.</summary>
    public static PeImage Parse(ByteSource src, CancellationToken ct, bool measureEntropy = true)
    {
        ArgumentNullException.ThrowIfNull(src);
        var anomalies = new List<PeAnomaly>();
        void Add(string code, string text)
        {
            if (anomalies.Count < 64 && anomalies.All(a => a.Code != code))
            {
                anomalies.Add(new PeAnomaly(code, text));
            }
        }

        if (src.Length < 64 || !src.TryU16(0, out var mz) || mz != 0x5A4D)
        {
            return new PeImage { FatalError = "Not an MZ image or shorter than a DOS header." };
        }

        if (!src.TryU32(0x3C, out var lfanew) || lfanew < 4 || lfanew > src.Length - 24 || lfanew > 0x1000_0000)
        {
            return new PeImage { FatalError = $"e_lfanew ({lfanew}) points outside the file." };
        }

        if (!src.TryU32(lfanew, out var sig) || sig != 0x0000_4550)
        {
            return new PeImage { FatalError = "No PE signature at e_lfanew (DOS-only or corrupt image)." };
        }

        long coff = lfanew + 4;
        src.TryU16(coff, out var machine);
        src.TryU16(coff + 2, out var sectionCount);
        src.TryU32(coff + 4, out var timeDateStamp);
        src.TryU16(coff + 16, out var optSize);
        src.TryU16(coff + 18, out var characteristics);
        long opt = coff + 20;
        if (!src.TryU16(opt, out var magic) || magic is not (0x10B or 0x20B))
        {
            return new PeImage { FatalError = $"Unknown optional header magic 0x{magic:X}." };
        }

        var is64 = magic == 0x20B;
        var minOpt = is64 ? 112 : 96;
        if (optSize < minOpt || opt + optSize > src.Length)
        {
            return new PeImage { FatalError = $"Optional header size {optSize} is too small or runs past the end of the file." };
        }

        src.TryU32(opt + 16, out var entryPoint);
        src.TryU32(opt + 32, out var sectionAlignment);
        src.TryU32(opt + 36, out var fileAlignment);
        src.TryU32(opt + 56, out var sizeOfImage);
        src.TryU32(opt + 60, out var sizeOfHeaders);
        src.TryU16(opt + 68, out var subsystem);
        src.TryU16(opt + 70, out var dllCharacteristics);
        src.TryU32(opt + (is64 ? 108 : 92), out var rvaCount);
        var dirBase = opt + (is64 ? 112 : 96);
        var dirCount = (int)Math.Min(Math.Min(rvaCount, 16u), (uint)Math.Max(0, (optSize - minOpt) / 8));
        if (rvaCount > 16)
        {
            Add("pe.header.rva_count", $"NumberOfRvaAndSizes is {rvaCount} (maximum 16).");
        }

        var dirs = new (uint Rva, uint Size)[16];
        for (var i = 0; i < dirCount; i++)
        {
            src.TryU32(dirBase + (i * 8), out dirs[i].Rva);
            src.TryU32(dirBase + (i * 8) + 4, out dirs[i].Size);
        }

        if (fileAlignment is 0 || (fileAlignment & (fileAlignment - 1)) != 0 || sectionAlignment < fileAlignment)
        {
            Add("pe.header.alignment", $"Invalid alignment (file {fileAlignment}, section {sectionAlignment}).");
        }

        if (sizeOfHeaders > src.Length)
        {
            Add("pe.header.size_of_headers", $"SizeOfHeaders ({sizeOfHeaders}) exceeds the file size.");
        }

        if (sectionCount == 0)
        {
            Add("pe.sections.none", "Image declares no sections.");
        }
        else if (sectionCount > MaxSections)
        {
            Add("pe.sections.too_many", $"Image declares {sectionCount} sections; only the first {MaxSections} were parsed.");
        }

        // Sections.
        var sections = new List<PeSection>();
        var table = opt + optSize;
        Span<byte> sh = stackalloc byte[40];
        for (var i = 0; i < Math.Min((int)sectionCount, MaxSections); i++)
        {
            ct.ThrowIfCancellationRequested();
            if (!src.TryReadExact(table + (i * 40L), sh))
            {
                Add("pe.sections.truncated_table", $"Section table is truncated after {i} entries.");
                break;
            }

            var nameBytes = sh[..8];
            var nul = nameBytes.IndexOf((byte)0);
            var name = System.Text.Encoding.ASCII.GetString(nul < 0 ? nameBytes : nameBytes[..nul]);
            var s = new PeSection(
                Sanitize(name),
                BitConverter.ToUInt32(sh[12..16]),
                BitConverter.ToUInt32(sh[8..12]),
                BitConverter.ToUInt32(sh[20..24]),
                BitConverter.ToUInt32(sh[16..20]),
                BitConverter.ToUInt32(sh[36..40]));
            if (s.SizeOfRawData > 0 && (long)s.PointerToRawData + s.SizeOfRawData > src.Length)
            {
                Add("pe.sections.raw_beyond_eof", $"Section {s.Name} raw data ends past the end of the file (truncated image).");
            }

            if (s.Writable && s.Executable)
            {
                Add("pe.sections.writable_executable", $"Section {s.Name} is both writable and executable.");
            }

            if (s.SizeOfRawData == 0 && s.Executable && s.VirtualSize > 0x10000)
            {
                Add("pe.sections.empty_executable", $"Executable section {s.Name} has no raw data but {s.VirtualSize} bytes of virtual size (filled at run time).");
            }

            sections.Add(s);
        }

        for (var i = 0; i < sections.Count; i++)
        {
            for (var j = i + 1; j < sections.Count; j++)
            {
                var a = sections[i];
                var b = sections[j];
                if (a.SizeOfRawData > 0 && b.SizeOfRawData > 0
                    && a.PointerToRawData < (long)b.PointerToRawData + b.SizeOfRawData
                    && b.PointerToRawData < (long)a.PointerToRawData + a.SizeOfRawData)
                {
                    Add("pe.sections.overlapping_raw", $"Sections {a.Name} and {b.Name} overlap in the file.");
                }

                if (a.VirtualAddress < (long)b.VirtualAddress + Math.Max(b.VirtualSize, 1)
                    && b.VirtualAddress < (long)a.VirtualAddress + Math.Max(a.VirtualSize, 1))
                {
                    Add("pe.sections.overlapping_virtual", $"Sections {a.Name} and {b.Name} overlap in memory.");
                }
            }
        }

        long? RvaToOffset(uint rva)
        {
            if (rva < sizeOfHeaders)
            {
                return rva < src.Length ? rva : null;
            }

            foreach (var s in sections)
            {
                var span = Math.Max(s.VirtualSize, s.SizeOfRawData);
                if (rva >= s.VirtualAddress && rva < (long)s.VirtualAddress + span)
                {
                    var delta = rva - s.VirtualAddress;
                    if (delta >= s.SizeOfRawData)
                    {
                        return null; // in zero-filled virtual tail: no file data
                    }

                    var off = (long)s.PointerToRawData + delta;
                    return off < src.Length ? off : null;
                }
            }

            return null;
        }

        // Entry point.
        PeSection? entrySection = null;
        if (entryPoint != 0)
        {
            entrySection = sections.FirstOrDefault(s => entryPoint >= s.VirtualAddress && entryPoint < (long)s.VirtualAddress + Math.Max(s.VirtualSize, s.SizeOfRawData));
            if (entrySection is null)
            {
                Add("pe.entry.outside_sections", $"Entry point 0x{entryPoint:X} is not inside any section.");
            }
            else if (!entrySection.Executable)
            {
                Add("pe.entry.non_executable", $"Entry point is in non-executable section {entrySection.Name}.");
            }
        }

        // Imports.
        var imports = new List<PeImport>();
        if (dirs[1].Rva != 0)
        {
            if (RvaToOffset(dirs[1].Rva) is not { } impOff)
            {
                Add("pe.imports.unresolvable", "Import directory does not map to file data.");
            }
            else
            {
                var total = 0;
                for (var i = 0; i < MaxImportLibraries; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    var d = impOff + (i * 20L);
                    if (!src.TryU32(d, out var oft) || !src.TryU32(d + 12, out var nameRva) || !src.TryU32(d + 16, out var ft))
                    {
                        Add("pe.imports.truncated", "Import descriptor table runs past the end of the file.");
                        break;
                    }

                    if (oft == 0 && nameRva == 0 && ft == 0)
                    {
                        break;
                    }

                    var lib = RvaToOffset(nameRva) is { } no ? src.TryAsciiZ(no, 256) : null;
                    if (lib is null)
                    {
                        Add("pe.imports.bad_name", "An import descriptor's library name is missing or invalid.");
                        continue;
                    }

                    var functions = new List<string>();
                    if (RvaToOffset(oft != 0 ? oft : ft) is { } thunks)
                    {
                        var width = is64 ? 8 : 4;
                        for (var k = 0; k < 8192 && total < MaxImportedFunctions; k++)
                        {
                            ulong entry;
                            if (is64)
                            {
                                if (!src.TryU64(thunks + (k * (long)width), out entry))
                                {
                                    break;
                                }
                            }
                            else
                            {
                                if (!src.TryU32(thunks + (k * (long)width), out var e32))
                                {
                                    break;
                                }

                                entry = e32;
                            }

                            if (entry == 0)
                            {
                                break;
                            }

                            var ordinalFlag = is64 ? 0x8000_0000_0000_0000UL : 0x8000_0000UL;
                            if ((entry & ordinalFlag) != 0)
                            {
                                functions.Add("#" + (entry & 0xFFFF).ToString(System.Globalization.CultureInfo.InvariantCulture));
                            }
                            else if (entry <= uint.MaxValue && RvaToOffset((uint)entry) is { } hn && src.TryAsciiZ(hn + 2, 256) is { } fn)
                            {
                                functions.Add(fn);
                            }
                            else
                            {
                                Add("pe.imports.bad_thunk", "An import thunk does not resolve to a name.");
                            }

                            total++;
                        }
                    }

                    imports.Add(new PeImport(Sanitize(lib), functions));
                }
            }
        }

        // Exports.
        var exports = new List<string>();
        string? exportName = null;
        if (dirs[0].Rva != 0)
        {
            if (RvaToOffset(dirs[0].Rva) is not { } eo)
            {
                Add("pe.exports.unresolvable", "Export directory does not map to file data.");
            }
            else if (src.TryU32(eo + 12, out var nameRva) && src.TryU32(eo + 24, out var nameCount) && src.TryU32(eo + 32, out var namesRva))
            {
                exportName = RvaToOffset(nameRva) is { } n ? src.TryAsciiZ(n, 256) : null;
                if (nameCount > 0 && RvaToOffset(namesRva) is { } names)
                {
                    for (var i = 0; i < Math.Min(nameCount, MaxExports); i++)
                    {
                        if (src.TryU32(names + (i * 4L), out var r) && RvaToOffset(r) is { } so && src.TryAsciiZ(so, 256) is { } s)
                        {
                            exports.Add(s);
                        }
                    }
                }
            }
        }

        // Resources and debug.
        var hasResources = dirs[2].Rva != 0 && dirs[2].Size != 0 && RvaToOffset(dirs[2].Rva) is not null;
        int debugEntries = 0;
        string? pdb = null;
        if (dirs[6].Rva != 0 && dirs[6].Size >= 28 && RvaToOffset(dirs[6].Rva) is { } dbg)
        {
            debugEntries = (int)Math.Min(dirs[6].Size / 28, 32);
            for (var i = 0; i < debugEntries; i++)
            {
                var e = dbg + (i * 28L);
                if (src.TryU32(e + 12, out var type) && type == 2 && src.TryU32(e + 24, out var raw) && src.TryU32(raw, out var cv) && cv == 0x5344_5352)
                {
                    pdb = src.TryAsciiZ(raw + 24L, 512);
                }
            }
        }

        // Certificate table (a file offset, not an RVA).
        var cert = (dirs[4].Rva, dirs[4].Size);
        if (cert.Rva != 0 || cert.Size != 0)
        {
            if (cert.Size < 8 || (long)cert.Rva + cert.Size > src.Length || cert.Rva < sizeOfHeaders)
            {
                Add("pe.certificate.out_of_bounds", $"Certificate table (offset {cert.Rva}, size {cert.Size}) is outside the file or overlaps the headers.");
            }
            else if (!src.TryU32(cert.Rva, out var winCertLength) || winCertLength < 8 || winCertLength > cert.Size)
            {
                Add("pe.certificate.malformed", "WIN_CERTIFICATE length is inconsistent with the certificate table.");
            }
        }

        // Overlay.
        long rawEnd = Math.Max(sizeOfHeaders, 0);
        foreach (var s in sections)
        {
            rawEnd = Math.Max(rawEnd, Math.Min((long)s.PointerToRawData + s.SizeOfRawData, src.Length));
        }

        var overlay = Math.Max(0, src.Length - rawEnd);
        if (cert.Size > 0 && cert.Rva >= rawEnd && (long)cert.Rva + cert.Size <= src.Length)
        {
            overlay = Math.Max(0, overlay - cert.Size);
        }

        if (sizeOfImage == 0 || (sections.Count > 0 && sections.Max(s => (long)s.VirtualAddress + s.VirtualSize) > (long)sizeOfImage + sectionAlignment))
        {
            Add("pe.header.size_of_image", $"SizeOfImage ({sizeOfImage}) is smaller than the sections it must contain.");
        }

        if (measureEntropy)
        {
            // Section ranges may overlap (hostile input), so budget the bytes read across the whole image.
            var budget = Math.Min(MaxEntropyBytesTotal, 2 * src.Length);
            for (var i = 0; i < sections.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                var take = Math.Min(Math.Min(sections[i].SizeOfRawData, MaxEntropyBytes), budget);
                if (take <= 0)
                {
                    continue;
                }

                sections[i] = sections[i] with { Entropy = Entropy(src, sections[i].PointerToRawData, take, ct) };
                budget -= take;
            }
        }

        return new PeImage
        {
            Is64Bit = is64,
            IsDll = (characteristics & 0x2000) != 0,
            Machine = machine,
            Characteristics = characteristics,
            Subsystem = subsystem,
            DllCharacteristics = dllCharacteristics,
            TimeDateStamp = timeDateStamp,
            EntryPoint = entryPoint,
            SizeOfHeaders = sizeOfHeaders,
            Sections = sections,
            Imports = imports,
            Exports = exports,
            ExportName = exportName,
            HasResources = hasResources,
            DebugEntries = debugEntries,
            PdbPath = pdb,
            CertificateTable = cert,
            OverlaySize = overlay,
            EntrySection = entrySection is null ? null : sections.First(s => s.VirtualAddress == entrySection.VirtualAddress && s.Name == entrySection.Name),
            Anomalies = anomalies,
        };
    }

    /// <summary>Shannon entropy (bits/byte) of a range, read in chunks; null for an empty or unreadable range.</summary>
    public static double? Entropy(ByteSource src, long offset, long length) => Entropy(src, offset, length, CancellationToken.None);

    /// <summary>Shannon entropy (bits/byte) of a range, checking for cancellation between chunks.</summary>
    public static double? Entropy(ByteSource src, long offset, long length, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(src);
        length = Math.Min(length, Math.Max(0, src.Length - offset));
        if (length <= 0)
        {
            return null;
        }

        Span<long> counts = stackalloc long[256];
        var buffer = new byte[(int)Math.Min(length, 64 * 1024)];
        long done = 0;
        while (done < length)
        {
            ct.ThrowIfCancellationRequested();
            var n = src.Read(offset + done, buffer.AsSpan(0, (int)Math.Min(buffer.Length, length - done)));
            if (n <= 0)
            {
                break;
            }

            foreach (var b in buffer.AsSpan(0, n))
            {
                counts[b]++;
            }

            done += n;
        }

        if (done == 0)
        {
            return null;
        }

        double h = 0;
        foreach (var c in counts)
        {
            if (c > 0)
            {
                var p = (double)c / done;
                h -= p * Math.Log2(p);
            }
        }

        return Math.Round(h, 3);
    }

    private static string Sanitize(string s)
    {
        var chars = s.Select(c => c is >= ' ' and <= '~' ? c : '?').ToArray();
        return new string(chars);
    }
}