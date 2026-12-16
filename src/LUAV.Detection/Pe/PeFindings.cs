using System.Globalization;

using LUAV.Domain.Inspection;

namespace LUAV.Detection.Pe;

/// <summary>
/// Turns a parsed image into findings. Each finding names its independence group; findings that describe the same
/// underlying property (e.g. a high-entropy code section and a near-empty import table are both signs of packing)
/// share a group so they count once. Characteristics common in legitimate software are marked <c>Weak</c>: recorded,
/// never counted toward a verdict.
/// </summary>
public static class PeFindings
{
    /// <summary>Entropy above which an executable section is treated as compressed or encrypted.</summary>
    public const double PackedEntropy = 7.2;

    private static readonly string[] InjectionAlloc = ["VirtualAllocEx", "NtAllocateVirtualMemory"];
    private static readonly string[] InjectionWrite = ["WriteProcessMemory", "NtWriteVirtualMemory"];
    private static readonly string[] InjectionRun = ["CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext", "RtlCreateUserThread"];

    /// <summary>Derives findings from an image.</summary>
    public static IReadOnlyList<Finding> From(PeImage pe, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(pe);
        var f = new List<Finding>();
        if (pe.FatalError is { } fatal)
        {
            f.Add(new Finding("pe.malformed", "pe.structure", FindingKind.Observation, "pe", "Starts with MZ but is not a valid PE image: " + fatal));
            return f;
        }

        foreach (var a in pe.Anomalies)
        {
            var group = a.Code switch
            {
                "pe.sections.writable_executable" => "pe.writable-executable",
                "pe.sections.empty_executable" => "pe.packing",
                "pe.entry.outside_sections" or "pe.entry.non_executable" => "pe.entry-point",
                "pe.imports.bad_thunk" or "pe.imports.bad_name" => "pe.imports.malformed",
                _ => "pe.structure",
            };

            // A few legitimate toolchains produce these; keep them on record but do not count them.
            var weak = a.Code is "pe.header.rva_count" or "pe.imports.bad_thunk";
            f.Add(new Finding(a.Code, group, FindingKind.Observation, "pe", a.Description, weak));
        }

        foreach (var s in pe.Sections.Where(s => s.Executable && s.Entropy is > PackedEntropy && s.SizeOfRawData >= 1024))
        {
            f.Add(new Finding($"pe.entropy.{Id(s.Name)}", "pe.packing", FindingKind.Observation, "pe",
                $"Executable section {s.Name} has entropy {s.Entropy?.ToString("0.00", CultureInfo.InvariantCulture)} bits/byte (compressed or encrypted code)."));
        }

        var functions = pe.Imports.SelectMany(i => i.Functions).ToList();
        if (!pe.IsDll && pe.Imports.Count > 0 && functions.Count <= 4
            && functions.Any(n => n is "LoadLibraryA" or "LoadLibraryW" or "LoadLibraryExA" or "LoadLibraryExW")
            && functions.Any(n => n == "GetProcAddress"))
        {
            f.Add(new Finding("pe.imports.resolver-only", "pe.packing", FindingKind.Observation, "pe",
                $"Executable imports only {functions.Count} functions, including LoadLibrary and GetProcAddress (imports resolved at run time)."));
        }

        if (functions.Any(InjectionAlloc.Contains) && functions.Any(InjectionWrite.Contains) && functions.Any(InjectionRun.Contains))
        {
            // Debuggers, profilers and installers import these too: weak on its own.
            f.Add(new Finding("pe.imports.remote-injection", "pe.imports.injection", FindingKind.Observation, "pe",
                "Imports allocate, write and start code in another process (" + string.Join(", ", functions.Where(n => InjectionAlloc.Contains(n) || InjectionWrite.Contains(n) || InjectionRun.Contains(n)).Distinct().Take(6)) + ").",
                Weak: true));
        }

        if (pe.TimeDateStamp != 0 && DateTimeOffset.FromUnixTimeSeconds(pe.TimeDateStamp) > now.AddDays(1))
        {
            // Reproducible builds store a hash here, so a "future" value is normal for modern toolchains.
            f.Add(new Finding("pe.timestamp.future", "pe.timestamp", FindingKind.Observation, "pe",
                "Linker timestamp is in the future (often a reproducible-build hash rather than a time).", Weak: true));
        }

        if (pe.OverlaySize > 0)
        {
            f.Add(new Finding("pe.overlay", "pe.overlay", FindingKind.Observation, "pe",
                $"{pe.OverlaySize} bytes of data follow the last section (common in installers and self-extracting archives).", Weak: true));
        }

        return f;
    }

    /// <summary>Summary for the result.</summary>
    public static PeSummary Summarize(PeImage pe)
    {
        ArgumentNullException.ThrowIfNull(pe);
        return new PeSummary(
            pe.Is64Bit, pe.IsDll, pe.Machine, pe.Subsystem,
            pe.TimeDateStamp == 0 ? null : DateTimeOffset.FromUnixTimeSeconds(pe.TimeDateStamp),
            pe.Sections.Count, pe.Imports.Count, pe.Imports.Sum(i => i.Functions.Count), pe.Exports.Count,
            pe.HasResources, pe.DebugEntries > 0, pe.PdbPath, pe.CertificateTable.Size > 0, pe.OverlaySize,
            [.. pe.Sections.Select(s => new PeSectionSummary(s.Name, s.VirtualSize, s.SizeOfRawData, s.Permissions, s.Entropy))]);
    }

    private static string Id(string section) => new([.. section.Where(char.IsAsciiLetterOrDigit).Take(16)]);
}