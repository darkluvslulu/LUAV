using LUAV.Detection.Inspection;
using LUAV.Detection.Pe;
using LUAV.Tests.Unit.Fixtures;

namespace LUAV.Tests.Unit;

[Trait("Category", "Unit")]
public sealed class PeParserTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static PeImage Parse(byte[] image) => PeParser.Parse(new MemoryByteSource(image), Ct);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Parses_a_valid_image_without_anomalies(bool is64)
    {
        var pe = Parse(PeBuilder.Plain(is64).Build());
        Assert.Null(pe.FatalError);
        Assert.Equal(is64, pe.Is64Bit);
        Assert.False(pe.IsDll);
        Assert.Equal([".text", ".rdata", ".idata"], pe.Sections.Select(s => s.Name));
        Assert.Equal("KERNEL32.dll", Assert.Single(pe.Imports).Library);
        Assert.Equal(["ExitProcess", "GetStdHandle", "WriteFile", "CloseHandle", "GetLastError"], pe.Imports[0].Functions);
        Assert.Equal(".text", pe.EntrySection?.Name);
        Assert.Empty(pe.Anomalies);
        Assert.Equal(0, pe.OverlaySize);
    }

    [Fact]
    public void Measures_section_entropy()
    {
        var pe = Parse(new PeBuilder().Section(".text", PeBuilder.Code | PeBuilder.Execute | PeBuilder.Read, PeBuilder.Filler(0x400, 0xC3))
            .Section(".data", PeBuilder.InitData | PeBuilder.Read, PeBuilder.Random(0x4000)).Build());
        Assert.Equal(0, pe.Sections[0].Entropy);
        Assert.True(pe.Sections[1].Entropy > 7.9);
    }

    [Fact]
    public void Reports_overlay_and_dll_flag()
    {
        var pe = Parse(new PeBuilder { IsDll = true, Overlay = PeBuilder.Filler(1000, 1) }.Section(".text", PeBuilder.Code | PeBuilder.Execute | PeBuilder.Read, [0xC3]).Build());
        Assert.True(pe.IsDll);
        Assert.Equal(1000, pe.OverlaySize);
    }

    [Theory]
    [InlineData(new byte[0], "Not an MZ")]
    [InlineData(new byte[] { (byte)'M', (byte)'Z' }, "Not an MZ")]
    public void Too_short_is_fatal_not_an_exception(byte[] data, string expected) =>
        Assert.StartsWith(expected, Parse(data).FatalError, StringComparison.Ordinal);

    [Fact]
    public void Lfanew_outside_the_file_is_fatal()
    {
        var image = PeBuilder.Plain().Build();
        PeBuilder.U32(image, 0x3C, 0x7FFF_FFF0);
        Assert.Contains("e_lfanew", Parse(image).FatalError, StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_pe_signature_is_fatal()
    {
        var image = PeBuilder.Plain().Build();
        image[0x40] = (byte)'X';
        Assert.Contains("No PE signature", Parse(image).FatalError, StringComparison.Ordinal);
    }

    [Fact]
    public void Unknown_optional_magic_is_fatal()
    {
        var image = PeBuilder.Plain().Build();
        PeBuilder.U16(image, PeBuilder.OptionalHeaderOffset, 0x1234);
        Assert.Contains("magic", Parse(image).FatalError, StringComparison.Ordinal);
    }

    [Fact]
    public void Truncated_image_reports_raw_data_beyond_eof()
    {
        var image = PeBuilder.Plain().Build();
        var pe = Parse(image[..(image.Length - 0x300)]);
        Assert.Null(pe.FatalError);
        Assert.Contains(pe.Anomalies, a => a.Code == "pe.sections.raw_beyond_eof");
    }

    [Fact]
    public void Truncated_section_table_is_reported()
    {
        var b = PeBuilder.Plain();
        var pe = Parse(b.Build()[..(b.SectionTableOffset + 50)]);
        Assert.Contains(pe.Anomalies, a => a.Code is "pe.sections.truncated_table" or "pe.header.size_of_headers");
    }

    [Fact]
    public void Overlapping_sections_are_reported()
    {
        var b = PeBuilder.Plain();
        var image = b.Build();
        // Point the second section's raw data at the first section's.
        var first = BitConverter.ToUInt32(image, b.SectionTableOffset + 20);
        PeBuilder.U32(image, b.SectionTableOffset + 40 + 20, first);
        Assert.Contains(Parse(image).Anomalies, a => a.Code == "pe.sections.overlapping_raw");
    }

    [Fact]
    public void Writable_executable_section_and_entry_outside_sections_are_reported()
    {
        var b = new PeBuilder { EntryPointOverride = 0x0090_0000 }
            .Section(".text", PeBuilder.Code | PeBuilder.Execute | PeBuilder.Read | PeBuilder.Write, [0xC3]);
        var pe = Parse(b.Build());
        Assert.Contains(pe.Anomalies, a => a.Code == "pe.sections.writable_executable");
        Assert.Contains(pe.Anomalies, a => a.Code == "pe.entry.outside_sections");
    }

    [Fact]
    public void Entry_point_in_data_section_is_reported()
    {
        var b = new PeBuilder { EntryPointOverride = 0x2000 }
            .Section(".text", PeBuilder.Code | PeBuilder.Execute | PeBuilder.Read, [0xC3])
            .Section(".data", PeBuilder.InitData | PeBuilder.Read, [1, 2, 3]);
        Assert.Contains(Parse(b.Build()).Anomalies, a => a.Code == "pe.entry.non_executable");
    }

    [Theory]
    [InlineData(0xFFFF_0000u, 0x100u)]
    [InlineData(0x10u, 0x100u)]
    public void Invalid_certificate_table_is_reported(uint offset, uint size)
    {
        var b = PeBuilder.Plain();
        var image = b.Build();
        PeBuilder.U32(image, b.DirectoryOffset(4), offset);
        PeBuilder.U32(image, b.DirectoryOffset(4) + 4, size);
        Assert.Contains(Parse(image).Anomalies, a => a.Code == "pe.certificate.out_of_bounds");
    }

    [Fact]
    public void Unresolvable_import_directory_is_reported_not_thrown()
    {
        var b = PeBuilder.Plain();
        var image = b.Build();
        PeBuilder.U32(image, b.DirectoryOffset(1), 0x7000_0000);
        Assert.Contains(Parse(image).Anomalies, a => a.Code == "pe.imports.unresolvable");
    }

    [Fact]
    public void Section_count_beyond_cap_is_bounded()
    {
        var image = PeBuilder.Plain().Build();
        PeBuilder.U16(image, 0x40 + 4 + 2, 0xFFFF);
        var pe = Parse(image);
        Assert.True(pe.Sections.Count <= PeParser.MaxSections);
        Assert.Contains(pe.Anomalies, a => a.Code == "pe.sections.too_many");
    }

    [Fact]
    public void Cancellation_is_honoured()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() => PeParser.Parse(new MemoryByteSource(PeBuilder.Plain().Build()), cts.Token));
    }

    /// <summary>
    /// Mutation fuzzing: thousands of deterministic random corruptions and truncations of valid images. The parser must
    /// never throw (other than cancellation), never hang, and keep its output bounded.
    /// </summary>
    [Fact]
    public void Fuzz_random_mutations_never_throw_and_stay_bounded()
    {
        var seeds = new[] { PeBuilder.Plain(true).Build(), PeBuilder.Plain(false).Build(), new PeBuilder { IsDll = true, Overlay = [1, 2, 3] }.Section(".x", PeBuilder.Execute, PeBuilder.Random(2048)).Build() };
        var rng = new Random(20261216);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        for (var i = 0; i < 6000; i++)
        {
            var image = (byte[])seeds[i % seeds.Length].Clone();
            var mutations = rng.Next(1, 12);
            for (var m = 0; m < mutations; m++)
            {
                if (image.Length == 0)
                {
                    break;
                }

                var at = rng.Next(0, Math.Min(image.Length, (m % 3 == 0) ? 0x400 : image.Length));
                switch (rng.Next(4))
                {
                    case 0:
                        image[at] = (byte)rng.Next(256);
                        break;
                    case 1:
                        if (at + 4 <= image.Length)
                        {
                            PeBuilder.U32(image, at, (uint)rng.Next() | ((uint)rng.Next(2) << 31));
                        }

                        break;
                    case 2:
                        image[at] = 0xFF;
                        break;
                    default:
                        image = image[..Math.Max(0, at)];
                        break;
                }
            }

            var pe = PeParser.Parse(new MemoryByteSource(image), Ct);
            Assert.True(pe.Sections.Count <= PeParser.MaxSections);
            Assert.True(pe.Imports.Count <= PeParser.MaxImportLibraries);
            Assert.True(pe.Anomalies.Count <= 64);
            Assert.True(pe.OverlaySize >= 0);
        }

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30), $"Fuzzing took {sw.Elapsed}.");
    }
}