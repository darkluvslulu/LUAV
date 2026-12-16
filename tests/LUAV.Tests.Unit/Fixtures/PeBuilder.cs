using System.Buffers.Binary;
using System.Text;

namespace LUAV.Tests.Unit.Fixtures;

/// <summary>
/// Builds small, well-formed, harmless PE32/PE32+ images in memory (no code that does anything: sections hold filler
/// bytes or a single RET). Tests then corrupt specific fields to produce malformed fixtures deterministically.
/// </summary>
public sealed class PeBuilder
{
    public const uint SectionAlignment = 0x1000;
    public const uint FileAlignment = 0x200;
    public const uint Read = 0x4000_0000;
    public const uint Write = 0x8000_0000;
    public const uint Execute = 0x2000_0000;
    public const uint Code = 0x0000_0020;
    public const uint InitData = 0x0000_0040;

    private readonly List<(string Name, uint Characteristics, byte[] Data, uint VirtualSize)> _sections = [];
    private (string Dll, string[] Functions)? _imports;

    public bool Is64 { get; init; } = true;

    public bool IsDll { get; init; }

    public uint? EntryPointOverride { get; set; }

    public uint TimeDateStamp { get; init; } = 0x5F00_0000;

    public byte[] Overlay { get; init; } = [];

    public PeBuilder Section(string name, uint characteristics, byte[] data, uint? virtualSize = null)
    {
        _sections.Add((name, characteristics, data, virtualSize ?? (uint)Math.Max(data.Length, 1)));
        return this;
    }

    public PeBuilder Imports(string dll, params string[] functions)
    {
        _imports = (dll, functions);
        return this;
    }

    /// <summary>A plain, valid image: .text (one RET, padded) and .rdata.</summary>
    public static PeBuilder Plain(bool is64 = true) => new PeBuilder { Is64 = is64 }
        .Section(".text", Code | Execute | Read, Filler(0x400, 0xC3))
        .Section(".rdata", InitData | Read, Encoding.ASCII.GetBytes(new string('r', 0x300)))
        .Imports("KERNEL32.dll", "ExitProcess", "GetStdHandle", "WriteFile", "CloseHandle", "GetLastError");

    public static byte[] Filler(int length, byte value) => Enumerable.Repeat(value, length).ToArray();

    /// <summary>Pseudo-random bytes (entropy close to 8 bits/byte), deterministic for a seed.</summary>
    public static byte[] Random(int length, int seed = 7)
    {
        var b = new byte[length];
        new Random(seed).NextBytes(b);
        return b;
    }

    public byte[] Build()
    {
        var sections = _sections.ToList();
        var optSize = Is64 ? 240 : 224;
        var lfanew = 0x40;
        var tableOffset = lfanew + 4 + 20 + optSize;
        var count = sections.Count + (_imports is null ? 0 : 1);
        var headers = Align((uint)(tableOffset + (count * 40)), FileAlignment);

        // Lay out sections; the import section (if any) goes last and is generated once its VA is known.
        var layout = new List<(string Name, uint Ch, byte[] Data, uint Vs, uint Va, uint Raw)>();
        uint va = SectionAlignment, raw = headers;
        foreach (var s in sections)
        {
            layout.Add((s.Name, s.Characteristics, s.Data, s.VirtualSize, va, raw));
            va += Align(Math.Max(s.VirtualSize, (uint)s.Data.Length), SectionAlignment);
            raw += Align((uint)s.Data.Length, FileAlignment);
        }

        uint importRva = 0, importSize = 0;
        if (_imports is { } imp)
        {
            var idata = BuildImports(imp.Dll, imp.Functions, va, out importSize);
            importRva = va;
            layout.Add((".idata", InitData | Read | Write, idata, (uint)idata.Length, va, raw));
            va += Align((uint)idata.Length, SectionAlignment);
            raw += Align((uint)idata.Length, FileAlignment);
        }

        var image = new byte[raw + Overlay.Length];
        var span = image.AsSpan();
        span[0] = (byte)'M';
        span[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(span[0x3C..], lfanew);
        "PE\0\0"u8.CopyTo(span[lfanew..]);
        var coff = lfanew + 4;
        U16(span, coff, (ushort)(Is64 ? 0x8664 : 0x14C));
        U16(span, coff + 2, (ushort)count);
        U32(span, coff + 4, TimeDateStamp);
        U16(span, coff + 16, (ushort)optSize);
        U16(span, coff + 18, (ushort)(0x0002 | (Is64 ? 0x0020 : 0x0100) | (IsDll ? 0x2000 : 0)));
        var opt = coff + 20;
        U16(span, opt, (ushort)(Is64 ? 0x20B : 0x10B));
        var text = layout.FirstOrDefault(l => (l.Ch & Execute) != 0);
        U32(span, opt + 16, EntryPointOverride ?? (text.Va != 0 ? text.Va : 0));
        if (Is64)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(span[(opt + 24)..], 0x1_4000_0000);
        }
        else
        {
            U32(span, opt + 28, 0x40_0000);
        }

        U32(span, opt + 32, SectionAlignment);
        U32(span, opt + 36, FileAlignment);
        U16(span, opt + 40, 6);
        U32(span, opt + 56, va);
        U32(span, opt + 60, headers);
        U16(span, opt + 68, 3);
        U16(span, opt + 70, 0x8160);
        U32(span, opt + (Is64 ? 108 : 92), 16);
        var dirs = opt + (Is64 ? 112 : 96);
        U32(span, dirs + 8, importRva);
        U32(span, dirs + 12, importSize);

        for (var i = 0; i < layout.Count; i++)
        {
            var l = layout[i];
            var t = tableOffset + (i * 40);
            Encoding.ASCII.GetBytes(l.Name.PadRight(8, '\0')[..8]).CopyTo(span[t..]);
            U32(span, t + 8, l.Vs);
            U32(span, t + 12, l.Va);
            U32(span, t + 16, Align((uint)l.Data.Length, FileAlignment));
            U32(span, t + 20, l.Data.Length == 0 ? 0 : l.Raw);
            U32(span, t + 36, l.Ch);
            l.Data.CopyTo(span[(int)l.Raw..]);
        }

        Overlay.CopyTo(span[(int)raw..]);
        return image;
    }

    /// <summary>Offset of the section table (for tests that corrupt it).</summary>
    public int SectionTableOffset => 0x40 + 4 + 20 + (Is64 ? 240 : 224);

    /// <summary>Offset of the optional header.</summary>
    public static int OptionalHeaderOffset => 0x40 + 4 + 20;

    /// <summary>Offset of data directory <paramref name="index"/>.</summary>
    public int DirectoryOffset(int index) => OptionalHeaderOffset + (Is64 ? 112 : 96) + (index * 8);

    public static void U16(Span<byte> s, int o, ushort v) => BinaryPrimitives.WriteUInt16LittleEndian(s[o..], v);

    public static void U32(Span<byte> s, int o, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(s[o..], v);

    private byte[] BuildImports(string dll, string[] functions, uint baseRva, out uint descriptorSize)
    {
        var width = Is64 ? 8 : 4;
        descriptorSize = 40; // one descriptor + terminator
        var iltOffset = 40;
        var iatOffset = iltOffset + ((functions.Length + 1) * width);
        var namesOffset = iatOffset + ((functions.Length + 1) * width);
        var names = new List<byte>();
        var nameRvas = new List<uint>();
        foreach (var f in functions)
        {
            nameRvas.Add((uint)(baseRva + namesOffset + names.Count));
            names.AddRange([0, 0]);
            names.AddRange(Encoding.ASCII.GetBytes(f));
            names.Add(0);
            if (names.Count % 2 == 1)
            {
                names.Add(0);
            }
        }

        var dllNameRva = (uint)(baseRva + namesOffset + names.Count);
        names.AddRange(Encoding.ASCII.GetBytes(dll));
        names.Add(0);
        var data = new byte[namesOffset + names.Count];
        var s = data.AsSpan();
        U32(s, 0, (uint)(baseRva + iltOffset));
        U32(s, 12, dllNameRva);
        U32(s, 16, (uint)(baseRva + iatOffset));
        for (var i = 0; i < functions.Length; i++)
        {
            if (Is64)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(s[(iltOffset + (i * 8))..], nameRvas[i]);
                BinaryPrimitives.WriteUInt64LittleEndian(s[(iatOffset + (i * 8))..], nameRvas[i]);
            }
            else
            {
                U32(s, iltOffset + (i * 4), nameRvas[i]);
                U32(s, iatOffset + (i * 4), nameRvas[i]);
            }
        }

        names.ToArray().CopyTo(s[namesOffset..]);
        return data;
    }

    private static uint Align(uint v, uint a) => (v + a - 1) / a * a;
}