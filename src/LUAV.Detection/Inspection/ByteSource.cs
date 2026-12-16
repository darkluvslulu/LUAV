using System.Buffers.Binary;

using Microsoft.Win32.SafeHandles;

namespace LUAV.Detection.Inspection;

/// <summary>
/// Bounds-checked random access to file content. Every read is clamped to <see cref="Length"/>; callers get the number
/// of bytes actually available and must not assume more. Implemented over an open file handle (no full load into
/// memory) and over a byte array (archive members, tests).
/// </summary>
public abstract class ByteSource
{
    /// <summary>Total length in bytes.</summary>
    public abstract long Length { get; }

    /// <summary>Reads up to <paramref name="buffer"/>.Length bytes at <paramref name="offset"/>; returns bytes read (0 past the end).</summary>
    public int Read(long offset, Span<byte> buffer)
    {
        if (offset < 0 || offset >= Length || buffer.IsEmpty)
        {
            return 0;
        }

        var n = (int)Math.Min(buffer.Length, Length - offset);
        return ReadCore(offset, buffer[..n]);
    }

    /// <summary>Reads exactly <paramref name="buffer"/>.Length bytes, or returns false if they are not all in range.</summary>
    public bool TryReadExact(long offset, Span<byte> buffer)
    {
        if (offset < 0 || buffer.Length > Length - offset)
        {
            return false;
        }

        var done = 0;
        while (done < buffer.Length)
        {
            var n = Read(offset + done, buffer[done..]);
            if (n <= 0)
            {
                return false;
            }

            done += n;
        }

        return true;
    }

    /// <summary>Reads a little-endian 16-bit value.</summary>
    public bool TryU16(long offset, out ushort value)
    {
        Span<byte> b = stackalloc byte[2];
        var ok = TryReadExact(offset, b);
        value = ok ? BinaryPrimitives.ReadUInt16LittleEndian(b) : (ushort)0;
        return ok;
    }

    /// <summary>Reads a little-endian 32-bit value.</summary>
    public bool TryU32(long offset, out uint value)
    {
        Span<byte> b = stackalloc byte[4];
        var ok = TryReadExact(offset, b);
        value = ok ? BinaryPrimitives.ReadUInt32LittleEndian(b) : 0;
        return ok;
    }

    /// <summary>Reads a little-endian 64-bit value.</summary>
    public bool TryU64(long offset, out ulong value)
    {
        Span<byte> b = stackalloc byte[8];
        var ok = TryReadExact(offset, b);
        value = ok ? BinaryPrimitives.ReadUInt64LittleEndian(b) : 0;
        return ok;
    }

    /// <summary>Reads a NUL-terminated ASCII string of at most <paramref name="max"/> bytes; null if out of range or unterminated.</summary>
    public string? TryAsciiZ(long offset, int max)
    {
        Span<byte> b = stackalloc byte[Math.Min(max, 1024)];
        var n = Read(offset, b);
        var end = b[..n].IndexOf((byte)0);
        if (end < 0)
        {
            return null;
        }

        foreach (var c in b[..end])
        {
            if (c is < 0x20 or > 0x7E)
            {
                return null;
            }
        }

        return System.Text.Encoding.ASCII.GetString(b[..end]);
    }

    /// <summary>Implementation read; offset and length are already in range.</summary>
    protected abstract int ReadCore(long offset, Span<byte> buffer);
}

/// <summary>Reads through an open file handle with positional reads (the handle the engine hashed and holds).</summary>
public sealed class HandleByteSource(SafeFileHandle handle, long length) : ByteSource
{
    /// <inheritdoc/>
    public override long Length => length;

    /// <inheritdoc/>
    protected override int ReadCore(long offset, Span<byte> buffer) => RandomAccess.Read(handle, buffer, offset);
}

/// <summary>Reads from memory (archive members, tests).</summary>
public sealed class MemoryByteSource(ReadOnlyMemory<byte> data) : ByteSource
{
    /// <summary>The content.</summary>
    public ReadOnlyMemory<byte> Data => data;

    /// <inheritdoc/>
    public override long Length => data.Length;

    /// <inheritdoc/>
    protected override int ReadCore(long offset, Span<byte> buffer)
    {
        data.Span.Slice((int)offset, buffer.Length).CopyTo(buffer);
        return buffer.Length;
    }
}

/// <summary>Read-only, seekable stream over a <see cref="ByteSource"/> (for ZipArchive); never closes the handle.</summary>
public sealed class ByteSourceStream(ByteSource source) : Stream
{
    private long _position;

    /// <inheritdoc/>
    public override bool CanRead => true;

    /// <inheritdoc/>
    public override bool CanSeek => true;

    /// <inheritdoc/>
    public override bool CanWrite => false;

    /// <inheritdoc/>
    public override long Length => source.Length;

    /// <inheritdoc/>
    public override long Position
    {
        get => _position;
        set => _position = value is >= 0 ? value : throw new ArgumentOutOfRangeException(nameof(value));
    }

    /// <inheritdoc/>
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    /// <inheritdoc/>
    public override int Read(Span<byte> buffer)
    {
        var n = source.Read(_position, buffer);
        _position += n;
        return n;
    }

    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) => Position = origin switch
    {
        SeekOrigin.Begin => offset,
        SeekOrigin.Current => _position + offset,
        _ => source.Length + offset,
    };

    /// <inheritdoc/>
    public override void Flush()
    {
    }

    /// <inheritdoc/>
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}