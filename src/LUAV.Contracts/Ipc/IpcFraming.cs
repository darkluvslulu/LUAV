using System.Buffers.Binary;

using LUAV.Domain.Results;

namespace LUAV.Contracts.Ipc;

/// <summary>
/// Message framing on the control pipe: a 4-byte little-endian length, then that many bytes of UTF-8 JSON.
/// The length is checked against <see cref="IpcProtocol.MaxMessageBytes"/> before any payload is read, so an
/// oversized or hostile length never causes a large allocation.
/// </summary>
public static class IpcFraming
{
    /// <summary>Writes one framed message.</summary>
    /// <param name="stream">Destination.</param>
    /// <param name="payload">UTF-8 JSON payload (1..MaxMessageBytes).</param>
    /// <param name="ct">Cancellation.</param>
    public static async Task WriteAsync(Stream stream, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (payload.Length is 0 or > IpcProtocol.MaxMessageBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(payload), payload.Length, $"Payload must be 1..{IpcProtocol.MaxMessageBytes} bytes.");
        }

        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        await stream.WriteAsync(payload, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads one framed message. Returns <c>null</c> on a clean end of stream before a header; an error for a
    /// bad length or a stream that ends mid-message.
    /// </summary>
    /// <param name="stream">Source.</param>
    /// <param name="ct">Cancellation.</param>
    public static async Task<Result<byte[]>?> ReadAsync(Stream stream, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var header = new byte[4];
        var got = await ReadFullyAsync(stream, header, ct).ConfigureAwait(false);
        if (got == 0)
        {
            return null;
        }

        if (got < header.Length)
        {
            return new Error("ipc.truncated", "Connection ended inside a message header.");
        }

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is <= 0 or > IpcProtocol.MaxMessageBytes)
        {
            return new Error("ipc.size", $"Message must be 1..{IpcProtocol.MaxMessageBytes} bytes.");
        }

        var payload = new byte[length];
        if (await ReadFullyAsync(stream, payload, ct).ConfigureAwait(false) < length)
        {
            return new Error("ipc.truncated", "Connection ended inside a message.");
        }

        return payload;
    }

    private static async Task<int> ReadFullyAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer[total..], ct).ConfigureAwait(false);
            if (n == 0)
            {
                break;
            }

            total += n;
        }

        return total;
    }
}