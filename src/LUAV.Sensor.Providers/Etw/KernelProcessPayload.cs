using System.Buffers.Binary;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>
/// Raw-payload decoding for Kernel-Process ProcessStart v3/v4. TraceEvent's manifest-driven decoder stops at the
/// variable-length MandatoryLabel SID (field 10) and never reaches ImageName (field 11), observed on Windows 11
/// 26300. Layout (little-endian): ProcessID u32 @0, ProcessSequenceNumber u64 @4, CreateTime u64 @12,
/// ParentProcessID u32 @20, ParentProcessSequenceNumber u64 @24, SessionID u32 @32, Flags u32 @36,
/// ProcessTokenElevationType u32 @40, ProcessTokenIsElevated u32 @44, MandatoryLabel SID @48, then ImageName
/// as a NUL-terminated UTF-16 string. Anything that does not fit this layout returns null, never a guess.
/// </summary>
internal static class KernelProcessPayload
{
    private const int SidOffset = 48;
    private const int MaxSubAuthorities = 15;

    /// <summary>Decodes ImageName from a ProcessStart (v3+) payload, or null if the payload does not match the layout.</summary>
    public static string? StartImageName(ReadOnlySpan<byte> payload, int expectedProcessId)
    {
        if (payload.Length < SidOffset + 8 || BinaryPrimitives.ReadUInt32LittleEndian(payload) != (uint)expectedProcessId)
        {
            return null; // the first field must be the PID we already decoded: guards against a layout change
        }

        var sid = payload[SidOffset..];
        if (sid[0] != 1 || sid[1] > MaxSubAuthorities) // SID revision 1, sub-authority count
        {
            return null;
        }

        var stringStart = SidOffset + 8 + (4 * sid[1]);
        if (stringStart >= payload.Length)
        {
            return null;
        }

        var text = payload[stringStart..];
        for (var i = 0; i + 1 < text.Length; i += 2)
        {
            if (text[i] == 0 && text[i + 1] == 0)
            {
                return i == 0 ? null : System.Text.Encoding.Unicode.GetString(text[..i]);
            }
        }

        return null; // not terminated within the payload
    }
}