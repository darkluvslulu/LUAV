using System.Text.Json;

using LUAV.Domain.Health;
using LUAV.Domain.Results;

namespace LUAV.Contracts.Ipc;

/// <summary>Encoding and validation of IPC messages. Transport (named pipe) is implemented in M3.</summary>
public static class IpcProtocol
{
    /// <summary>Current protocol version.</summary>
    public const int Version = 1;

    /// <summary>Maximum encoded message size in bytes.</summary>
    public const int MaxMessageBytes = 64 * 1024;

    /// <summary>Pipe name the service will listen on (M3).</summary>
    public const string PipeName = "LUAV.Control";

    /// <summary>Decodes and validates a request. Every failure is a typed error; nothing throws on bad input.</summary>
    public static Result<IpcRequest> DecodeRequest(ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length == 0 || utf8.Length > MaxMessageBytes)
        {
            return new Error("ipc.size", $"Message must be 1..{MaxMessageBytes} bytes.");
        }

        IpcRequest? request;
        try
        {
            request = JsonSerializer.Deserialize(utf8, IpcJsonContext.Default.IpcRequest);
        }
        catch (JsonException)
        {
            return new Error("ipc.malformed", "Message is not a valid request.");
        }

        if (request is null)
        {
            return new Error("ipc.malformed", "Message is not a valid request.");
        }

        if (request.Version != Version)
        {
            return new Error("ipc.version", $"Unsupported protocol version {request.Version}.");
        }

        if (request.RequestId == Guid.Empty)
        {
            return new Error("ipc.request_id", "RequestId is required.");
        }

        if (!Enum.IsDefined(request.Command))
        {
            return new Error("ipc.command", "Unknown command.");
        }

        return request;
    }

    /// <summary>Encodes a request.</summary>
    public static byte[] Encode(IpcRequest request) => JsonSerializer.SerializeToUtf8Bytes(request, IpcJsonContext.Default.IpcRequest);

    /// <summary>Encodes a response.</summary>
    public static byte[] Encode(IpcResponse response) => JsonSerializer.SerializeToUtf8Bytes(response, IpcJsonContext.Default.IpcResponse);

    /// <summary>Decodes a response (client side).</summary>
    public static Result<IpcResponse> DecodeResponse(ReadOnlySpan<byte> utf8)
    {
        if (utf8.Length == 0 || utf8.Length > MaxMessageBytes)
        {
            return new Error("ipc.size", "Response size out of range.");
        }

        try
        {
            return JsonSerializer.Deserialize(utf8, IpcJsonContext.Default.IpcResponse) is { } r
                ? r
                : new Error("ipc.malformed", "Response is empty.");
        }
        catch (JsonException)
        {
            return new Error("ipc.malformed", "Response is not valid.");
        }
    }

    /// <summary>Maps a domain health report to its DTO.</summary>
    public static HealthSnapshotDto ToDto(HealthReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        return new HealthSnapshotDto(report.Overall, [.. report.Components.Select(c => new ComponentHealthDto(c.Component, c.Status, c.Detail, c.ObservedAt))], report.GeneratedAt);
    }
}