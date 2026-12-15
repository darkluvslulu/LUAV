using System.Text.Json.Serialization;

using LUAV.Domain.Health;

namespace LUAV.Contracts.Ipc;

/// <summary>Commands the service will accept. Allow-list: anything else is rejected (ADR-0010).</summary>
[JsonConverter(typeof(IpcCommandConverter))]
public enum IpcCommand
{
    /// <summary>Overall and per-component health. Role: Read.</summary>
    GetHealth = 1,

    /// <summary>Sensor statuses. Role: Read.</summary>
    GetSensors = 2,
}

/// <summary>A request from a client.</summary>
/// <param name="Version">Protocol version; must equal <see cref="IpcProtocol.Version"/>.</param>
/// <param name="RequestId">Client-chosen id echoed in the response.</param>
/// <param name="Command">Command.</param>
public sealed record IpcRequest(int Version, Guid RequestId, IpcCommand Command);

/// <summary>An error returned to a client. Never contains internal details.</summary>
/// <param name="Code">Stable error code.</param>
/// <param name="Message">Generic message.</param>
public sealed record IpcError(string Code, string Message);

/// <summary>Health of one component.</summary>
/// <param name="Component">Component id.</param>
/// <param name="Status">Status.</param>
/// <param name="Detail">Reason.</param>
/// <param name="ObservedAt">When observed (UTC).</param>
public sealed record ComponentHealthDto(string Component, [property: JsonConverter(typeof(JsonStringEnumConverter<HealthStatus>))] HealthStatus Status, string? Detail, DateTimeOffset ObservedAt);

/// <summary>Health snapshot.</summary>
/// <param name="Overall">Worst component status.</param>
/// <param name="Components">Components.</param>
/// <param name="GeneratedAt">When generated (UTC).</param>
public sealed record HealthSnapshotDto([property: JsonConverter(typeof(JsonStringEnumConverter<HealthStatus>))] HealthStatus Overall, IReadOnlyList<ComponentHealthDto> Components, DateTimeOffset GeneratedAt);

/// <summary>Response to an <see cref="IpcRequest"/>. Exactly one of the payload fields or <see cref="Error"/> is set.</summary>
/// <param name="Version">Protocol version.</param>
/// <param name="RequestId">Echoed request id.</param>
/// <param name="Error">Error, when the request failed.</param>
/// <param name="Health">Payload for <see cref="IpcCommand.GetHealth"/> and <see cref="IpcCommand.GetSensors"/>.</param>
public sealed record IpcResponse(int Version, Guid RequestId, IpcError? Error, HealthSnapshotDto? Health);

/// <summary>Source-generated, strict JSON contract: unknown members are rejected, no polymorphism.</summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    RespectNullableAnnotations = true,
    RespectRequiredConstructorParameters = true,
    MaxDepth = 16)]
[JsonSerializable(typeof(IpcRequest))]
[JsonSerializable(typeof(IpcResponse))]
internal sealed partial class IpcJsonContext : JsonSerializerContext;

/// <summary>Accepts command names only; numeric values are rejected as malformed.</summary>
internal sealed class IpcCommandConverter() : JsonStringEnumConverter<IpcCommand>(namingPolicy: null, allowIntegerValues: false);