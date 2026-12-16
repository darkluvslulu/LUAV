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

    /// <summary>The service's effective configuration (read-only; no paths or secrets beyond what an interactive user can already read). Role: Read.</summary>
    GetSettings = 3,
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

/// <summary>One telemetry sensor as the service sees it. Values come from the sensor's own health report.</summary>
/// <param name="Id">Sensor id.</param>
/// <param name="Name">Display name.</param>
/// <param name="State">Sensor state name (Healthy, Degraded, Unavailable, Failed, Stopped, ...).</param>
/// <param name="Reason">Reason or note.</param>
/// <param name="LastEventAt">Last delivered event (UTC), if any.</param>
/// <param name="Delivered">Events delivered.</param>
/// <param name="Dropped">Events dropped by LUAV.</param>
/// <param name="Lost">Events reported lost by the provider; null when unknown.</param>
/// <param name="EventsPerSecond">Recent delivery rate.</param>
public sealed record SensorDto(string Id, string Name, string State, string? Reason, DateTimeOffset? LastEventAt, long Delivered, long Dropped, long? Lost, double EventsPerSecond);

/// <summary>Identity of the answering service process, for display and diagnostics (not for trust decisions).</summary>
/// <param name="Version">Service build version.</param>
/// <param name="ProcessId">Service process id.</param>
/// <param name="StartedAt">Service process start (UTC).</param>
/// <param name="RunningAsService">True when hosted by the Windows Service Control Manager.</param>
public sealed record ServerInfoDto(string Version, int ProcessId, DateTimeOffset StartedAt, bool RunningAsService);

/// <summary>Response to an <see cref="IpcRequest"/>. Either <see cref="Error"/> or the command's payload is set.</summary>
/// <param name="Version">Protocol version.</param>
/// <param name="RequestId">Echoed request id.</param>
/// <param name="Error">Error, when the request failed.</param>
/// <param name="Health">Payload for <see cref="IpcCommand.GetHealth"/>.</param>
/// <param name="Sensors">Payload for <see cref="IpcCommand.GetSensors"/>.</param>
/// <param name="Server">Answering service identity (set on every successful response).</param>
/// <param name="Settings">Effective service configuration (GetSettings only).</param>
public sealed record IpcResponse(int Version, Guid RequestId, IpcError? Error, HealthSnapshotDto? Health, IReadOnlyList<SensorDto>? Sensors = null, ServerInfoDto? Server = null, IReadOnlyList<SettingDto>? Settings = null);

/// <summary>One effective service setting, as the service is running with it.</summary>
/// <param name="Group">Section heading.</param>
/// <param name="Name">Setting name.</param>
/// <param name="Value">Effective value.</param>
/// <param name="Detail">Where it is managed and what it means.</param>
public sealed record SettingDto(string Group, string Name, string Value, string Detail);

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