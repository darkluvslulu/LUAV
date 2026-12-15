# Sensor Contracts v1

- Status: Accepted (M1), 2026-12-15 — **[Exists]** in code: `src/LUAV.Domain/Telemetry`,
  `src/LUAV.Sensor.Contracts`. Decision record: ADR-0007.

## Event model

```mermaid
classDiagram
  class SensorEvent {
    <<abstract>>
    Guid EventId  (UUIDv7)
    string SourceId
    long Sequence
    DateTimeOffset Timestamp  (source, UTC)
    DateTimeOffset ReceivedAt (LUAV, UTC)
    EventAction Action
    ProcessIdentity? Process  (actor)
    Guid? CorrelationId       (provider-supplied)
    SensorEventKind Kind      (derived from Action)
  }
  class ProcessEvent { ProcessIdentity? Parent; string? ImagePath; string? CommandLine }
  class FileEvent { string Path; string? NewPath }
  class RegistryEvent { string KeyPath; string? ValueName }
  class NetworkEvent { NetworkTransport Transport; IPEndPoint Local; IPEndPoint Remote }
  class ProcessIdentity { int ProcessId; DateTimeOffset? StartTime }
  SensorEvent <|-- ProcessEvent
  SensorEvent <|-- FileEvent
  SensorEvent <|-- RegistryEvent
  SensorEvent <|-- NetworkEvent
```

| Field | Rule |
|---|---|
| `EventId` | UUIDv7 from `ReceivedAt`; the evidence key. Unique across sources. |
| `SourceId` | Stable provider id (`etw.kernel-process`). Never reused for a different provider. |
| `Sequence` | Per source, strictly increasing from 1 per collection run, assigned **before** the bounded buffer. A gap seen by the consumer = events dropped. |
| `Timestamp` | Source time in UTC. May be earlier than `ReceivedAt`; `ReceivedAt − Timestamp` measures backlog. |
| `Process` | Actor (who did it). For `ProcessEvent` it is the subject process. |
| `ProcessIdentity` | PID + start time. Two identities with equal PID but different start time are different processes. Start time is null when unknown — consumers must not assume equality on PID alone. |
| `Parent` | Reported parent. Start time usually unknown at source; lineage resolves it (ADR-0003). |
| `CorrelationId` | Provider-native only (e.g. ETW activity id). Engine correlation is computed in the pipeline. |
| `Action` | Closed enum (`EventAction`). Ranges encode kind (1–99 process, 100–199 file, 200–299 registry, 300–399 network). Adding a member needs an ADR note. |

Extensibility: new kinds (e.g. image load, DNS, service/task) are new derived records + new action range;
existing consumers ignore types they do not handle.

## Interfaces

```csharp
public interface ISensorHealth { SensorHealthReport GetHealth(); }

public interface IEventSource : ISensorHealth
{
    string SourceId { get; }
    IReadOnlySet<SensorEventKind> Kinds { get; }
    SensorCapability EvaluateCapability();                    // no side effects
    IAsyncEnumerable<SensorEvent> ReadEventsAsync(CancellationToken ct);
}

public interface IEventNormalizer<in TRaw>                    // pure, provider-native → normalised
{
    SensorEvent? Normalize(TRaw raw, EventEnvelope envelope); // null = not handled, never a guess
}
```

**Rejected:** `IProcessEventSource`, `IFileEventSource`, `IRegistryEventSource`, `INetworkEventSource`.
One provider (e.g. a single ETW session) often yields several kinds; per-kind interfaces would force
providers to split sessions or implement several streams, and consumers would need N subscriptions.
Kind is carried by the event type and advertised by `Kinds`. Consumers filter with `OfType<T>()`.

## Capability

`SensorCapability(Availability, Requirement, Reason)` with `NotEvaluated | Available | Degraded | Unavailable`.
Evaluated **before** collection, cheaply and without side effects. Gated providers (ETW-TI, WESP) return
`Unavailable` with the eligibility requirement, e.g. `Requirement = "AM-PPL (MVI membership)"`.

## Health and loss

| Field | Meaning |
|---|---|
| `State` | Unknown · Unavailable · Starting · Healthy · Stale · Faulted. Only Healthy = events arriving. Unavailable/Faulted are not overwritten by late events; Unavailable is not cleared by restart. |
| `EventCount` | Delivered events. |
| `DroppedEvents` | Discarded by LUAV (buffer full). |
| `LostEvents` | Reported lost by the underlying provider (ETW `EventsLost`); `null` = provider cannot report. |
| `Reason` | Human-readable cause for anything not Healthy. |

Three independent loss signals, each with a different cause: provider loss (`LostEvents`), LUAV drops
(`DroppedEvents`), and consumer-observed `Sequence` gaps (pipeline). Stale is detected by silence
longer than the provider's `staleAfter`.

## Provider obligations (checklist for every new provider)

1. Implement `IEventSource`; normalisation in a separate pure `IEventNormalizer<T>` with unit tests.
2. Bounded buffer; never block the native callback thread; count drops.
3. Report provider-side loss if the platform exposes it, else `LostEvents = null`.
4. `EvaluateCapability` truthful; unavailable → no events, reason set.
5. No events fabricated, replayed or synthesised outside tests.
6. Fixed session/resource names so crashes do not leak system resources.
