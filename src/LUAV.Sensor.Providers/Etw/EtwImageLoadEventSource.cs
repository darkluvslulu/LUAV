using System.Globalization;

using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Windows.Paths;

using Microsoft.Diagnostics.Tracing;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>Raw Kernel-Process ImageLoad event fields LUAV uses.</summary>
/// <param name="EventId">Manifest event id.</param>
/// <param name="Timestamp">Event time.</param>
/// <param name="ProcessId">Process the image was mapped into (payload).</param>
/// <param name="ImageBase">Base address.</param>
/// <param name="ImageSize">Mapped size.</param>
/// <param name="Path">Image path (drive-letter form when convertible).</param>
public readonly record struct KernelImageRecord(int EventId, DateTimeOffset Timestamp, int ProcessId, ulong? ImageBase, ulong? ImageSize, string? Path);

/// <summary>Normalises Kernel-Process ImageLoad records. Pure.</summary>
public sealed class KernelImageNormalizer : IEventNormalizer<KernelImageRecord>
{
    /// <summary>ImageLoad.</summary>
    public const int ImageLoadId = 5;

    /// <summary>WINEVENT_KEYWORD_IMAGE.</summary>
    public const ulong ImageKeyword = 0x40;

    /// <inheritdoc/>
    public SensorEvent? Normalize(KernelImageRecord raw, EventEnvelope envelope)
    {
        if (raw.EventId != ImageLoadId || raw.ProcessId < 0 || raw.Timestamp == default || string.IsNullOrWhiteSpace(raw.Path))
        {
            return null;
        }

        return new ImageLoadEvent
        {
            EventId = Guid.CreateVersion7(envelope.ReceivedAt),
            SourceId = envelope.SourceId,
            Sequence = envelope.Sequence,
            Timestamp = raw.Timestamp,
            ReceivedAt = envelope.ReceivedAt,
            Action = EventAction.ImageLoad,
            Process = new ProcessIdentity(raw.ProcessId, null),
            Path = raw.Path,
            ImageBase = raw.ImageBase,
            ImageSize = raw.ImageSize,
        };
    }
}

/// <summary>Options for <see cref="EtwImageLoadEventSource"/>.</summary>
public sealed record EtwImageLoadSourceOptions : EtwSourceOptions;

/// <summary>
/// EXE/DLL image loads from the standard Microsoft-Windows-Kernel-Process provider (keyword IMAGE, separate session
/// from the process sensor so a DLL-load burst cannot cost process start/stop events). Unloads are not collected.
/// </summary>
public sealed class EtwImageLoadEventSource : EtwEventSource<KernelImageRecord>
{
    /// <summary>Source id.</summary>
    public const string Id = "etw.kernel-image";

    /// <summary>ETW session name.</summary>
    public const string SessionName = "LUAV-KernelImage";

    private readonly Func<CancellationToken, Task<int>> _launchCanary;

    /// <summary>Creates the source.</summary>
    public EtwImageLoadEventSource(EtwImageLoadSourceOptions? options = null, TimeProvider? time = null, DevicePathConverter? paths = null)
        : this(options, null, time, () => new EtwProviderTrace<KernelImageRecord>(
            (options ?? new EtwImageLoadSourceOptions()).SessionName ?? SessionName,
            [new EtwProviderSpec(KernelProcessNormalizer.ProviderId, KernelImageNormalizer.ImageKeyword, [KernelImageNormalizer.ImageLoadId])],
            Parse,
            paths,
            (options ?? new EtwImageLoadSourceOptions()).FlushInterval), null)
    {
    }

    internal EtwImageLoadEventSource(EtwImageLoadSourceOptions? options, Func<bool>? isElevated, TimeProvider? time, Func<IEtwTrace<KernelImageRecord>> traceFactory, Func<CancellationToken, Task<int>>? launchCanary)
        : base(Id, new HashSet<SensorEventKind> { SensorEventKind.Image }, "Administrator (standard ETW kernel provider)", options ?? new EtwImageLoadSourceOptions(), isElevated, time, traceFactory, new KernelImageNormalizer())
    {
        _launchCanary = launchCanary ?? EtwProcessEventSource.LaunchCanaryAsync;
    }

    private protected override string SessionDescription => "Kernel-Process (image load) ETW session";

    internal static KernelImageRecord? Parse(TraceEvent data, DevicePathConverter? paths)
    {
        if ((int)data.ID != KernelImageNormalizer.ImageLoadId)
        {
            return null;
        }

        return new KernelImageRecord(
            KernelImageNormalizer.ImageLoadId,
            Payload.Timestamp(data),
            Payload.Int(data, "ProcessID") ?? data.ProcessID,
            Payload.ULong(data, "ImageBase"),
            Payload.ULong(data, "ImageSize"),
            Payload.Path(Payload.String(data, "ImageName"), paths));
    }

    private protected override string? SelfTestKey(in KernelImageRecord record) => record.ProcessId.ToString(CultureInfo.InvariantCulture);

    private protected override string DescribeSelfTest(string key) => $"image load in canary process {key}";

    private protected override async Task<string> TriggerSelfTestAsync(CancellationToken ct) =>
        (await _launchCanary(ct).ConfigureAwait(false)).ToString(CultureInfo.InvariantCulture);
}