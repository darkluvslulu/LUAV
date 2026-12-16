using LUAV.Windows.Paths;

using Microsoft.Diagnostics.Tracing;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>The Kernel-Process session as seen by <see cref="EtwProcessEventSource"/> (test doubles implement this).</summary>
internal interface IKernelProcessTrace : IEtwTrace<KernelProcessRecord>;

/// <summary>Real Kernel-Process session: process start/stop (keyword PROCESS) only.</summary>
internal sealed class EtwKernelProcessTrace(string sessionName, DevicePathConverter? paths, TimeSpan? flushInterval)
    : EtwProviderTrace<KernelProcessRecord>(
        sessionName,
        [new EtwProviderSpec(KernelProcessNormalizer.ProviderId, KernelProcessNormalizer.ProcessKeyword)],
        Parse,
        paths,
        flushInterval),
      IKernelProcessTrace
{
    internal static KernelProcessRecord? Parse(TraceEvent data, DevicePathConverter? paths)
    {
        var id = (int)data.ID;
        if (id is not (KernelProcessNormalizer.ProcessStartId or KernelProcessNormalizer.ProcessStopId))
        {
            return null;
        }

        var pid = Payload.Int(data, "ProcessID") ?? data.ProcessID;
        var image = Payload.String(data, "ImageName");
        if (image is null && id == KernelProcessNormalizer.ProcessStartId && data.Version >= 3)
        {
            image = KernelProcessPayload.StartImageName(data.EventData(), pid);
        }

        return new KernelProcessRecord(
            id,
            Payload.Timestamp(data),
            pid,
            Payload.ULong(data, "ProcessSequenceNumber"),
            Payload.Time(data, "CreateTime"),
            Payload.Int(data, "ParentProcessID"),
            Payload.ULong(data, "ParentProcessSequenceNumber"),
            Payload.Int(data, "SessionID"),
            Payload.Path(image, paths),
            Payload.Int(data, "ExitCode"));
    }
}