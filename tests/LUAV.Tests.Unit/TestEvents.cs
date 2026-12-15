using LUAV.Domain.Telemetry;

namespace LUAV.Tests.Unit;

internal static class TestEvents
{
    public static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static long _seq;

    public static ProcessEvent Start(int pid, int? ppid, string image, int sec) => new()
    {
        EventId = Guid.CreateVersion7(),
        SourceId = "test",
        Sequence = Interlocked.Increment(ref _seq),
        Timestamp = T0.AddSeconds(sec),
        ReceivedAt = T0.AddSeconds(sec),
        Action = EventAction.ProcessStart,
        Process = new ProcessIdentity(pid, T0.AddSeconds(sec)),
        Parent = ppid is { } p ? new ProcessIdentity(p, null) : null,
        ImagePath = image,
    };

    public static ProcessEvent Stop(int pid, int sec) => new()
    {
        EventId = Guid.CreateVersion7(),
        SourceId = "test",
        Sequence = Interlocked.Increment(ref _seq),
        Timestamp = T0.AddSeconds(sec),
        ReceivedAt = T0.AddSeconds(sec),
        Action = EventAction.ProcessStop,
        Process = new ProcessIdentity(pid, null),
    };
}