using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers.Etw;

namespace LUAV.Tests.Windows;

public sealed class KernelProcessNormalizerTests
{
    private static readonly DateTimeOffset T = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly EventEnvelope Env = new("src", 42, T.AddMilliseconds(5));
    private readonly KernelProcessNormalizer _n = new();

    private static KernelProcessRecord Rec(int id, int pid, ulong? seq = null, DateTimeOffset? created = null, int? ppid = null, ulong? pseq = null, int? session = null, string? image = null) =>
        new(id, T, pid, seq, created, ppid, pseq, session, image);

    [Fact]
    public void Start_event_maps_identity_lineage_session_and_envelope()
    {
        var created = T.AddMilliseconds(-1);
        var e = Assert.IsType<ProcessEvent>(_n.Normalize(Rec(1, 1234, 77, created, 567, 70, 1, @"C:\Windows\System32\cmd.exe"), Env));

        Assert.Equal(EventAction.ProcessStart, e.Action);
        Assert.Equal(SensorEventKind.Process, e.Kind);
        Assert.Equal(new ProcessIdentity(1234, created, 77), e.Process);
        Assert.Equal(new ProcessIdentity(567, null, 70), e.Parent);
        Assert.Equal(1, e.SessionId);
        Assert.Equal(@"C:\Windows\System32\cmd.exe", e.ImagePath);
        Assert.Equal(EnrichmentStatus.NotAttempted, e.Enrichment);
        Assert.Null(e.CommandLine);
        Assert.Equal(("src", 42L, T, Env.ReceivedAt), (e.SourceId, e.Sequence, e.Timestamp, e.ReceivedAt));
        Assert.NotEqual(Guid.Empty, e.EventId);
    }

    [Fact]
    public void Missing_optional_fields_stay_null()
    {
        var e = Assert.IsType<ProcessEvent>(_n.Normalize(Rec(1, 5), Env));
        Assert.Equal(T, e.Process?.StartTime); // start time falls back to the event time for a start event
        Assert.Null(e.Process?.SequenceNumber);
        Assert.Null(e.Parent);
        Assert.Null(e.SessionId);
        Assert.Null(e.ImagePath);
    }

    [Fact]
    public void Stop_without_create_time_has_unknown_start()
    {
        var e = Assert.IsType<ProcessEvent>(_n.Normalize(Rec(2, 1234, 77, image: "  "), Env));
        Assert.Equal(EventAction.ProcessStop, e.Action);
        Assert.Null(e.Process?.StartTime);
        Assert.Equal(77UL, e.Process?.SequenceNumber);
        Assert.Null(e.ImagePath);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(99)]
    public void Unknown_event_ids_are_not_guessed(int id) => Assert.Null(_n.Normalize(Rec(id, 1), Env));

    [Fact]
    public void Malformed_records_are_rejected()
    {
        Assert.Null(_n.Normalize(Rec(1, -1), Env));
        Assert.Null(_n.Normalize(new KernelProcessRecord(1, default, 5, null, null, null, null, null, null), Env));
    }

    [Fact]
    public void Negative_parent_pid_is_dropped_not_kept() => Assert.Null(((ProcessEvent)_n.Normalize(Rec(1, 5, ppid: -4), Env)!).Parent);
}

public sealed class KernelProcessPayloadTests
{
    private static byte[] Payload(int pid, byte sidRevision, byte subAuthorities, string? image, bool terminate = true)
    {
        var bytes = new List<byte>();
        bytes.AddRange(BitConverter.GetBytes((uint)pid));
        bytes.AddRange(new byte[44]); // fields up to ProcessTokenIsElevated
        bytes.Add(sidRevision);
        bytes.Add(subAuthorities);
        bytes.AddRange(new byte[6 + (4 * subAuthorities)]);
        if (image is not null)
        {
            bytes.AddRange(System.Text.Encoding.Unicode.GetBytes(image));
        }

        if (terminate)
        {
            bytes.AddRange(new byte[2]);
        }

        return [.. bytes];
    }

    [Fact]
    public void Decodes_image_name_after_variable_length_sid()
    {
        Assert.Equal(@"\Device\HarddiskVolume3\Windows\System32\cmd.exe", KernelProcessPayload.StartImageName(Payload(42, 1, 1, @"\Device\HarddiskVolume3\Windows\System32\cmd.exe"), 42));
        Assert.Equal("a.exe", KernelProcessPayload.StartImageName(Payload(42, 1, 5, "a.exe"), 42));
    }

    [Fact]
    public void Layout_mismatch_returns_null_rather_than_guessing()
    {
        Assert.Null(KernelProcessPayload.StartImageName(Payload(42, 1, 1, "a.exe"), 43));   // first field is not the PID
        Assert.Null(KernelProcessPayload.StartImageName(Payload(42, 2, 1, "a.exe"), 42));   // not a revision-1 SID
        Assert.Null(KernelProcessPayload.StartImageName(Payload(42, 1, 16, "a.exe"), 42));  // impossible sub-authority count
        Assert.Null(KernelProcessPayload.StartImageName(Payload(42, 1, 1, "a.exe", terminate: false), 42));
        Assert.Null(KernelProcessPayload.StartImageName(Payload(42, 1, 1, null), 42));      // empty
        Assert.Null(KernelProcessPayload.StartImageName(new byte[10], 0));
    }
}