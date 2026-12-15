using LUAV.Domain.Telemetry;

namespace LUAV.Tests.Unit;

[Trait("Category", "Security")]
public sealed class SensorEventValidatorTests
{
    private static readonly DateTimeOffset Now = TestEvents.T0.AddMinutes(10);

    [Fact]
    public void Valid_process_event_passes() =>
        Assert.True(SensorEventValidator.Validate(TestEvents.Start(1, 2, "a.exe", 0), Now).IsSuccess);

    [Fact]
    public void Kind_action_mismatch_is_rejected()
    {
        var e = TestEvents.Start(1, null, "a.exe", 0) with { Action = EventAction.FileCreate };
        Assert.Equal("event.kind.mismatch", SensorEventValidator.Validate(e, Now).Error?.Code);
    }

    [Fact]
    public void Future_timestamp_is_rejected()
    {
        var e = TestEvents.Start(1, null, "a.exe", 0) with { Timestamp = Now.AddHours(1) };
        Assert.Equal("event.timestamp.future", SensorEventValidator.Validate(e, Now).Error?.Code);
    }

    [Fact]
    public void Sequence_must_start_at_one() =>
        Assert.Equal("event.sequence.invalid", SensorEventValidator.Validate(TestEvents.Start(1, null, "a", 0) with { Sequence = 0 }, Now).Error?.Code);

    [Fact]
    public void Empty_id_and_source_are_rejected()
    {
        Assert.Equal("event.id.empty", SensorEventValidator.Validate(TestEvents.Start(1, null, "a", 0) with { EventId = Guid.Empty }, Now).Error?.Code);
        Assert.Equal("event.source.empty", SensorEventValidator.Validate(TestEvents.Start(1, null, "a", 0) with { SourceId = " " }, Now).Error?.Code);
    }

    [Fact]
    public void Process_event_without_subject_is_rejected() =>
        Assert.Equal("event.process.missing", SensorEventValidator.Validate(TestEvents.Start(1, null, "a", 0) with { Process = null }, Now).Error?.Code);

    [Fact]
    public void Rename_without_target_is_rejected()
    {
        var e = new FileEvent
        {
            EventId = Guid.CreateVersion7(),
            SourceId = "t",
            Sequence = 1,
            Timestamp = TestEvents.T0,
            ReceivedAt = TestEvents.T0,
            Action = EventAction.FileRename,
            Path = @"C:\a.txt",
        };
        Assert.Equal("event.rename.no_target", SensorEventValidator.Validate(e, Now).Error?.Code);
        Assert.True(SensorEventValidator.Validate(e with { NewPath = @"C:\b.txt" }, Now).IsSuccess);
    }

    [Fact]
    public void Undefined_action_is_rejected() =>
        Assert.Equal("event.action.unknown", SensorEventValidator.Validate(TestEvents.Start(1, null, "a", 0) with { Action = (EventAction)77 }, Now).Error?.Code);
}