using LUAV.Domain.Telemetry;

namespace LUAV.Tests.Unit;

public sealed class EventModelTests
{
    [Fact]
    public void Every_action_maps_to_a_kind()
    {
        foreach (var a in Enum.GetValues<EventAction>())
        {
            _ = EventActions.KindOf(a); // throws if unmapped
        }
    }

    [Theory]
    [InlineData(EventAction.ProcessStart, SensorEventKind.Process)]
    [InlineData(EventAction.FileRename, SensorEventKind.File)]
    [InlineData(EventAction.RegistrySetValue, SensorEventKind.Registry)]
    [InlineData(EventAction.NetworkConnect, SensorEventKind.Network)]
    public void Kind_is_derived_from_action(EventAction action, SensorEventKind kind) =>
        Assert.Equal(kind, EventActions.KindOf(action));

    [Fact]
    public void Undefined_action_throws() =>
        Assert.Throws<ArgumentOutOfRangeException>(() => EventActions.KindOf((EventAction)999));
}