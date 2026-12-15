namespace LUAV.Sensor.Contracts;

/// <summary>Exposes the observable health of a sensor.</summary>
public interface ISensorHealth
{
    /// <summary>Returns the current health snapshot. Must be cheap and non-blocking.</summary>
    SensorHealthReport GetHealth();
}
