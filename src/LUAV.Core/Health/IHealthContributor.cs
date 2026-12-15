using LUAV.Domain.Health;

namespace LUAV.Core.Health;

/// <summary>A component that can report its own health.</summary>
public interface IHealthContributor
{
    /// <summary>Returns current health for each component this contributor owns. Must be cheap.</summary>
    IEnumerable<ComponentHealth> CheckHealth(DateTimeOffset now);
}