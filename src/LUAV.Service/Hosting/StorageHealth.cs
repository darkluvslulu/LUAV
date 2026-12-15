using LUAV.Core.Health;
using LUAV.Domain.Health;
using LUAV.Domain.Results;

namespace LUAV.Service.Hosting;

/// <summary>Holds the result of database initialisation and reports it as component health.</summary>
internal sealed class StorageHealth : IHealthContributor
{
    private Result? _init;

    public bool IsReady => _init is { IsSuccess: true };

    public void Set(Result init) => _init = init;

    public IEnumerable<ComponentHealth> CheckHealth(DateTimeOffset now)
    {
        yield return _init switch
        {
            null => new ComponentHealth("storage", HealthStatus.Unknown, "Not initialised yet.", now),
            { IsSuccess: true } => new ComponentHealth("storage", HealthStatus.Healthy, null, now),
            { Error: var e } => new ComponentHealth("storage", HealthStatus.Faulted, e!.Message, now),
        };
    }
}