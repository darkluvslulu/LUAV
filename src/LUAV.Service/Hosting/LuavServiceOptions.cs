using Microsoft.Extensions.Options;

namespace LUAV.Service.Hosting;

/// <summary>Service configuration, bound from the <c>Luav</c> section and validated at start.</summary>
public sealed class LuavServiceOptions
{
    /// <summary>Configuration section name.</summary>
    public const string Section = "Luav";

    /// <summary>Directory for the database and logs. Environment variables are expanded.</summary>
    public string DataDirectory { get; set; } = @"%ProgramData%\LUAV";

    /// <summary>Seconds between health evaluations.</summary>
    public int HealthIntervalSeconds { get; set; } = 30;

    /// <summary>Days of health history to keep.</summary>
    public int HealthRetentionDays { get; set; } = 30;

    /// <summary>
    /// Collect process command lines (read from the live process after an identity check). Command lines can
    /// contain secrets passed as arguments; set false to avoid collecting them.
    /// </summary>
    public bool CaptureCommandLine { get; set; } = true;

    /// <summary>Which optional ETW sensors run (process start/stop always runs).</summary>
    public SensorSwitches Sensors { get; set; } = new();

    /// <summary>Static inspection engine settings.</summary>
    public InspectionSettings Inspection { get; set; } = new();

    /// <summary>
    /// Optional absolute path of a health snapshot file rewritten on every health evaluation. Null (default) disables
    /// it. Intended for LUAV Foundry runtime verification until the IPC health query exists.
    /// </summary>
    public string? HealthSnapshotPath { get; set; }

    /// <summary>Control pipe name. Default <c>LUAV.Control</c> (the desktop only talks to that name); development
    /// hosts such as Foundry use a unique name so they never collide with an installed service.</summary>
    public string ControlPipeName { get; set; } = LUAV.Contracts.Ipc.IpcProtocol.PipeName;

    /// <summary>Expanded, absolute data directory.</summary>
    public string ResolvedDataDirectory => Path.GetFullPath(Environment.ExpandEnvironmentVariables(DataDirectory));
}

/// <summary>Validates <see cref="LuavServiceOptions"/>; invalid configuration stops the service at start.</summary>
internal sealed class LuavServiceOptionsValidator : IValidateOptions<LuavServiceOptions>
{
    public ValidateOptionsResult Validate(string? name, LuavServiceOptions options)
    {
        var failures = new List<string>();
        if (string.IsNullOrWhiteSpace(options.DataDirectory) || !Path.IsPathFullyQualified(Environment.ExpandEnvironmentVariables(options.DataDirectory)))
        {
            failures.Add("Luav:DataDirectory must be an absolute path.");
        }

        if (options.HealthIntervalSeconds is < 5 or > 3600)
        {
            failures.Add("Luav:HealthIntervalSeconds must be 5..3600.");
        }

        if (options.HealthRetentionDays is < 1 or > 365)
        {
            failures.Add("Luav:HealthRetentionDays must be 1..365.");
        }

        if (options.HealthSnapshotPath is { } snap && !Path.IsPathFullyQualified(snap))
        {
            failures.Add("Luav:HealthSnapshotPath must be an absolute path when set.");
        }

        if (string.IsNullOrEmpty(options.ControlPipeName) || options.ControlPipeName.Length > 80 || !options.ControlPipeName.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_'))
        {
            failures.Add("Luav:ControlPipeName must be 1..80 characters of A-Z, a-z, 0-9, '.', '-' or '_'.");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}
/// <summary>On/off switches for optional sensors (<c>Luav:Sensors:*</c>). Off = reported as disabled, never faked.</summary>
public sealed class SensorSwitches
{
    /// <summary>EXE/DLL image loads (etw.kernel-image).</summary>
    public bool ImageLoads { get; set; } = true;

    /// <summary>File create/write/rename/delete (etw.kernel-file).</summary>
    public bool File { get; set; } = true;

    /// <summary>Registry changes (etw.kernel-registry).</summary>
    public bool Registry { get; set; } = true;

    /// <summary>TCP connect/accept (etw.kernel-network).</summary>
    public bool Network { get; set; } = true;
}