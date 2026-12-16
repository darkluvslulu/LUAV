using System.Diagnostics;
using System.Globalization;

using LUAV.Domain.Telemetry;
using LUAV.Windows.Paths;
using LUAV.Windows.Processes;

namespace LUAV.Sensor.Providers.Etw;

/// <summary>Options for <see cref="EtwProcessEventSource"/>.</summary>
public sealed record EtwProcessSourceOptions : EtwSourceOptions
{
    /// <summary>Attach command line, user and image from the live process (identity-checked) to start events.</summary>
    public bool EnrichFromLiveProcess { get; init; } = true;

    /// <summary>Read the command line during enrichment (may contain secrets; configurable).</summary>
    public bool CaptureCommandLine { get; init; } = true;
}

/// <summary>Process start/stop from the standard Microsoft-Windows-Kernel-Process ETW provider.</summary>
public sealed class EtwProcessEventSource : EtwEventSource<KernelProcessRecord>
{
    /// <summary>Source id.</summary>
    public const string Id = "etw.kernel-process";

    /// <summary>ETW session name (reclaimed on start if orphaned).</summary>
    public const string SessionName = "LUAV-KernelProcess";

    private readonly EtwProcessSourceOptions _options;
    private readonly Func<int, DateTimeOffset, bool, ProcessInspection> _inspect;
    private readonly Func<CancellationToken, Task<int>> _launchCanary;

    /// <summary>Creates the source.</summary>
    public EtwProcessEventSource(EtwProcessSourceOptions? options = null, TimeProvider? time = null, DevicePathConverter? paths = null)
        : this(options, null, time, () => new EtwKernelProcessTrace((options ?? new EtwProcessSourceOptions()).SessionName ?? SessionName, paths, (options ?? new EtwProcessSourceOptions()).FlushInterval), null, null)
    {
    }

    internal EtwProcessEventSource(
        EtwProcessSourceOptions? options,
        Func<bool>? isElevated,
        TimeProvider? time,
        Func<IKernelProcessTrace> traceFactory,
        Func<int, DateTimeOffset, bool, ProcessInspection>? inspect,
        Func<CancellationToken, Task<int>>? launchCanary)
        : base(Id, new HashSet<SensorEventKind> { SensorEventKind.Process }, "Administrator (standard ETW kernel provider)", options ?? new EtwProcessSourceOptions(), isElevated, time, traceFactory, new KernelProcessNormalizer())
    {
        _options = options ?? new EtwProcessSourceOptions();
        _inspect = inspect ?? ((pid, start, cmd) => ProcessInspector.Inspect(pid, start, cmd));
        _launchCanary = launchCanary ?? LaunchCanaryAsync;
    }

    private protected override string SessionDescription => "Kernel-Process ETW session";

    private protected override SensorEvent Enrich(SensorEvent e)
    {
        if (!_options.EnrichFromLiveProcess || e is not ProcessEvent { Action: EventAction.ProcessStart, Process: { StartTime: { } start } subject } pe)
        {
            return e;
        }

        var result = _inspect(subject.ProcessId, start, _options.CaptureCommandLine);
        // The image path from the verified live process fills in only when the event itself had none.
        return pe with { CommandLine = result.CommandLine, UserSid = result.UserSid, Enrichment = result.Status, ImagePath = pe.ImagePath ?? result.ImagePath };
    }

    private protected override string? SelfTestKey(in KernelProcessRecord record) =>
        record.EventId == KernelProcessNormalizer.ProcessStartId ? record.ProcessId.ToString(CultureInfo.InvariantCulture) : null;

    private protected override string DescribeSelfTest(string key) => $"start of canary process {key}";

    private protected override async Task<string> TriggerSelfTestAsync(CancellationToken ct) =>
        (await _launchCanary(ct).ConfigureAwait(false)).ToString(CultureInfo.InvariantCulture);

    /// <summary>Starts and waits for a harmless, short-lived process; returns its PID.</summary>
    internal static async Task<int> LaunchCanaryAsync(CancellationToken ct)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("/d");
        psi.ArgumentList.Add("/c");
        psi.ArgumentList.Add("exit 0");
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Canary process did not start.");
        var pid = p.Id;
        await p.WaitForExitAsync(ct).ConfigureAwait(false);
        return pid;
    }
}