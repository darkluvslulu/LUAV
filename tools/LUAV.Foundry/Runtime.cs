using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LUAV.Foundry;

/// <summary>Component entry of the service's health snapshot file.</summary>
internal sealed record SnapshotComponent(string Component, string Status, string? Detail);

/// <summary>The service's health snapshot file, as written by LUAV.Service (HealthSnapshotWriter).</summary>
internal sealed record ServiceSnapshot(
    string Application,
    string Version,
    int ProcessId,
    string ProcessPath,
    DateTimeOffset ProcessStartedAt,
    DateTimeOffset GeneratedAt,
    string Overall,
    IReadOnlyList<SnapshotComponent> Components);

/// <summary>Resource use of the launched process over the observation window.</summary>
internal sealed record PerfSummary(
    int Samples,
    double AvgCpuPercent,
    double PeakCpuPercent,
    double PeakPrivateMb,
    double PeakWorkingSetMb,
    double? IoReadKb,
    double? IoWriteKb,
    double LifetimeSeconds);

/// <summary>Result of launching the service and checking it.</summary>
internal sealed record RuntimeResult(
    StepStatus Status,
    string Executable,
    int? ProcessId,
    double? StartupMs,
    bool ExitedUnexpectedly,
    int? ExitCode,
    string? Version,
    string? OverallHealth,
    IReadOnlyList<SnapshotComponent> Components,
    IReadOnlyList<string> Problems,
    IReadOnlyList<string> LogErrors,
    PerfSummary? Performance,
    string Shutdown)
{
    public static RuntimeResult NotRun(string reason) =>
        new(StepStatus.NotRun, string.Empty, null, null, false, null, null, null, [], [reason], [], null, "n/a");
}

/// <summary>Pure health evaluation, separated from process handling so it can be tested.</summary>
internal static class HealthEvaluator
{
    /// <summary>Components that must be Healthy for the service to count as running correctly.</summary>
    public static readonly string[] RequiredComponents = ["storage"];

    public static IReadOnlyList<string> Problems(
        ServiceSnapshot? snapshot,
        int launchedPid,
        string launchedPath,
        DateTimeOffset now,
        TimeSpan interval,
        bool exited,
        int? exitCode,
        IReadOnlyList<string> logErrors)
    {
        var problems = new List<string>();
        if (exited)
        {
            problems.Add($"Process exited unexpectedly (exit code {exitCode?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "unknown"}).");
        }

        if (snapshot is null)
        {
            problems.Add("No health snapshot from the launched process.");
        }
        else
        {
            if (snapshot.ProcessId != launchedPid)
            {
                problems.Add($"Identity mismatch: snapshot written by PID {snapshot.ProcessId}, launched PID {launchedPid}.");
            }

            if (!string.Equals(snapshot.Application, "LUAV.Service", StringComparison.Ordinal))
            {
                problems.Add($"Identity mismatch: snapshot application is '{snapshot.Application}'.");
            }

            if (!string.Equals(Path.GetFullPath(snapshot.ProcessPath), Path.GetFullPath(launchedPath), StringComparison.OrdinalIgnoreCase))
            {
                problems.Add($"Identity mismatch: snapshot process path '{snapshot.ProcessPath}' is not the launched executable.");
            }

            if (now - snapshot.GeneratedAt > interval * 3)
            {
                problems.Add($"Health snapshot is stale ({(now - snapshot.GeneratedAt).TotalSeconds:F0}s old; interval {interval.TotalSeconds:F0}s).");
            }

            foreach (var required in RequiredComponents)
            {
                var c = snapshot.Components.FirstOrDefault(x => string.Equals(x.Component, required, StringComparison.Ordinal));
                if (c is null)
                {
                    problems.Add($"Required component '{required}' missing from health report.");
                }
                else if (!string.Equals(c.Status, "Healthy", StringComparison.Ordinal))
                {
                    problems.Add($"Required component '{required}' is {c.Status}: {c.Detail}");
                }
            }
        }

        problems.AddRange(logErrors.Take(10).Select(e => "Runtime error logged: " + e));
        return problems;
    }
}

/// <summary>Launches the built service in an isolated development data directory and verifies it.</summary>
internal static partial class RuntimeVerifier
{
    public static readonly TimeSpan HealthInterval = TimeSpan.FromSeconds(5);

    // Serilog console default: "[12:34:56 ERR] message"
    [GeneratedRegex(@"^\[\d{2}:\d{2}:\d{2} (?:ERR|FTL)\]", RegexOptions.CultureInvariant)]
    private static partial Regex ErrorLine();

    public static string ServiceExecutable(string root, string configuration) =>
        Path.Combine(root, "src", "LUAV.Service", "bin", configuration, "net10.0-windows", "win-x64", "LUAV.Service.exe");

    public static async Task<RuntimeResult> RunAsync(string root, string configuration, string workDir, TimeSpan observe, CancellationToken ct)
    {
        var exe = ServiceExecutable(root, configuration);
        if (!File.Exists(exe))
        {
            return RuntimeResult.NotRun($"Service executable not found: {exe}");
        }

        // Isolated, disposable data directory: never the production %ProgramData%\LUAV.
        var dataDir = Path.Combine(workDir, "data");
        var snapshotPath = Path.Combine(workDir, "health.json");
        Directory.CreateDirectory(workDir);
        var psi = new ProcessStartInfo(exe)
        {
            WorkingDirectory = Path.GetDirectoryName(exe)!,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add($"--Luav:DataDirectory={dataDir}");
        psi.ArgumentList.Add($"--Luav:HealthSnapshotPath={snapshotPath}");
        psi.ArgumentList.Add($"--Luav:HealthIntervalSeconds={HealthInterval.TotalSeconds:F0}");
        // Unique pipe name: never collide with (or impersonate) an installed LUAV service.
        psi.ArgumentList.Add($"--Luav:ControlPipeName=LUAV.Foundry.{Guid.NewGuid():N}");
        psi.Environment["DOTNET_ENVIRONMENT"] = "Development";

        var logErrors = new List<string>();
        var log = new StringBuilder();
        var gate = new object();
        void OnLine(object? s, DataReceivedEventArgs e)
        {
            if (e.Data is null)
            {
                return;
            }

            lock (gate)
            {
                log.AppendLine(e.Data);
                if (ErrorLine().IsMatch(e.Data))
                {
                    logErrors.Add(e.Data);
                }
            }
        }

        using var p = new Process { StartInfo = psi };
        p.OutputDataReceived += OnLine;
        p.ErrorDataReceived += OnLine;
        var launched = Stopwatch.StartNew();
        p.Start();
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        var pid = p.Id;

        double? startupMs = null;
        ServiceSnapshot? snapshot = null;
        var samples = new List<(double Cpu, long Private, long WorkingSet)>();
        var lastCpu = TimeSpan.Zero;
        var lastWall = launched.Elapsed;
        var deadline = launched.Elapsed + TimeSpan.FromSeconds(30) + observe;
        TimeSpan? observeUntil = null;
        IoCounters? io = null;
        try
        {
            while (!p.HasExited && launched.Elapsed < (observeUntil ?? deadline))
            {
                await Task.Delay(500, ct).ConfigureAwait(false);
                var read = TryRead(snapshotPath);
                if (read is not null)
                {
                    snapshot = read;
                    if (startupMs is null && read.ProcessId == pid)
                    {
                        startupMs = launched.Elapsed.TotalMilliseconds;
                        observeUntil = launched.Elapsed + observe;
                    }
                }

                if (p.HasExited)
                {
                    break;
                }

                p.Refresh();
                var cpu = p.TotalProcessorTime;
                var wall = launched.Elapsed;
                var cpuPct = (cpu - lastCpu).TotalMilliseconds / Math.Max(1, (wall - lastWall).TotalMilliseconds) / Environment.ProcessorCount * 100;
                (lastCpu, lastWall) = (cpu, wall);
                samples.Add((cpuPct, p.PrivateMemorySize64, p.WorkingSet64));
                io = Io.Read(p) ?? io;
            }
        }
        catch (InvalidOperationException)
        {
            // Process exited between checks; handled below.
        }

        var exited = p.HasExited;
        int? exitCode = exited ? p.ExitCode : null;
        var lifetime = launched.Elapsed.TotalSeconds;
        var final = TryRead(snapshotPath) ?? snapshot;
        var problems = HealthEvaluator.Problems(final, pid, exe, DateTimeOffset.UtcNow, HealthInterval, exited, exitCode, Snapshot(logErrors, gate));
        if (startupMs is null && !exited)
        {
            problems = [.. problems, "Service did not report health within 30 s."];
        }

        var shutdown = "Process had already exited.";
        if (!exited)
        {
            // No graceful stop channel exists yet (IPC is not implemented); termination is forced and recorded as such.
            p.Kill(entireProcessTree: true);
            await p.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            shutdown = "Forced termination by Foundry (graceful stop requires IPC; not verified).";
        }

        p.WaitForExit();
        var perf = samples.Count == 0 ? null : new PerfSummary(
            samples.Count,
            Math.Round(samples.Skip(Math.Min(2, samples.Count - 1)).Average(s => s.Cpu), 2), // first samples include startup JIT
            Math.Round(samples.Max(s => s.Cpu), 2),
            Math.Round(samples.Max(s => s.Private) / 1048576.0, 1),
            Math.Round(samples.Max(s => s.WorkingSet) / 1048576.0, 1),
            io is null ? null : Math.Round(io.Value.ReadTransferCount / 1024.0, 1),
            io is null ? null : Math.Round(io.Value.WriteTransferCount / 1024.0, 1),
            Math.Round(lifetime, 1));

        await File.WriteAllTextAsync(Path.Combine(workDir, "service-console.log"), Snapshot(log, gate), ct).ConfigureAwait(false);
        return new RuntimeResult(
            problems.Count == 0 ? StepStatus.Passed : StepStatus.Failed,
            exe,
            pid,
            startupMs is null ? null : Math.Round(startupMs.Value),
            exited,
            exitCode,
            final?.Version,
            final?.Overall,
            final?.Components ?? [],
            problems,
            Snapshot(logErrors, gate),
            perf,
            shutdown);
    }

    internal static ServiceSnapshot? TryRead(string path)
    {
        try
        {
            return File.Exists(path) ? JsonSerializer.Deserialize(File.ReadAllText(path), FoundryJson.Default.ServiceSnapshot) : null;
        }
        catch (IOException)
        {
            return null; // being replaced; read again next poll
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static List<string> Snapshot(List<string> list, object gate)
    {
        lock (gate)
        {
            return [.. list];
        }
    }

    private static string Snapshot(StringBuilder sb, object gate)
    {
        lock (gate)
        {
            return sb.ToString();
        }
    }
}

/// <summary>Per-process I/O byte counters (Windows).</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct IoCounters
{
    public ulong ReadOperationCount;
    public ulong WriteOperationCount;
    public ulong OtherOperationCount;
    public ulong ReadTransferCount;
    public ulong WriteTransferCount;
    public ulong OtherTransferCount;
}

internal static partial class Io
{
    public static IoCounters? Read(Process p)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        try
        {
            return GetProcessIoCounters(p.Handle, out var c) ? c : null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessIoCounters(IntPtr process, out IoCounters counters);
}