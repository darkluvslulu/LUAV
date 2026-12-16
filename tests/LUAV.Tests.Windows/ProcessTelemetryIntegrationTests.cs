using System.Diagnostics;
using System.Security.Principal;

using LUAV.Core.Lineage;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers;
using LUAV.Sensor.Providers.Etw;
using LUAV.Windows.Paths;
using LUAV.Windows.Processes;
using LUAV.Windows.Security;

namespace LUAV.Tests.Windows;

/// <summary>Starts a harmless, controlled child process: ping to loopback, no window.</summary>
internal static class ControlledProcess
{
    public const string Marker = "127.0.0.1";

    public static Process Start(int pings = 30)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "PING.EXE")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
        psi.ArgumentList.Add("-n");
        psi.ArgumentList.Add(pings.ToString(System.Globalization.CultureInfo.InvariantCulture));
        psi.ArgumentList.Add(Marker);
        return Process.Start(psi)!;
    }

    public static DateTimeOffset StartTimeUtc(Process p) => new(p.StartTime.ToUniversalTime(), TimeSpan.Zero);
}

/// <summary>Real Windows process inspection against controlled child processes (no administrator rights needed).</summary>
public sealed class ProcessInspectorTests
{
    [Fact]
    public void Reads_command_line_and_user_of_verified_instance()
    {
        using var p = ControlledProcess.Start();
        try
        {
            var r = ProcessInspector.Inspect(p.Id, ControlledProcess.StartTimeUtc(p));
            Assert.Equal(EnrichmentStatus.Complete, r.Status);
            Assert.Contains(ControlledProcess.Marker, r.CommandLine, StringComparison.Ordinal);
            Assert.EndsWith(@"\PING.EXE", r.ImagePath, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(WindowsIdentity.GetCurrent().User!.Value, r.UserSid);
            Assert.True(ProcessInspector.Matches(r.CreationTime!.Value, ControlledProcess.StartTimeUtc(p)));
        }
        finally
        {
            p.Kill();
        }
    }

    [Fact]
    public void Wrong_start_time_is_identity_mismatch_and_attaches_nothing()
    {
        using var p = ControlledProcess.Start();
        try
        {
            var r = ProcessInspector.Inspect(p.Id, ControlledProcess.StartTimeUtc(p).AddSeconds(-5));
            Assert.Equal(EnrichmentStatus.IdentityMismatch, r.Status);
            Assert.Null(r.CommandLine);
            Assert.Null(r.UserSid);
        }
        finally
        {
            p.Kill();
        }
    }

    [Fact]
    public void Exited_process_is_reported_without_fields()
    {
        using var p = ControlledProcess.Start(pings: 1);
        var start = ControlledProcess.StartTimeUtc(p);
        var pid = p.Id;
        p.WaitForExit();
        p.Dispose(); // release our handle so the process object can go away

        var r = ProcessInspector.Inspect(pid, start);
        // The PID may already have been reused by an unrelated process; either way nothing is attached.
        Assert.Contains(r.Status, new[] { EnrichmentStatus.ProcessExited, EnrichmentStatus.IdentityMismatch });
        Assert.Null(r.CommandLine);
        Assert.Null(r.UserSid);
    }

    [Fact]
    public void Command_line_is_not_read_when_disabled()
    {
        using var p = ControlledProcess.Start();
        try
        {
            var r = ProcessInspector.Inspect(p.Id, ControlledProcess.StartTimeUtc(p), readCommandLine: false);
            Assert.Equal(EnrichmentStatus.Complete, r.Status);
            Assert.Null(r.CommandLine);
            Assert.NotNull(r.UserSid);
        }
        finally
        {
            p.Kill();
        }
    }

    [Fact]
    public void Protected_system_process_does_not_throw() =>
        Assert.NotNull(ProcessInspector.Inspect(4, DateTimeOffset.UnixEpoch)); // System: denied or mismatch, never an exception
}

[Trait("Category", "Security")]
public sealed class RestrictedCapabilityTests
{
    [Fact]
    public void Every_restricted_capability_is_explicitly_unavailable_with_requirements()
    {
        var all = RestrictedCapabilities.Evaluate();
        Assert.Equal(["am-ppl", "elam", "etw-ti", "wesp"], all.Select(c => c.Id).Order(StringComparer.Ordinal));
        Assert.All(all, c =>
        {
            Assert.Equal(CapabilityAvailability.Unavailable, c.Availability);
            Assert.NotEmpty(c.EligibilityRequirements);
            Assert.NotEmpty(c.MissingPrerequisites);
            Assert.NotEmpty(c.Limitations);
            Assert.False(string.IsNullOrWhiteSpace(c.CurrentStatus));
        });
    }

    [Fact]
    public void Protection_level_is_actually_checked()
    {
        Assert.False(ProcessProtection.IsCurrentProcessProtected());
        Assert.Contains("not a protected process", RestrictedCapabilities.Evaluate().Single(c => c.Id == "am-ppl").CurrentStatus, StringComparison.Ordinal);
    }

    [Fact]
    public void Restricted_capabilities_appear_as_unavailable_health_components()
    {
        var components = new RestrictedCapabilityHealth().CheckHealth(DateTimeOffset.UtcNow).ToList();
        Assert.Equal(4, components.Count);
        Assert.All(components, c => Assert.Equal(LUAV.Domain.Health.HealthStatus.Unavailable, c.Status));
    }
}

/// <summary>
/// Live ETW: real Kernel-Process events for a controlled child process. Requires administrator rights and is
/// skipped, with that reason, otherwise.
/// </summary>
[Trait("RequiresAdmin", "true")]
[Trait("Category", "Regression")] // caught the EventsLost-after-stop and missing start ImageName defects
public sealed class LiveKernelProcessTests
{
    [Fact]
    public async Task Receives_real_start_and_stop_of_a_controlled_process_with_identity_lineage_and_health()
    {
        Assert.SkipUnless(ProcessPrivileges.IsElevated(), "Requires an elevated (administrator) test run: the Kernel-Process ETW session needs administrator rights.");

        var source = new EtwProcessEventSource(new EtwProcessSourceOptions { SessionName = "LUAV-Test-Process" }, paths: new DevicePathConverter());
        var lineage = new ProcessLineageTracker();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        Process? child = null;
        ProcessEvent? started = null;
        ProcessEvent? stopped = null;
        var sawStop = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var self = Environment.ProcessId;

        var reader = Task.Run(
            async () =>
            {
                await foreach (var e in source.ReadEventsAsync(cts.Token))
                {
                    lineage.Apply(e);
                    if (child is null || e is not ProcessEvent pe || pe.Process?.ProcessId != child.Id)
                    {
                        continue;
                    }

                    if (pe.Action == EventAction.ProcessStart)
                    {
                        started = pe;
                    }
                    else
                    {
                        stopped = pe;
                        sawStop.TrySetResult(); // keep reading: leaving the loop would stop the sensor
                    }
                }
            },
            cts.Token);

        Assert.True(SpinWait.SpinUntil(() => source.GetHealth().State == SensorHealthState.Healthy, TimeSpan.FromSeconds(15)), source.GetHealth().Reason);
        child = ControlledProcess.Start(pings: 2);
        var childStart = ControlledProcess.StartTimeUtc(child);
        await sawStop.Task.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        Assert.NotNull(started);
        Assert.NotNull(stopped);
        Assert.True(ProcessInspector.Matches(started.Process!.Value.StartTime!.Value, childStart), "event start time must match the real process");
        Assert.NotNull(started.Process.Value.SequenceNumber);
        Assert.Equal(started.Process.Value.SequenceNumber, stopped.Process!.Value.SequenceNumber);
        Assert.Equal(self, started.Parent?.ProcessId);
        Assert.EndsWith(@"\PING.EXE", started.ImagePath, StringComparison.OrdinalIgnoreCase);
        Assert.Matches("^[A-Za-z]:\\\\", started.ImagePath!);
        Assert.Equal(EnrichmentStatus.Complete, started.Enrichment);
        Assert.Contains(ControlledProcess.Marker, started.CommandLine, StringComparison.Ordinal);
        Assert.Equal(WindowsIdentity.GetCurrent().User!.Value, started.UserSid);
        Assert.NotNull(started.SessionId);

        Assert.True(SpinWait.SpinUntil(() => source.GetHealth().Reason is null || !source.GetHealth().Reason!.Contains("self-test not yet", StringComparison.Ordinal), TimeSpan.FromSeconds(15)));
        var health = source.GetHealth();
        Assert.Equal(SensorHealthState.Healthy, health.State);
        Assert.NotNull(health.Metrics.Lost); // ETW loss is reported (normally 0), not unknown

        await cts.CancelAsync();
        try
        {
            await reader;
        }
        catch (OperationCanceledException)
        {
        }

        Assert.True(SpinWait.SpinUntil(() => source.GetHealth().State == SensorHealthState.Stopped, TimeSpan.FromSeconds(15)), "consumer stopped => sensor reports Stopped");
    }
}