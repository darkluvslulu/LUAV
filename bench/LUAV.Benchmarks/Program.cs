// Telemetry micro-benchmarks. Run: dotnet run -c Release --project bench/LUAV.Benchmarks -- --filter *
using System.Diagnostics;

using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Running;

using LUAV.Core.Sensors;
using LUAV.Domain.Telemetry;
using LUAV.Sensor.Contracts;
using LUAV.Sensor.Providers.Etw;
using LUAV.Windows.Processes;

BenchmarkSwitcher.FromAssembly(typeof(LUAV.Benchmarks.TelemetryBenchmarks).Assembly).Run(args);

namespace LUAV.Benchmarks
{
    /// <summary>Normalisation, pipeline throughput and live-process inspection cost.</summary>
    [MemoryDiagnoser]
    [ShortRunJob]
    public class TelemetryBenchmarks
    {
        private static readonly DateTimeOffset T = DateTimeOffset.UtcNow;
        private readonly KernelProcessNormalizer _normalizer = new();
        private readonly KernelProcessRecord _start = new(1, T, 4242, 99, T, 4, 1, 1, @"C:\Windows\System32\cmd.exe");
        private readonly EventEnvelope _envelope = new("bench", 1, T);
        private int _selfPid;
        private DateTimeOffset _selfStart;

        [GlobalSetup]
        public void Setup()
        {
            using var self = Process.GetCurrentProcess();
            _selfPid = self.Id;
            _selfStart = new DateTimeOffset(self.StartTime.ToUniversalTime(), TimeSpan.Zero);
        }

        [Benchmark(Description = "Normalise one Kernel-Process start record")]
        public SensorEvent? Normalize() => _normalizer.Normalize(_start, _envelope);

        [Benchmark(Description = "Pipeline: offer + normalise + validate + deliver 10,000 events", OperationsPerInvoke = 10_000)]
        public async Task<int> Pipeline10k()
        {
            var health = new SensorHealthMonitor("bench");
            health.MarkRunning();
            var pipeline = new EventPipeline<KernelProcessRecord>("bench", _normalizer, health, 16_384);
            for (var i = 0; i < 10_000; i++)
            {
                pipeline.Offer(_start);
            }

            pipeline.Complete();
            var n = 0;
            await foreach (var _ in pipeline.ReadAllAsync(CancellationToken.None))
            {
                n++;
            }

            return n;
        }

        [Benchmark(Description = "Inspect live process (identity check + command line + user SID)")]
        public ProcessInspection InspectSelf() => ProcessInspector.Inspect(_selfPid, _selfStart);
    }
}