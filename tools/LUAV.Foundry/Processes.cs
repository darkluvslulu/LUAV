using System.Diagnostics;
using System.Text;

namespace LUAV.Foundry;

/// <summary>Outcome of a child process. <see cref="ExitCode"/> is null when it never started or was killed on timeout.</summary>
internal sealed record ProcessOutcome(int? ExitCode, string Output, double Seconds, bool TimedOut, string? StartError);

/// <summary>Runs a process to completion, capturing stdout and stderr together.</summary>
internal static class ProcessRunner
{
    public static async Task<ProcessOutcome> RunAsync(
        string file, IEnumerable<string> args, string workingDirectory, TimeSpan timeout, bool echo, CancellationToken ct,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        var psi = new ProcessStartInfo(file)
        {
            WorkingDirectory = workingDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        foreach (var (k, v) in environment ?? new Dictionary<string, string>())
        {
            psi.Environment[k] = v;
        }

        var output = new StringBuilder();
        var gate = new object();
        void OnLine(object? s, DataReceivedEventArgs e)
        {
            if (e.Data is null)
            {
                return;
            }

            lock (gate)
            {
                output.AppendLine(e.Data);
            }

            if (echo)
            {
                Console.WriteLine(e.Data);
            }
        }

        var sw = Stopwatch.StartNew();
        using var p = new Process { StartInfo = psi };
        p.OutputDataReceived += OnLine;
        p.ErrorDataReceived += OnLine;
        try
        {
            p.Start();
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            return new ProcessOutcome(null, string.Empty, 0, false, ex.Message);
        }

        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);
        var timedOut = false;
        try
        {
            await p.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            timedOut = !ct.IsCancellationRequested;
            p.Kill(entireProcessTree: true);
            await p.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
        }

        p.WaitForExit(); // flush async output handlers
        sw.Stop();
        string text;
        lock (gate)
        {
            text = output.ToString();
        }

        return new ProcessOutcome(timedOut ? null : p.ExitCode, text, sw.Elapsed.TotalSeconds, timedOut, null);
    }
}