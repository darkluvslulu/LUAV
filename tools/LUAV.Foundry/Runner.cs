using System.Diagnostics;
using System.Text.Json.Serialization;

namespace LUAV.Foundry;

internal static class Repository
{
    public static string? FindRoot(string start)
    {
        for (var dir = new DirectoryInfo(start); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "LUAV.slnx")))
            {
                return dir.FullName;
            }
        }

        return null;
    }
}

internal static class Runner
{
    public static async Task<GateResult> RunAsync(Gate gate, string root)
    {
        var capture = gate.FailIfOutputContains is not null;
        var psi = new ProcessStartInfo("dotnet") { WorkingDirectory = root, UseShellExecute = false, RedirectStandardOutput = capture };
        foreach (var a in gate.Arguments)
        {
            psi.ArgumentList.Add(a);
        }

        var sw = Stopwatch.StartNew();
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start dotnet.");
        var output = capture ? await p.StandardOutput.ReadToEndAsync().ConfigureAwait(false) : string.Empty;
        await p.WaitForExitAsync().ConfigureAwait(false);
        sw.Stop();
        if (capture)
        {
            Console.Write(output);
        }

        var found = capture && output.Contains(gate.FailIfOutputContains!, StringComparison.OrdinalIgnoreCase);
        return new GateResult(gate.Name, p.ExitCode == 0 && !found ? GateStatus.Passed : GateStatus.Failed, p.ExitCode, sw.Elapsed.TotalSeconds, "dotnet " + string.Join(' ', gate.Arguments));
    }

    public static async Task<string> GitCommitAsync(string root)
    {
        try
        {
            var psi = new ProcessStartInfo("git") { WorkingDirectory = root, UseShellExecute = false, RedirectStandardOutput = true };
            psi.ArgumentList.Add("rev-parse");
            psi.ArgumentList.Add("--short");
            psi.ArgumentList.Add("HEAD");
            using var p = Process.Start(psi);
            if (p is null)
            {
                return "unknown";
            }

            var output = await p.StandardOutput.ReadToEndAsync().ConfigureAwait(false);
            await p.WaitForExitAsync().ConfigureAwait(false);
            return p.ExitCode == 0 ? output.Trim() : "unknown";
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return "unknown (git not found)";
        }
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, UseStringEnumConverter = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(FoundryRun))]
internal sealed partial class FoundryJson : JsonSerializerContext;