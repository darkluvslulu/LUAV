namespace LUAV.Foundry;

/// <summary>Runs a cycle when watched sources change, debounced so a burst of saves triggers one cycle.</summary>
internal static class Watcher
{
    private static readonly TimeSpan Debounce = TimeSpan.FromSeconds(2);

    public static async Task RunAsync(string root, Func<Task<int>> runCycle, CancellationToken ct)
    {
        var signal = new SemaphoreSlim(0);
        var lastEvent = DateTime.UtcNow;
        using var watcher = new FileSystemWatcher(root) { IncludeSubdirectories = true, NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.DirectoryName };
        void OnChange(object s, FileSystemEventArgs e)
        {
            var rel = ChangeDetector.Relative(root, e.FullPath);
            if (ChangeDetector.IsWatched(rel))
            {
                lastEvent = DateTime.UtcNow;
                signal.Release();
            }
        }

        watcher.Changed += OnChange;
        watcher.Created += OnChange;
        watcher.Deleted += OnChange;
        watcher.Renamed += (s, e) => OnChange(s, e);
        watcher.Error += (_, e) => Console.WriteLine($"watch: watcher error ({e.GetException().Message}); the next cycle compares content hashes, so no change is missed.");
        watcher.EnableRaisingEvents = true;

        Console.WriteLine("watch: initial cycle");
        await runCycle().ConfigureAwait(false);
        Console.WriteLine("watch: waiting for changes (Ctrl+C to stop)");
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await signal.WaitAsync(ct).ConfigureAwait(false);
                while (DateTime.UtcNow - lastEvent < Debounce)
                {
                    await Task.Delay(Debounce, ct).ConfigureAwait(false);
                }

                while (signal.CurrentCount > 0)
                {
                    await signal.WaitAsync(ct).ConfigureAwait(false);
                }

                await runCycle().ConfigureAwait(false);
                Console.WriteLine("watch: waiting for changes (Ctrl+C to stop)");
            }
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("watch: stopped");
        }
    }
}