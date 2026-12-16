namespace LUAV.Intelligence.Correlation;

/// <summary>
/// Seams for M9 ransomware validation. M6 only collects the evidence (rates, renames, lineage); these components do
/// not exist yet and are reported as not implemented, never simulated.
/// </summary>
public interface ICanaryObserver
{
    /// <summary>Whether a path is a LUAV canary file.</summary>
    bool IsCanary(string path);
}

/// <summary>Format-aware check that a written file is still a valid instance of its declared type (M9).</summary>
public interface IFormatValidator
{
    /// <summary>True if the file still parses as its extension's format; null when the format is not supported.</summary>
    bool? StillValid(string path, CancellationToken ct);
}

/// <summary>Known network indicators held locally (no lookups, no DNS). Optional.</summary>
public interface INetworkIndicators
{
    /// <summary>A description if the address is a known indicator, else null.</summary>
    string? Match(System.Net.IPAddress address);
}

/// <summary>A local, reviewed list of IP indicators (one address per line, '#' comments, optional TAB description).</summary>
public sealed class NetworkIndicatorList : INetworkIndicators
{
    private readonly Dictionary<System.Net.IPAddress, string> _entries = [];

    /// <summary>Loads entries; returns problems by line.</summary>
    public IReadOnlyList<string> Load(IEnumerable<string> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);
        var problems = new List<string>();
        var n = 0;
        foreach (var raw in lines)
        {
            n++;
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            var parts = line.Split('\t', 2);
            if (!System.Net.IPAddress.TryParse(parts[0], out var ip))
            {
                problems.Add($"line {n}: not an IP address.");
                continue;
            }

            _entries[ip] = parts.Length > 1 ? parts[1] : "listed indicator";
        }

        return problems;
    }

    /// <inheritdoc />
    public string? Match(System.Net.IPAddress address) => _entries.GetValueOrDefault(address);
}