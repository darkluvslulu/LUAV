using System.Text.Json;
using System.Text.Json.Serialization;

namespace LUAV.Desktop.Services;

/// <summary>Per-user desktop preferences. Not security settings: those belong to the service and an administrator.</summary>
/// <param name="RefreshSeconds">How often the app asks the service for status.</param>
internal sealed record DesktopPreferences(int RefreshSeconds = 5)
{
    /// <summary>Allowed refresh intervals in seconds.</summary>
    public static readonly IReadOnlyList<int> RefreshChoices = [2, 5, 10, 30, 60];

    /// <summary>Defaults.</summary>
    public static DesktopPreferences Default { get; } = new();

    /// <summary>A copy with any out-of-range value replaced by its default.</summary>
    public DesktopPreferences Normalized() => RefreshChoices.Contains(RefreshSeconds) ? this : this with { RefreshSeconds = Default.RefreshSeconds };
}

/// <summary>Loads and saves <see cref="DesktopPreferences"/> as JSON in the user's local application data.</summary>
internal sealed class PreferencesStore(string path)
{
    /// <summary>The store for the signed-in user (<c>%LOCALAPPDATA%\LUAV\desktop-settings.json</c>).</summary>
    public static PreferencesStore ForCurrentUser() =>
        new(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LUAV", "desktop-settings.json"));

    /// <summary>File location.</summary>
    public string FilePath { get; } = path;

    /// <summary>The saved preferences, or defaults (with the reason) when the file is missing or unreadable.</summary>
    public (DesktopPreferences Value, string? Problem) Load()
    {
        try
        {
            if (!File.Exists(FilePath))
            {
                return (DesktopPreferences.Default, null);
            }

            var p = JsonSerializer.Deserialize(File.ReadAllBytes(FilePath), PreferencesJson.Default.DesktopPreferences);
            return p is null ? (DesktopPreferences.Default, "Saved preferences were empty; using defaults.") : (p.Normalized(), null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return (DesktopPreferences.Default, $"Could not read saved preferences ({ex.Message}); using defaults.");
        }
    }

    /// <summary>Saves atomically (temp file then replace). Returns an error message, or null on success.</summary>
    public string? Save(DesktopPreferences preferences)
    {
        ArgumentNullException.ThrowIfNull(preferences);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            var temp = FilePath + ".tmp";
            File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(preferences.Normalized(), PreferencesJson.Default.DesktopPreferences));
            File.Move(temp, FilePath, overwrite: true);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return ex.Message;
        }
    }
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true)]
[JsonSerializable(typeof(DesktopPreferences))]
internal sealed partial class PreferencesJson : JsonSerializerContext;