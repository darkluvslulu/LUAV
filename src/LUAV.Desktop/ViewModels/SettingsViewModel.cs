using System.Collections.ObjectModel;
using System.Globalization;

using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

using LUAV.Contracts.Ipc;
using LUAV.Desktop.Services;

namespace LUAV.Desktop.ViewModels;

/// <summary>
/// Settings: desktop preferences the user can change (saved per user and applied immediately) and the service's
/// effective configuration, read live from the service. Service settings are administrator-managed and shown read-only;
/// the desktop never performs privileged changes.
/// </summary>
internal sealed partial class SettingsViewModel : ObservableObject
{
    private readonly ServiceClient? _client;
    private readonly PreferencesStore _store;
    private readonly Action<TimeSpan>? _applyRefresh;
    private readonly bool _loading; // true only while the constructor sets the initial value (no save)

    public SettingsViewModel(BuildInfo build, PreferencesStore store, DesktopPreferences initial, ServiceClient? client = null, Action<TimeSpan>? applyRefresh = null, string? loadProblem = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(initial);
        Build = build;
        _store = store;
        _client = client;
        _applyRefresh = applyRefresh;
        _loading = true;
        SelectedRefresh = RefreshChoices.First(c => c.Seconds == initial.Normalized().RefreshSeconds);
        _loading = false;
        PreferencesStatus = loadProblem ?? $"Stored in {store.FilePath}";
        ServiceStatus = client is null ? "Not connected: this build has no service client." : "Not loaded yet.";
    }

    public BuildInfo Build { get; }

    public IReadOnlyList<RefreshChoice> RefreshChoices { get; } = [.. DesktopPreferences.RefreshChoices.Select(s => new RefreshChoice(s))];

    [ObservableProperty]
    private RefreshChoice _selectedRefresh = null!;

    [ObservableProperty]
    private string _preferencesStatus = string.Empty;

    [ObservableProperty]
    private string _serviceStatus = string.Empty;

    [ObservableProperty]
    private bool _hasServiceSettings;

    public ObservableCollection<SettingGroup> ServiceGroups { get; } = [];

    partial void OnSelectedRefreshChanged(RefreshChoice value)
    {
        if (_loading || value is null)
        {
            return;
        }

        var error = _store.Save(new DesktopPreferences(value.Seconds));
        if (error is null)
        {
            _applyRefresh?.Invoke(TimeSpan.FromSeconds(value.Seconds));
            PreferencesStatus = $"Saved. Status now refreshes every {value.Label.ToLowerInvariant()}.";
        }
        else
        {
            PreferencesStatus = $"Not saved: {error}";
        }
    }

    [RelayCommand]
    private void ResetPreferences() => SelectedRefresh = RefreshChoices.First(c => c.Seconds == DesktopPreferences.Default.RefreshSeconds);

    [RelayCommand]
    public async Task LoadServiceSettingsAsync()
    {
        if (_client is null)
        {
            return;
        }

        ServiceStatus = "Loading…";
        var result = await Task.Run(() => _client.QueryAsync(CancellationToken.None)).ConfigureAwait(true);
        Apply(result, DateTimeOffset.Now);
    }

    internal void Apply(ServiceQueryResult result, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(result);
        ServiceGroups.Clear();
        if (result.Kind is not (ConnectionKind.Connected or ConnectionKind.DevelopmentUnverified))
        {
            HasServiceSettings = false;
            ServiceStatus = $"Unavailable: {result.Detail}";
            return;
        }

        if (result.Settings is not { Count: > 0 } settings)
        {
            HasServiceSettings = false;
            ServiceStatus = "Connected, but this service version does not report its settings. Reinstall the service from the current build.";
            return;
        }

        foreach (var g in settings.GroupBy(s => s.Group))
        {
            ServiceGroups.Add(new SettingGroup(g.Key.ToUpperInvariant(), [.. g]));
        }

        HasServiceSettings = true;
        var unverified = result.Kind == ConnectionKind.DevelopmentUnverified ? " (development service, identity not verified)" : string.Empty;
        ServiceStatus = string.Create(CultureInfo.InvariantCulture, $"Read from the running service{unverified} at {now:HH:mm:ss}. Changing these needs an administrator; the app cannot change them.");
    }
}

internal sealed record RefreshChoice(int Seconds)
{
    public string Label => Seconds < 60 ? $"{Seconds} seconds" : "1 minute";

    public override string ToString() => Label;
}

internal sealed record SettingGroup(string Name, IReadOnlyList<SettingDto> Items);