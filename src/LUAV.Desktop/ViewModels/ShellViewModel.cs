using System.Collections.ObjectModel;

using CommunityToolkit.Mvvm.ComponentModel;

namespace LUAV.Desktop.ViewModels;

/// <summary>Navigation shell. Sections without an implementation show a planned-state page, never fake data.</summary>
internal sealed partial class ShellViewModel : ObservableObject
{
    public ShellViewModel(BuildInfo build, Services.ServiceClient? client = null, Services.PreferencesStore? preferences = null)
    {
        ArgumentNullException.ThrowIfNull(build);
        Build = build;
        var store = preferences ?? Services.PreferencesStore.ForCurrentUser();
        var (prefs, problem) = store.Load();
        var overview = new OverviewViewModel(build, client, TimeSpan.FromSeconds(prefs.RefreshSeconds));
        Settings = new SettingsViewModel(build, store, prefs, client, overview.SetRefreshInterval, problem);
        Sections =
        [
            new NavItem("Overview", "◎", overview),
            Planned("Protection", "◇", "Real-time protection", "M7", "Nothing is blocked or contained yet. Sensors and correlation run in the service (see Overview); graduated response is planned for M7."),
            Planned("Threats", "△", "Alerts and detections", "next", "The service saves intelligence alerts, but the connection has no alert commands yet, so they cannot be shown here."),
            Planned("Scanning", "▢", "On-demand scanning", "next", "The static inspection engine runs in the service. Starting scans from here needs scan commands (administrator role), which are not implemented."),
            Planned("Quarantine", "▣", "Isolated files", "M7", "Quarantine is not implemented."),
            Planned("Activity", "≋", "Process and system activity", "next", "Process lineage and activity are tracked inside the service; no viewer exists yet."),
            Planned("Network", "⌁", "Network visibility", "later", "A network sensor records TCP connections (IP and port only, no DNS); no viewer exists yet."),
            Planned("Intelligence", "✦", "Correlation and scoring", "next", "The correlation engine runs in the service (ADR-0021). Viewing its alerts and timelines here needs alert commands, which are not implemented."),
            Planned("Performance", "∿", "LUAV resource usage", "M3b", "Sensor baselines are measured (docs/performance); showing live resource usage here is not implemented."),
            new NavItem("Settings", "⚙", Settings),
        ];
        _selected = Sections[0];
    }

    public BuildInfo Build { get; }

    public SettingsViewModel Settings { get; }

    public ObservableCollection<NavItem> Sections { get; }

    [ObservableProperty]
    private NavItem _selected;

    // Service settings are read when the page is opened, so they reflect the service as it runs now.
    partial void OnSelectedChanged(NavItem value)
    {
        if (value?.Page is SettingsViewModel settings)
        {
            _ = settings.LoadServiceSettingsAsync();
        }
    }

    private static NavItem Planned(string title, string glyph, string subtitle, string milestone, string detail) =>
        new(title, glyph, new PlannedSectionViewModel(title, subtitle, milestone, detail));
}

/// <summary>A navigation entry.</summary>
internal sealed record NavItem(string Title, string Glyph, object Page)
{
    public bool IsPlanned => Page is PlannedSectionViewModel;
}

/// <summary>A section that is not implemented yet.</summary>
internal sealed record PlannedSectionViewModel(string Title, string Subtitle, string Milestone, string Detail)
{
    public string Badge => $"Not implemented · planned {Milestone}";
}