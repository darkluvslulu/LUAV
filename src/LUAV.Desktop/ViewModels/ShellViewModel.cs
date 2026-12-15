using System.Collections.ObjectModel;

using CommunityToolkit.Mvvm.ComponentModel;

namespace LUAV.Desktop.ViewModels;

/// <summary>Navigation shell. Sections without an implementation show a planned-state page, never fake data.</summary>
internal sealed partial class ShellViewModel : ObservableObject
{
    public ShellViewModel(BuildInfo build, Services.ServiceClient? client = null)
    {
        ArgumentNullException.ThrowIfNull(build);
        Build = build;
        Sections =
        [
            new NavItem("Overview", "◎", new OverviewViewModel(build, client)),
            Planned("Protection", "◇", "Real-time protection", "M6", "Requires the detection pipeline (M6). One real sensor exists (process activity via ETW); its live status is on Overview, but nothing acts on its events yet."),
            Planned("Threats", "△", "Alerts and detections", "M3–M6", "Alerts are stored by the service; the connection exists but has no alert commands yet."),
            Planned("Scanning", "▢", "On-demand scanning", "M4", "A file scanner with an EICAR test rule exists in the engine. Starting scans from here needs scan commands (administrator role), which are not implemented."),
            Planned("Quarantine", "▣", "Isolated files", "M7", "Quarantine is not implemented."),
            Planned("Activity", "≋", "Process and system activity", "M6", "Process lineage is tracked inside the service; no viewer exists yet."),
            Planned("Network", "⌁", "Network visibility", "later", "No network sensor exists."),
            Planned("Intelligence", "✦", "Correlation and scoring", "M6", "The correlation and scoring engine is designed (ADR-0008) but not implemented."),
            Planned("Performance", "∿", "LUAV resource usage", "M3b", "Sensor baselines are measured (docs/performance); showing live resource usage here is not implemented."),
            Planned("Settings", "⚙", "Configuration", "M3", "Settings are stored by the service. The authenticated connection exists but only read-only status commands are enabled."),
        ];
        _selected = Sections[0];
    }

    public BuildInfo Build { get; }

    public ObservableCollection<NavItem> Sections { get; }

    [ObservableProperty]
    private NavItem _selected;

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