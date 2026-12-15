using System.Collections.ObjectModel;

using CommunityToolkit.Mvvm.ComponentModel;

namespace LUAV.Desktop.ViewModels;

/// <summary>Navigation shell. Sections without an implementation show a planned-state page, never fake data.</summary>
internal sealed partial class ShellViewModel : ObservableObject
{
    public ShellViewModel(BuildInfo build)
    {
        ArgumentNullException.ThrowIfNull(build);
        Build = build;
        Sections =
        [
            new NavItem("Overview", "◎", new OverviewViewModel(build)),
            Planned("Protection", "◇", "Real-time protection", "M6", "Requires the service connection (M3) and the detection pipeline (M6). One real sensor exists (process activity via ETW) but nothing acts on its events yet."),
            Planned("Threats", "△", "Alerts and detections", "M3–M6", "Alerts are stored by the service, but there is no connection to show them here yet."),
            Planned("Scanning", "▢", "On-demand scanning", "M4", "A file scanner with an EICAR test rule exists in the engine. Starting scans from here needs the service connection (M3) and scan commands (M4)."),
            Planned("Quarantine", "▣", "Isolated files", "M7", "Quarantine is not implemented."),
            Planned("Activity", "≋", "Process and system activity", "M6", "Process lineage is tracked inside the service; no viewer exists yet."),
            Planned("Network", "⌁", "Network visibility", "later", "No network sensor exists."),
            Planned("Intelligence", "✦", "Correlation and scoring", "M6", "The correlation and scoring engine is designed (ADR-0008) but not implemented."),
            Planned("Performance", "∿", "LUAV resource usage", "M2+", "Not measured yet. Benchmarks and resource sampling come before any performance claims."),
            Planned("Settings", "⚙", "Configuration", "M3", "Settings are stored by the service; editing them needs the authenticated service connection (M3)."),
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