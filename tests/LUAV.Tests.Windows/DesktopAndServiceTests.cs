using LUAV.Desktop.ViewModels;
using LUAV.Service.Hosting;
using LUAV.Windows.Security;

namespace LUAV.Tests.Windows;

public sealed class DesktopShellTests
{
    private readonly ShellViewModel _shell = new(new BuildInfo(), preferences: new LUAV.Desktop.Services.PreferencesStore(Path.Combine(Path.GetTempPath(), $"luav-prefs-{Guid.NewGuid():N}.json")));

    [Fact]
    public void Has_the_ten_approved_sections_in_order() =>
        Assert.Equal(
            ["Overview", "Protection", "Threats", "Scanning", "Quarantine", "Activity", "Network", "Intelligence", "Performance", "Settings"],
            _shell.Sections.Select(s => s.Title));

    [Fact]
    public void Every_section_except_overview_and_settings_is_marked_not_implemented() =>
        Assert.All(_shell.Sections.Where(s => s.Title is not ("Overview" or "Settings")), s =>
        {
            Assert.True(s.IsPlanned);
            Assert.StartsWith("Not implemented", ((PlannedSectionViewModel)s.Page).Badge, StringComparison.Ordinal);
        });

    [Fact]
    public void Overview_never_claims_protection()
    {
        var overview = Assert.IsType<OverviewViewModel>(_shell.Sections[0].Page);
        Assert.Equal("Not protecting", overview.ProtectionHeadline);
        // Without a service client nothing has been received, so no health is shown.
        Assert.False(overview.HasServiceData);
        Assert.Empty(overview.Components);
        Assert.Empty(overview.Sensors);
    }
}

[Trait("Category", "Security")]
public sealed class ServiceOptionsTests
{
    private readonly LuavServiceOptionsValidator _v = new();

    [Fact]
    public void Defaults_are_valid() => Assert.True(_v.Validate(null, new LuavServiceOptions()).Succeeded);

    [Theory]
    [InlineData("relative", 30)]
    [InlineData(@"C:\data", 1)]
    [InlineData(@"C:\data", 99999)]
    public void Invalid_values_fail(string dir, int interval) =>
        Assert.True(_v.Validate(null, new LuavServiceOptions { DataDirectory = dir, HealthIntervalSeconds = interval }).Failed);

    [Theory]
    [InlineData("")]
    [InlineData(@"LUAV\Control")]
    [InlineData("../pipe")]
    [InlineData("LUAV Control")]
    public void Invalid_pipe_names_fail(string name) =>
        Assert.True(_v.Validate(null, new LuavServiceOptions { ControlPipeName = name }).Failed);

    [Fact]
    public void Pipe_name_defaults_to_the_name_the_desktop_uses() =>
        Assert.Equal(LUAV.Contracts.Ipc.IpcProtocol.PipeName, new LuavServiceOptions().ControlPipeName);

    [Fact]
    public void Environment_variables_are_expanded() =>
        Assert.DoesNotContain("%", new LuavServiceOptions().ResolvedDataDirectory, StringComparison.Ordinal);
}

public sealed class ProcessPrivilegesTests
{
    [Fact]
    public void LocalSystem_implies_elevated()
    {
        // Tests run both elevated and not, so no fixed value is asserted; the invariant must hold either way.
        Assert.True(!ProcessPrivileges.IsLocalSystem() || ProcessPrivileges.IsElevated());
    }
}