using LUAV.Desktop.ViewModels;
using LUAV.Service.Hosting;
using LUAV.Windows.Security;

namespace LUAV.Tests.Windows;

public sealed class DesktopShellTests
{
    private readonly ShellViewModel _shell = new(new BuildInfo());

    [Fact]
    public void Has_the_ten_approved_sections_in_order() =>
        Assert.Equal(
            ["Overview", "Protection", "Threats", "Scanning", "Quarantine", "Activity", "Network", "Intelligence", "Performance", "Settings"],
            _shell.Sections.Select(s => s.Title));

    [Fact]
    public void Every_section_except_overview_is_marked_not_implemented() =>
        Assert.All(_shell.Sections.Skip(1), s =>
        {
            Assert.True(s.IsPlanned);
            Assert.StartsWith("Not implemented", ((PlannedSectionViewModel)s.Page).Badge, StringComparison.Ordinal);
        });

    [Fact]
    public void Overview_never_claims_protection()
    {
        var overview = Assert.IsType<OverviewViewModel>(_shell.Sections[0].Page);
        Assert.Equal("Not protecting", overview.ProtectionHeadline);
        Assert.Equal("Not available", overview.ConnectionState);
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