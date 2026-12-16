using LUAV.Contracts.Ipc;
using LUAV.Desktop.Services;
using LUAV.Desktop.ViewModels;

namespace LUAV.Tests.Windows;

[Trait("Category", "Unit")]
public sealed class DesktopSettingsTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("luav-desktop-settings-").FullName;

    private string PrefsPath => Path.Combine(_dir, "LUAV", "desktop-settings.json");

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Fact]
    public void Preferences_round_trip_and_missing_file_gives_defaults()
    {
        var store = new PreferencesStore(PrefsPath);
        Assert.Equal((DesktopPreferences.Default, (string?)null), store.Load());
        Assert.Null(store.Save(new DesktopPreferences(30)));
        Assert.Equal(30, store.Load().Value.RefreshSeconds);
        Assert.False(File.Exists(PrefsPath + ".tmp"));
    }

    [Fact]
    public void Corrupt_or_out_of_range_preferences_fall_back_to_defaults_with_a_reason()
    {
        var store = new PreferencesStore(PrefsPath);
        Directory.CreateDirectory(Path.GetDirectoryName(PrefsPath)!);
        File.WriteAllText(PrefsPath, "{ not json");
        var (value, problem) = store.Load();
        Assert.Equal(DesktopPreferences.Default, value);
        Assert.NotNull(problem);

        File.WriteAllText(PrefsPath, "{\"refreshSeconds\": 1}");
        Assert.Equal(DesktopPreferences.Default.RefreshSeconds, store.Load().Value.RefreshSeconds);
    }

    [Fact]
    public void Changing_refresh_saves_it_and_applies_it_immediately()
    {
        var store = new PreferencesStore(PrefsPath);
        TimeSpan? applied = null;
        var vm = new SettingsViewModel(new BuildInfo(), store, DesktopPreferences.Default, applyRefresh: t => applied = t);
        Assert.Null(applied); // loading the initial value neither saves nor applies
        Assert.False(File.Exists(PrefsPath));

        vm.SelectedRefresh = vm.RefreshChoices.Single(c => c.Seconds == 60);
        Assert.Equal(TimeSpan.FromSeconds(60), applied);
        Assert.Equal(60, store.Load().Value.RefreshSeconds);
        Assert.StartsWith("Saved", vm.PreferencesStatus, StringComparison.Ordinal);

        vm.ResetPreferencesCommand.Execute(null);
        Assert.Equal(TimeSpan.FromSeconds(5), applied);
        Assert.Equal(5, store.Load().Value.RefreshSeconds);
    }

    [Fact]
    public void Shell_starts_overview_with_the_saved_interval()
    {
        var store = new PreferencesStore(PrefsPath);
        store.Save(new DesktopPreferences(10));
        var shell = new ShellViewModel(new BuildInfo(), preferences: store);
        Assert.Equal(10, shell.Settings.SelectedRefresh.Seconds);
        Assert.Contains(shell.Sections, s => s.Title == "Settings" && !s.IsPlanned);
    }

    [Fact]
    public void Service_settings_are_shown_only_when_the_service_reported_them()
    {
        var vm = new SettingsViewModel(new BuildInfo(), new PreferencesStore(PrefsPath), DesktopPreferences.Default);
        vm.Apply(new ServiceQueryResult(ConnectionKind.NotRunning, "The LUAV service is installed but not running."), DateTimeOffset.Now);
        Assert.False(vm.HasServiceSettings);
        Assert.StartsWith("Unavailable", vm.ServiceStatus, StringComparison.Ordinal);

        vm.Apply(new ServiceQueryResult(ConnectionKind.Connected, "ok"), DateTimeOffset.Now);
        Assert.False(vm.HasServiceSettings);
        Assert.Contains("does not report its settings", vm.ServiceStatus, StringComparison.Ordinal);

        vm.Apply(new ServiceQueryResult(ConnectionKind.Connected, "ok", Settings:
        [
            new SettingDto("Sensors", "File activity", "On", "x"),
            new SettingDto("Sensors", "Network activity", "Off", "x"),
            new SettingDto("Storage", "Data folder", @"C:\ProgramData\LUAV", "x"),
        ]), DateTimeOffset.Now);
        Assert.True(vm.HasServiceSettings);
        Assert.Equal(["SENSORS", "STORAGE"], vm.ServiceGroups.Select(g => g.Name));
        Assert.Equal(2, vm.ServiceGroups[0].Items.Count);
    }

    [Fact]
    public void Service_settings_report_values_from_options_without_library_paths()
    {
        var o = new LUAV.Service.Hosting.LuavServiceOptions { CaptureCommandLine = false };
        o.Sensors.Network = false;
        o.Inspection.YaraLibraryPath = @"C:\Program Files\LUAV\yara_x_capi.dll";
        var s = LUAV.Service.Ipc.ServiceSettingsReport.From(o);
        Assert.Equal("Off", s.Single(x => x.Name == "Network activity").Value);
        Assert.Equal("Off", s.Single(x => x.Name == "Capture command lines").Value);
        Assert.Equal("Configured", s.Single(x => x.Name == "YARA-X").Value);
        Assert.DoesNotContain(s, x => x.Value.Contains("yara_x_capi", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(LUAV.Service.Ipc.IpcRole.Read, LUAV.Service.Ipc.IpcAuthorizer.RequiredRole(IpcCommand.GetSettings));
    }
}