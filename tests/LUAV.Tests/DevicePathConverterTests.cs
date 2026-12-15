using LUAV.Sensor.Providers.Paths;

namespace LUAV.Tests;

public sealed class DevicePathConverterTests
{
    private static readonly Dictionary<string, string> Map = new(StringComparer.OrdinalIgnoreCase)
    {
        [@"\Device\HarddiskVolume1"] = "D:",
        [@"\Device\HarddiskVolume3"] = "C:",
    };

    [Fact]
    public void Converts_known_device()
    {
        var c = new DevicePathConverter(() => Map);
        Assert.Equal(@"C:\Windows\System32\cmd.exe", c.Convert(@"\Device\HarddiskVolume3\Windows\System32\cmd.exe"));
    }

    [Fact]
    public void Does_not_match_partial_volume_number()
    {
        var c = new DevicePathConverter(() => Map);
        var path = @"\Device\HarddiskVolume10\x.exe";
        Assert.Equal(path, c.Convert(path));
    }

    [Fact]
    public void Non_device_paths_unchanged() =>
        Assert.Equal(@"C:\a.exe", new DevicePathConverter(() => Map).Convert(@"C:\a.exe"));

    [Fact]
    public void Reloads_map_once_for_unknown_device()
    {
        var loads = 0;
        var c = new DevicePathConverter(() =>
        {
            loads++;
            return loads == 1
                ? new Dictionary<string, string>()
                : new Dictionary<string, string> { [@"\Device\HarddiskVolume9"] = "E:" };
        });

        Assert.Equal(@"E:\f.txt", c.Convert(@"\Device\HarddiskVolume9\f.txt"));
        Assert.Equal(2, loads);
    }

    [Fact]
    public void System_map_contains_system_drive()
    {
        // Real OS query: the drive Windows is installed on must map to an NT device.
        var systemDrive = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows))![..2];
        var map = DevicePathConverter.LoadSystemMap();
        var device = Assert.Single(map, kv => string.Equals(kv.Value, systemDrive, StringComparison.OrdinalIgnoreCase)).Key;
        Assert.StartsWith(@"\Device\", device, StringComparison.OrdinalIgnoreCase);

        var converter = new DevicePathConverter();
        Assert.Equal(systemDrive + @"\Windows\x.exe", converter.Convert(device + @"\Windows\x.exe"));
    }
}
