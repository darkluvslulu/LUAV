using System.Runtime.InteropServices;

namespace LUAV.Sensor.Providers.Paths;

/// <summary>
/// Converts NT device paths (<c>\Device\HarddiskVolume3\Windows\x.exe</c>) to drive paths
/// (<c>C:\Windows\x.exe</c>). Paths with no matching drive are returned unchanged rather than guessed.
/// </summary>
public sealed partial class DevicePathConverter
{
    private readonly Func<IReadOnlyDictionary<string, string>> _loadMap;
    private volatile IReadOnlyDictionary<string, string> _map;

    /// <summary>Creates a converter using the system's drive letter mapping.</summary>
    public DevicePathConverter()
        : this(LoadSystemMap)
    {
    }

    /// <summary>Creates a converter with an injectable map loader (device prefix → drive, e.g. <c>\Device\HarddiskVolume3</c> → <c>C:</c>).</summary>
    public DevicePathConverter(Func<IReadOnlyDictionary<string, string>> loadMap)
    {
        ArgumentNullException.ThrowIfNull(loadMap);
        _loadMap = loadMap;
        _map = loadMap();
    }

    /// <summary>Converts a path. Reloads the drive map once if an unknown device prefix is seen.</summary>
    public string Convert(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (!path.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            return path;
        }

        if (TryConvert(_map, path, out var converted))
        {
            return converted;
        }

        // A drive may have been mounted since the map was loaded.
        _map = _loadMap();
        return TryConvert(_map, path, out converted) ? converted : path;
    }

    internal static bool TryConvert(IReadOnlyDictionary<string, string> map, string path, out string converted)
    {
        foreach (var (device, drive) in map)
        {
            // Match whole path components only: \Device\HarddiskVolume1 must not match HarddiskVolume10.
            if (path.StartsWith(device, StringComparison.OrdinalIgnoreCase)
                && (path.Length == device.Length || path[device.Length] == '\\'))
            {
                converted = drive + path[device.Length..];
                return true;
            }
        }

        converted = path;
        return false;
    }

    internal static Dictionary<string, string> LoadSystemMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var buffer = new char[1024];
        foreach (var drive in Environment.GetLogicalDrives())
        {
            var letter = drive[..2]; // "C:"
            var len = QueryDosDeviceW(letter, buffer, (uint)buffer.Length);
            if (len == 0)
            {
                continue;
            }

            // Result is a multi-string; the first entry is the current target.
            var target = new string(buffer, 0, (int)len).Split('\0', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            if (target is not null)
            {
                map.TryAdd(target, letter);
            }
        }

        return map;
    }

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint QueryDosDeviceW(string lpDeviceName, [Out] char[] lpTargetPath, uint ucchMax);
}
