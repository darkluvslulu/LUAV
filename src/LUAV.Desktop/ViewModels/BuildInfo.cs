using System.Reflection;

namespace LUAV.Desktop.ViewModels;

/// <summary>Version information of this desktop build.</summary>
internal sealed class BuildInfo
{
    public string Version { get; } =
        typeof(BuildInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.0.0";

    public string Channel { get; } = "Development build";
}