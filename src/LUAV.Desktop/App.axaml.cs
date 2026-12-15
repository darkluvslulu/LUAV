using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;

using LUAV.Desktop.ViewModels;
using LUAV.Desktop.Views;

namespace LUAV.Desktop;

internal sealed partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            // --allow-development-service: accept a console LUAV.Service host (unverified) for local development.
            var allowDev = (desktop.Args ?? []).Contains("--allow-development-service", StringComparer.OrdinalIgnoreCase);
            desktop.MainWindow = new MainWindow { DataContext = new ShellViewModel(new BuildInfo(), Services.ServiceClient.ForLuav(allowDev)) };
        }

        base.OnFrameworkInitializationCompleted();
    }
}