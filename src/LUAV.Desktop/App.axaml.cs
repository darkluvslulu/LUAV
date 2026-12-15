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
            desktop.MainWindow = new MainWindow { DataContext = new ShellViewModel(new BuildInfo()) };
        }

        base.OnFrameworkInitializationCompleted();
    }
}