using System.IO;
using System.Windows;
using System.Windows.Controls;

namespace CrioFire.App;

/// <summary>
/// criofire-ui.exe --check-pages &lt;file&gt; &lt;language&gt;: opens every page once in that language, writes "ok" or the error to the
/// file, and exits with 0 or 1. The build runs it (build/check-app.ps1): mistakes in a page's XAML
/// compile, and show only when the page is opened.
/// </summary>
internal static class PageCheck
{
    public const string Argument = "--check-pages";

    public static async void Run(App app, string report, string language)
    {
        app.DispatcherUnhandledException += (_, e) =>
        {
            e.Handled = true;
            Finish(report, e.Exception);
        };

        try
        {
            Prefs.Current.Language = language;   // not saved
            ThemeManager.Initialize();
            UiText.Start();
            var window = new MainWindow { Checking = true };
            app.MainWindow = window;
            window.Start(showWindow: true);
            await window.CheckPagesAsync();
            MouseWheel.Check();
            Finish(report, null);
        }
        catch (Exception ex)
        {
            Finish(report, ex);
        }
    }

    /// <summary>Builds one row of every list under <paramref name="root"/>, so a mistake in a row shows without data.</summary>
    public static void BuildTemplates(DependencyObject root)
    {
        if (root is ItemsControl list)
        {
            list.ItemTemplate?.LoadContent();
        }

        if (root is ListView { View: GridView view })
        {
            foreach (var column in view.Columns)
            {
                column.CellTemplate?.LoadContent();
            }
        }

        if (root is DataGrid grid)
        {
            foreach (var column in grid.Columns.OfType<DataGridTemplateColumn>())
            {
                column.CellTemplate?.LoadContent();
            }
        }

        foreach (var child in LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>())
        {
            BuildTemplates(child);
        }
    }

    private static void Finish(string report, Exception? problem)
    {
        File.WriteAllText(report, problem?.ToString() ?? "ok");
        Environment.Exit(problem is null ? 0 : 1);
    }
}
