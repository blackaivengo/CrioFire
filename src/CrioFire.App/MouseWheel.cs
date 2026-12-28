using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Media3D;

namespace CrioFire.App;

/// <summary>
/// The mouse wheel scrolls what is under the mouse: the innermost view that can still move that
/// way, else the one around it. (WPF gives the wheel to the innermost view even when everything in
/// it is already showing, so over a list on a long page nothing moved; and over a drop-down list it
/// changed the choice instead.)
/// </summary>
internal static class MouseWheel
{
    private static bool _on;

    /// <summary>For every window, once.</summary>
    public static void Initialize()
    {
        if (!_on)
        {
            _on = true;
            EventManager.RegisterClassHandler(typeof(Window), UIElement.PreviewMouseWheelEvent, new MouseWheelEventHandler(OnWheel));
        }
    }

    private static void OnWheel(object sender, MouseWheelEventArgs e)
    {
        if (e.Handled || e.Delta == 0 || Keyboard.Modifiers != ModifierKeys.None || Find(e.OriginalSource as DependencyObject, up: e.Delta > 0) is not { } view)
        {
            return;
        }

        e.Handled = true;
        view.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta) { RoutedEvent = UIElement.MouseWheelEvent, Source = view });
    }

    /// <summary>The innermost view around <paramref name="source"/> that can move; an open drop-down or menu ends the search.</summary>
    private static ScrollViewer? Find(DependencyObject? source, bool up)
    {
        for (var d = source; d is not null; d = d is Visual or Visual3D ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d))
        {
            if (d is GlobeControl)
            {
                return null;   // zooms
            }

            if (d is ScrollViewer { ScrollableHeight: > 0 } view && (up ? view.VerticalOffset > 0 : view.VerticalOffset < view.ScrollableHeight))
            {
                return view;
            }
        }

        return null;
    }

    /// <summary>For <see cref="PageCheck"/>: turns the wheel over lists on a page that is too tall, and throws when the wrong thing moves.</summary>
    public static void Check()
    {
        var full = new ListView { ItemsSource = Enumerable.Range(1, 5).ToList() };
        var cut = new ListView { ItemsSource = Enumerable.Range(1, 100).ToList(), Height = 150 };
        var page = new ScrollViewer { Content = new StackPanel { Children = { full, cut, new Border { Height = 3000 } } } };
        var window = new Window { Content = page, Width = 400, Height = 300, ShowInTaskbar = false, ShowActivated = false, WindowStyle = WindowStyle.ToolWindow };
        window.Show();
        try
        {
            window.UpdateLayout();
            Turn(full, -120);
            Expect(page.VerticalOffset > 0, "The page did not scroll with the mouse over a list that shows everything.");
            Turn(full, 120);
            Expect(page.VerticalOffset == 0, "The page did not scroll back.");
            var inner = Inside(cut) ?? throw new InvalidOperationException("The list has no scroll view.");
            Turn(cut, -120);
            Expect(inner.VerticalOffset > 0 && page.VerticalOffset == 0, "The list under the mouse did not scroll by itself.");
            inner.ScrollToEnd();
            window.UpdateLayout();
            Turn(cut, -120);
            Expect(page.VerticalOffset > 0, "The page did not scroll on at the end of the list.");
        }
        finally
        {
            window.Close();
        }

        void Turn(ListView list, int delta)
        {
            var row = (UIElement?)list.ItemContainerGenerator.ContainerFromIndex(list.Items.Count - 1) ?? Inside(list)!;
            row.RaiseEvent(new MouseWheelEventArgs(Mouse.PrimaryDevice, Environment.TickCount, delta) { RoutedEvent = UIElement.PreviewMouseWheelEvent });
            window.UpdateLayout();
        }

        static void Expect(bool right, string otherwise)
        {
            if (!right)
            {
                throw new InvalidOperationException("Mouse wheel: " + otherwise);
            }
        }
    }

    /// <summary>The scroll view a list is made of; null before it is shown.</summary>
    public static ScrollViewer? Inside(DependencyObject list)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(list); i++)
        {
            var child = VisualTreeHelper.GetChild(list, i);
            if ((child as ScrollViewer ?? Inside(child)) is { } found)
            {
                return found;
            }
        }

        return null;
    }
}
