using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using CrioFire.Core;

namespace CrioFire.App;

/// <summary>What the user chose in <see cref="LearnedProgramsDialog"/>.</summary>
internal enum LearnedChoice
{
    /// <summary>Allow the ticked programs and stay in Learning mode.</summary>
    Allow,

    /// <summary>Allow the ticked programs (maybe none) and switch to the blocking mode.</summary>
    Switch,
}

/// <summary>
/// The programs that connected in Learning mode with no rule, which a blocking mode would stop
/// (from the service's wouldBlock answer), each with a tick box, so the user can allow the ones
/// they trust before blocking starts, or simply see what would change.
/// </summary>
public partial class LearnedProgramsDialog : Window
{
    private readonly List<(CheckBox Box, WouldBlockProgram Program)> _rows = [];
    private readonly bool _switching;

    /// <param name="targetMode">The blocking mode about to be switched to; null to preview Ask mode from Learning mode.</param>
    internal LearnedProgramsDialog(IReadOnlyList<WouldBlockProgram> programs, string? targetMode)
    {
        InitializeComponent();
        _switching = targetMode is not null;
        IntroText.Text = L.T($"These {Fmt.Count(programs.Count)} programs connected in the last 7 days without a rule, and a blocking mode would stop them. Tick the ones you trust to allow them now.");
        foreach (var program in programs)
        {
            ProgramList.Children.Add(Row(program));
        }

        if (_switching)
        {
            AllowButton.Content = L.T("Allow ticked and switch");
            SwitchButton.Content = L.T("Switch without allowing");
            AlsoRunning.Visibility = Visibility.Visible;
        }
        else
        {
            AllowButton.Content = L.T("Allow ticked");
            SwitchButton.Content = L.T("Allow ticked and switch to Ask");
        }

        MouseLeftButtonDown += (_, e) =>
        {
            if (e.ButtonState == MouseButtonState.Pressed && e.OriginalSource is not Button and not CheckBox)
            {
                DragMove();
            }
        };
    }

    internal LearnedChoice Choice { get; private set; }

    /// <summary>The programs ticked when the dialog closed.</summary>
    internal List<string> Chosen => [.. _rows.Where(r => r.Box.IsChecked == true).Select(r => r.Program.App)];

    internal bool AlsoAllowRunning => AlsoRunning.IsChecked == true;

    private FrameworkElement Row(WouldBlockProgram program)
    {
        var body = new StackPanel { Margin = new Thickness(6, 0, 0, 0) };
        body.Children.Add(new TextBlock
        {
            Text = KnownApps.DisplayName(program.App),
            FontSize = 14,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
        });
        body.Children.Add(Muted(string.Join("\n", TextWrap.Path(program.App, 90))));
        var more = program.DestinationCount > program.Destinations.Count
            ? " " + L.T($"and {Fmt.Count(program.DestinationCount - program.Destinations.Count)} more")
            : string.Empty;
        body.Children.Add(Line(L.T($"{Fmt.Count(program.Connections)} connections, last {program.LastUtc.ToLocalTime():g}")));
        body.Children.Add(Muted(string.Join(", ", program.Destinations) + more));
        if (!program.Exists)
        {
            body.Children.Add(Muted(L.T("No longer on disk: nothing to allow.")));
        }

        var box = new CheckBox
        {
            IsChecked = program.Exists,
            IsEnabled = program.Exists,
            Content = body,
            VerticalContentAlignment = VerticalAlignment.Top,
        };
        System.Windows.Automation.AutomationProperties.SetName(box, KnownApps.DisplayName(program.App));
        _rows.Add((box, program));

        var card = new Border
        {
            CornerRadius = new CornerRadius(12),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(16, 12, 16, 10),
            Margin = new Thickness(0, 0, 0, 10),
            Child = box,
        };
        card.SetResourceReference(Border.BorderBrushProperty, "CardBorderBrush");
        card.SetResourceReference(Border.BackgroundProperty, "InsetBrush");
        return card;
    }

    private void OnTickAll(object sender, RoutedEventArgs e) => Tick(true);

    private void OnUntickAll(object sender, RoutedEventArgs e) => Tick(false);

    private void Tick(bool on)
    {
        foreach (var (box, program) in _rows)
        {
            box.IsChecked = on && program.Exists;
        }
    }

    private void OnAllow(object sender, RoutedEventArgs e)
    {
        Choice = _switching ? LearnedChoice.Switch : LearnedChoice.Allow;
        DialogResult = true;
    }

    private void OnSwitch(object sender, RoutedEventArgs e)
    {
        if (_switching)
        {
            Tick(false);   // switch without allowing
            AlsoRunning.IsChecked = false;
        }

        Choice = LearnedChoice.Switch;
        DialogResult = true;
    }

    private static TextBlock Line(string text) => new()
    {
        Text = text,
        FontSize = 13,
        TextWrapping = TextWrapping.Wrap,
        Margin = new Thickness(0, 4, 0, 0),
    };

    private static TextBlock Muted(string text)
    {
        var block = new TextBlock
        {
            Text = text,
            FontSize = 12,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 3, 0, 0),
        };
        block.SetResourceReference(TextBlock.ForegroundProperty, "Text2Brush");
        return block;
    }
}
