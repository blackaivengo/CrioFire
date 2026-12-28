using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace CrioFire.Tests;

/// <summary>
/// A style on the wrong kind of element compiles, and then stops the app when the page opens
/// (0.1.0-rc.3 did). Checked here for every page and dialog, also those the build does not open.
/// </summary>
public class XamlStyleTests
{
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    /// <summary>Elements that are also a more general type which styles are made for.</summary>
    private static readonly Dictionary<string, string[]> Kinds = new(StringComparer.Ordinal)
    {
        ["ContentControl"] = ["ClickableCard", "Button", "RadioButton", "CheckBox", "Label", "UserControl", "ScrollViewer"],
    };

    [Fact]
    public void EveryStyleIsUsedOnTheElementItIsMadeFor()
    {
        var files = Directory.EnumerateFiles(Path.Combine(RepoRoot, "src", "CrioFire.App"), "*.xaml", SearchOption.AllDirectories)
            .Where(f => !f.Split(Path.DirectorySeparatorChar).Any(part => part is "obj" or "bin"))
            .Select(f => (Name: Path.GetFileName(f), Elements: XDocument.Load(f).Descendants().ToList()))
            .ToList();
        var styles = files.SelectMany(f => f.Elements)
            .Where(e => e.Name.LocalName == "Style" && e.Attribute(X + "Key") is not null)
            .GroupBy(e => e.Attribute(X + "Key")!.Value, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First().Attribute("TargetType")?.Value, StringComparer.Ordinal);
        Assert.True(styles.Count > 20);

        var problems = new List<string>();
        foreach (var (name, elements) in files)
        {
            foreach (var element in elements)
            {
                if (Regex.Match(element.Attribute("Style")?.Value ?? string.Empty, @"^\{(Static|Dynamic)Resource (\w+)\}$") is not { Success: true } used)
                {
                    continue;
                }

                var style = used.Groups[2].Value;
                var type = element.Name.LocalName;
                if (!styles.TryGetValue(style, out var target))
                {
                    problems.Add($"{name}: {type} uses {style}, which does not exist");
                }
                else if (target != type && !(Kinds.TryGetValue(target ?? string.Empty, out var kinds) && kinds.Contains(type)))
                {
                    problems.Add($"{name}: {type} uses {style}, which is for {target}");
                }
            }
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public void LargeBlursComeFromTheGlowDictionary()
    {
        // Written into a page, a blur cannot be left out where Windows draws on the processor.
        var app = Path.Combine(RepoRoot, "src", "CrioFire.App");
        var glow = File.ReadAllText(Path.Combine(app, "Themes", "Glow.xaml"));
        foreach (var file in Directory.EnumerateFiles(app, "*.xaml", SearchOption.AllDirectories)
            .Where(f => Path.GetFileName(f) != "Glow.xaml" && !f.Split(Path.DirectorySeparatorChar).Any(part => part is "obj" or "bin")))
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotContain("<BlurEffect", text, StringComparison.Ordinal);
            foreach (Match used in Regex.Matches(text, @"Effect=.\{DynamicResource (\w+)\}"))
            {
                Assert.Contains("x:Key=\"" + used.Groups[1].Value + "\"", glow, StringComparison.Ordinal);
            }
        }
    }

    private static string RepoRoot
    {
        get
        {
            var dir = new DirectoryInfo(Environment.GetEnvironmentVariable("CRIOFIRE_REPO") is { Length: > 0 } repo ? repo : AppContext.BaseDirectory);
            while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "CrioFire.slnx")))
            {
                dir = dir.Parent;
            }

            return dir?.FullName ?? throw new DirectoryNotFoundException("The repository root was not found.");
        }
    }
}
