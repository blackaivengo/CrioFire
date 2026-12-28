using CrioFire.Core;

namespace CrioFire.Tests;

/// <summary>Copies of a blocked program are recognized; the user has the last word about them.</summary>
public sealed class BlockedCopiesTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("criofire-copies-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string File_(string name, string contents)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllText(path, contents);
        return path;
    }

    [Fact]
    public void ACopyUnderAnotherNameIsRecognizedOnce()
    {
        var store = Path.Combine(_dir, "store", "blocked-programs.json");
        var blocked = File_("bad.exe", "bad program");
        var copy = File_("good.exe", "bad program");
        var other = File_("other.exe", "BAD PROGRAM");       // the same length, other contents
        var copies = new BlockedCopies(store);
        Assert.Null(copies.OriginalOf(copy));
        copies.Follow([blocked, "System", Path.Combine(_dir, "gone.exe")]);
        Assert.Null(copies.OriginalOf(blocked));
        Assert.Null(copies.OriginalOf(other));
        Assert.Null(copies.OriginalOf(Path.Combine(_dir, "nothing.exe")));
        Assert.Equal(blocked, copies.OriginalOf(copy));
        Assert.Null(copies.OriginalOf(copy));                 // the user may take that block away again

        // The service restarted, and the program moved itself: its contents are remembered.
        File.Delete(blocked);
        var after = new BlockedCopies(store);
        after.Follow([blocked]);
        Assert.Null(after.OriginalOf(copy));
        Assert.Equal(blocked, after.OriginalOf(File_("third.exe", "bad program")));

        // Another file at a path that was looked at before.
        Assert.Null(after.OriginalOf(other));
        File.WriteAllText(other, "bad program");
        File.SetLastWriteTimeUtc(other, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
        Assert.Equal(blocked, after.OriginalOf(other));

        after.Follow([]);                                     // unblocked: its copies are free too
        Assert.Null(after.OriginalOf(File_("fourth.exe", "bad program")));
    }

    [Fact]
    public void ProgramsThatRunScriptsAreKnown()
    {
        Assert.True(ScriptTools.Is(@"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe"));
        Assert.True(ScriptTools.Is("curl.exe"));
        Assert.False(ScriptTools.Is(@"C:\Program Files\Mozilla Firefox\firefox.exe"));
        Assert.False(ScriptTools.Is(null));
    }

    [Fact]
    public void GroupPolicyDecidesWhetherWindowsFirewallIsOn()
    {
        Assert.Empty(WindowsFirewall.OffOn((_, _) => null));
        Assert.Equal("private", Assert.Single(WindowsFirewall.OffOn((policy, profile) => policy ? null : profile == "StandardProfile" ? 0 : 1)));
        Assert.Empty(WindowsFirewall.OffOn((policy, _) => policy ? 1 : 0));
        Assert.Equal(3, WindowsFirewall.OffOn((policy, _) => policy ? 0 : 1).Count);
    }
}
