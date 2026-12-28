using System.Diagnostics;

namespace CrioFire.Cli;

/// <summary>
/// Linux under Windows (WSL 2) is a virtual machine: its connections do not pass the layers CrioFire's
/// rules work at. Windows 11 22H2 and later have a firewall of their own for it, which this switches.
/// </summary>
internal static class WslFirewall
{
    /// <summary>What Windows calls WSL there.</summary>
    private const string Wsl = "{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}";
    private const int NotThere = 3;

    /// <summary>Whether it is blocked now; null when this Windows has no such firewall.</summary>
    public static bool? Blocked() =>
        Run($"(Get-NetFirewallHyperVVMSetting -PolicyStore ActiveStore -Name '{Wsl}').DefaultOutboundAction", out var answer) == NotThere ? null : answer.Contains("Block", StringComparison.OrdinalIgnoreCase);

    /// <summary>False when this Windows has no such firewall.</summary>
    public static bool Set(bool block) =>
        Run($"Set-NetFirewallHyperVVMSetting -Name '{Wsl}' -DefaultOutboundAction {(block ? "Block" : "Allow")}", out var error) switch
        {
            0 => true,
            NotThere => false,
            _ => throw new InvalidOperationException("Windows refused: " + error.Trim()),
        };

    private static int Run(string command, out string output)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            "$ErrorActionPreference='Stop'; if (-not (Get-Command Set-NetFirewallHyperVVMSetting -ErrorAction SilentlyContinue)) { exit 3 }; try { " + command + " } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }" })
        {
            start.ArgumentList.Add(a);
        }

        using var process = Process.Start(start) ?? throw new InvalidOperationException("PowerShell could not be started.");
        var errors = process.StandardError.ReadToEndAsync();
        output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        output += errors.GetAwaiter().GetResult();
        return process.ExitCode;
    }
}
