namespace CrioFire.Core;

/// <summary>Whether Windows Firewall is on. Without it, and with no ports closed in CrioFire, nothing decides about incoming connections.</summary>
public static class WindowsFirewall
{
    private static readonly (string Key, string Name)[] Profiles = [("DomainProfile", "domain"), ("StandardProfile", "private"), ("PublicProfile", "public")];

    /// <summary>The kinds of network it is switched off on. Group policy comes before the PC's own setting, as in Windows.</summary>
    public static List<string> OffOn()
    {
        if (!OperatingSystem.IsWindows())
        {
            return [];
        }

        try
        {
            return OffOn((policy, profile) =>
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey((policy ? @"SOFTWARE\Policies\Microsoft\WindowsFirewall\" : @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\") + profile);
                return key?.GetValue("EnableFirewall") as int?;
            });
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            return [];
        }
    }

    internal static List<string> OffOn(Func<bool, string, int?> enabled) => [.. Profiles.Where(p => (enabled(true, p.Key) ?? enabled(false, p.Key)) == 0).Select(p => p.Name)];
}
