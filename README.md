# CrioFire Private Firewall

An application firewall for Windows 10 and 11 and Windows Server (x64 and ARM64) that puts every network connection
under your control. Built by CrioSoft LLC with C# and .NET 10. Source-available: free for personal
use, non-profits, schools, government and businesses on up to 3 computers; other business use needs
a yearly license per computer (see [LICENSING.md](LICENSING.md)).

> **Status: release candidate.** Signed installers are on the
> [Releases page](https://github.com/blackaivengo/CrioFire/releases). CrioFire is still young: keep
> Windows Firewall on, use strong passwords and two-step sign-in, and don't make it your only protection.

## What's here

| Path | File | What it is |
| --- | --- | --- |
| `src/CrioFire.Core` | `CrioFire.Core.dll` | WFP bindings and the rule model: provider, sublayer, per-app filters |
| `src/CrioFire.Cli` | `criofire.exe` | Command line for scripting and recovery |
| `src/CrioFire.Service` | `criofire-svc.exe` | Windows service (service name `criofire`), runs as LocalSystem |
| `src/CrioFire.Server` | `criofire-server.exe` | The company's own CrioFire Server: PCs enroll and report to it, with a web console for administrators (see [docs/SERVER.md](docs/SERVER.md)) |
| `src/CrioFire.App` | `criofire-ui.exe` | WPF desktop app: alerts, rules, blocked and live connections, mode |
| `tests/CrioFire.Tests` | | Unit tests, including struct-layout checks for the WFP and IP Helper bindings |
| `tests/CrioFire.IntegrationTests` | | Tests against the real filtering engine (admin, `CRIOFIRE_INTEGRATION=1`) |
| `build/publish.ps1` | | Publishes all three apps, self-contained, per architecture |
| `.github/workflows` | | CI on x64 + ARM64; approval-gated signed releases |

## Build

Requirements: Windows 10 or 11, or Windows Server 2019 or later, and the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```powershell
dotnet build CrioFire.slnx -c Release
dotnet test --solution CrioFire.slnx -c Release
./build/publish.ps1 -Arch x64      # or arm64; output in out\x64
```

## Install

Download `criofire-<version>-x64.msi` (or `-arm64.msi` for ARM PCs) from the GitHub Releases page
and run it. Setup asks how CrioFire should start (Learning, Ask or Allow-list), whether to allow the
programs already running, and whether to start the app at sign-in. Silent installs and all options:
see [installer/README.md](installer/README.md). Uninstalling removes every CrioFire rule.

Businesses managing many PCs also install `criofire-server-<version>-x64.msi` on one machine: a
company server with a web console for policies, enrollment, status and the license
(see [docs/SERVER.md](docs/SERVER.md)).

## The command line

From an **administrator** terminal, in the install folder (or the published one):

```powershell
.\criofire.exe install                                   # register CrioFire with WFP
.\criofire.exe block "C:\Path\To\SomeApp.exe"            # block its outbound traffic
.\criofire.exe list                                      # show CrioFire's filters
.\criofire.exe events                                    # connections CrioFire blocked (last 10 min)
.\criofire.exe unblock "C:\Path\To\SomeApp.exe"          # undo
.\criofire.exe allow "C:\Path\To\Browser.exe"             # allow a program (matters in ask/allowlist)
.\criofire.exe allow "C:\Path\To\Tool.exe" --for 60       # allow for an hour, then the rule is removed
.\criofire.exe block --in --tcp --port 445              # block a port inbound, for every program
.\criofire.exe allow "C:\Path\To\Chat.exe" --port 443   # with "block <app>": the app may use port 443 only
.\criofire.exe block --addr 203.0.113.0/24              # block an address range outbound
.\criofire.exe remove <filter-id>                        # remove a rule (all its filters) by an ID from list
.\criofire.exe allowed                                   # what was allowed to connect, and why (last hour)
.\criofire.exe block --service DiagTrack                 # block one Windows service, even inside svchost.exe
.\criofire.exe block System --in                         # rules for the Windows kernel use the name "System"
.\criofire.exe auto                                      # the automatic rules; "auto svchost off" turns one off
.\criofire.exe export my-rules.json                       # save every rule to a file
.\criofire.exe import my-rules.json --dry-run             # what an import would change (--replace removes others)
.\criofire.exe backups                                   # automatic backups; "restore <name>" puts one back
.\criofire.exe enroll fw01:7443 <code> --fingerprint <fp>   # let the company's CrioFire Server manage this PC
.\criofire.exe license <key>                              # enter a business license key (free use needs none)
.\criofire.exe protection off                            # tamper protection (on by default): rule changes need administrator approval
.\criofire.exe changed                                   # allowed programs whose file changed since you allowed them
.\criofire.exe trust "C:\Path\To\Chat.exe"              # you checked it: allow the changed program again
.\criofire.exe mode allowlist --allow-running           # block programs without a rule (asks you to confirm)
.\criofire.exe mode learning                             # back to allowing programs without a rule
.\criofire.exe panic                                     # allow everything; your rules are paused, not deleted
.\criofire.exe panic block                               # block all network traffic (loopback still works)
.\criofire.exe resume                                    # end panic: your rules apply again
.\criofire.exe panic remove                              # last resort: delete every CrioFire rule
.\criofire.exe uninstall                                 # remove rules and unregister
```

**Who may change rules.** The CrioFire app (from the install folder) may change rules for the
signed-in user. The command line may not: `criofire allow`, `block` and every other change need an
administrator prompt, because any program could run `criofire.exe` to allow itself. Reading
(`status`, `list`, `events`, reports) works from a normal prompt.

**Tamper protection** is on unless you turn it off. The app runs as you, so a harmful program
running as you could try to steer it. With tamper protection on, every change needs approval: the
app asks Windows (UAC) for each change, then CrioFire shows what is about to change and asks once
more, in a window other programs cannot click. That is two confirmations for every rule change,
answers to Ask-mode alerts included. For a batch of changes, *Allow changes for 10 minutes* in
Settings takes one approval and then lets the app change rules without asking; a banner shows
until when, and *Ask again now* ends it early. It applies to your Windows session only, never to
tamper protection itself, and is forgotten when the service restarts. During those minutes a
program that can steer the app could change rules too. If you would rather have no prompts at all, turn it off in Settings or
with `criofire protection off` from an administrator prompt (that needs approval too); the app
then changes rules without asking. The service's data folder and the install folder are writable
only by administrators and the service; CrioFire resets their permissions when it starts.

**Self-protection.** CrioFire also guards itself:

- *Its files.* Every build carries `integrity.json`: each file's SHA-256, written after the files
  are signed. The service compares its folder with it shortly after it starts and every 6 hours
  (`criofire verify` does it now): a changed or missing file, a program file (`.exe`, `.dll`...)
  that was added to the folder, or, on a signed release, a CrioFire program that is not signed by
  the publisher that signed the service, shows a warning in the app, in `criofire status` and in
  the Windows event log. Repairing or reinstalling CrioFire puts the original files back; rules are
  kept. The install folder itself can only be written by administrators.
- *Its service.* With tamper protection on, the `criofire` service is locked: Windows refuses
  `sc stop`, `sc config`, `sc delete` and the Services console's Stop to everyone but SYSTEM,
  administrators included. `criofire service stop` from an administrator prompt stops it (the
  service checks that the caller is an elevated administrator and stops itself), and installing,
  upgrading and uninstalling keep working because Windows Installer runs as SYSTEM. The service puts
  the lock back every minute, and "start with Windows" if something disabled it.
- *Its process.* Other programs may not end the service process or write into it. A program that
  runs as administrator with the debug privilege can still end it (see below), so Windows restarts
  the service a second later, and the app, `criofire status` and the event log say that it ended
  without being stopped, and when.
- *Your rules do not depend on the service.* They are stored in the Windows Filtering Platform and
  stay in force while the service is not running; only alerts, history, temporary rules, domain
  rules and the checks on allowed programs wait for it.

- *Rules that vanish.* When rules disappear from the filtering platform without having been changed through
  CrioFire, the service puts them back within seconds and records it (`criofire changes`, the Windows
  event log, a SIEM). After five times in ten minutes it stops and says so.

What this cannot do: a program that already runs with administrator rights can take ownership of
the service, act as SYSTEM, or remove CrioFire's filters from the filtering platform directly. No
firewall that runs without its own kernel driver and Microsoft's protected-process signing can
prevent that; CrioFire makes it harder and makes it visible. Don't run programs you don't trust as
administrator.

**Copies of blocked programs.** A block rule names a file. In Learning mode a copy of it under another name
could connect, so the service recognizes copies by their contents when they first connect, and blocks them as
well (within seconds, not before the first connection). A program that changes its own contents gets past
this; Ask and Allow-list mode stop it, as they stop everything without a rule.

**Programs that run others' commands.** PowerShell, the command prompt, Python, curl and the like do what any
script tells them. *Allow running programs* leaves them out, and the app warns when you allow one. CrioFire
does not see which script is behind a connection, nor a harmful DLL an allowed program loads.

**Linux under Windows and virtual machines.** WSL 2, Hyper-V and other virtual machines are computers of their
own: their connections do not pass the point where CrioFire's rules apply, *Block everything* included. For WSL,
Windows 11 22H2 and later have a separate firewall that `criofire wsl block` switches. Protect other virtual
machines from the inside, or take away their network.

**While Windows starts.** Closed ports and *Block everything* are also in force between the start of the network
driver and that of Windows' filtering service, when no rules are loaded yet. Program rules are not: programs
start later than that.

**Backups.** The service saves the rules to `%ProgramData%\criofire\backups` whenever they change
(checked every 5 minutes), and before every import or "remove all rules"; the newest 30 are kept.
Export and Import (on the Rules page, or `criofire export|import`) move rules between PCs as a
readable JSON file. Import merges by default; Replace also removes rules that are not in the file.

**Microsoft Store apps** live in a folder named after their exact version, so CrioFire keys their
rules by package family instead of path (`pkg:Microsoft.WindowsTerminal_8wekyb3d8bbwe`): a filter
on the package SID covers sandboxed Store apps, plus one per program file for desktop apps from the
Store. The service renews these rules within a minute when the app updates. Allowing or blocking a
program inside `WindowsApps` makes this kind of rule automatically.

**Program identity.** When you allow a program, CrioFire records who signed it (its Authenticode
publisher) and a SHA-256 fingerprint of the file. The service looks every 2 seconds whether the file of an
allowed program was written to: a new version from the same publisher is accepted, as that is how programs update; another
publisher, a lost signature, or new contents of an unsigned program count as a change. In Ask and
Allow-list mode the program is then blocked until you allow it again (`criofire trust`, or Review in
the app); in Learning mode it is reported only. Files in the Windows folder and the kernel are not
checked.

**Network rules** (`--port`, `--addr`, `--tcp`, `--udp`, optionally with a program) match by
port and remote address. Ports are the remote port for outbound connections and the local port for
inbound ones; lists and ranges work (`80,443,8000-8100`). Addresses can be single IPv4/IPv6
addresses, CIDR blocks (`10.0.0.0/8`, `2001:db8::/32`) or ranges (`10.0.0.1-10.0.0.50`). When rules
overlap, the more specific one wins: program + port/address, then port/address, then a plain program
rule; between equally specific rules, block wins.

While the `criofire` service runs, every connection CrioFire blocks is also appended to
`%ProgramData%\criofire\blocked.log` (one JSON object per line), and every
connection that was **allowed** goes to `allowed.log`, summed per minute, with the reason: your
program, service or network rule, an automatic rule (Windows services, Windows kernel), loopback,
or no rule at all (Learning mode, or inbound traffic left to Windows Firewall). For svchost.exe the
service also notes which Windows service owned the socket, when it is still open.

**History settings** (Settings → Connection history, or `criofire logs`): how long connections are
kept (7, 30, 90 days or a year; any 1 to 3650 days with `criofire logs --keep <days>`; 30 by default),
how much each log may use (20 MB by default, the previous file `*.1.log` included; `--size <MB>`),
and whether allowed connections are recorded at all (`--allowed off`: Traffic and Reports then show
blocked connections only). Older lines are removed every hour; the settings live in
`%ProgramData%\criofire\log-settings.txt`. *Clear history* (`criofire logs --clear`) forgets every
recorded connection; like rule changes, these need administrator approval when tamper protection is on.

### Seeing and controlling everything

Nothing that reaches the network is hidden, including what CrioFire or Windows allows by default:

- **Activity → Allowed** lists every program and service that connected in the last hour, in or
  out, with the reason and a count; **Block it** or **Always allow** works on any row.
- **Windows services** get their own rules (`criofire block --service <name>`, or *Service rule...*
  in the app), matched by the service SID, so one service can be blocked without touching the others
  in the same svchost.exe. A service rule beats a rule for svchost.exe and the automatic rules.
- **The Windows kernel** ("System": file sharing, NetBIOS, ICMP) can be allowed or blocked like a program.
- **Networks**: any rule can apply only on some kinds of network, as Windows classifies them: home
  and work (private, domain) or public (cafés, hotels, unknown networks). Elsewhere the mode decides.
  E.g. block file sharing on public networks only: `criofire block --in --tcp --port 445 --networks public`,
  or right-click a rule → *Networks*. Settings shows which networks the PC is on now.
- **Domains**: block or allow a site by name, with every name under it: `criofire block --domain
  doubleclick.net`, or *Domain rule...* on the Rules page (optionally for one program or some networks).
  The filtering platform only sees addresses, so the service follows Windows' own name lookups and
  adds a filter for the addresses each lookup of a covered name (or its CNAME) returns; an address
  drops out an hour after the last lookup that returned it. The more specific domain wins when rules
  overlap. Limits: sites sharing an address with a blocked domain are blocked too, and lookups an
  application makes on its own (a browser's secure DNS) are not seen. Whoever runs a domain's name
  servers chooses what its names resolve to: a blocked domain could point at an address you need.
  CrioFire never lets a domain block reach this PC's own addresses, its routers or its DNS servers,
  and keeps at most 256 addresses per rule; other addresses a blocked domain names are blocked for
  an hour, as asked.
- **What Windows itself may do** in Ask and Allow-list modes: the kernel ("System") reaches the local network
  and VPNs, not the internet, where file sharing would hand strangers a hash of your password. A VPN that
  runs in the kernel (WireGuard's own client) asks once. Services in svchost.exe may connect; with
  `criofire auto essential on` only those Windows needs (names, time, Windows Update, accounts, VPN), so
  that a program cannot send files through BITS. Then allow others as they come up.
- **Automatic rules** are listed under Rules and can be switched off (`criofire auto svchost off`);
  the choice is kept in `%ProgramData%\criofire\auto-rules.txt`. Loopback and inbound handling are
  shown there too.
- **Local network shortcut**: one switch (Rules → Automatic rules, or `criofire auto lan on`) lets every
  program reach your own network in Ask and Allow-list modes: printers, file shares, casting, smart-home
  devices (private, link-local, multicast and broadcast addresses). It applies on home and work
  networks only, never on public ones, and a program you blocked stays blocked. Off until you turn it on.
- **Threat blocklists** (off by default; Settings → Threat blocklists, or `criofire blocklist`):
  block known bad addresses for every program and in every mode, Learning too. They win over allow
  rules; panic "allow everything" and an organization's own allow rules win over them.
  - [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) by The Spamhaus
    Project: networks run by criminals.
  - [Feodo Tracker](https://feodotracker.abuse.ch/) by abuse.ch: servers that control botnets. Often
    empty for months; a list its publisher has not updated for a week is not used.
  - Your own lists: an https address or a file on this PC, with one address, network or range on each
    line. Choose *incoming only* for lists of attackers. You are responsible for being allowed to use
    them. Adding one needs an administrator.

  The service downloads each list from its publisher, and only while it is on. A list that is
  incomplete or implausibly large is refused, and private networks are never blocked. Blocked
  connections show under Activity → *Threats*; *Allow* there, or `criofire blocklist except
  <address>`, makes an exception.
- **Incoming connections** (left to Windows Firewall by default; Settings, or `criofire incoming`): closes
  this PC to connections from
  - **the local network** (`criofire incoming local`): private addresses, and the public ones in the same
    subnet. Meant for servers at a hosting provider, where that network is shared with other customers'
    servers: nobody there reaches file sharing, NetBIOS or Remote Desktop, whatever Windows Firewall
    trusts. The internet and your VPN are not affected;
  - or **everyone** (`criofire incoming all`).

  Ports you name stay open: to everyone, only to your VPN, only to the local network, or only to some
  addresses (`criofire incoming open 80,443`, `criofire incoming open 3389 --from vpn`). For those Windows
  Firewall and your own rules still decide: nothing here opens what they close. A closed port wins over an
  allow rule for a program; an allow rule for the port itself wins over it. Ping, DHCP and IPv6 neighbor
  discovery keep working, and answers to connections this PC makes are not affected. A change is tried out
  for 2 minutes and undone unless you keep it, so you can't lock yourself out. `criofire incoming` lists
  the ports used in the last 7 days. If something removes these blocks, CrioFire puts them back within a
  minute. It works on IP addresses: it cannot stop tricks below that, such as ARP spoofing.
- **Stay connected** (on by default; Settings, or `criofire connected`): whoever changes CrioFire through
  Remote Desktop or SSH can always connect again from the same address and to the same port, even when
  their own rule, closed ports, a blocklist or panic blocks everyone. The exception is made before the
  change takes effect. If they come through Tailscale, its service stays online too. The last 5 addresses
  are kept; one on the internet is given up when it was not connected for 30 days. Blocking such an address
  on purpose, from another one, ends it at once: an intruder cannot use it to stay.
- **Attack protection for servers** (off by default; Settings, or `criofire offenders on`): blocks
  incoming connections from an address that keeps failing to sign in, whatever user names and
  passwords it tries. The first time for 5 minutes, then for 30 minutes, then for 24 hours, and after
  that until you unblock it (`criofire offenders steps`). Each thing it protects can be turned off and
  has its own limit: 10 failures in 10 minutes, for mail servers 10 in 24 hours, unless you change it
  (`criofire offenders set rdp --failures 5`). It reads:
  - the event logs of Windows (sign-ins over the network), Remote Desktop, OpenSSH, SQL Server and
    Exchange (SMTP);
  - for Remote Desktop also its connections, because Windows does not reliably record who failed to
    sign in: those from the internet that no sign-in follows within 3 minutes count as failed, and 10
    from one address within that time count at once. Only connections that were really made count, so
    nobody can have another address blocked with forged packets. The port is the one set in Windows, or
    another one you give (`criofire offenders set rdp --port 3390`);
  - the text logs of hMailServer (SMTP, POP3, IMAP), MailEnable (SMTP, IMAP, POP) and SmarterMail (SMTP),
    in their usual folders or the one given in Settings or with `criofire offenders --mail-logs <folder>`. The mail
    server's own logging of SMTP conversations must be on. Signing in where it is not allowed, and
    trying to send mail for others without signing in, count too. After a start the service also looks
    at what these logs hold already.

  - the logs of IIS in their usual folder: FTP, and websites (off until you turn it on:
    `criofire offenders set web on --failures 20`). For a website a refused Windows or basic sign-in
    counts, and every time a sign-in form is sent (login pages, WordPress, Outlook on the web), because
    the log does not say whether the password was right. **Leave it off behind a proxy or a CDN** such as
    Cloudflare: all visitors then have its addresses.

  Cloudflare's own addresses are never blocked automatically, neither here nor by a threat blocklist:
  one of them stands for many visitors, or many websites. You can still block one by hand.

  Botnets try each password from another address. Two things help against that: when 5 addresses of one
  network (IPv4 /24, IPv6 /48) were blocked within a week, the whole network is, for a day and then until you
  unblock it, unless someone signed in to Remote Desktop from there or it holds an exception
  (`criofire offenders networks off`); and while 10 or more addresses attack the same account within a day,
  one failed sign-in to it is enough (`criofire offenders accounts off`); mail servers often do not log whose
  account it was, and those failures count together. The real owner's typing mistake
  then costs 5 minutes, the first time.

  Addresses of private networks are never blocked, so nobody in the office locks the office out. To
  keep your own fixed address from ever being blocked, add it as an exception first: `criofire
  blocklist except <address>`. Windows records failed sign-ins only when *Audit Logon: Failure* is on:
  the default on Windows Server, not on Windows 10 and 11.
- **Blocked addresses**: every address blocked for failing to sign in, for being on a threat
  blocklist, or by hand, on a page of its own: sort, filter, search, unblock. Right-click an address to unblock it,
  block it permanently, never block it, see its connections, look it up or open the network tools. It stays on the
  list until you remove it, also when its time is up, so CrioFire knows how often it came back. One
  that a threat blocklist named stays blocked, also when the list no longer names it (a setting). A
  blocklist's addresses appear once they were stopped, not all of them at once. The list holds up to
  20,000 addresses; beyond that, those not blocked at the moment go first.
- **Map**: a globe (or a flat map) that shows which countries attacks come from, where allowed connections go to and
  come from, over the last 24 hours, 7 or 30 days, and what is open now. Countries are ranked by how much is hostile:
  stopped connections from there, connections to known bad addresses, and failed sign-ins. Click one for its addresses,
  and right-click those to look into them or block them. Countries are looked up on the PC in a table that comes with
  CrioFire; no address is sent anywhere. A country is where an address is registered or hosted, not always where the
  attacker is. IP Geolocation by [DB-IP](https://db-ip.com).
- **Incidents**: hundreds of blocked connections become a few entries, on the Overview page and with
  `criofire incidents`: a program that tried to reach a known bad address (serious, even once), an
  address that tried many ports, one blocked as a threat that keeps coming back, or a program blocked
  again and again. Attempts with pauses of up to 10 minutes count as one incident. Incidents are worked
  out from the connection history and block nothing themselves.
- **Record of changes**: every change to the rules and settings is kept with who made it and when:
  `criofire changes`. Clearing the connection history does not touch it.
- **Logs for a SIEM** (off by default; Settings → Logs for other systems, or `criofire siem`): sends
  blocked connections, addresses blocked after failed sign-ins, and changes
  - to the **Windows Event Log** (`--event-log on`): Application log, source `criofire`, event IDs
    1001 (blocked), 1002 (changed), 1003 (address blocked after failed sign-ins), 1004 (more blocked
    connections than reported one by one);
  - to a **syslog server** (`--syslog siem.example.com --protocol tls`): RFC 5424 with the event in
    ArcSight CEF, over UDP, TCP or TLS (whose certificate this PC must trust). While the server can't
    be reached the latest 10,000 events are kept, in memory.

  Repeats within 5 seconds are one event with a count. Only an administrator can change this. An
  administrator of the PC could alter the record on it: send it elsewhere where that matters.
- **Data used per program**: Connections → *Data used* (or `criofire usage [today|7d|30d]`) shows how
  much each program sent and received today or over the last 7 or 30 days, most first. The service
  reads Windows' own network events (Microsoft-Windows-Kernel-Network: process id and byte count of
  every TCP and UDP send and receive) and keeps only per-program daily totals for 31 days, in
  `%ProgramData%\criofire\data-usage.json`. Traffic that stays on the PC (loopback) is not counted;
  Windows services that share a svchost.exe are counted together. *Clear counts* (or
  `criofire usage --reset`) starts again from zero.
- **Updates**: once a day the service asks GitHub Releases whether a newer CrioFire is out (the
  request carries nothing about the PC or its rules; the service's own connections are allowed in
  every mode). What happens then is the administrator's choice (Settings → Updates):
  - **Ask me before installing** (the default, `criofire updates manual`): a banner and one
    notification; *Install now* (or `criofire updates install`) installs it after Windows asks for
    an administrator's approval.
  - **Install it automatically** (`criofire updates automatic`): the service installs it itself,
    also with nobody signed in. A version that fails is tried again after a day.

  Either way the service downloads the installer into a folder only administrators can open, and runs
  it only if its SHA-256 is the published one, CrioSoft LLC signed it (with a certificate that was not revoked), and it is CrioFire in exactly
  the announced version, newer than this one. The app closes for a moment and opens again; the rules
  stay in force meanwhile, and rules, mode and settings are kept. Copies that did not come from the
  installer (the portable zip) only get the notice. `criofire updates off` turns the check off;
  `criofire version --check` asks once.

  Group policy, DWORDs under `HKLM\SOFTWARE\Policies\CrioSoft\CrioFire`: `DisableUpdateCheck` = 1
  turns the check off; `AutomaticUpdates` = 1 installs automatically, 0 never without an administrator.
- **Dashboard and Reports** show allowed traffic next to blocked traffic: totals, how much was
  allowed automatically, the programs and services allowed most, the reasons and destinations, and
  the same in the CSV export.

### The desktop app

Start `criofire-ui.exe` from the published folder while the `criofire` service runs. It needs no
administrator rights. Its look is ice and fire: light blue means allowed or safe, fire red means
blocked, on glass panels that glow softly in their color. Light and dark themes follow Windows by
default; switch with the sun/moon button or in **Settings** (remembered per user in
`%LocalAppData%\CrioFire\ui.txt`).

The first time the window opens, a short welcome tour explains what CrioFire does, lets you pick
the mode and whether it starts with Windows, and shows where Panic, Activity and Rules are.
Skipping it changes nothing; **Settings → About → Show the welcome tour** opens it again.

The app follows the Windows display language when it is one of its 16 (English, Chinese
(Simplified), Hindi, Spanish, Arabic, French, Bengali, Portuguese (Brazil), Russian, Indonesian,
Urdu, German, Japanese, Turkish, Korean, Vietnamese), else English; **Settings → Language** picks
another. The command line and the service stay in English. See [docs/TRANSLATING.md](docs/TRANSLATING.md).

Everything works from the keyboard and with screen readers (Narrator, NVDA, JAWS), and a Windows
contrast theme replaces the app's colors with its own. Ctrl+1 to Ctrl+8 open the pages, F5
reloads, Ctrl+F searches. See [docs/ACCESSIBILITY.md](docs/ACCESSIBILITY.md).

- **Dashboard**: the protection ring and mode (Learning / Ask / Allow-list), blocked connections
  over the last 24 hours, the addresses or programs blocked most, programs waiting for your decision, and live
  connections. Switching to Ask or Allow-list offers to allow everything running now, then asks you
  to confirm within 60 seconds that your network still works. Click any panel, or a program in one,
  to open its full list in Activity. Click an hour in the chart to see which addresses were behind
  it: a quiet night is then easy to tell from a firewall that stopped working.
- **Activity**: every blocked and allowed connection the service recorded, grouped by program or
  service, destination, port and reason. Filter by blocked / allowed, the last hour to 30 days,
  direction, reason (your rules, no rule, automatic, local only, panic) and search text, 100 rows a
  page. Select one or many rows (Ctrl, Shift, or *Select page*) to allow, allow for an hour, or
  block them at once: blocked rows stopped by a port/address rule remove that rule, svchost.exe rows
  get a service rule. The details pane shows the program (description, publisher, version), its
  Windows services, the remote address with host name and whether it is local or on the internet,
  the port and its usual service, the local endpoint, why it was blocked or allowed, the rules that
  apply, and what the program has open right now; open its file location or copy the details.
- **Program details** (a row's right-click menu, the details window, or an alert): who signed the
  file and whether Windows trusts the signature (valid, not signed, changed after signing, expired,
  revoked, untrusted), the certificate's issuer, validity and thumbprint, the file's description,
  company, product, version, original name, size and SHA-256. From there: open the file location,
  search the web for the program, or open VirusTotal's report for the SHA-256 (nothing is uploaded).
- **Network tools** for a connection's remote IP address (right-click menu, details window, or an
  alert): ping, trace route (`tracert`), name lookup (`nslookup`), the open connections with that
  address and the programs behind them (`netstat -ano`), who owns the address (ipinfo.io), and a TCP
  test of the connection's port, with the output in the window to copy. It also opens an SSH
  session, Remote Desktop, Telnet to the port, or PowerShell with `Test-NetConnection` in a window
  of their own. Only IP addresses reach these commands. The tools connect from this PC, so in Ask
  or Allow-list mode CrioFire may ask about them like any other program.
- **Rules**: *What is blocked* at the top lists every port and address a rule blocks (click one to
  see the rules behind it) and how many programs and services are blocked. Below, program, port and
  address, and service rules, filtered by text (a program, service, port such as 445, or address such
  as 10.0.0.5, also inside ranges), allow/block, direction and kind, and sorted by any column. Click
  a rule's Allow or Block chip to switch it; select several to switch or remove them at once; the
  right-click menu also changes the direction. Add program, network and service rules from the top.
- **Connections**: live TCP and UDP connections with the program, and for svchost.exe the services,
  that own each, every 5 seconds; allow or block the selected one. *Data used* lists how much each
  program sent and received today, in 7 days or in 30 days, with its share of the total.
- **Reports**: the last 24 hours, 7 days or 30 days: totals compared with the period before,
  blocked connections per hour or day (your rules vs. no rule yet), the programs and destinations
  blocked most, outbound vs. inbound, and what was allowed and why. **Export CSV** for spreadsheets;
  **Save as PDF** writes a print-ready PDF (US Letter) with CrioFire Private Firewall and CrioSoft LLC
  on every page, page numbers, and every table continued over as many pages as it needs, column
  headings repeated; it ends with the rules in force when it was made.
- **Alerts** in `ask` mode: a window in the corner for each program the mode stopped.
  *Allow* and *Block* add a permanent rule; *Allow 1 hour* adds one that CrioFire removes again
  (`criofire allow <app> --for 60` does the same). Press and hold *Allow 1 hour* for 15 minutes,
  30 minutes or 24 hours (or use the arrow keys): release over one to pick it, then press the button
  again to confirm. Closing the alert means "not now": the program stays blocked and waits on the
  dashboard. Before deciding, the links under the program open its details (signature, publisher,
  SHA-256), its file location, a web search for it, or the network tools for the address it wanted.
- **Notification area**: the CrioFire flame sits next to the clock. It turns gray when the service
  isn't running and shows a red dot when programs wait for your decision. Click it to open the
  app; right-click to switch mode, start with Windows, or exit. Closing the window keeps CrioFire
  in the notification area (Settings can turn that off); exiting the app never stops the firewall
  service. Only one copy of the app runs: starting it again brings the window forward.
- **Start with Windows**: Settings, the tray menu, or the offer when you first switch to Ask mode.
  It adds `criofire-ui.exe --tray` to your user's startup programs (HKCU `Run`), so alerts work
  right after you sign in.

Reports come from the service's log of blocked connections (`%ProgramData%\criofire\blocked.log`,
plus `blocked.1.log` after it rotates, as the history settings allow). Temporary rules are kept in
`%ProgramData%\criofire\temporary-rules.json`, so they expire on time even if the service restarts.

### Without administrator rights

While the `criofire` service runs, the desktop app and the command line talk to it over a local
named pipe (`\\.\pipe\criofire`), so they work from a normal account:

- Anyone signed in to the PC can read status, rules, mode and blocked connections.
- Changing rules or the mode is allowed for an elevated administrator, or for CrioFire's own
  `criofire.exe` / `criofire-ui.exe` started from the service's install folder (which only
  administrators can write to). Other programs are refused.
- The pipe cannot be reached over the network, and no other program can take over its name.

From an administrator terminal, `criofire` talks to the filtering engine directly, so recovery
commands such as `criofire panic` work even when the service is stopped.

### Modes

| Mode | Programs without a rule | Notes |
| --- | --- | --- |
| `learning` (default) | may connect | nothing is blocked unless a rule says so |
| `ask` | blocked outbound | the app shows an alert for each one: Allow, Allow for 1 hour, or Block |
| `allowlist` | blocked outbound, silently | only programs with an allow rule connect |

In `ask` and `allowlist` CrioFire lets through loopback (connections that stay on this PC) and, by
default, Windows services hosted in `svchost.exe` (DNS, DHCP, Windows Update) and the Windows kernel.
Both can be switched off, a third one (the local network, on home and work networks) can be switched
on, and everything they allow is listed under Activity → Allowed.
Inbound traffic stays under Windows Firewall plus any per-app inbound rules you add.

Block rules, too, apply only to traffic that leaves the PC: a blocked program can still talk to
other programs on the same PC (a local server, a development tool, an editor's helper), so blocking
it from the network does not break what it does locally. A rule that names a local address itself
(block `127.0.0.1`) does apply. To have every block rule stop local connections as well, put
`block-local` in `%ProgramData%\criofire\diagnostics.txt` and restart the service.
`--allow-running` first gives every program running now an allow rule, a quick way to start.

Before leaving Learning mode, see what a blocking mode would stop: `criofire would-block` (or
**What would Ask mode block?** on the dashboard) lists the programs that connected in the last 7 days
without a rule, with their destinations, judged against your rules and the automatic rules as they
are now. Switching from Learning to Ask or Allow-list in the app shows that list first, so you can
allow the programs you trust in the same step; on the command line, `--allow-learned` allows all of
them.

Safety by design: switching to `ask` or `allowlist` asks you to confirm within 60 seconds that
your network still works, and switches back if you don't. Filters are persistent and survive reboots
until you remove them.

### Panic

When something can't connect, or something is connecting that shouldn't, panic (the **Panic...**
button in the app, or `criofire panic`) offers three ways out:

| Choice | What happens | Your rules |
| --- | --- | --- |
| Allow everything (`panic`, `panic allow`) | Every connection in and out is allowed | Kept, paused |
| Block all network traffic (`panic block`) | No new connection in or out; traffic that stays on this PC still works; connections already open are not cut. Whoever did it through Remote Desktop or SSH can connect again (see *Stay connected*) | Kept, overridden |
| Remove all rules (`panic remove`) | Every CrioFire filter is deleted, mode back to Learning | Deleted, cannot be undone |

The first two add one filter per layer above every rule and change nothing else, so **Resume**
(`criofire resume`) brings back exactly the rules, mode and automatic rules there were before. Panic
stays on across restarts until you resume; the app shows a banner and the tray icon a red dot meanwhile.
You can inspect them with `netsh wfp show filters`.

"Allow everything" pauses your own rules. It does not lift rules set by your organization (CrioFire
Server), and it cannot allow what another firewall blocks: Windows Firewall, a VPN client or a
security suite keep their own filters, and in Windows a block from any of them beats an allow from
CrioFire. When something is still blocked, `criofire events --all` names the filter that dropped
each connection and who made it, and `criofire diagnostics` lists every CrioFire filter that can
still block (in Learning mode all of them do; only the catch-all block of Ask and Allow-list goes).

## How it works

**What the service sees of your browsing.** For domain rules, the service reads Windows' name lookups
as they complete (a real-time event trace of the DNS client). Each lookup is compared with your domain
rules in memory and then dropped: nothing is written to disk or sent anywhere, and when there are no
domain rules the lookups are not even compared.

CrioFire registers its own WFP provider (`criofire-provider`) and sublayer (`criofire-sublayer`),
then adds filters at the ALE connect (outbound) and receive-accept (inbound) layers for IPv4 and
IPv6, matched on the application's ID. No kernel driver is used; see
[docs/adr/0001-no-kernel-driver.md](docs/adr/0001-no-kernel-driver.md).

## Releases and signing

Releases are built and signed only by GitHub Actions, and only after the maintainer approves the
run. Binaries are signed by **CrioSoft LLC** through Azure Artifact Signing.
See [docs/RELEASING.md](docs/RELEASING.md).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md). What CrioFire does not stop is on one page:
[docs/KNOWN-LIMITS.md](docs/KNOWN-LIMITS.md).

## License

Copyright (C) 2026 CrioSoft LLC. CrioFire is licensed under the
[PolyForm Noncommercial License 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0) with
CrioSoft's additional permissions for small businesses (up to 3 computers) and a 30-day business
evaluation; see [LICENSE](LICENSE). It is free for personal use, charities, schools, public research,
public safety, health and environmental organizations, and government institutions.

Other business or commercial use needs a CrioSoft Commercial License, priced per protected computer
per year: see [LICENSING.md](LICENSING.md) for who pays and [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)
for the terms.
