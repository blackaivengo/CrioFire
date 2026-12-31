# Known limits

What CrioFire Private Firewall does not do, or does only in part, on one page. The
[README](../README.md) explains each feature; [SECURITY.md](../SECURITY.md) says how to report a way
around it that is not listed here.

**State of the project.** CrioFire 0.1.0 is a release candidate, written by a very small company. It
has not had an independent security audit. Keep Windows Firewall and your antivirus on.

## What it cannot stop

- **Programs with administrator rights.** They can take ownership of the service or remove CrioFire's
  filters directly. CrioFire runs without a kernel driver; it makes this harder and visible, not impossible.
- **Misuse of an allowed program.** Code injected into it, or a harmful DLL it loads, has its access. An
  allowed PowerShell, Python or curl does whatever the script behind it says.
- **Harmful files.** CrioFire is not antivirus: it does not look for malware.
- **Attacks below IP addresses**, such as ARP spoofing on the local network.
- **WSL 2, Hyper-V and other virtual machines.** Their connections do not pass CrioFire's rules, "Block
  everything" included. `criofire wsl block` switches the separate firewall Windows 11 22H2 and later have
  for WSL. Protect other virtual machines from inside.

## What depends on the mode

- **Learning mode, the default, blocks only what a rule blocks.** Everything else connects and is recorded.
- **Ask mode blocks first, then asks.** A new program's first connection fails until you allow it.
- **Copies of a blocked program** under another name are recognized in Learning mode when they first
  connect, and blocked within seconds: the first connection can get through. A program that changes its own
  contents is not recognized. Ask and Allow-list mode stop both.
- **Windows services in svchost.exe may connect** in Ask and Allow-list mode, so a program can send files
  through one of them (BITS). `criofire auto essential on` limits this to the services Windows needs.

## What is approximate

- **Domain rules** work on the addresses Windows looks up. Other sites on the same address are blocked too,
  and lookups an application makes itself (a browser's secure DNS) are not seen.
- **Staying connected** works for Remote Desktop, and for `criofire` run over SSH. The address is what Windows
  records at the sign-in. After an address change (most home and mobile connections) it does not help. Of
  VPNs only Tailscale's program is recognized and kept online; for another one, allow its program or port
  yourself before you block everything. AnyDesk, TeamViewer and PowerShell remoting are not recognized.
  Windows Firewall can still close the port, and so can the hosting provider.
- **Countries on the map** are where an address is registered or hosted. An attacker using a rented server or a
  VPN shows up there. The table is as old as the release.
- **Changed programs** are noticed by looking at their files every 2 seconds, not at the moment of the change.
- **Attack protection** reads failed sign-ins from Windows' and the servers' logs, so an attacker always gets
  a few tries first. Blocking an address, or the network it is in, can also shut out somebody who shares it.
  Website sign-ins behind a proxy or CDN must be left out. Cloudflare's addresses are never blocked
  automatically, so an attacker who comes through Cloudflare has to be stopped there. The list of its
  addresses is as old as the release.

## What is off until you turn it on

Attack protection for servers, closing incoming connections, threat blocklists and sending logs to other
systems. Until then incoming connections are left to Windows Firewall and your own rules.

## What CrioFire cannot allow

What another firewall blocks. In Windows a block by Windows Firewall, a VPN client or a security suite beats
an allow by CrioFire.
