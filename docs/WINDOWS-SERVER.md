# CrioFire on Windows Server

The firewall itself (not to be confused with CrioFire Server, the management console in
[SERVER.md](SERVER.md)) runs on Windows Server 2019, 2022 and 2025, 64-bit. Every change is tested
on Windows Server 2025. On Windows Server 2016 it works too, but Windows there can't deliver
connections as they happen: CrioFire has to ask for them, which leaks memory in Windows' own library,
so it is not recommended.

## Install

```
msiexec /i criofire-<version>-x64.msi /qn CRIOFIRE_MODE=learning CRIOFIRE_AUTOSTART=0
```

- Start in **Learning** mode: nothing is blocked for lack of a rule, while your blocklists, block
  rules and attack protection already work.
- **Don't use Ask mode on a server.** It asks the person at the screen; with nobody signed in, new
  programs are simply blocked. When you know what the server needs (`criofire would-block` lists it),
  switch to Allow-list: `criofire mode allowlist --allow-learned`.
- **Server Core** has no desktop, so the app does not run there; everything can be done with
  `criofire.exe`. `CRIOFIRE_AUTOSTART=0` keeps the app from being started at sign-in.
- CrioFire's modes are about outgoing connections. Which ports are open to the outside stays with
  Windows Firewall, or with rules such as `criofire block --in --tcp --port 3389 --networks public`.

## Protect it

```
criofire blocklist except <your own fixed address>
criofire offenders on
criofire blocklist on
```

`except` comes first, so mistyped passwords can't lock you out. `criofire offenders` shows what is
protected, the limits and the latest addresses; the app shows all of them under *Blocked addresses*.

- An address is blocked for 5 minutes, the next time for 30, then for 24 hours, and then until you
  unblock it. Other times: `criofire offenders steps 10,60,1440`.
- Each defense has its own limit: `criofire offenders set rdp --failures 5 --minutes 15`. Turn off
  what you don't use: `criofire offenders set sql off`.
- Bots that attack mail servers are patient: one try every ten or twenty minutes, all day. Count over a
  day to catch them: `criofire offenders set mailenable --failures 5 --minutes 1440`. Lower numbers
  catch more, and also a phone that keeps trying an old password.
- Remote Desktop is watched on the port set in Windows. If it is reached on another one (a router or
  proxy in front changes it), say so: `criofire offenders set rdp --port 3390`. A monitoring service
  that only opens the port looks like an attack: make an exception for it.
- `criofire offenders unblock <address>` lets an address in; `never` also keeps it from being blocked
  again; `block` blocks one by hand.

Only connections that were really made count: forged packets block nobody. Ten from one address
within 3 minutes, without a sign-in, count at once.

**If your own address changes** (most home and mobile connections), an exception for it is of little use:
it goes stale, and then protects whoever has the address next. The better way is a VPN (WireGuard or
Tailscale, for example) with Remote Desktop open to the VPN only. Try it, and have the server's own
console at hand, before closing the port to the internet.

## At a hosting provider

The other servers on your server's local network usually belong to other customers. Windows Firewall
often trusts that network more than the internet. Close it:

```
criofire incoming                 what was used in the last 7 days, and from where
criofire incoming local           tried out for 2 minutes
criofire incoming keep            after checking that you can still connect
```

A web server that needs nothing else can be closed to everyone, with only its ports left open:

```
criofire incoming open 80,443
criofire incoming open 3389 --from vpn
criofire incoming all
criofire incoming keep
```

A mail server needs its ports too (25, 465, 587, 993 ...). Look at the list first: the provider's own
backup or monitoring may connect over the local network; open those ports to its addresses
(`--from 10.0.0.5`). Ask the provider about a private VLAN as well: it also stops what no firewall on
the server can, such as ARP spoofing.

You cannot lock yourself out from the address you work from: CrioFire keeps it open (`criofire connected`
shows which). If your address changes afterwards, that does not help. A block of everyone then needs an
exception for your VPN, or the server's own console.

Mail servers: Exchange is covered by the event log. hMailServer needs *Settings → Logging → SMTP* on
(POP3 and IMAP too, if they are open to the internet); MailEnable and SmarterMail need their SMTP
activity logs on. If the logs are in another folder: `criofire offenders --mail-logs D:\Mail\Logs`.

An attack spread over thousands of addresses, each trying a few times, stays under any such limit.
Strong passwords, two-step sign-in, and not exposing Remote Desktop to the internet at all remain the
better protection.

## The app over Remote Desktop

Glow and shadows are left out over Remote Desktop and on servers without a graphics card, where they
would make the app slow. Settings → Appearance turns them on or off yourself.
