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

`except` comes first, so mistyped passwords can't lock you out. Check with `criofire offenders`: it
shows the blocked addresses and the mail server logs that were found. To let an address in again:
`criofire offenders unblock <address>`. If you are locked out remotely, wait until the time is up
or use the server's own console.

Mail servers: Exchange is covered by the event log. hMailServer needs *Settings → Logging → SMTP* on
(POP3 and IMAP too, if they are open to the internet); MailEnable and SmarterMail need their SMTP
activity logs on. If the logs are in another folder: `criofire offenders --mail-logs D:\Mail\Logs`.

An attack spread over thousands of addresses, each trying a few times, stays under any such limit.
Strong passwords, two-step sign-in, and not exposing Remote Desktop to the internet at all remain the
better protection.
