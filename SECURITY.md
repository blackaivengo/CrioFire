# Security policy

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Report privately through GitHub:
<https://github.com/blackaivengo/CrioFire/security/advisories/new>. If you cannot use GitHub, write to
<support@criosoft.com> with "Security" in the subject and without the details; we will agree on a safe
way to send them. Include the CrioFire version, Windows version and
architecture, and steps to reproduce.

We aim to acknowledge reports within 3 business days and to agree on a disclosure date with you.

Only the newest release gets security fixes.

## Research

Test on computers you own or may test. We won't take legal action over good-faith research that stays
within this policy, avoids other people's data and gives us a fair chance to fix the problem before it
is published. There is no paid bounty; we credit you in the release notes if you want.

## Scope

In scope: ways to bypass or disable CrioFire rules without administrator rights, privilege
escalation through `criofire-svc` or its local API, tampering with signed releases, and
anything that could leave a PC unexpectedly cut off from the network.

## What a firewall cannot do

The full list is in [docs/KNOWN-LIMITS.md](docs/KNOWN-LIMITS.md).

CrioFire controls which programs may use the network. Malware already running with
administrator rights can remove any user-mode filter, and code injected into an allowed program
inherits that program's access. CrioFire alerts on changes where it can, but it is not antivirus.

CrioFire's self-protection (the check of its own files, the locked service with tamper protection
on, the restart after its process is ended) is there to stop programs without administrator
rights, to make tampering by administrator-level programs harder, and to make it visible. It is not
a boundary against code that already runs as administrator or SYSTEM: such code can take ownership
of the service or remove the filters directly. Reports that need administrator rights to begin with
are welcome as hardening ideas, but are not treated as vulnerabilities.
