# Third-party notices

CrioFire Private Firewall includes the following open-source components. They remain under their own
licences, which allow use in commercial products.

## PDFsharp and MigraDoc

Used to save reports as PDF files (`CrioFire.Reporting`). NuGet package `PDFsharp-MigraDoc-WPF`, version 6.2.x (MIT). Versions 6.5 and later are AGPL or commercial and are not used.

```
The MIT License (MIT)

PDFsharp: Copyright (c) 2005-2026 empira Software GmbH, Troisdorf (Cologne Area), Germany
MigraDoc: Copyright (c) 2001-2026 empira Software GmbH, Troisdorf (Cologne Area), Germany

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute,
sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

## Spamhaus DROP

One of the optional threat blocklists is the Don't Route Or Peer (DROP) list by **The Spamhaus Project**,
(c) The Spamhaus Project SLU. The lists are not part of CrioFire and are not passed on with it: each PC
downloads them from spamhaus.org, under https://www.spamhaus.org/drop/terms/. CrioFire is not affiliated
with or endorsed by The Spamhaus Project.

## Feodo Tracker

Another optional blocklist is **Feodo Tracker** by abuse.ch (CC0, https://abuse.ch/terms-of-use/), also
downloaded by each PC from its publisher.

## DB-IP and Natural Earth

The app's Map page finds the country of an address with the **IP to Country Lite** database by
[DB-IP](https://db-ip.com), licensed under the Creative Commons Attribution 4.0 International License
(https://creativecommons.org/licenses/by/4.0/), here converted to a compact form (`build/make-geo.py`).
IP Geolocation by DB-IP.

The outlines of the countries are from **Natural Earth** (public domain, https://www.naturalearthdata.com), as
packed by world-atlas (ISC, Copyright 2013-2019 Michael Bostock).

## Microsoft .NET

The .NET runtime and libraries are included with the self-contained programs under the MIT licence,
Copyright (c) .NET Foundation and Contributors. See https://github.com/dotnet/runtime/blob/main/LICENSE.TXT.

## WiX Toolset

The installer is built with the WiX Toolset v7 under its Open Source Maintenance Fee EULA; the
installer itself contains no WiX code beyond its custom-action helpers, which are licensed under the
MS-RL. See https://github.com/wixtoolset/wix.
