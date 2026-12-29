<p align="center"><img src="docs/screenshots/logo.png" width="112" alt="OrcaWire logo, a faceted orca"></p>

# OrcaWire: network monitor and per-app firewall for Windows

OrcaWire shows which apps on your PC use the internet, how much they send and receive, and where they connect. It can
also ask you before a new app gets online. It is a free GlassWire alternative for Windows 11, written in Rust.

[Download the latest release](https://github.com/gregstein/orcawire/releases/latest) | [Manual](docs/MANUAL.md) | [Build it yourself](#build-from-source) | [Licence](#licence)

![OrcaWire's Traffic page: a live graph of downloads and uploads above a list of apps, with a rule for each app](docs/screenshots/traffic.png)

<sub>The screenshots show sample traffic. App names and icons belong to their owners, who have nothing to do with OrcaWire.</sub>

## What it does

- Draws a live graph of your traffic, downloads above the line and uploads below. Drag across it to see which apps were
  active at that moment.
- Allows or blocks each app, for good or for one hour.
- Holds back new apps in "Ask to connect" mode until you answer.
- Tells you what a program is: who signed it, where it sits on disk and what started it. Handy when Task
  Manager shows a dozen copies of `svchost.exe`.
- Adds up usage by app (for a year), and by host, country or port (for 90 days).
- Logs blocked attempts, apps whose file changed, new devices on your network, and changes to DNS or proxy settings.
- Lists the devices on your local network when you ask it to scan.
- Resists being switched off by other programs, and writes it down when one tries.

There is no kernel driver. OrcaWire uses the Windows Filtering Platform, the same layer Windows Firewall is built on.

## Install

1. Download the zip from [Releases](https://github.com/gregstein/orcawire/releases/latest) and unpack it.
2. Run `orcawire.exe` and choose Install. Windows asks for permission.

The programs aren't code signed, so Windows SmartScreen may warn you the first time. Each release lists the SHA-256 of
its files, or you can build them yourself.

OrcaWire starts in "Don't ask" and blocks nothing until you tell it to. You need 64-bit Windows 11. It hasn't been
tested on Windows 10.

## How to see which app is using your internet

Open the Traffic page. The list shows each app's speed now, its last minute as a small graph, and its total for the
session. Select an app to see its history, the addresses it connects to and the processes behind it.

![Details of one app: its traffic over 24 hours, its signature, its location and what started it](docs/screenshots/app-details.png)

For longer periods, use the Usage page. It covers the last 24 hours up to a year.

![Usage per app over 24 hours](docs/screenshots/usage.png)

## How to block an app from the internet

Click the rule at the end of the app's row and choose Block. The rule stays until you change it, also after
a restart.

To decide about every new app, switch to "Ask to connect". A request then shows up at the top right of your screen and
waits for your answer.

<p align="center"><img src="docs/screenshots/ask-to-connect.png" width="400" alt="A request: Git for Windows wants to connect to github.com, with Block and Allow buttons"></p>

## OrcaWire and GlassWire

Checked on 29 December 2026 against [GlassWire's pricing page](https://www.glasswire.com/pricing/). Their plans may
have changed since.

| | OrcaWire | GlassWire Free | GlassWire Premium |
|---|---|---|---|
| Price | Free, non-commercial use | Free | From $2.99 a month, billed yearly |
| Traffic history | 1 year per app | 24 hours | See their pricing page |
| Ask before an app connects | Yes | Listed as Premium | Yes |
| Block an app with a click | Yes | Listed as Premium | Yes |
| Firewall profiles | Yes | Listed as Premium | Yes |
| Source code | Public | Not listed | Not listed |
| World map | No | Listed as Premium | Yes |
| Watching other PCs | No | 1 connection | Yes |
| Android app | No | Yes | Yes |

GlassWire has been around for years and does more. If you want a firewall under an open source licence, look at
[Portmaster](https://github.com/safing/portmaster), [simplewall](https://github.com/henrypp/simplewall) or
[Fort Firewall](https://github.com/tnodir/fort).

## Privacy

Your traffic history stays on your PC, in `C:\ProgramData\OrcaWire`. OrcaWire has no account and no telemetry, and it
doesn't look for updates. Countries come from a file inside the program. A network scan talks only to your local network
and runs only when you click it.

## Limitations

- The first connection of a new app fails while you decide, because Windows can't pause it without a driver. Some apps
  need a second try.
- "Ask to connect" covers outgoing connections. Windows Firewall still handles incoming ones.
- Apps that use their own encrypted DNS show up with an address instead of a name.
- Malware with administrator rights can get past OrcaWire. It isn't an antivirus and doesn't replace one.
- Screen readers can't read the window yet.

The [manual](docs/MANUAL.md#limits) has the full list.

## Questions

### Is OrcaWire free?
Yes, for any non-commercial use. There is no paid version.

### Is it open source?
No, not in the strict sense. The source code is public and you may read, change and share it, but the licence rules out
commercial use, and open source licences can't do that. The usual word is "source-available".

### Can I use it at work?
Not in a business. Schools, charities, public research and government bodies may use it. The [licence](LICENSE) has the
exact terms.

### Does it replace Windows Firewall?
No, the two run side by side. OrcaWire doesn't touch Windows Firewall's settings and can't let through what it blocks.

### I'm offline. How do I get my connection back?
Turn the firewall switch off. If the window doesn't help, open "OrcaWire - restore internet access" from the Start menu,
which removes every block.

### How do I uninstall it?
Windows Settings, Installed apps, OrcaWire. This also deletes your rules and history.

## Build from source

You need Windows 11, the Visual Studio C++ build tools and Rust (releases are built with 1.91). Python is only used to collect licence
texts for a release.

    cargo run -p orcawire --profile quick -- --demo    # sample data, needs no service
    cargo test -p orcawire-proto -p orcawire-service
    cargo test -p orcawire --profile quick
    pwsh tools/dist.ps1                                # release build in dist\OrcaWire

The code is split into `crates/service` (measuring, rules, history), `crates/app` (the window, in
[GPUI](https://www.gpui.rs/)) and `crates/proto` (what the two say to each other). Some service tests are skipped
because they change the live firewall or need administrator rights; run those only in a virtual machine. The reasoning
behind the design is in [docs/DESIGN.md](docs/DESIGN.md).

## Licence

Copyright 2026 Med Amine Belbachir. OrcaWire is available under the
[PolyForm Noncommercial License 1.0.0](LICENSE). You may use, change and share it for non-commercial purposes. You may
not sell it or use it to make money.

It includes work by others under their own licences, among them GPUI (Apache-2.0), Phosphor icons and flag-icons (MIT),
IBM Plex Sans (OFL) and country data from [DB-IP](https://db-ip.com) (CC BY 4.0). See
[docs/ASSET-LICENSES.md](docs/ASSET-LICENSES.md).

GlassWire is a trademark of its owner. OrcaWire is not connected with it.
