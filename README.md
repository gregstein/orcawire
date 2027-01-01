<p align="center"><img src="docs/screenshots/logo.png" width="112" alt="OrcaWire logo"></p>

# OrcaWire: network monitor and per-app firewall for Windows

See which apps use your internet, and block the ones you don't want. A free GlassWire alternative for Windows 11, written in Rust.

**[Download OrcaWire-Setup.exe](https://github.com/gregstein/orcawire/releases/latest/download/OrcaWire-Setup.exe)** | [Manual](docs/MANUAL.md)

![Traffic page with a live graph and a list of apps](docs/screenshots/traffic.png)

<sub>Screenshots use sample data.</sub>

## Features

- Live traffic graph
- Allow or block any app
- Ask before new apps connect
- Usage by app, host, country and port
- Who made an app and what started it
- Alerts for new devices and DNS changes
- Anti-theft: lists changes to files, registry, services, startup, accounts, USB and programs, with undo for many
- Restarts itself if malware kills it
- No kernel driver, account or telemetry

<p align="center"><img src="docs/screenshots/ask-to-connect.png" width="400" alt="Git for Windows wants to connect to github.com: Block or Allow"></p>

![Details of one app](docs/screenshots/app-details.png)

## Install

Run `OrcaWire-Setup.exe` and choose Install. It isn't code signed, so SmartScreen may warn you.

To uninstall, use Windows Settings, Installed apps.

## OrcaWire vs GlassWire

| | OrcaWire | GlassWire Free |
|---|---|---|
| History | 1 year per app | 24 hours |
| Ask to connect | Yes | Premium |
| Click to block | Yes | Premium |
| Profiles | Yes | Premium |
| Android app | No | Yes |

<sub>From [GlassWire's pricing page](https://www.glasswire.com/pricing/), 29 December 2026. OrcaWire is not connected with GlassWire.</sub>

## Build

Needs Rust and the Visual Studio C++ build tools.

    cargo run -p orcawire --profile quick -- --demo    # sample data
    pwsh tools/dist.ps1                                # release, also needs Python

## Licence

[PolyForm Noncommercial 1.0.0](LICENSE). Free to use, change and share, but not to sell or use commercially.

Copyright 2026 Med Amine Belbachir. [Third-party licences](docs/ASSET-LICENSES.md).
