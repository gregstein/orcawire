# Third-party assets

Retrieved 2026-12-28. `tools/licenses.py` collects these texts and those of the Rust libraries;
`tools/dist.ps1` puts them in `LICENSES.txt` beside the app.

| Folder | Source and version | Licence | Required attribution |
|---|---|---|---|
| `assets-src/orcawire-logo.png` and the icons and marks made from it | Supplied by the author. Resized and recoloured by `tools/make_icon.py` | Part of OrcaWire, under its licence | Required Notice in `LICENSE` |
| `flags/` | https://github.com/lipis/flag-icons, npm `flag-icons` 7.10.0 (https://registry.npmjs.org/flag-icons/-/flag-icons-7.10.0.tgz), `flags/4x3` | MIT, `docs/licenses/flag-icons.txt` | Keep the copyright and permission notice |
| `flags-png/` | 40x30 RGBA PNGs rendered from `flags/` with resvg 0.45.1 | MIT, as `flags/` | As `flags/` |
| `icons/` | https://github.com/phosphor-icons/core, npm `@phosphor-icons/core` 2.1.1 (https://registry.npmjs.org/@phosphor-icons/core/-/core-2.1.1.tgz), regular weight, unmodified | MIT, `docs/licenses/phosphor.txt` | Keep the copyright and permission notice |
| `icons/fin.svg` | Drawn for OrcaWire | Own work | None |
| `fonts/IBMPlexSans/` | https://github.com/IBM/plex, release `@ibm/plex-sans@1.3.6`, font version 3.006 | SIL OFL 1.1, `OFL.txt` | Include copyright and licence. Reserved Font Name "Plex": modified versions must be renamed. Fonts may not be sold by themselves |
| `geo/` | DB-IP Lite IP to Country, 2026-12, https://db-ip.com/db/download/ip-to-country-lite, decompressed only | CC BY 4.0, https://creativecommons.org/licenses/by/4.0/ | Credit DB-IP.com in the app, link to https://db-ip.com and the licence, and state any changes such as format conversion |

## Suggested About text

IP geolocation by DB-IP (https://db-ip.com), licensed under CC BY 4.0.

## Left out on purpose

Device makers (the IEEE list of network card addresses) are not included: no open
licence was found for that list. Devices are shown without a maker's name.
