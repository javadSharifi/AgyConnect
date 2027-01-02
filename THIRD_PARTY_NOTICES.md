# Third-Party Notices

AgyConnect is released under the [MIT License](LICENSE). It uses or optionally downloads the following third-party software:

## Compiled Go Dependencies (see `go.mod` / `go.sum`)

| Module | License |
| :--- | :--- |
| `github.com/spf13/cobra` | Apache-2.0 |
| `github.com/zalando/go-keyring` | MIT |
| `modernc.org/sqlite` (and `modernc.org/*` transitive deps) | BSD-3-Clause |
| `github.com/danieljoos/wincred` | MIT |
| `github.com/godbus/dbus/v5` | BSD-2-Clause |
| `github.com/google/uuid` | BSD-3-Clause |
| `github.com/dustin/go-humanize` | MIT |
| `github.com/inconshreveable/mousetrap` | Apache-2.0 |
| `github.com/mattn/go-isatty` | MIT |
| `github.com/ncruces/go-strftime` | MIT |
| `github.com/spf13/pflag` | BSD-3-Clause |
| `golang.org/x/sys` | BSD-3-Clause |

## Build-Time Tooling (not bundled into binaries)

- `github.com/akavel/rsrc` — MIT (embeds Windows icon resource during CI builds)
- Tailwind CSS — MIT (generates `docs/assets/site.css` statically)
- Inno Setup — Inno Setup License (packages optional Windows installer in CI)

## Optionally Downloaded at Runtime (not bundled in releases)

- **XTLS/Xray-core** (`v26.12.22`, pinned with compiled-in SHA-256 digests) — Mozilla Public License 2.0 (MPL-2.0). Downloaded directly from `https://github.com/XTLS/Xray-core/releases` only when a user invokes the Xray installer. Source code and license: https://github.com/XTLS/Xray-core

## Documentation Website Analytics

- **GoatCounter** (`https://www.goatcounter.com/`) — EUPL-1.2 / open-source cookieless analytics loaded on the `docs/` GitHub Pages site only (never in the AgyConnect desktop/CLI app).

## Smart RTL Embedded Font (Optional, Opt-In)

- **Vazirmatn Variable Font** (`internal/rtl/assets/Vazirmatn-Variable.woff2`) — SIL Open Font License 1.1 (OFL-1.1), Copyright 2015 The Vazirmatn Project Authors. Upstream: https://github.com/rastikerdar/vazirmatn. Full license text: [`internal/rtl/assets/Vazirmatn-OFL.txt`](internal/rtl/assets/Vazirmatn-OFL.txt). Bundled for offline Persian, Arabic, Hebrew, and mixed-script rendering when a user opts in to AgyConnect's Smart RTL patch.
