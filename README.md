<div align="center">

<img src="assets/logo.jpg" alt="AgyConnect v2 — Google Antigravity Proxy, Anti-DPI VPN & Account Switcher" width="132" />

# AgyConnect v2

**Fix `UNSUPPORTED_LOCATION` & Region Blocks for Google Antigravity (`agy` CLI & Desktop)**  
*Selective MITM Proxy • Built-in Xray/V2Ray VPN with Anti-DPI • Atomic Multi-Account Switcher*

[![Latest Release](https://img.shields.io/github/v/release/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Release&color=2EA44F)](https://github.com/javadSharifi/AgyConnect/releases/latest)
[![Go Version](https://img.shields.io/badge/Go-1.23%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Build: Static CGO=0](https://img.shields.io/badge/Build-Single%20Static%20Binary-2EA44F?style=flat-square)](INVARIANTS.md)
[![Windows](https://img.shields.io/badge/Windows-PC%20%7C%20ARM64-0078D6?style=flat-square&logo=windows&logoColor=white)](#-windows)
[![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%7C%20Intel-000000?style=flat-square&logo=apple&logoColor=white)](#-macos)
[![Linux](https://img.shields.io/badge/Linux-PC%20%7C%20ARM64%20%7C%20VPS-FCC624?style=flat-square&logo=linux&logoColor=black)](#-linux--vps)
[![Telegram](https://img.shields.io/badge/Telegram-Support%20Group-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/+oaiLS5lL1bk3OTk0)
[![GitHub Stars](https://img.shields.io/github/stars/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Stars)](https://github.com/javadSharifi/AgyConnect)

**Language:** 🇬🇧 [English](README.md) • 🇮🇷 [فارسی](README.fa.md) • 🇷🇺 [Русский](README.ru.md) • 🇨🇳 [简体中文](README.zh-CN.md) • 🇹🇷 [Türkçe](README.tr.md) • 🇸🇦 [العربية](README.ar.md)

**Project Docs:** [Documentation](https://javadsharifi.github.io/AgyConnect/) • [فارسی](https://javadsharifi.github.io/AgyConnect/fa.html) • [Русский](https://javadsharifi.github.io/AgyConnect/ru.html) • [简体中文](https://javadsharifi.github.io/AgyConnect/zh.html) • [Türkçe](https://javadsharifi.github.io/AgyConnect/tr.html) • [العربية](https://javadsharifi.github.io/AgyConnect/ar.html) • [`llms.txt`](https://javadsharifi.github.io/AgyConnect/llms.txt) • [`llms-full.txt`](https://javadsharifi.github.io/AgyConnect/llms-full.txt) • [Fix `UNSUPPORTED_LOCATION` Guide](https://javadsharifi.github.io/AgyConnect/fix-unsupported-location.html) • [Architecture Deep Dive](https://javadsharifi.github.io/AgyConnect/blog-selective-mitm-proxy.html) • [Go Reference (`pkg.go.dev`)](https://pkg.go.dev/github.com/javadSharifi/AgyConnect/v2)

</div>

> **What is AgyConnect v2?**  
> **AgyConnect** is a single static Go (`CGO_ENABLED=0`) launcher, selective local proxy, built-in **Xray/V2Ray Anti-DPI VPN**, and **multi-account switcher** for **Google Antigravity** (`agy` CLI & Desktop IDE), **Gemini API**, and **Google AI Studio** on **macOS, Windows, and Linux**. It resolves region & eligibility blocks including `UNSUPPORTED_LOCATION`, `"User location is not supported for the API use"`, `"Your current account is not eligible"`, `HTTP 403`, `400 FAILED_PRECONDITION`, and `Error 1008` without decrypting unrelated HTTPS traffic.

---

<div align="center">
  <img src="assets/dashboard.jpg" alt="AgyConnect v2 Web Control Center — Dashboard, VPN Pool & Multi-Account Switcher" width="900" />
</div>

---

## Quick Download & Install

Choose your operating system below to download and start **AgyConnect v2** in seconds — **zero Python or OpenSSL dependencies required**.

| OS & Architecture | Direct Download | Target Devices |
| :--- | :--- | :--- |
| 🪟 **Windows (64-bit)** | [⬇️ **Download for Windows**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Windows-PC-Setup.exe) | Windows 10 / 11 (`amd64` — Installer; [Portable `.exe`](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Windows-PC.exe)) |
| 🪟 **Windows (ARM64)** | [⬇️ **Download for Windows ARM64**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Windows-Snapdragon-Setup.exe) | Surface Pro X & Snapdragon Copilot+ (`arm64` — Installer; [Portable `.exe`](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Windows-Snapdragon.exe)) |
| 🍎 **macOS (Apple Silicon)** | [⬇️ **Download for macOS**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-macOS-M-Series.dmg) | M1–M5+ (`arm64` — `.dmg`) |
| 🍎 **macOS (Intel)** | [⬇️ **Download for macOS Intel**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-macOS-Intel.dmg) | Intel Macs (`amd64` — `.dmg`) |
| 🐧 **Linux (64-bit)** | [⬇️ **Download for Linux**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Linux-PC.tar.gz) | Desktop & VPS (`amd64`) |
| 🐧 **Linux (ARM64)** | [⬇️ **Download for Linux ARM64**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Linux-ARM.tar.gz) | Raspberry Pi & ARM64 servers (`arm64`) |

> All release binaries (including macOS `.zip` archives and checksums) are available on [**GitHub Releases**](https://github.com/javadSharifi/AgyConnect/releases/latest).

### 🪟 Windows
1. **Installer (Recommended):** Download [**`AgyConnect-Windows-PC-Setup.exe`**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Windows-PC-Setup.exe) (or [**`AgyConnect-Windows-Snapdragon-Setup.exe`**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Windows-Snapdragon-Setup.exe) for ARM64) to install with Desktop & Start Menu shortcuts.
2. **Portable (No Installer):** Download [**`AgyConnect-Windows-PC.exe`**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Windows-PC.exe) (or [**`AgyConnect-Windows-Snapdragon.exe`**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Windows-Snapdragon.exe)) and double-click to start the background proxy daemon and open the **Web Control Center**.
3. **Verify before running (unsigned binary):** Release binaries are currently **unsigned** (no EV Authenticode certificate), so Windows SmartScreen or Defender may warn. Compare SHA-256 against `checksums.txt` on the release page first:
   ```powershell
   Get-FileHash .\AgyConnect-Windows-PC-Setup.exe -Algorithm SHA256
   ```
   Only after confirming the hash matches, click **More info → Run anyway** (or restore from Defender quarantine only if the hash matches).

### 🍎 macOS
**Option A — Manual DMG Installer (verify checksum first; `.zip` also available on Releases):**
1. Download [**`AgyConnect-macOS-M-Series.dmg`**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-macOS-M-Series.dmg) (or [**`AgyConnect-macOS-Intel.dmg`**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-macOS-Intel.dmg) for Intel Macs) and compare `shasum -a 256 <file>` with `checksums.txt`.
2. Open the `.dmg` and drag **`AgyConnect.app`** into **`/Applications`**, or run **`Install-Mac.command`** *(first time: right-click → **Open** if macOS prompts; releases are ad-hoc signed, not Apple-notarized)*.
3. The installer clears Gatekeeper quarantine attributes, ad-hoc signs the bundle, installs `/Applications/AgyConnect.app` (falling back to `~/Applications/AgyConnect.app` if `/Applications` is not writable), links `agyconnect`, and opens the Web Control Center.

**Option B — Terminal Install (`install.sh`):**
> `scripts/install.sh` downloads `agyconnect-<os>-<arch>`, verifies `release-manifest.json` against the embedded **Ed25519** public key (requires OpenSSL 3+ or Python `cryptography`; stock macOS LibreSSL lacks Ed25519), checks SHA-256, backs up any existing binary, and installs atomically. You can download and inspect it before running:
```bash
curl -fsSL https://raw.githubusercontent.com/javadSharifi/AgyConnect/main/scripts/install.sh | bash
agyconnect
```

### 🐧 Linux & VPS
**Option A — Archive Download (verify checksum first):**
1. Download [**`AgyConnect-Linux-PC.tar.gz`**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Linux-PC.tar.gz) (or [**`AgyConnect-Linux-ARM.tar.gz`**](https://github.com/javadSharifi/AgyConnect/releases/latest/download/AgyConnect-Linux-ARM.tar.gz)) and compare `sha256sum <file>` with `checksums.txt`.
2. Extract and run **`Install-Linux.sh`** (installs atomically with backup/rollback and creates a desktop app shortcut) or `Start-Linux.sh`.

**Option B — Terminal Install (`install.sh`, Desktop & Headless VPS):**
```bash
curl -fsSL https://raw.githubusercontent.com/javadSharifi/AgyConnect/main/scripts/install.sh | bash
agyconnect
```
*(You can download `install.sh` first to inspect it. In piped `curl | bash` execution, `AGY_REPO` and `AGY_VERSION` overrides are ignored.)*

> **If AgyConnect saved you from `UNSUPPORTED_LOCATION`, please give the repo a [⭐ Star on GitHub](https://github.com/javadSharifi/AgyConnect) — it's free and helps other developers find the fix!**

---

## Table of Contents

- [Quick Download & Install](#quick-download--install)
- [Why AgyConnect v2?](#why-agyconnect-v2)
- [How It Works (Architecture)](#how-it-works-architecture)
- [Web Control Center & Terminal Dashboard](#web-control-center--terminal-dashboard)
- [Complete CLI Reference](#complete-cli-reference)
- [Configuration & Paths](#configuration--paths)
- [Security & Privacy](#security--privacy)
- [Frequently Asked Questions (FAQ)](#frequently-asked-questions-faq)
- [Build from Source](#build-from-source)
- [Contributing, Security & Community](#contributing-security--community)

---

## Why AgyConnect v2?

**AgyConnect v2** is rewritten from scratch in pure Go (`CGO_ENABLED=0`) as a static core binary with an embedded Web UI (optional built-in VPN/scanner downloads pinned **Xray-core** on demand). It addresses the main barriers to using **Google Antigravity** (Desktop App and `agy` CLI) in restricted or multi-account environments:

| Problem / Error | Why It Happens | How AgyConnect v2 Solves It |
| :--- | :--- | :--- |
| **`UNSUPPORTED_LOCATION` / Free-Tier Ineligibility** | Google Antigravity checks region/tier eligibility via CloudCode `loadCodeAssist` responses (`ineligibleTiers` / `ineligible_tiers`). | Runs a local selective MITM proxy (`127.0.0.1:8899`, fallback `8899..8909`) with a locally generated Root CA that strips `ineligibleTiers` and `ineligible_tiers` on `/v1internal:loadCodeAssist` responses (`gzip`, `deflate`, raw `deflate`, `identity`). |
| **Privacy Concerns with Full-Traffic MITM Proxies** | Generic MITM proxies decrypt all HTTPS traffic on your machine. | **Strict 3-Host Allowlist:** Decrypts *only* `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, and `autopush-cloudcode-pa.googleapis.com` on port `443`. Every other host and port passes through as raw TCP without decryption. |
| **Broken or Geo-Blocked VPN / Proxy Configs** | Many public V2Ray/proxy nodes fail against Google endpoints or get blocked mid-session. | Built-in **Xray-core** batch scanner tests `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `socks4://`, `http://`, `https://`, Base64 subscriptions, and free presets (`top100`, `verified`, `fast`, `secure`, etc.) directly against **Antigravity**, **Gemini API**, and **Google AI Studio**, plus exit Geo-IP and Cloudflare speed tests. |
| **No Separate VPN Client Needed + Auto-Failover** | Running external VPN clients alongside local proxies causes port conflicts or dead tunnels. | Built-in **VPN Supervisor** ranks healthy servers, connects to the fastest node, monitors tunnel health, detects conflicting TUN interfaces (`172.19.0.*`, `198.18.*`, `198.19.*`), and automatically fails over on drops. |
| **DPI / TLS Throttling & Clean-IP Routing** | Restrictive networks throttle TLS handshakes or block server IPs. | Built-in **Anti-DPI** profile (`chrome` uTLS fingerprint, `h2`/`http/1.1` ALPN, TLS fragmentation via `FragProxy`) and `--base` **Clean-IP / Chained Mode** support. |
| **Corrupted Sessions When Switching Accounts** | Antigravity stores auth state across multiple OS locations; manual copying breaks tokens. | **4-Store Atomic Switcher** snapshots and syncs OS Keyring (`go-keyring-base64:`), `.gemini` files, `app_storage.json`, and SQLite `state.vscdb` under OS file locks. Snapshots are encrypted with **Windows DPAPI** on Windows, and permission-protected (`0600`, **not encrypted at rest**) on macOS/Linux, with automatic `.rollback.json` recovery. |
| **Headless Linux / SSH / VPS Usage** | GUI-only tools cannot run on remote servers or SSH sessions. | Automatically detects headless environments (`DISPLAY`/`WAYLAND_DISPLAY` empty, `SSH_CONNECTION`/`SSH_TTY` set, or `AGY_HEADLESS=1`) and provides full CLI control (`up`, `scan --connect`, `exec -- agy`, `account`, `web`). |

---

## How It Works (Architecture)

```mermaid
flowchart LR
    App["Antigravity Desktop / agy CLI"] -->|"HTTPS / Proxy (127.0.0.1:8899)"| Proxy["Selective MITM Proxy"]
    Proxy -->|"3 CloudCode Hosts only\n(Strip ineligibleTiers)"| Upstream
    Proxy -->|"All Other Hosts\n(Raw TCP Passthrough)"| Upstream
    Upstream["Upstream Router\n(Direct or Built-in Xray VPN)"] -->|"Optional Anti-DPI / Clean IP"| Internet["Google CloudCode / Gemini / AI Studio"]
    Sup["VPN Supervisor\n(Health + Auto-Failover)"] -.->|"Hot-Reload Upstream"| Proxy
    Web["Embedded Web UI & REST API\n(127.0.0.1:8990)"] -.->|"Session Token / Password Auth"| Proxy
    Web -.->|"Manage Pool & Accounts"| Sup
```

---

## Web Control Center & Terminal Dashboard

Running `agyconnect` (without subcommands on a desktop OS) starts the proxy daemon, opens the embedded Web UI at `http://127.0.0.1:8990/#token=<session-token>` (URL fragment avoids leaking the token in HTTP logs or `Referer` headers; falling back to an ephemeral port if `8990` is busy), and displays a **live Terminal Dashboard** with quick hotkeys (`[O]` open browser, `[C]` copy Web UI URL, `[P]` copy proxy address, `[R]` refresh, `[Q]` quit).

The Web UI supports **English**, **فارسی (Persian)**, and **Русский (Russian)** and includes 4 tabs:

1. **Dashboard:** Live status cards for **Local MITM Proxy** (port, CA status, attached Antigravity process), **Built-in VPN & Exit IP**, **Active Account** (with tier & remaining quota), **VPN Server Pool**, and **Antigravity / Gemini Endpoint Health**.
2. **VPN & Scanner:** Scan free preset sources, paste subscription URLs or manual `vless://` / `vmess://` / `trojan://` / `ss://` / `socks5://` / `http://` links, enable **Anti-DPI**, benchmark top servers, and switch active nodes with one click.
3. **Accounts:** Snapshot active sessions, check **tier & remaining quota** across saved Google accounts, detect identity conflicts across credential stores, and switch or delete accounts with automatic rollback on failure.
4. **Diagnostics & Updates:** Run system diagnostics (`doctor`), install/update **Xray-core** (SHA-256 verified with live download progress), inspect live logs, and stage/apply self-updates.

### Remote / VPS Web UI Access
- **Via SSH Tunnel (Recommended on VPS):**
  ```bash
  agyconnect web --no-browser
  # Then on your local machine:
  ssh -N -L 8990:127.0.0.1:8990 user@your-vps
  ```
- **Direct Remote Bind (avoid passing passwords on the CLI):**
  ```bash
  read -rsp "Web UI password: " AGY_PW && echo
  agyconnect web --listen 0.0.0.0:8990 --password "$AGY_PW"
  ```
  *(Avoid literal passwords in shell history / process listings; prefer the SSH tunnel above. Non-loopback binds refuse to start without `--password`.)*

---

## Complete CLI Reference

### Step-by-Step CLI Tutorial

**1. Install via CLI (macOS / Linux / VPS):**
```bash
curl -fsSL https://raw.githubusercontent.com/javadSharifi/AgyConnect/main/scripts/install.sh | bash
```
*(On Windows, download `AgyConnect-Windows-PC.exe`, rename/add it to PATH as `agyconnect.exe`, or run it from PowerShell/CMD.)*

**2. Interactive Numbered CLI Mode (Switch sections with `1`, `2`, `3`, `4`, ...):**
```bash
agyconnect menu
```
*(On headless Linux / SSH servers, running `agyconnect` opens this numbered menu automatically.)*  
In this mode, simply enter a number to jump between sections:
- `1` — **Quick Connect** (Scan & connect to the fastest VPN)
- `2` — **VPN Servers** (Switch / Next / Off / Setup)
- `3` — **Accounts** (Switch / 5h & Weekly % / Best Credit)
- `4` — **Proxy & IP** (Start / Stop / Check IP / Doctor)
- `5` — **Run Command via Proxy** (`exec -- agy`)
- `6` — **Web UI** (`--no-browser`)

**3. Or run direct CLI commands:**
```bash
# Check your system, CA certificate, and Google/Antigravity reachability
agyconnect doctor
agyconnect check-ip

# (Optional) Download Xray-core and connect to the fastest free VPN node
agyconnect install-xray
agyconnect scan --connect

# Start the local MITM proxy and launch Antigravity (or wrap any CLI command)
agyconnect up --launch
agyconnect exec -- agy

# Save, check quota, and switch between Google accounts safely
agyconnect account save work
agyconnect account list
agyconnect account quota
agyconnect account switch work
```

> **Tip:** Run `agyconnect` (without arguments on desktop) for the live **Terminal Dashboard**.

### Global Flags
- `--port <int>` — Preferred local MITM proxy port (default: `8899`, or `AGY_PROXY_PORT`).
- `--dir <path>` — Override state directory (default: `AGY_PROXY_DIR` or `~/.config/agy-proxy`).

### Core & Proxy Commands
| Command | Description | Key Flags & Examples |
| :--- | :--- | :--- |
| `agyconnect` | Start proxy + Web UI + live terminal dashboard (desktop), interactive menu (headless TTY), or status summary (non-TTY) | `agyconnect` |
| `agyconnect menu` | Open interactive numbered CLI menu | `agyconnect menu` |
| `agyconnect up` | Start background proxy daemon | `--launch` (launch Antigravity), `--service` (enable OS auto-start) |
| `agyconnect down` | Stop proxy daemon, watcher, and managed VPN tunnels | `agyconnect down` |
| `agyconnect status` | Show proxy, VPN, OS service, and active account status | `agyconnect status` |
| `agyconnect doctor` | Run full system, CA, port, and store diagnostics | `agyconnect doctor` |
| `agyconnect check-ip` | Probe Google reachability, Antigravity endpoints, and exit geo | `--proxy <url>` |
| `agyconnect exec -- <cmd>` | Run any command with `agyconnect` proxy & CA env injected | `agyconnect exec -- agy` |
| `agyconnect shim` | Manage transparent `agy` CLI PATH shim so plain `agy` auto-attaches | `agyconnect shim install`, `agyconnect shim uninstall` |
| `agyconnect proxy` | Run foreground selective MITM proxy + VPN supervisor | `--strict-port`, `--upstream <url>` |
| `agyconnect watch` | Run foreground Antigravity auto-attach watcher | `agyconnect watch` |
| `agyconnect web` | Start the embedded Web UI server | `--listen 127.0.0.1:8990`, `--password <pass>`, `--no-browser` |
| `agyconnect install-xray` | Download and SHA-256 verify official Xray-core binary | `--proxy <url>` |
| `agyconnect update` | Check for (and optionally apply) GitHub release updates | `--apply`, `--proxy <url>` |
| `agyconnect version` | Print version and git commit | `agyconnect version` |

### Scanner & Built-in VPN Commands
```bash
# Scan free preset configs (default) and auto-connect to the fastest benchmarked node
agyconnect scan --connect

# Scan a specific preset source with custom concurrency and export healthy links
agyconnect scan --source top100 --concurrency 16 --top 5 --out healthy.txt --format links

# Clean-IP / chained scan using a base config
agyconnect scan clean_ips.txt --base "vless://..." --anti-dpi --connect

# Manage the built-in VPN pool
agyconnect vpn status              # List pool servers & active node
agyconnect vpn setup <links-or-url># Save links/subscription into pool and connect
agyconnect vpn switch 2            # Switch to server #2 (1-based index)
agyconnect vpn next                # Fail over to the next server in the pool
agyconnect vpn off                 # Disable built-in VPN
agyconnect vpn clear               # Disable VPN and clear saved pool
```

Supported `--source` presets: `default`, `top100`, `verified`, `fast`, `secure`, `all`, `heavy`, `vless`, `vmess`, `trojan`, `ss`.  
Supported `--format` exports: `links`, `base64`, `json`, `xray`.

### Multi-Account Commands
```bash
agyconnect account list                    # List saved profiles, active session & remaining quota
agyconnect account quota [name]            # Fetch remaining credit/quota (--json for JSON output)
agyconnect account save [name]             # Snapshot the active Antigravity session
agyconnect account switch <name>           # Switch profile & relaunch Antigravity
agyconnect account switch <name> --no-restart
agyconnect account delete <name>           # Delete a saved profile
agyconnect account doctor                  # Check all 4 credential stores for conflicts
```

---

## Configuration & Paths

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `AGY_PROXY_DIR` | Override AgyConnect state/config directory | `~/.config/agy-proxy` |
| `AGY_PROXY_PORT` | Preferred local MITM proxy port | `8899` (falls back to `8899..8909`) |
| `AGY_HEADLESS` | Force headless CLI mode (`1`) | Auto-detected on Linux without display or over SSH |

All runtime files live inside `~/.config/agy-proxy/` (or `AGY_PROXY_DIR`):
- `ca/` — Locally generated 1-year Root CA with critical Name Constraints (`ca.pem`, `ca.key`, `ca-bundle.pem`) and cached leaf certificates (`leaves/`).
- `accounts/` — Account snapshots (**Windows DPAPI encrypted** on Windows; **`0600` permission-protected plaintext** on macOS/Linux).
- `bin/` — Optional downloaded & SHA-256 verified pinned `xray` binary (`xray.version` records the installed version).
- `vpn_state.json`, `vpn_runtime.json`, `configs.txt` — Saved VPN pool and runtime state.
- `proxy.port`, `proxy.pid`, `proxy.token`, `proxy.log` — Proxy daemon state and control token (`0600`).

---

## Security & Privacy

**AgyConnect v2** is engineered around minimal privilege, strict traffic isolation, and local-only secret handling:

- **Strict 3-Host MITM Allowlist:** The local proxy (`127.0.0.1:8899..8909`) decrypts **only** `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, and `autopush-cloudcode-pa.googleapis.com` on port `443`. All other hosts and ports (banking, personal browsing, etc.) pass through untouched as raw TCP.
- **Scoped Local-Only Root CA:** Generated locally on first run with **1-year validity** and **critical X.509 Name Constraints** limited strictly to the 3 intercepted CloudCode hosts. The private key (`ca.key`) never leaves your machine, and AgyConnect does **not** install the CA into your OS trust store.
- **Account Credentials (Per-OS Reality):** JWT/OAuth tokens are decoded locally with zero network calls (explicit `account quota` checks query Google CloudCode APIs directly). On **Windows**, snapshots and rollback files are encrypted with **Windows DPAPI**. On **macOS & Linux**, snapshots are **NOT encrypted at rest** — they are protected by `0600` POSIX file permissions only.
- **Loopback-Only Web UI & Fragment Token Auth:** The Web Control Center binds strictly to `127.0.0.1` by default and uses a per-session random 32-char hex token in the `#token=` URL fragment (stripped via `history.replaceState`). Non-loopback binds (`--listen 0.0.0.0:...`) are rejected without `--password`.
- **Verified Downloads & Unsigned Binaries:** `agyconnect update --apply` and `scripts/install.sh` verify `release-manifest.json` against the **embedded Ed25519 public key** before checking SHA-256 digests (`checksums.txt` is produced by the project alongside the release). Release binaries are currently **unsigned** (no EV Authenticode / Apple notarization). `agyconnect install-xray` downloads pinned `Xray-core` `v26.12.22` verified against compiled-in SHA-256 hashes.
- **Third-Party Presets & External Probes:** Free presets pull from `0xRadikal/Free-v2ray-Configs` (pinned commit `5c42a2f8698497f778a48893098df66393e45bab`). AgyConnect does not operate those nodes; a node operator can observe connection metadata, destination hostnames/IPs, and traffic volume. IP/geo probes contact `ipwho.is`, `ipinfo.io`, `1.1.1.1/cdn-cgi/trace`, `api4.ipify.org`, and DoH `1.1.1.1` / `8.8.8.8`.
- **Telemetry Disclosure:** The **AgyConnect app** collects **zero telemetry**. The **docs website** (`javadsharifi.github.io/AgyConnect/`) runs **GoatCounter** (cookieless pageview analytics).

## Uninstall & CA Removal

1. Disable auto-start service, stop daemon/VPN, and remove the `agy` CLI shim:
   ```bash
   agyconnect service disable
   agyconnect vpn off
   agyconnect down
   agyconnect shim uninstall
   ```
2. Remove the binary/app:
   - **Windows:** Run *Add or remove programs → AgyConnect → Uninstall* (or delete portable `.exe`).
   - **macOS:** Delete `/Applications/AgyConnect.app` (and `~/Applications/AgyConnect.app` if present) and `/usr/local/bin/agyconnect` or `~/.local/bin/agyconnect`.
   - **Linux:** Delete `~/.local/bin/agyconnect` (or `/usr/local/bin/agyconnect`), `~/.local/share/applications/agyconnect.desktop`, and `~/Desktop/agyconnect.desktop`.
3. Delete local state (removes `ca.pem`, `ca.key`, tokens, logs, VPN state, and saved account snapshots):
   - **Windows (PowerShell):** `Remove-Item -Recurse -Force "$env:USERPROFILE\.config\agy-proxy"`
   - **macOS / Linux:** `rm -rf ~/.config/agy-proxy`
4. **OS trust store:** AgyConnect does **not** install its CA into your OS trust store. If you ever manually imported `ca.pem`, remove `"agy-proxy local CA"` via `certmgr.msc` (Windows), Keychain Access (macOS), or your Linux distro's CA store tool.

For full details and private vulnerability reporting, see [SECURITY.md](SECURITY.md).

---

## Frequently Asked Questions (FAQ)

### How does AgyConnect v2 fix `UNSUPPORTED_LOCATION` and `"User location is not supported for the API use"` in Google Antigravity?
When Google Antigravity or `agy` CLI queries `/v1internal:loadCodeAssist` on Google's CloudCode endpoints, AgyConnect's local selective MITM proxy strips `ineligibleTiers` and `ineligible_tiers` from the JSON response. Combined with routing through a healthy Clean-IP / Anti-DPI Xray/V2Ray node (preventing datacenter-IP `HTTP 403`, `400 FAILED_PRECONDITION`, and `Error 1008` region blocks), Antigravity sees an eligible session.

### What Google Antigravity errors and workflows does AgyConnect v2 solve?
- **`UNSUPPORTED_LOCATION` / `Not Eligible` / `Error 1008`:** Fixed via selective CloudCode `loadCodeAssist` response rewriting + healthy upstream routing.
- **`400 FAILED_PRECONDITION` / blocked VPN or datacenter IPs:** Fixed via the built-in Xray batch scanner testing proxies directly against Antigravity, Gemini API, and Google AI Studio, plus `--anti-dpi` and `--base` Clean-IP chaining.
- **Model rate limits & broken account sessions:** Fixed via the **4-Store Atomic Account Switcher** with live 5h & weekly quota inspection and automatic rollback.

### Is AgyConnect safe? Does it decrypt all my HTTPS traffic?
No. AgyConnect v2 enforces a **strict 3-host MITM allowlist**: only `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, and `autopush-cloudcode-pa.googleapis.com` on port `443` are decrypted. All other domains and ports are forwarded via raw TCP passthrough. Your local CA private key never leaves your device. See [SECURITY.md](SECURITY.md) for full details.

### Why did the built-in VPN turn off after I rebooted my computer?
By design (see [INVARIANTS.md](INVARIANTS.md)), AgyConnect v2 automatically disables persisted VPN state from a previous OS boot so your system never boots into a stale or broken proxy route.

### How do I use AgyConnect on a headless Linux server or VPS?
Install via `curl -fsSL https://raw.githubusercontent.com/javadSharifi/AgyConnect/main/scripts/install.sh | bash` (or download and verify the `.tar.gz` archive first), run `agyconnect scan --connect` (or `agyconnect up`), and wrap your CLI commands with `agyconnect exec -- agy`. If you want the Web Dashboard, run `agyconnect web --no-browser` and forward port `8990` over SSH.

### Does using AgyConnect risk my Google account (ToS / ban risk)? Are free nodes safe?
Modifying region/eligibility responses (`loadCodeAssist`) or using shared proxy IPs may conflict with Google's Terms of Service. AgyConnect cannot guarantee immunity from account restrictions. Free community preset nodes are operated by unknown third parties who can see destination hosts, IPs, timing, and traffic volume — prefer your own VPS/proxy for sensitive accounts.

---

## Build from Source

Requires **Go 1.23+** (CI uses **Go 1.25**):

```bash
# Option 1: Install directly with Go
go install github.com/javadSharifi/AgyConnect/v2/cmd/agyconnect@latest

# Option 2: Clone and build from source
git clone https://github.com/javadSharifi/AgyConnect.git
cd AgyConnect

# Vet and run race-detector tests
make vet
make test

# Build static binary for current OS (outputs to bin/agyconnect)
make build

# Cross-compile the 6 raw portable binaries (outputs to dist/; no installers, checksums, or manifest)
make build-all

# Rebuild static docs CSS (after editing docs/*.html classes)
npx tailwindcss@3.4 -c tailwind.config.js -i docs/assets/input.css -o docs/assets/site.css --minify
```

---

## Contributing, Security & Community

- **Contributing:** Read [CONTRIBUTING.md](CONTRIBUTING.md), [INVARIANTS.md](INVARIANTS.md), and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) before opening a pull request.
- **Security & Third-Party Notices:** Read [SECURITY.md](SECURITY.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **Community & Support:** Share your setup/feedback in [Discussion #32](https://github.com/javadSharifi/AgyConnect/discussions/32) or join our [Telegram Group](https://t.me/+oaiLS5lL1bk3OTk0).
- **License:** Open Source under the **MIT License** — see [LICENSE](LICENSE).

---

## ⭐ Support & Star History

If **AgyConnect v2** helped you bypass region blocks or manage your Antigravity accounts smoothly, consider giving it a **⭐ Star** on GitHub!

[![Star History Chart](https://api.star-history.com/svg?repos=javadSharifi/AgyConnect&type=Date)](https://www.star-history.com/#javadSharifi/AgyConnect&Date)
