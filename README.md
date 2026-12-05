<div align="center">

<img src="assets/logo.jpg" alt="AgyConnect v2 Logo" width="140" />

# AgyConnect v2

**Language:** [English](README.md) • [فارسی](README.fa.md)

**Fix `UNSUPPORTED_LOCATION` & Region Blocks for Google Antigravity (`agy` CLI & Desktop) — Selective MITM Proxy, Built-in Xray/V2Ray VPN with Anti-DPI, and Multi-Account Switcher in a Single Go Binary**

[![Go Version](https://img.shields.io/badge/Go-1.23%2B%20(CI%201.25)-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Build: Static CGO=0](https://img.shields.io/badge/Build-Static%20Single%20Binary-2EA44F?style=flat-square)](INVARIANTS.md)
[![Platform: Windows](https://img.shields.io/badge/Windows-PC%20%7C%20Snapdragon-0078D6?style=flat-square&logo=windows&logoColor=white)](#-download--1-click-setup)
[![Platform: macOS](https://img.shields.io/badge/macOS-M--Series%20%7C%20Intel-000000?style=flat-square&logo=apple&logoColor=white)](#-download--1-click-setup)
[![Platform: Linux](https://img.shields.io/badge/Linux-PC%20%7C%20ARM%20%7C%20VPS-FCC624?style=flat-square&logo=linux&logoColor=black)](#-download--1-click-setup)
[![Telegram Group](https://img.shields.io/badge/Telegram-Join%20Group-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/+oaiLS5lL1bk3OTk0)
[![GitHub Stars](https://img.shields.io/github/stars/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Star%20on%20GitHub)](https://github.com/javadSharifi/AgyConnect)

*Rewritten from scratch in pure Go (`CGO_ENABLED=0`) — zero Python or OpenSSL dependencies, automatic port fallback, embedded Web Control Center, and full headless Linux/VPS support.*

[What Problems It Solves](#-what-problems-does-agyconnect-v2-solve) • [How It Works](#-how-it-works-architecture) • [Download & Setup](#-download--1-click-setup) • [Web Dashboard](#-web-control-center) • [CLI Reference](#-complete-cli-reference) • [FAQ](#-frequently-asked-questions-faq)

</div>

---

## Overview

**AgyConnect v2** is an all-in-one, cross-platform companion tool for **Google Antigravity** (Desktop App and `agy` CLI). Distributed as a single static Go binary with an embedded Web UI, it solves the three biggest barriers to using Google Antigravity in restricted or multi-account environments:

1. **Region & Eligibility Errors (`UNSUPPORTED_LOCATION` / `ineligibleTiers`)** — resolved via a strict, allowlisted local selective MITM proxy (`127.0.0.1:8899`).
2. **Blocked, Unreliable, or Throttled Networks (DPI / TLS Interference)** — resolved via a built-in **Xray-core** scanner, **Anti-DPI TLS fragmentation** (`chrome` uTLS + ALPN), **Cloudflare Clean-IP** chaining, **DNS-over-HTTPS (DoH)**, and an auto-failover VPN supervisor.
3. **Switching Multiple Google Accounts Safely** — resolved via an atomic, encrypted 4-store **Account Switcher** (OS Keyring, Windows DPAPI, `.gemini`, `app_storage.json`, and SQLite `state.vscdb`) with automatic rollback if verification fails.

---

## What Problems Does AgyConnect v2 Solve?

| Problem / Error | Why It Happens | How AgyConnect v2 Solves It |
| :--- | :--- | :--- |
| **`UNSUPPORTED_LOCATION` / Free-Tier Ineligibility** | Google Antigravity checks region/tier eligibility via CloudCode `loadCodeAssist` responses (`ineligibleTiers` / `ineligible_tiers`). | Runs a local selective MITM proxy (`127.0.0.1:8899`, fallback `8899..8909`) with a locally generated Root CA that strips `ineligibleTiers` and `ineligible_tiers` on `/v1internal:loadCodeAssist` responses (supporting `gzip`, `deflate`, raw `deflate`, and `identity`). |
| **Privacy Concerns with Full-Traffic MITM Proxies** | Generic MITM proxies decrypt all HTTPS traffic on your machine. | **Strict 3-Host Allowlist:** AgyConnect v2 decrypts *only* `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, and `autopush-cloudcode-pa.googleapis.com` on port `443`. Every other host and port passes through as raw TCP without decryption. |
| **Broken or Geo-Blocked VPN / Proxy Configs** | Many public V2Ray/proxy nodes fail against Google endpoints or get blocked mid-session. | Built-in **Xray-core** batch scanner tests `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `socks4://`, `http://`, `https://`, Base64 subscriptions, and free presets (`top100`, `verified`, `fast`, `secure`, etc.) directly against **Antigravity**, **Gemini API**, and **Google AI Studio**, plus exit Geo-IP and Cloudflare speed tests. |
| **No Separate VPN Client Needed + Automatic Failover** | Running external VPN clients alongside local proxies often causes port conflicts or dead tunnels. | Built-in **VPN Supervisor** ranks healthy servers, connects to the fastest node, monitors tunnel health, detects conflicting TUN interfaces (`172.19.0.*`, `198.18.*`, `198.19.*`), and automatically fails over to the next healthy node on drops. |
| **DPI / TLS Throttling & Clean-IP Routing** | Restrictive networks throttle TLS handshakes or block server IPs. | Built-in **Anti-DPI** profile (`chrome` uTLS fingerprint, `h2`/`http/1.1` ALPN, TLS fragmentation via `FragProxy`) and `--base` **Clean-IP / Chained Mode** support. |
| **Corrupted Sessions When Switching Google Accounts** | Antigravity stores auth state across multiple OS locations; manual copying breaks tokens or causes identity conflicts. | **4-Store Atomic Switcher** snapshots and syncs OS Keyring (`go-keyring-base64:`), `.gemini` files, `app_storage.json`, and SQLite `state.vscdb` under OS file locks, encrypting tokens with Windows DPAPI or `0600` POSIX permissions, with automatic `.rollback.json` recovery. |
| **Headless Linux / SSH / VPS Usage** | GUI-only tools cannot run on remote servers or SSH sessions. | Automatically detects headless environments (`DISPLAY`/`WAYLAND_DISPLAY` empty, `SSH_CONNECTION`/`SSH_TTY` set, or `AGY_HEADLESS=1`) and provides full CLI control (`up`, `scan --connect`, `exec -- agy`, `account`, `web`). |
| **Complex Python / OpenSSL Setup** | Legacy setups required Python 3.8+, pip packages, or `openssl` CLI. | **Single Static Go Binary (`CGO_ENABLED=0`)** — zero runtime dependencies, embedded Web UI, and SHA-256 verified self-updates (`agyconnect update --apply`). |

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

## Download & 1-Click Setup

Download the binary for your OS and CPU architecture from [**Latest Releases**](https://github.com/javadSharifi/AgyConnect/releases/latest):

| OS | Release File | Target Devices |
| :--- | :--- | :--- |
| **Windows (64-bit)** | `AgyConnect-Windows-PC.exe` | Standard Windows 10/11 PCs & laptops (`amd64` — Intel / AMD) |
| **Windows (ARM64)** | `AgyConnect-Windows-Snapdragon.exe` | Surface Pro X & Snapdragon Copilot+ PCs (`arm64`) |
| **macOS (Apple Silicon)** | `AgyConnect-macOS-M-Series.zip` | Apple Silicon Macs (`arm64` — M1, M2, M3, M4, M5+) |
| **macOS (Intel)** | `AgyConnect-macOS-Intel.zip` | Intel-based Macs (`amd64`) |
| **Linux (64-bit)** | `AgyConnect-Linux-PC.tar.gz` | Standard 64-bit Linux desktops & VPS (`amd64`) |
| **Linux (ARM64)** | `AgyConnect-Linux-ARM.tar.gz` | Raspberry Pi & ARM64 Linux servers (`arm64`) |

### Windows
1. Download `AgyConnect-Windows-PC.exe` (or `AgyConnect-Windows-Snapdragon.exe`).
2. **Double-click** the `.exe` — no terminal required. It starts the background proxy daemon and opens the **Web Control Center** in your default browser.

### macOS
**Option A — 1-Line Terminal Install (Recommended — handles Gatekeeper automatically):**
```bash
curl -fsSL https://raw.githubusercontent.com/javadSharifi/AgyConnect/main/scripts/install.sh | bash
agyconnect
```

**Option B — ZIP Download:**
1. Download and extract `AgyConnect-macOS-M-Series.zip` (or `AgyConnect-macOS-Intel.zip`).
2. Double-click **`Install-Mac.command`** *(first time: right-click → **Open** if macOS prompts)*.
3. The installer clears quarantine attributes, ad-hoc signs the binary, installs `agyconnect`, creates `~/Applications/AgyConnect.app`, and opens the Web Control Center.

### Linux (Desktop & Headless VPS)
**Option A — 1-Line Install:**
```bash
curl -fsSL https://raw.githubusercontent.com/javadSharifi/AgyConnect/main/scripts/install.sh | bash
agyconnect
```

**Option B — Archive Download:**
1. Extract `AgyConnect-Linux-PC.tar.gz` (or `AgyConnect-Linux-ARM.tar.gz`).
2. Run **`Install-Linux.sh`** (or `Start-Linux.sh`) to install the binary and create a desktop app shortcut.

---

## Web Control Center

Running `agyconnect` (without subcommands on a desktop OS) starts the proxy daemon and opens the embedded Web UI at `http://127.0.0.1:8990/?token=<session-token>` (falling back to an ephemeral port if `8990` is busy):

1. **Dashboard:** Live status cards for **Local MITM Proxy** (port, CA status, attached Antigravity process), **Built-in VPN & Exit IP**, **Active Account**, **VPN Server Pool**, and **Antigravity / Gemini Endpoint Health**.
2. **VPN & Scanner:** Scan free preset sources, paste subscription URLs or manual `vless://` / `vmess://` / `trojan://` / `ss://` / `socks5://` / `http://` links, enable **Anti-DPI**, benchmark top servers, and switch active nodes with one click.
3. **Accounts:** Snapshot active sessions, detect identity conflicts across credential stores, and switch or delete saved Google accounts with automatic rollback on failure.
4. **Diagnostics & Updates:** Run system diagnostics (`doctor`), install/update **Xray-core** (SHA-256 verified), inspect live logs, and stage/apply self-updates.

### Remote / VPS Web UI Access
- **Via SSH Tunnel (Recommended on VPS):**
  ```bash
  agyconnect web --no-browser
  # Then on your local machine:
  ssh -N -L 8990:127.0.0.1:8990 user@your-vps
  ```
- **Direct Remote Bind (Password Required):**
  ```bash
  agyconnect web --listen 0.0.0.0:8990 --password "your-strong-password"
  ```
  *(Non-loopback binds refuse to start without `--password`.)*

---

## Complete CLI Reference

### Global Flags
- `--port <int>` — Preferred local MITM proxy port (default: `8899`, or `AGY_PROXY_PORT`).
- `--dir <path>` — Override state directory (default: `AGY_PROXY_DIR` or `~/.config/agy-proxy`).

### Core & Proxy Commands
| Command | Description | Key Flags & Examples |
| :--- | :--- | :--- |
| `agyconnect` | Start proxy + Web UI (desktop) or print status summary (headless) | `agyconnect` |
| `agyconnect up` | Start background proxy daemon | `--launch` (launch Antigravity), `--service` (enable OS auto-start) |
| `agyconnect down` | Stop proxy daemon, watcher, and managed VPN tunnels | `agyconnect down` |
| `agyconnect status` | Show proxy, VPN, OS service, and active account status | `agyconnect status` |
| `agyconnect doctor` | Run full system, CA, port, and store diagnostics | `agyconnect doctor` |
| `agyconnect check-ip` | Probe Google reachability, Antigravity endpoints, and exit geo | `--proxy <url>` |
| `agyconnect exec -- <cmd>` | Run any command with `agyconnect` proxy & CA env injected | `agyconnect exec -- agy` |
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
agyconnect account list                    # List saved profiles and active session
agyconnect account save [name]             # Snapshot the active Antigravity session
agyconnect account switch <name>           # Switch profile & relaunch Antigravity
agyconnect account switch <name> --no-restart
agyconnect account delete <name>           # Delete a saved profile
agyconnect account doctor                  # Check all 4 credential stores for conflicts
```

---

## Configuration, Environment Variables & Paths

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `AGY_PROXY_DIR` | Override AgyConnect state/config directory | `~/.config/agy-proxy` |
| `AGY_PROXY_PORT` | Preferred local MITM proxy port | `8899` (falls back to `8899..8909`) |
| `AGY_HEADLESS` | Force headless CLI mode (`1`) | Auto-detected on Linux without display or over SSH |

All runtime files live inside `~/.config/agy-proxy/` (or `AGY_PROXY_DIR`):
- `ca/` — Locally generated Root CA (`ca.crt`, `ca.key`, `ca-bundle.pem`) and cached leaf certificates (`leaves/`).
- `accounts/` — Encrypted/permission-locked account snapshots.
- `bin/` — Downloaded & SHA-256 verified `xray` binary.
- `vpn_state.json`, `vpn_runtime.json`, `configs.txt` — Saved VPN pool and runtime state.
- `proxy.port`, `proxy.pid`, `proxy.token`, `proxy.log` — Proxy daemon state and control token (`0600`).

---

## Frequently Asked Questions (FAQ)

### How does AgyConnect v2 fix `UNSUPPORTED_LOCATION` in Google Antigravity?
When Antigravity or `agy` CLI queries `/v1internal:loadCodeAssist` on Google's CloudCode endpoints, AgyConnect's local selective MITM proxy strips `ineligibleTiers` and `ineligible_tiers` from the JSON response. Combined with routing through a healthy proxy/VPN node, Antigravity sees an eligible session.

### Is AgyConnect safe? Does it decrypt all my HTTPS traffic?
No. AgyConnect v2 enforces a **strict 3-host MITM allowlist**: only `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, and `autopush-cloudcode-pa.googleapis.com` on port `443` are decrypted. All other domains and ports are forwarded via raw TCP passthrough. Your local CA private key never leaves your device. See [SECURITY.md](SECURITY.md) for full details.

### Why did the built-in VPN turn off after I rebooted my computer?
By design (see [INVARIANTS.md](INVARIANTS.md)), AgyConnect v2 automatically disables persisted VPN state from a previous OS boot so your system never boots into a stale or broken proxy route.

### How do I use AgyConnect on a headless Linux server or VPS?
Install via `curl -fsSL https://raw.githubusercontent.com/javadSharifi/AgyConnect/main/scripts/install.sh | bash`, run `agyconnect scan --connect` (or `agyconnect up`), and wrap your CLI commands with `agyconnect exec -- agy`. If you want the Web Dashboard, run `agyconnect web --no-browser` and forward port `8990` over SSH.

---

## Build from Source

Requires **Go 1.23+** (CI uses **Go 1.25**):

```bash
git clone https://github.com/javadSharifi/AgyConnect.git
cd AgyConnect

# Vet and run race-detector tests
make vet
make test

# Build static binary for current OS (outputs to bin/agyconnect)
make build

# Cross-compile all 6 release binaries (outputs to dist/)
make build-all
```

---

## Contributing, Security & Community

- **Contributing:** Read [CONTRIBUTING.md](CONTRIBUTING.md) and [INVARIANTS.md](INVARIANTS.md) before opening a pull request.
- **Security:** Read [SECURITY.md](SECURITY.md) for our security architecture and private vulnerability disclosure process.
- **Community & Support:** Join our [Telegram Group](https://t.me/+oaiLS5lL1bk3OTk0).
