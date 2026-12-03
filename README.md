<div align="center">

<img src="assets/logo.jpg" alt="AgyConnect Logo" width="140" />

# 🚀 AgyConnect

🌐 **Language:** [English](README.md) • [Docs (EN)](docs/README.en.md) • [فارسی](docs/README.fa.md) • [Русский](docs/README.ru.md)

**1-Click Launcher, Region & Eligibility Fix Proxy, Built-in V2Ray VPN, Clean-IP Checker, and Multi-Account Switcher for Google Antigravity**

[![Platform: macOS](https://img.shields.io/badge/macOS-Supported-000000?style=flat-square&logo=apple&logoColor=white)](#-start-here--1-click-setup)
[![Platform: Windows](https://img.shields.io/badge/Windows-Supported-0078D6?style=flat-square&logo=windows&logoColor=white)](#-start-here--1-click-setup)
[![Platform: Linux](https://img.shields.io/badge/Linux-Supported-FCC624?style=flat-square&logo=linux&logoColor=black)](#-start-here--1-click-setup)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#-cli-reference-power-users)
[![Telegram Group](https://img.shields.io/badge/Telegram-Join%20Group-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/+oaiLS5lL1bk3OTk0)
[![GitHub Stars](https://img.shields.io/github/stars/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Star%20on%20GitHub)](https://github.com/javadSharifi/AgyConnect)

*Fix Antigravity `UNSUPPORTED_LOCATION` errors, connect via Built-in V2Ray VPN (auto-ranked Top 5 fastest nodes), test Clean-IPs & subscriptions, and switch Google accounts in one click — on macOS, Windows, and Linux.*

<br />

<img src="assets/control-center.jpg" alt="AgyConnect Interactive Control Center" width="860" />

<br />

[⚡ Start Here](#-start-here--1-click-setup) • [🎛️ Control Center](#️-interactive-control-center) • [🔍 Config Checker](#-v2ray-proxy--clean-ip-checker) • [👥 Account Switcher](#-multi-account-switcher) • [💻 CLI Reference](#-cli-reference-power-users) • [🛠️ Troubleshooting](#️-troubleshooting)

</div>

---

## 💡 What is AgyConnect?

**AgyConnect** is an all-in-one, cross-platform companion toolkit for **Google Antigravity** (Desktop App & `agy` CLI). It solves connection, region-lock, and multi-account headaches automatically — with zero external Python dependencies to install (`textual` & UI libraries are bundled offline in `core/vendor/`):

| Problem | How AgyConnect Solves It |
| :--- | :--- |
| **`UNSUPPORTED_LOCATION` / Region Block** | Runs a lightweight local proxy (`127.0.0.1:8899`) with a trusted local CA that resolves free-tier eligibility & region rejections for Antigravity and the `agy` CLI. |
| **Broken or Blocked V2Ray / Proxy Configs** | Built-in **Xray-core** batch scanner tests `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http://`, subscriptions, and **Cloudflare Clean IPs** directly against **Antigravity**, **Gemini API**, and **Google AI Studio**. |
| **Built-in VPN (No External VPN App)** | Pick **Free**, **Sub / Manual**, or **`configs.txt`** right from the Dashboard: AgyConnect scans, speed-tests the **Top 5** best servers, auto-connects to **#1**, and fails over automatically if a node drops. |
| **Anti-DPI / TLS Throttling** | Optional **Anti-DPI TLS Fragmenting** + custom cipher/ALPN/fingerprint profile and chained Clean-IP entry hopping. |
| **Managing Multiple Google Accounts** | Safe **Account Switcher** snapshots signed-in Antigravity sessions and switches between them with automatic rollback if verification fails. |
| **Manual Setup Hassle** | 1-click starters (`Start-Mac.command`, `Start-Windows.bat`, `Start-Linux.sh`) copy bundled dependencies, create desktop shortcuts, and configure background auto-attach. |

---

## ⚡ Start Here — 1-Click or 1-Line Setup

### Option A: Copy & Paste One Line (Fastest)

* **🍎 macOS (Terminal):**
  ```bash
  d="$([ -d "$HOME/Desktop" ] && echo "$HOME/Desktop/AgyConnect" || echo "$HOME/AgyConnect")"; mkdir -p "$d" && curl -fsSL https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C "$d" && bash "$d/Start-Mac.command"
  ```
* **🪟 Windows (PowerShell):**
  ```powershell
  $dt=[Environment]::GetFolderPath('Desktop'); $base=if($dt -and (Test-Path $dt)){$dt}else{$env:USERPROFILE}; $d="$base\AgyConnect"; New-Item -ItemType Directory -Force -Path $d | Out-Null; irm https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.zip -OutFile "$env:TEMP\agy.zip"; Expand-Archive "$env:TEMP\agy.zip" "$env:TEMP\agy_ext" -Force; Copy-Item "$env:TEMP\agy_ext\AgyConnect-main\*" $d -Recurse -Force; & "$d\Start-Windows.bat"
  ```
* **🐧 Linux (Terminal):**
  ```bash
  d="$([ -d "$HOME/Desktop" ] && echo "$HOME/Desktop/AgyConnect" || echo "$HOME/AgyConnect")"; mkdir -p "$d" && curl -fsSL https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C "$d" && bash "$d/Start-Linux.sh"
  ```

### Option B: Download ZIP (No Terminal)

Download the [**Latest Release**](https://github.com/javadSharifi/AgyConnect/releases/latest) (or [**Direct ZIP**](https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.zip)), extract it, and double-click the starter for your OS:

### 🍎 macOS
1. Double-click **`Start-Mac.command`**
2. *(First time only)* If macOS shows a security prompt, right-click `Start-Mac.command` → **Open**.
3. AgyConnect checks Python/OpenSSL, installs `AgyConnect.app` into `~/Applications`, creates Desktop shortcuts (`AgyConnect.app` & `AgyConnect Control Center.command`), sets up auto-start, and opens the **Control Center**.

### 🪟 Windows
1. Double-click **`Start-Windows.bat`**
2. AgyConnect installs shortcuts (`AgyConnect`, `AgyConnect Control Center`, `AgyConnect Diagnostics`) on your Desktop & Start Menu, starts the background auto-attach watcher, and opens the **Control Center**.

### 🐧 Linux
1. Run **`Start-Linux.sh`** (double-click or run in terminal):
   ```bash
   bash Start-Linux.sh
   ```
2. AgyConnect installs Desktop shortcuts (`AgyConnect` & `AgyConnect Control Center`), configures the systemd user service, and opens the **Control Center**.

> **Tip:** Prefer running straight from a terminal without installers, or using the classic text menu?
> ```bash
> python3 core/agy_panel.py            # Modern interactive TUI (bundled offline)
> python3 core/agy_panel.py --classic  # Classic numbered text menu
> ```

---

## 🎛️ Interactive Control Center

When AgyConnect launches, a dedicated **Startup Gate** first runs environment preflight checks, starts the local proxy, attaches Antigravity, and verifies outbound IP & saved VPN health — then automatically reveals the 4-tab **Control Center**:

* **Top Bar:** Quick access to **💬 Telegram**, **⭐ Star GitHub**, a **blinking 🔔 Update** button whenever a new GitHub release is available, and a live **`● ONLINE`** status pill.
* **`1 · Dashboard` Tab:**
  * **3 Live Status Cards:** **Proxy & Antigravity**, **Built-in VPN & IP**, and **Active Account**.
  * **Quick VPN Box:** Center **`⏻` Power Button** + 1-click **`🌐 Free`**, **`📋 Sub / Manual`**, and **`📄 configs.txt`** triggers — automatically scans, speed-tests the **Top 5** fastest servers, and connects to **#1**.
  * **Quick Account Switcher:** View saved profiles and switch (`⇄`) or add (`+`) an account right from the Dashboard.
* **`2 · VPN & Scanner` Tab:** Clean single-bar controls (**Connect / Turn OFF**, **Re-Test Top 5**, **Paste / Sub**, **Free Top 5**, **Clear**), **Anti-DPI** toggle, **⚙ Settings** modal, and an interactive server pool table (click any row to switch).
* **`3 · Accounts` Tab:** Full account table, identity-conflict detector, delete confirmation modal, and cancel-safe 2-step **Add Account** wizard.
* **`4 · Diagnostics` Tab:** Deep IP / Gemini / Antigravity endpoint health check, optional Chromium browser check, **Xray-core** installer, system paths/service info, and 1-click auto-updater.

*(Keyboard shortcuts: `1`–`4` switch tabs, `r` refresh, `c` toggle proxy, `q` quit. Mouse clicks and scroll work throughout.)*

---

## 🔍 V2Ray, Proxy & Clean-IP Checker

Find which servers actually work with **Antigravity** and **Gemini** instead of guessing:

1. Open **`configs.txt`** in the root folder and paste your configs (one per line), or copy a subscription URL.
2. On **`1 · Dashboard`** (Quick VPN) or **`2 · VPN & Scanner`**, click **`🌐 Free`**, **`📋 Sub / Manual`**, or **`📄 configs.txt`**.
3. AgyConnect ensures **Xray-core** is installed (`~/.config/agy-proxy/bin`), tests configs in parallel, speed-tests the top 5 fastest servers, saves working servers to **`healthy_configs.txt`**, and connects automatically to the best server.

### Supported Config Formats
* **V2Ray / Xray Links:** `vless://...`, `vmess://...`, `trojan://...`, `ss://...`
* **Direct Proxies:** `socks5://127.0.0.1:1080`, `http://user:pass@host:port`
* **Subscriptions:** Base64 blobs or `https://...` subscription URLs
* **Cloudflare Clean IPs:** Bare IPs (e.g. `188.114.97.6`) paired with a Base config — overrides the entry hop IP while preserving SNI/Host

### Advanced Checker Features (`2 · VPN & Scanner` → `⚙ Settings`)
* **Anti-DPI Fragment Profile:** Enables TLS fragmenting + cipher/ALPN/fingerprint hardening for restricted networks.
* **Base Config (Chain / Clean IP):** Route Clean IPs or chained hops through a base V2Ray/Xray config.
* **Free List Source & Limit:** Choose preset public sources and scan size.
* **Google Browser Check:** Optional isolated Chromium check (`browser-login`) to verify signed-in **Gemini** & **Google AI Studio** region eligibility (Quick VPN / Free Top 5 always runs in Fast API mode with automatic fallback if a browser session expires).

---

## 👥 Multi-Account Switcher

Switch between multiple Google accounts in Antigravity without manually logging out and back in:

1. Sign into an account in Antigravity as usual.
2. Open AgyConnect → click **`+`** in **Quick Account Switcher** (or go to **`3 · Accounts`** → **`+ Add Account`**).
3. Follow the cancel-safe 2-step wizard to sign into your next Google account and give it a profile name.
4. Anytime you want to switch, click a row or **`⇄`** — AgyConnect safely swaps the local session and automatically rolls back if verification fails.

---

## 💻 CLI Reference (Power Users)

AgyConnect includes full CLI subcommands for scripting, automation, and headless servers.

### Control Center & Checker CLI (`core/agy_panel.py`)

```bash
# Open modern TUI (or --classic for numbered text menu)
python3 core/agy_panel.py
python3 core/agy_panel.py --classic

# Check proxy, Antigravity app, service, and active account status
python3 core/agy_panel.py status

# Check GitHub for a newer AgyConnect version
python3 core/agy_panel.py update

# Enable / disable local proxy and OS auto-start service
python3 core/agy_panel.py enable --launch
python3 core/agy_panel.py disable

# Check outbound IP, country, Gemini API, and Antigravity endpoints
python3 core/agy_panel.py check-ip
python3 core/agy_panel.py check-ip --proxy socks5://127.0.0.1:1080

# Batch-scan configs.txt and export only healthy links
python3 core/agy_panel.py scan configs.txt --only-ok --out healthy_configs.txt

# Scan with Anti-DPI TLS fragmenting and Clean IP override
python3 core/agy_panel.py scan configs.txt --anti-dpi --clean-ip 188.114.97.6 --only-ok

# Built-in VPN CLI management
python3 core/agy_panel.py vpn status
python3 core/agy_panel.py vpn setup --limit 40 --top 5
python3 core/agy_panel.py vpn switch 1
python3 core/agy_panel.py vpn off

# Manage saved accounts from CLI
python3 core/agy_panel.py account list
python3 core/agy_panel.py account save
python3 core/agy_panel.py account switch <name-or-email>
python3 core/agy_panel.py account delete <name-or-email>
python3 core/agy_panel.py account doctor

# Download official XTLS/Xray-core binary
python3 core/agy_panel.py install-xray

# Sign into / clear isolated Chrome profile for AI Studio & Gemini region checks
python3 core/agy_panel.py browser-login
python3 core/agy_panel.py browser-logout
```

### Launcher & Diagnostics CLI (`core/agy_launcher.py`)

```bash
# 1-click launch / attach Antigravity through local proxy
python3 core/agy_launcher.py

# Run full self-diagnostics (English or Persian)
python3 core/agy_launcher.py --doctor --no-gui
python3 core/agy_launcher.py --doctor --no-gui --lang fa

# Run background auto-attach watcher
python3 core/agy_launcher.py --watch
```

### `agy` CLI Wrapper
Once installed, the **`agy`** command automatically routes the real Antigravity CLI (`agy.real`) through the local proxy with the trusted CA bundle — no extra flags needed.

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AGY_PROXY_PORT` | `8899` | Local proxy listen port (auto-falls back if occupied) |
| `AGY_UPSTREAM_PROXY` | *(empty)* | Optional upstream proxy (`socks5://...` or `http://...`) |
| `AGY_PROXY_DIR` | `~/.config/agy-proxy` | Config, CA bundle, Xray binary, and account store directory |
| `AGY_APP_PATH` | *(auto-detected)* | Custom path to Antigravity app binary |
| `AGY_GITHUB_REPO` | `javadSharifi/AgyConnect` | GitHub `owner/repo` for update checks |
| `AGY_CLASSIC_UI` | `0` | Set to `1` to force the classic numbered text menu |
| `AGY_LANG` | `en` | Diagnostic language (`en` or `fa`) |

---

## 🛠️ Troubleshooting

Run the built-in diagnostic doctor first — it checks port conflicts, upstream proxy loops, CA trust, Antigravity installation, and account store health, and generates an HTML report:

```bash
python3 core/agy_launcher.py --doctor
```

<details>
<summary><b>Common Issues & Quick Fixes</b></summary>

* **Port `8899` already in use:** AgyConnect automatically falls back to a free port, or you can specify one via `AGY_PROXY_PORT=8900`.
* **Antigravity app not found:** Install Antigravity normally or set `AGY_APP_PATH` to the full path of `Antigravity.app` / `Antigravity.exe` / binary.
* **Exit IP shows restricted country:** Use **Quick VPN** on Dashboard (`🌐 Free` / `📋 Sub / Manual`) to find the top 5 fastest working servers and connect automatically.
* **Need to reset everything:** Disable the service with `python3 core/agy_panel.py disable`, then re-run your OS starter (`Start-Mac.command` / `Start-Windows.bat` / `Start-Linux.sh`).

</details>

---

## 📁 Project Structure

```text
.
├── Start-Mac.command        # 1-click macOS setup & Control Center launcher
├── Start-Windows.bat        # 1-click Windows setup & Control Center launcher
├── Start-Linux.sh           # 1-click Linux setup & Control Center launcher
├── configs.txt              # Input list for V2Ray / proxy / Clean-IP configs
├── healthy_configs.txt      # Auto-saved working configs from the scanner
├── assets/
│   ├── logo.jpg             # Project logo
│   └── control-center.jpg   # Interactive TUI screenshot
├── docs/
│   ├── README.en.md         # English documentation
│   ├── README.fa.md         # Persian documentation (مستندات فارسی)
│   └── README.ru.md         # Russian documentation (Документация)
└── core/
    ├── agy_panel.py         # Control Center entrypoint, classic UI & CLI
    ├── agy_tui.py           # Modern Textual interactive TUI
    ├── agy_vpn.py           # Built-in VPN manager, Top-5 speed test & failover
    ├── agy_proxy.py         # Local eligibility-fix proxy & CA manager
    ├── agy_checker.py       # Batch V2Ray / Clean-IP / Gemini / Antigravity checker
    ├── agy_launcher.py      # 1-click launcher, auto-attach watcher & --doctor
    ├── agy_accounts.py      # Multi-account snapshot & safe switcher
    ├── agy_browser_region.py# Isolated Chromium AI Studio & Gemini region checker
    ├── agy_version.py       # GitHub update checker & self-updater
    ├── vendor/              # Bundled pure-Python UI dependencies (offline-ready)
    ├── agy / agy.cmd        # Transparent CLI wrapper for Antigravity CLI
    ├── install.sh           # macOS & Linux installer (app bundle / systemd)
    └── install.ps1          # Windows installer (shortcuts & startup watcher)
```

---

## 🔒 Privacy & Local-Only Design

* **Zero telemetry:** AgyConnect never sends your configs, accounts, or usage data to any external server.
* **Targeted local proxy:** Only Antigravity-relevant traffic is handled by the eligibility proxy; everything else passes through cleanly.
* **Isolated browser profile:** Google region checks run in an isolated Chromium profile inside `~/.config/agy-proxy/` without touching your personal browser.

---

## 🧪 Running Tests

```bash
python3 -m unittest discover -s core -p "test_*.py" -v
```
