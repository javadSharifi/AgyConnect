<div align="center">

<img src="assets/logo.jpg" alt="AgyConnect Logo" width="140" />

# 🚀 AgyConnect

🌐 **Language:** [English](README.md) • [فارسی](README.fa.md) • [Русский](README.ru.md)

**1-Click Launcher, Region & Eligibility Fix Proxy, V2Ray/Clean-IP Checker, and Multi-Account Switcher for Google Antigravity**

[![Platform: macOS](https://img.shields.io/badge/macOS-Supported-000000?style=flat-square&logo=apple&logoColor=white)](#-start-here--1-click-setup)
[![Platform: Windows](https://img.shields.io/badge/Windows-Supported-0078D6?style=flat-square&logo=windows&logoColor=white)](#-start-here--1-click-setup)
[![Platform: Linux](https://img.shields.io/badge/Linux-Supported-FCC624?style=flat-square&logo=linux&logoColor=black)](#-start-here--1-click-setup)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#-cli-reference-power-users)
[![Telegram Group](https://img.shields.io/badge/Telegram-Join%20Group-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/+oaiLS5lL1bk3OTk0)
[![GitHub Stars](https://img.shields.io/github/stars/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Star%20on%20GitHub)](https://github.com/javadSharifi/AgyConnect)

*Fix Antigravity `UNSUPPORTED_LOCATION` errors, test V2Ray & Cloudflare Clean-IP configs against Gemini & Antigravity, and switch Google accounts in one click — on macOS, Windows, and Linux.*

[⚡ Start Here](#-start-here--1-click-setup) • [🎛️ Control Center](#️-interactive-control-center) • [🔍 Config Checker](#-v2ray-proxy--clean-ip-checker) • [👥 Account Switcher](#-multi-account-switcher) • [💻 CLI Reference](#-cli-reference-power-users) • [🛠️ Troubleshooting](#️-troubleshooting)

</div>

---

## 💡 What is AgyConnect?

**AgyConnect** is an all-in-one, cross-platform companion toolkit for **Google Antigravity** (Desktop App & `agy` CLI). It solves the most common connection, region-lock, and multi-account headaches automatically:

| Problem | How AgyConnect Solves It |
| :--- | :--- |
| **`UNSUPPORTED_LOCATION` / Region Block** | Runs a lightweight local proxy (`127.0.0.1:8899`) with a trusted local CA that resolves free-tier eligibility & region rejections for Antigravity and the `agy` CLI. |
| **Broken or Blocked V2Ray / Proxy Configs** | Built-in **Xray-core** batch scanner tests `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http://`, subscriptions, and **Cloudflare Clean IPs** directly against **Antigravity**, **Gemini API**, and **Google AI Studio**. |
| **Built-in VPN (No External VPN App)** | Automatically scans configs when IP is blocked/403, speed-tests the top 5 servers, connects the fastest directly on Antigravity's proxy port (`127.0.0.1:8899`), and auto-switches to backup servers if one drops. |
| **Anti-DPI / TLS Throttling** | Optional **Anti-DPI TLS Fragmenting** + custom cipher/ALPN/fingerprint profile and chained Clean-IP entry hopping. |
| **Managing Multiple Google Accounts** | Safe **Account Switcher** saves signed-in Antigravity sessions and switches between them with automatic rollback if verification fails. |
| **Manual Setup Hassle** | 1-click starters (`Start-Mac.command`, `Start-Windows.bat`, `Start-Linux.sh`) install missing dependencies, create desktop shortcuts, and configure background auto-attach. |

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
3. AgyConnect automatically checks Python/OpenSSL, installs `AgyConnect.app` into `~/Applications`, creates Desktop shortcuts (`AgyConnect.app` & `AgyConnect Control Center.command`), sets up auto-start, and opens the **Control Center**.

### 🪟 Windows
1. Double-click **`Start-Windows.bat`**
2. AgyConnect installs shortcuts (`AgyConnect`, `AgyConnect Control Center`, `AgyConnect Diagnostics`) on your Desktop & Start Menu, starts the background auto-attach watcher, and opens the **Control Center**.

### 🐧 Linux
1. Run **`Start-Linux.sh`** (double-click or run in terminal):
   ```bash
   bash Start-Linux.sh
   ```
2. AgyConnect installs Desktop shortcuts (`AgyConnect` & `AgyConnect Control Center`), configures the systemd user service, and opens the **Control Center**.

> **Tip:** Prefer running straight from a terminal without installers?
> ```bash
> python3 core/agy_panel.py
> ```

---

## 🎛️ Interactive Control Center

When you open AgyConnect, you'll see a clean numbered menu — just type a number and press **Enter**:

```text
================================================================
  AgyConnect — Control Center
================================================================
  [1] Account Switcher
  [2] Enable Proxy & Attach   (or: Disable Proxy)
  [3] Check Current IP & Antigravity
  [4] V2Ray / Config List Checker (configs.txt / Paste / Free List)
  [v] Built-in VPN (1-Click Auto-Scan & Speed-Test Top 5)
  ----------------------------------------------------------------
  [5] Check & Auto-Update AgyConnect
  [6] Join Telegram Group
  [7] Star on GitHub
  [0] Exit
```

* **`[1]` Account Switcher** — Save your current Google account, switch between saved accounts, or delete old ones.
* **`[2]` Enable / Disable Proxy & Attach** — Turns the local proxy + OS auto-start service on/off and attaches Antigravity.
* **`[3]` Check Current IP & Antigravity** — Verifies your outbound IP, country, ISP, **Gemini API**, and all **Antigravity** endpoints.
* **`[4]` V2Ray / Config List Checker** — Batch-tests configs from `configs.txt`, pasted links/subscriptions, or built-in free public lists, saves working configs to `healthy_configs.txt`, and lets you activate Built-in VPN right away.
* **`[v]` Built-in VPN** — Speed-tests the top 5 healthy servers, connects the fastest one directly to Antigravity (no external VPN needed), and keeps backup servers ready for automatic failover.
* **`[5]` Check & Auto-Update AgyConnect** — Checks GitHub for the latest release and automatically downloads and applies the update (preserving your `configs.txt` and `healthy_configs.txt`).
* **`[6]` Join Telegram Group** — Opens the [AgyConnect Telegram Group](https://t.me/+oaiLS5lL1bk3OTk0) in your browser for support, updates, and community configs.
* **`[7]` Star on GitHub** — Opens the [AgyConnect GitHub Repository](https://github.com/javadSharifi/AgyConnect) so you can support the project with a ⭐ Star.

---

## 🔍 V2Ray, Proxy & Clean-IP Checker

Find which servers actually work with **Antigravity** and **Gemini** instead of guessing:

1. Open **`configs.txt`** in the root folder and paste your configs (one per line), or copy a subscription URL.
2. Open AgyConnect and choose **`[4]` → `[1] Scan configs.txt`** (or **`[2]`** to paste directly, or **`[3]`** to scan a free public list).
3. AgyConnect automatically downloads **Xray-core** (into `~/.config/agy-proxy/bin`) if needed, tests every config in parallel, and saves all working servers to **`healthy_configs.txt`**.

### Supported Config Formats
* **V2Ray / Xray Links:** `vless://...`, `vmess://...`, `trojan://...`, `ss://...`
* **Direct Proxies:** `socks5://127.0.0.1:1080`, `http://user:pass@host:port`
* **Subscriptions:** Base64 blobs or `https://...` subscription URLs
* **Cloudflare Clean IPs:** Bare IPs (e.g. `188.114.97.6`) paired with a Base config — overrides the entry hop IP while preserving SNI/Host

### Advanced Checker Features (Menu `[4]` → Settings)
* **Anti-DPI Fragment Profile:** Enables TLS fragmenting + cipher/ALPN/fingerprint hardening for restricted networks.
* **Base Config (Chain / Clean IP):** Route Clean IPs or chained hops through a base V2Ray/Xray config.
* **Google Browser Check:** Runs an isolated Chromium check (`browser-login`) to verify real signed-in **Gemini** & **Google AI Studio** region eligibility.
* **Export Formats:** Export healthy results as raw links, `base64`, `json`, or `xray` config files (`std` or `patt` flavor).

---

## 👥 Multi-Account Switcher

Switch between multiple Google accounts in Antigravity without manually logging out and back in:

1. Sign into an account in Antigravity as usual.
2. Open AgyConnect → **`[1] Account Switcher`** → **`[a] Add new`** to snapshot the active session.
3. Sign into another account in Antigravity and save it too.
4. Anytime you want to switch, pick the account number from **`[1]`** — AgyConnect safely swaps the local session and automatically rolls back if anything looks inconsistent.

---

## 💻 CLI Reference (Power Users)

AgyConnect includes full CLI subcommands for scripting, automation, and headless servers.

### Control Center & Checker CLI (`core/agy_panel.py`)

```bash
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

# Scan a preset free public list (top 30)
python3 core/agy_panel.py scan --source <source-name> --limit 30 --only-ok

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
| `AGY_GITHUB_REPO` | *(auto-detected from git)* | GitHub `owner/repo` for update checks |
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
* **Exit IP shows restricted country:** Use **`[4]` V2Ray / Config List Checker** to test proxies/Clean IPs and route through a working `AGY_UPSTREAM_PROXY`.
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
└── core/
    ├── agy_panel.py         # Interactive Terminal Control Center & CLI
    ├── agy_proxy.py         # Local eligibility-fix proxy & CA manager
    ├── agy_checker.py       # Batch V2Ray / Clean-IP / Gemini / Antigravity checker
    ├── agy_launcher.py      # 1-click launcher, auto-attach watcher & --doctor
    ├── agy_accounts.py      # Multi-account snapshot & safe switcher
    ├── agy_browser_region.py# Isolated Chromium AI Studio & Gemini region checker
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
