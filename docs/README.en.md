<div align="center">

<img src="../assets/logo.jpg" alt="AgyConnect Logo" width="140" />

# 🚀 AgyConnect — Documentation (English)

🌐 **Language:** [Root README](../README.md) • [English](README.en.md) • [فارسی](README.fa.md) • [Русский](README.ru.md)

**1-Click Launcher, Region & Eligibility Fix Proxy, Built-in V2Ray VPN, Clean-IP Checker, and Multi-Account Switcher for Google Antigravity**

[![Platform: macOS](https://img.shields.io/badge/macOS-Supported-000000?style=flat-square&logo=apple&logoColor=white)](#-start-here--1-click-setup)
[![Platform: Windows](https://img.shields.io/badge/Windows-Supported-0078D6?style=flat-square&logo=windows&logoColor=white)](#-start-here--1-click-setup)
[![Platform: Linux](https://img.shields.io/badge/Linux-Supported-FCC624?style=flat-square&logo=linux&logoColor=black)](#-start-here--1-click-setup)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#-cli-reference-power-users)
[![Telegram Group](https://img.shields.io/badge/Telegram-Join%20Group-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/+oaiLS5lL1bk3OTk0)
[![GitHub Stars](https://img.shields.io/github/stars/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Star%20on%20GitHub)](https://github.com/javadSharifi/AgyConnect)

<br />

<img src="../assets/control-center.jpg" alt="AgyConnect Interactive Control Center" width="860" />

<br />

[⚡ Start Here](#-start-here--1-click-setup) • [🎛️ Control Center](#️-interactive-control-center) • [🔍 Config Checker](#-v2ray-proxy--clean-ip-checker) • [👥 Account Switcher](#-multi-account-switcher) • [💻 CLI Reference](#-cli-reference-power-users) • [🛠️ Troubleshooting](#️-troubleshooting)

</div>

---

## 💡 What is AgyConnect?

**AgyConnect** is an all-in-one, cross-platform companion toolkit for **Google Antigravity** (Desktop App & `agy` CLI). All UI dependencies are bundled locally in `core/vendor/`, so you never need to run `pip` or manually install third-party Python packages:

| Problem | How AgyConnect Solves It |
| :--- | :--- |
| **`UNSUPPORTED_LOCATION` / Region Block** | Runs a lightweight local proxy (`127.0.0.1:8899`) with a trusted local CA that resolves free-tier eligibility & region rejections for Antigravity and the `agy` CLI. |
| **Broken or Blocked V2Ray / Proxy Configs** | Built-in **Xray-core** batch scanner tests `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http://`, subscriptions, and **Cloudflare Clean IPs** directly against **Antigravity**, **Gemini API**, and **Google AI Studio**. |
| **Built-in VPN (No External VPN App)** | Use **Quick VPN** on the Dashboard (**`🌐 Free`**, **`📋 Sub / Manual`**, or **`📄 configs.txt`**): AgyConnect scans, speed-tests the **Top 5** fastest servers, auto-connects to **#1**, and fails over automatically if one drops. |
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

* **🍎 macOS:** Double-click `Start-Mac.command` (first time: right-click → **Open**).
* **🪟 Windows:** Double-click `Start-Windows.bat`.
* **🐧 Linux:** Run `bash Start-Linux.sh`.

> **Tip:** Direct terminal launch (or classic text menu fallback):
> ```bash
> python3 core/agy_panel.py
> python3 core/agy_panel.py --classic
> ```

---

## 🎛️ Interactive Control Center

1. **Startup Gate:** Automatically checks environment conflicts, starts the local proxy, attaches Antigravity, and verifies outbound IP & saved VPN servers before smoothly revealing the Dashboard.
2. **Top Bar:** Instant buttons for **💬 Telegram**, **⭐ Star GitHub**, a **blinking 🔔 Update** alert when a new version is available, and live status badge (`● ONLINE :8899`).
3. **4 Navigation Tabs (Click or press `1`–`4`):**
   * **`1 · Dashboard`:** 3 live status cards (**Proxy & Antigravity**, **Built-in VPN & IP**, **Active Account**), **Quick VPN** (big `⏻` Power button + **`🌐 Free`**, **`📋 Sub / Manual`**, **`📄 configs.txt`** Top-5 auto-connect), and **Quick Account Switcher** (`+` / `⇄`).
   * **`2 · VPN & Scanner`:** Clean single-bar VPN controls (**Connect / Turn OFF**, **Re-Test Top 5**, **Paste / Sub**, **Free Top 5**, **Clear**), **Anti-DPI** toggle, **⚙ Settings**, and clickable server table.
   * **`3 · Accounts`:** Full account table, identity-store conflict detector, delete confirmation, and cancel-safe 2-step **Add Account** wizard.
   * **`4 · Diagnostics`:** Stacked cards for deep IP / Gemini / Antigravity health checks, Xray-core installer, system paths, and 1-click auto-updater.

---

## 🔍 V2Ray, Proxy & Clean-IP Checker

1. Put links or subscription URLs into **`configs.txt`**, or click **`📋 Sub / Manual`** / **`🌐 Free`** in Quick VPN.
2. AgyConnect installs **Xray-core** into `~/.config/agy-proxy/bin` if needed, scans configs in fast parallel mode, speed-tests the top 5 fastest nodes, saves working ones to **`healthy_configs.txt`**, and connects to **#1**.
3. Supports `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http://`, Base64/HTTPS subscriptions, and **Cloudflare Clean IPs** with Base Config chaining and **Anti-DPI TLS Fragmenting**.

---

## 👥 Multi-Account Switcher

1. Sign into your current Google account in Antigravity.
2. Click **`+`** in **Quick Account Switcher** (or go to **`3 · Accounts`** → **`+ Add Account`**).
3. Complete sign-in in Antigravity and pick a profile name.
4. Click any row or **`⇄`** anytime to swap sessions safely with automatic rollback protection.

---

## 💻 CLI Reference (Power Users)

```bash
python3 core/agy_panel.py status
python3 core/agy_panel.py update
python3 core/agy_panel.py enable --launch
python3 core/agy_panel.py disable
python3 core/agy_panel.py check-ip
python3 core/agy_panel.py scan configs.txt --only-ok --out healthy_configs.txt
python3 core/agy_panel.py vpn setup --limit 40 --top 5
python3 core/agy_panel.py account list
python3 core/agy_panel.py account switch <name-or-email>
python3 core/agy_launcher.py --doctor --no-gui
```

---

## 🛠️ Troubleshooting

```bash
python3 core/agy_launcher.py --doctor
```

* **Port `8899` occupied:** AgyConnect automatically falls back to a free port (`AGY_PROXY_PORT=8900` to override).
* **Exit IP blocked:** Click **`🌐 Free`** or **`📋 Sub / Manual`** inside **Quick VPN** on the Dashboard.
* **Force classic text menu:** Run `python3 core/agy_panel.py --classic` or set `AGY_CLASSIC_UI=1`.
