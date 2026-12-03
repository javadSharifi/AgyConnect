<div align="center">

<img src="../assets/logo.jpg" alt="AgyConnect Logo" width="140" />

# 🚀 AgyConnect — Документация (Русский)

🌐 **Язык / Language:** [Root README](../README.md) • [English](README.en.md) • [فارسی](README.fa.md) • [Русский](README.ru.md)

**Лаунчер в 1 клик, прокси для обхода региональных ограничений, встроенный V2Ray VPN, чекер конфигов и менеджер аккаунтов для Google Antigravity**

[![Platform: macOS](https://img.shields.io/badge/macOS-Supported-000000?style=flat-square&logo=apple&logoColor=white)](#-быстрый-старт--установка-в-1-клик)
[![Platform: Windows](https://img.shields.io/badge/Windows-Supported-0078D6?style=flat-square&logo=windows&logoColor=white)](#-быстрый-старт--установка-в-1-клик)
[![Platform: Linux](https://img.shields.io/badge/Linux-Supported-FCC624?style=flat-square&logo=linux&logoColor=black)](#-быстрый-старт--установка-в-1-клик)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#-справочник-cli-для-продвинутых-пользователей)
[![Telegram Group](https://img.shields.io/badge/Telegram-Группа%20Telegram-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/+oaiLS5lL1bk3OTk0)
[![GitHub Stars](https://img.shields.io/github/stars/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Star%20on%20GitHub)](https://github.com/javadSharifi/AgyConnect)

<br />

<img src="../assets/control-center.jpg" alt="AgyConnect Interactive Control Center" width="860" />

<br />

[⚡ Быстрый старт](#-быстрый-старт--установка-в-1-клик) • [🎛️ Панель управления](#️-интерактивная-панель-управления) • [🔍 Чекер конфигов](#-чекер-v2ray-прокси-и-clean-ip) • [👥 Аккаунты](#-переключатель-аккаунтов) • [💻 Команды CLI](#-справочник-cli-для-продвинутых-пользователей) • [🛠️ Устранение неполадок](#️-устранение-неполадок)

</div>

---

## 💡 Что такое AgyConnect?

**AgyConnect** — это универсальный кроссплатформенный инструмент для **Google Antigravity** (десктопное приложение и CLI `agy`). Все зависимости интерфейса уже включены в `core/vendor/`, поэтому установка `pip` не требуется:

| Проблема | Решение AgyConnect |
| :--- | :--- |
| **Ошибка `UNSUPPORTED_LOCATION` / Блокировка региона** | Запускает локальный прокси (`127.0.0.1:8899`) с доверенным локальным сертификатом (CA), устраняя ошибки региональных ограничений для Antigravity и `agy` CLI. |
| **Нерабочие или заблокированные конфиги V2Ray** | Встроенный сканер на базе **Xray-core** проверяет `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http://`, подписки и **Cloudflare Clean IP** напрямую через **Antigravity**, **Gemini API** и **Google AI Studio**. |
| **Встроенный VPN (без сторонних клиентов)** | Выберите **Free**, **Sub / Manual** или **`configs.txt`** прямо на Dashboard — программа протестирует **Топ-5** серверов и подключится к самому быстрому с авто-переключением при сбое. |
| **DPI-фильтрация и блокировка TLS** | Опциональный профиль **Anti-DPI TLS Fragmenting** и цепочка подключений (Base Config / Clean IP). |
| **Несколько аккаунтов Google** | Безопасный **Account Switcher** сохраняет сессии Antigravity и переключает их с автоматическим откатом при ошибке. |

---

## ⚡ Быстрый старт — Установка в 1 строку или в 1 клик

* **🍎 macOS:**
  ```bash
  d="$([ -d "$HOME/Desktop" ] && echo "$HOME/Desktop/AgyConnect" || echo "$HOME/AgyConnect")"; mkdir -p "$d" && curl -fsSL https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C "$d" && bash "$d/Start-Mac.command"
  ```
* **🪟 Windows (PowerShell):**
  ```powershell
  $dt=[Environment]::GetFolderPath('Desktop'); $base=if($dt -and (Test-Path $dt)){$dt}else{$env:USERPROFILE}; $d="$base\AgyConnect"; New-Item -ItemType Directory -Force -Path $d | Out-Null; irm https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.zip -OutFile "$env:TEMP\agy.zip"; Expand-Archive "$env:TEMP\agy.zip" "$env:TEMP\agy_ext" -Force; Copy-Item "$env:TEMP\agy_ext\AgyConnect-main\*" $d -Recurse -Force; & "$d\Start-Windows.bat"
  ```
* **🐧 Linux:**
  ```bash
  d="$([ -d "$HOME/Desktop" ] && echo "$HOME/Desktop/AgyConnect" || echo "$HOME/AgyConnect")"; mkdir -p "$d" && curl -fsSL https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C "$d" && bash "$d/Start-Linux.sh"
  ```

> **Запуск из терминала:**
> ```bash
> python3 core/agy_panel.py            # Современный TUI-интерфейс
> python3 core/agy_panel.py --classic  # Классическое текстовое меню
> ```

---

## 🎛️ Интерактивная панель управления

* **Startup Gate:** при запуске проверяет окружение, запускает прокси, подключает Antigravity и проверяет IP, затем автоматически открывает панель.
* **Верхняя панель:** кнопки **💬 Telegram**, **⭐ Star GitHub**, мигающая кнопка **🔔 Update** при выходе новой версии и индикатор статуса.
* **`1 · Dashboard`:** карточки статуса (**Proxy & Antigravity**, **Built-in VPN & IP**, **Active Account**), блок **Quick VPN** с кнопкой питания `⏻` и **Quick Account Switcher** (`+` / `⇄`).
* **`2 · VPN & Scanner`:** управление встроенным VPN, **Anti-DPI**, настройки сканера и таблица серверов.
* **`3 · Accounts`:** список аккаунтов, проверка конфликтов и мастер добавления нового аккаунта.
* **`4 · Diagnostics`:** проверка IP / Gemini / Antigravity, установка Xray-core и обновление AgyConnect.

---

## 🔍 Чекер V2Ray, прокси и Clean IP

1. Добавьте конфиги в **`configs.txt`** или нажмите **`📋 Sub / Manual`** / **`🌐 Free`** в блоке **Quick VPN**.
2. Поддерживаются `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http://`, Base64/HTTPS-подписки и **Cloudflare Clean IP**.

---

## 👥 Переключатель аккаунтов

1. Войдите в аккаунт Google в Antigravity.
2. Нажмите **`+`** в **Quick Account Switcher** (или **`3 · Accounts`** → **`+ Add Account`**).
3. Переключайтесь между сохранёнными профилями в один клик через **`⇄`**.

---

## 💻 Справочник CLI (для продвинутых пользователей)

```bash
python3 core/agy_panel.py status
python3 core/agy_panel.py update
python3 core/agy_panel.py enable --launch
python3 core/agy_panel.py disable
python3 core/agy_panel.py check-ip
python3 core/agy_panel.py scan configs.txt --only-ok --out healthy_configs.txt
python3 core/agy_panel.py vpn setup --limit 40 --top 5
python3 core/agy_launcher.py --doctor --no-gui
```

---

## 🛠️ Устранение неполадок

```bash
python3 core/agy_launcher.py --doctor
```
