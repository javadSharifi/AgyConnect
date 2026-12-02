<div align="center">

<img src="assets/logo.jpg" alt="AgyConnect Logo" width="140" />

# 🚀 AgyConnect

🌐 **Язык / Language:** [English](README.md) • [فارسی](README.fa.md) • [Русский](README.ru.md)

**Лаунчер в 1 клик, прокси для обхода региональных ограничений, чекер V2Ray / Clean-IP и менеджер аккаунтов для Google Antigravity**

[![Platform: macOS](https://img.shields.io/badge/macOS-Supported-000000?style=flat-square&logo=apple&logoColor=white)](#-быстрый-старт--установка-в-1-клик)
[![Platform: Windows](https://img.shields.io/badge/Windows-Supported-0078D6?style=flat-square&logo=windows&logoColor=white)](#-быстрый-старт--установка-в-1-клик)
[![Platform: Linux](https://img.shields.io/badge/Linux-Supported-FCC624?style=flat-square&logo=linux&logoColor=black)](#-быстрый-старт--установка-в-1-клик)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#-справочник-cli-для-продвинутых-пользователей)
[![Telegram Group](https://img.shields.io/badge/Telegram-Группа%20Telegram-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/+oaiLS5lL1bk3OTk0)
[![GitHub Stars](https://img.shields.io/github/stars/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Star%20on%20GitHub)](https://github.com/javadSharifi/AgyConnect)

*Исправляет ошибку `UNSUPPORTED_LOCATION` в Antigravity, проверяет конфиги V2Ray и Cloudflare Clean IP на доступность Gemini и Antigravity, и позволяет переключаться между аккаунтами Google в один клик — на macOS, Windows и Linux.*

[⚡ Быстрый старт](#-быстрый-старт--установка-в-1-клик) • [🎛️ Панель управления](#️-интерактивная-панель-управления) • [🔍 Чекер конфигов](#-чекер-v2ray-прокси-и-clean-ip) • [👥 Аккаунты](#-переключатель-аккаунтов) • [💻 Команды CLI](#-справочник-cli-для-продвинутых-пользователей) • [🛠️ Устранение неполадок](#️-устранение-неполадок)

</div>

---

## 💡 Что такое AgyConnect?

**AgyConnect** — это универсальный кроссплатформенный инструмент для **Google Antigravity** (десктопное приложение и CLI `agy`), который автоматически решает проблемы с доступом, регионом и несколькими аккаунтами:

| Проблема | Решение AgyConnect |
| :--- | :--- |
| **Ошибка `UNSUPPORTED_LOCATION` / Блокировка региона** | Запускает локальный прокси (`127.0.0.1:8899`) с доверенным локальным сертификатом (CA), устраняя ошибки региональных ограничений для Antigravity и `agy` CLI. |
| **Нерабочие или заблокированные конфиги V2Ray** | Встроенный сканер на базе **Xray-core** проверяет `vless://`, `vmess://`, `trojan://`, `ss://`, `socks5://`, `http://`, подписки и **Cloudflare Clean IP** напрямую через **Antigravity**, **Gemini API** и **Google AI Studio**. |
| **DPI-фильтрация и блокировка TLS** | Опциональный профиль **Anti-DPI TLS Fragmenting** и цепочка подключений (Base Config / Clean IP). |
| **Несколько аккаунтов Google** | Безопасный **Account Switcher** сохраняет сессии Antigravity и переключает их с автоматическим откатом при ошибке. |
| **Сложная ручная настройка** | Скрипты запуска в 1 клик (`Start-Mac.command`, `Start-Windows.bat`, `Start-Linux.sh`) сами устанавливают зависимости, создают ярлыки и настраивают автозапуск. |

---

## ⚡ Быстрый старт — Установка в 1 строку или в 1 клик

### Вариант А: Скопировать и вставить одну команду (самый быстрый)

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

### Вариант Б: Скачать ZIP-архив (без терминала)

Скачайте [**последний релиз**](https://github.com/javadSharifi/AgyConnect/releases/latest) (или [**прямой ZIP**](https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.zip)), распакуйте архив и запустите файл для вашей ОС:

### 🍎 macOS
1. Дважды кликните по **`Start-Mac.command`**.
2. *(Только при первом запуске)* Если macOS покажет предупреждение безопасности, нажмите правой кнопкой на файл → **Открыть**.
3. AgyConnect проверит Python/OpenSSL, установит `AgyConnect.app` в `~/Applications`, создаст ярлыки на Рабочем столе (`AgyConnect.app` и `AgyConnect Control Center.command`) и откроет **Панель управления**.

### 🪟 Windows
1. Дважды кликните по **`Start-Windows.bat`**.
2. AgyConnect создаст ярлыки (`AgyConnect`, `AgyConnect Control Center`, `AgyConnect Diagnostics`) на Рабочем столе и в меню «Пуск», включит автоподключение и откроет **Панель управления**.

### 🐧 Linux
1. Запустите **`Start-Linux.sh`** (двойным кликом или через терминал):
   ```bash
   bash Start-Linux.sh
   ```
2. AgyConnect создаст ярлыки на Рабочем столе (`AgyConnect` и `AgyConnect Control Center`), настроит пользовательский сервис `systemd` и откроет **Панель управления**.

> **Совет:** Чтобы запустить напрямую из терминала без установщика:
> ```bash
> python3 core/agy_panel.py
> ```

---

## 🎛️ Интерактивная панель управления

После запуска откроется простое меню с цифрами — введите нужную цифру и нажмите **Enter**:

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

* **`[1]` Account Switcher** — Сохранение текущего аккаунта Google, переключение между сохранёнными аккаунтами и их удаление.
* **`[2]` Enable / Disable Proxy & Attach** — Включение/выключение локального прокси, автозапуска и привязки к Antigravity.
* **`[3]` Check Current IP & Antigravity** — Проверка внешнего IP, страны, **Gemini API** и эндпоинтов **Antigravity**.
* **`[4]` V2Ray / Config List Checker** — Массовая проверка конфигов из `configs.txt`, вставленных ссылок/подписок или публичных списков с сохранением рабочих серверов в `healthy_configs.txt`.
* **`[v]` Built-in VPN** — Замер скорости топ-5 рабочих серверов, подключение самого быстрого напрямую к Antigravity (без внешнего VPN-клиента) и автоматическое переключение на резервный сервер при сбое.
* **`[5]` Check & Auto-Update AgyConnect** — Проверка обновлений на GitHub и автоматическая установка новой версии (с сохранением `configs.txt` и `healthy_configs.txt`).
* **`[6]` Join Telegram Group** — Открывает [группу AgyConnect в Telegram](https://t.me/+oaiLS5lL1bk3OTk0) для поддержки, обновлений и общения.
* **`[7]` Star on GitHub** — Открывает [репозиторий AgyConnect на GitHub](https://github.com/javadSharifi/AgyConnect), чтобы вы могли поставить ⭐ Star.

---

## 🔍 Чекер V2Ray, прокси и Clean IP

Узнайте, какие серверы действительно работают с **Antigravity** и **Gemini**:

1. Откройте **`configs.txt`** и вставьте ваши конфиги или ссылку на подписку (по одному на строку).
2. В меню выберите **`[4]` → `[1] Scan configs.txt`** (или **`[2]`**, чтобы вставить ссылки напрямую).
3. AgyConnect автоматически скачает **Xray-core** при необходимости, проверит все серверы параллельно и сохранит рабочие в **`healthy_configs.txt`**.

### Поддерживаемые форматы
* **Ссылки V2Ray / Xray:** `vless://...`, `vmess://...`, `trojan://...`, `ss://...`
* **Обычные прокси:** `socks5://127.0.0.1:1080`, `http://user:pass@host:port`
* **Подписки:** Base64-строки или URL вида `https://...`
* **Cloudflare Clean IP:** Чистые IP (например, `188.114.97.6`) в связке с базовым конфигом (Base Config)

---

## 👥 Переключатель аккаунтов

1. Войдите в нужный аккаунт в Antigravity.
2. Откройте AgyConnect → **`[1] Account Switcher`** → **`[a] Add new`**, чтобы сохранить сессию.
3. Повторите для других аккаунтов и переключайтесь между ними по номеру из списка.

---

## 💻 Справочник CLI (для продвинутых пользователей)

```bash
# Статус прокси, приложения, версии и активного аккаунта
python3 core/agy_panel.py status

# Проверить наличие новой версии на GitHub
python3 core/agy_panel.py update

# Включить / выключить прокси и автозапуск
python3 core/agy_panel.py enable --launch
python3 core/agy_panel.py disable

# Проверить текущий IP, Gemini и Antigravity
python3 core/agy_panel.py check-ip

# Проверить configs.txt и сохранить только рабочие серверы
python3 core/agy_panel.py scan configs.txt --only-ok --out healthy_configs.txt

# Запустить полную самодиагностику
python3 core/agy_launcher.py --doctor --no-gui
```

---

## 🛠️ Устранение неполадок

Запустите встроенную диагностику — она проверит конфликты портов, сертификат CA, установку Antigravity и состояние хранилища аккаунтов:

```bash
python3 core/agy_launcher.py --doctor
```
