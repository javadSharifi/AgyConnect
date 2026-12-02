<div dir="rtl">

<div align="center">

<img src="assets/logo.jpg" alt="AgyConnect Logo" width="140" />

# 🚀 AgyConnect

🌐 **زبان / Language:** [English](README.md) • [فارسی](README.fa.md) • [Русский](README.ru.md)

**لانچر یک‌کلیکه، پروکسی رفع محدودیت منطقه (Region Fix)، چکر سرورهای V2Ray / Clean-IP و مدیریت چند اکانت برای Google Antigravity**

[![Platform: macOS](https://img.shields.io/badge/macOS-Supported-000000?style=flat-square&logo=apple&logoColor=white)](#-شروع-سریع--نصب-با-یک-کلیک)
[![Platform: Windows](https://img.shields.io/badge/Windows-Supported-0078D6?style=flat-square&logo=windows&logoColor=white)](#-شروع-سریع--نصب-با-یک-کلیک)
[![Platform: Linux](https://img.shields.io/badge/Linux-Supported-FCC624?style=flat-square&logo=linux&logoColor=black)](#-شروع-سریع--نصب-با-یک-کلیک)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#-دستورهای-ترمینال-برای-کاربران-حرفه‌ای)
[![Telegram Group](https://img.shields.io/badge/Telegram-گروه%20تلگرام-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/+oaiLS5lL1bk3OTk0)
[![GitHub Stars](https://img.shields.io/github/stars/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Star%20on%20GitHub)](https://github.com/javadSharifi/AgyConnect)

*رفع خطای `UNSUPPORTED_LOCATION` در Antigravity، تست خودکار کانفیگ‌های V2Ray و Clean IP کلودفلر روی Gemini و Antigravity، و جابه‌جایی سریع بین اکانت‌های گوگل — روی مک، ویندوز و لینوکس.*

[⚡ شروع سریع](#-شروع-سریع--نصب-با-یک-کلیک) • [🎛️ منوی کنترل](#️-منوی-تعاملی-برنامه-control-center) • [🔍 چکر کانفیگ](#-چکر-v2ray-پروکسی-و-clean-ip) • [👥 مدیریت اکانت](#-مدیریت-چند-اکانت) • [💻 دستورهای ترمینال](#-دستورهای-ترمینال-برای-کاربران-حرفه‌ای) • [🛠️ عیب‌یابی](#️-عیب‌یابی)

</div>

---

## 💡 AgyConnect چیه و چیکار می‌کنه؟

**AgyConnect** یک ابزار کامل و یکپارچه برای **Google Antigravity** (نسخه دسکتاپ و دستور `agy`) است که تمام دردسرهای اتصال، محدودیت منطقه و مدیریت اکانت را یکجا حل می‌کند:

| مشکل | راه‌حل AgyConnect |
| :--- | :--- |
| **خطای `UNSUPPORTED_LOCATION` / تحریم منطقه** | یک پروکسی سبک محلی (`127.0.0.1:8899`) با گواهی امنیتی محلی (CA) اجرا می‌کند که خطای محدودیت منطقه را در Antigravity و دستور `agy` برطرف می‌کند. |
| **خراب بودن یا فیلتر بودن سرورهای V2Ray** | چکر داخلی با هسته **Xray-core** لینک‌های `vless://`، `vmess://`، `trojan://`، `ss://`، `socks5://`، `http://`، سابسکریپشن‌ها و **Clean IP کلودفلر** را مستقیماً روی **Antigravity**، **Gemini API** و **Google AI Studio** تست می‌کند. |
| **محدودیت DPI و اختلال TLS** | پشتیبانی از پروفایل **Anti-DPI TLS Fragmenting** و اتصال زنجیره‌ای (Chain / Clean IP). |
| **داشتن چند اکانت گوگل** | امکان ذخیره امن سشن اکانت‌ها و جابه‌جایی سریع بین آن‌ها (همراه با بازگشت خودکار در صورت خطا). |
| **سخت بودن نصب دستی** | فایل‌های استارتر یک‌کلیکه (`Start-Mac.command`، `Start-Windows.bat`، `Start-Linux.sh`) پیش‌نیازها را خودکار نصب می‌کنند و شورتکات می‌سازند. |

---

## ⚡ شروع سریع — نصب با یک خط یا یک کلیک

### روش اول: کپی و پیست یک خط در ترمینال (سریع‌ترین روش)

* **🍎 مک (Terminal):**
  <div dir="ltr">

  ```bash
  d="$([ -d "$HOME/Desktop" ] && echo "$HOME/Desktop/AgyConnect" || echo "$HOME/AgyConnect")"; mkdir -p "$d" && curl -fsSL https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C "$d" && bash "$d/Start-Mac.command"
  ```

  </div>
* **🪟 ویندوز (PowerShell):**
  <div dir="ltr">

  ```powershell
  $dt=[Environment]::GetFolderPath('Desktop'); $base=if($dt -and (Test-Path $dt)){$dt}else{$env:USERPROFILE}; $d="$base\AgyConnect"; New-Item -ItemType Directory -Force -Path $d | Out-Null; irm https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.zip -OutFile "$env:TEMP\agy.zip"; Expand-Archive "$env:TEMP\agy.zip" "$env:TEMP\agy_ext" -Force; Copy-Item "$env:TEMP\agy_ext\AgyConnect-main\*" $d -Recurse -Force; & "$d\Start-Windows.bat"
  ```

  </div>
* **🐧 لینوکس (Terminal):**
  <div dir="ltr">

  ```bash
  d="$([ -d "$HOME/Desktop" ] && echo "$HOME/Desktop/AgyConnect" || echo "$HOME/AgyConnect")"; mkdir -p "$d" && curl -fsSL https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C "$d" && bash "$d/Start-Linux.sh"
  ```

  </div>

### روش دوم: دانلود فایل ZIP (بدون نیاز به ترمینال)

[**آخرین نسخه (Releases)**](https://github.com/javadSharifi/AgyConnect/releases/latest) یا [**فایل زیپ مستقیم**](https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.zip) را دانلود و استخراج کنید، سپس فایل مخصوص سیستم خودتان را اجرا کنید:

### 🍎 مک (macOS)
1. روی فایل **`Start-Mac.command`** دابل‌کلیک کنید.
2. *(فقط بار اول)* اگر مک هشدار امنیتی داد، روی فایل راست‌کلیک کرده و **Open** را بزنید.
3. برنامه به‌صورت خودکار پایتون/OpenSSL را چک می‌کند، اپلیکیشن `AgyConnect.app` را نصب کرده، شورتکات‌های دسکتاپ (`AgyConnect.app` و `AgyConnect Control Center.command`) را می‌سازد و **پنل کنترل** را باز می‌کند.

### 🪟 ویندوز (Windows)
1. روی فایل **`Start-Windows.bat`** دابل‌کلیک کنید.
2. برنامه شورتکات‌های `AgyConnect`، `AgyConnect Control Center` و `AgyConnect Diagnostics` را روی دسکتاپ و منوی استارت می‌سازد، سرویس اتصال خودکار را فعال کرده و **پنل کنترل** را باز می‌کند.

### 🐧 لینوکس (Linux)
1. فایل **`Start-Linux.sh`** را اجرا کنید:
   <div dir="ltr">

   ```bash
   bash Start-Linux.sh
   ```

   </div>
2. برنامه شورتکات‌های دسکتاپ (`AgyConnect` و `AgyConnect Control Center`) و سرویس `systemd` را تنظیم کرده و **پنل کنترل** را باز می‌کند.

> **نکته:** اگر می‌خواهید مستقیم از ترمینال بدون نصب‌کننده اجرا کنید:
> <div dir="ltr">
>
> ```bash
> python3 core/agy_panel.py
> ```
>
> </div>

---

## 🎛️ منوی تعاملی برنامه (Control Center)

بعد از باز شدن برنامه، یک منوی شماره‌دار می‌بینید. فقط شماره گزینه را تایپ کنید و **Enter** بزنید:

<div dir="ltr">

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

</div>

* **`[1]` Account Switcher** — ذخیره اکانت فعلی، جابه‌جایی بین اکانت‌های ذخیره‌شده یا حذف اکانت.
* **`[2]` Enable / Disable Proxy & Attach** — روشن/خاموش کردن پروکسی محلی و سرویس استارت خودکار + اتصال به Antigravity.
* **`[3]` Check Current IP & Antigravity** — بررسی IP خروجی، کشور، وضعیت **Gemini API** و سرورهای **Antigravity**.
* **`[4]` V2Ray / Config List Checker** — تست گروهی کانفیگ‌های داخل `configs.txt`، لینک‌های پیست‌شده یا لیست‌های رایگان عمومی و ذخیره سرورهای سالم در `healthy_configs.txt`.
* **`[v]` Built-in VPN (VPN سرخود)** — تست سرعت ۵ سرور برتر، اتصال سریع‌ترین سرور مستقیم روی پورت Antigravity (بدون نیاز به VPN بیرونی)، پیشنهاد اسکن خودکار در صورت 403 یا IP نامناسب، و سوییچ خودکار به سرورهای جایگزین هنگام قطعی.
* **`[5]` Check & Auto-Update AgyConnect** — بررسی خودکار آخرین نسخه در گیت‌هاب و دانلود و نصب آپدیت با حفظ فایل‌های `configs.txt` و `healthy_configs.txt`.
* **`[6]` Join Telegram Group** — باز کردن [گروه تلگرام AgyConnect](https://t.me/+oaiLS5lL1bk3OTk0) در مرورگر برای پشتیبانی، آپدیت‌ها و کانفیگ‌ها.
* **`[7]` Star on GitHub** — باز کردن [صفحه گیت‌هاب AgyConnect](https://github.com/javadSharifi/AgyConnect) در مرورگر برای حمایت با یک ستاره (⭐ Star).

---

## 🔍 چکر V2Ray، پروکسی و Clean IP

برای اینکه بفهمید کدام سرورها واقعاً **Antigravity** و **Gemini** را باز می‌کنند:

1. فایل **`configs.txt`** را باز کنید و کانفیگ‌ها (یا لینک سابسکریپشن) را خط‌به‌خط داخلش بگذارید و ذخیره کنید.
2. در برنامه گزینه **`[4]`** و سپس **`[1] Scan configs.txt`** را بزنید (یا با **`[2]`** مستقیم لینک پیست کنید).
3. برنامه در صورت نیاز هسته **Xray-core** را خودکار دانلود می‌کند، همه سرورها را هم‌زمان تست می‌گیرد و سرورهای سالم را در **`healthy_configs.txt`** ذخیره می‌کند.

### فرمت‌های پشتیبانی‌شده
* **لینک‌های V2Ray / Xray:** `vless://...`، `vmess://...`، `trojan://...`، `ss://...`
* **پروکسی مستقیم:** `socks5://127.0.0.1:1080`، `http://user:pass@host:port`
* **سابسکریپشن:** متن Base64 یا لینک `https://...`
* **Cloudflare Clean IP:** آی‌پی تمیز (مثلاً `188.114.97.6`) همراه با یک کانفیگ پایه (Base Config)

---

## 👥 مدیریت چند اکانت

برای جابه‌جایی راحت بین اکانت‌های مختلف گوگل در Antigravity:
1. داخل Antigravity با اکانت اول لاگین کنید.
2. در برنامه وارد **`[1] Account Switcher`** شوید و **`[a] Add new`** را بزنید تا ذخیره شود.
3. همین کار را برای اکانت‌های بعدی تکرار کنید و هر زمان خواستید با زدن شماره اکانت، بینشان جابه‌جا شوید.

---

## 💻 دستورهای ترمینال (برای کاربران حرفه‌ای)

<div dir="ltr">

```bash
# نمایش وضعیت پروکسی، برنامه، نسخه و اکانت فعال
python3 core/agy_panel.py status

# بررسی آپدیت جدید روی گیت‌هاب
python3 core/agy_panel.py update

# فعال / غیرفعال کردن پروکسی و سرویس
python3 core/agy_panel.py enable --launch
python3 core/agy_panel.py disable

# تست IP فعلی، Gemini و Antigravity
python3 core/agy_panel.py check-ip

# اسکن گروهی configs.txt و ذخیره سرورهای سالم
python3 core/agy_panel.py scan configs.txt --only-ok --out healthy_configs.txt

# عیب‌یابی کامل به زبان فارسی یا انگلیسی
python3 core/agy_launcher.py --doctor --no-gui --lang fa
```

</div>

---

## 🛠️ عیب‌یابی

اگر مشکلی پیش آمد، دستور عیب‌یابی خودکار را اجرا کنید تا گزارش کامل و راه‌حل را به زبان فارسی نشان دهد:

<div dir="ltr">

```bash
python3 core/agy_launcher.py --doctor --lang fa
```

</div>

</div>
