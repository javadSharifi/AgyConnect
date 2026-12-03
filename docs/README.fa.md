<div dir="rtl">

<div align="center">

<img src="../assets/logo.jpg" alt="AgyConnect Logo" width="140" />

# 🚀 AgyConnect — مستندات فارسی

🌐 **زبان / Language:** [صفحه اصلی (English)](../README.md) • [English](README.en.md) • [فارسی](README.fa.md) • [Русский](README.ru.md)

**لانچر یک‌کلیکه، پروکسی رفع محدودیت منطقه (Region Fix)، VPN سرخود V2Ray، چکر سرورها و مدیریت چند اکانت برای Google Antigravity**

[![Platform: macOS](https://img.shields.io/badge/macOS-Supported-000000?style=flat-square&logo=apple&logoColor=white)](#-شروع-سریع--نصب-با-یک-کلیک)
[![Platform: Windows](https://img.shields.io/badge/Windows-Supported-0078D6?style=flat-square&logo=windows&logoColor=white)](#-شروع-سریع--نصب-با-یک-کلیک)
[![Platform: Linux](https://img.shields.io/badge/Linux-Supported-FCC624?style=flat-square&logo=linux&logoColor=black)](#-شروع-سریع--نصب-با-یک-کلیک)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#-دستورهای-ترمینال-برای-کاربران-حرفه‌ای)
[![Telegram Group](https://img.shields.io/badge/Telegram-گروه%20تلگرام-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/+oaiLS5lL1bk3OTk0)
[![GitHub Stars](https://img.shields.io/github/stars/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Star%20on%20GitHub)](https://github.com/javadSharifi/AgyConnect)

*رفع خطای `UNSUPPORTED_LOCATION` در Antigravity، اتصال با VPN داخلی (اسکن و انتخاب ۵ سرور برتر با اتصال خودکار به سریع‌ترین)، تست Clean IP کلودفلر و جابه‌جایی سریع بین اکانت‌های گوگل — روی مک، ویندوز و لینوکس.*

<br />

<img src="../assets/control-center.jpg" alt="تصویر محیط پنل کنترل AgyConnect" width="860" />

<br />

[⚡ شروع سریع](#-شروع-سریع--نصب-با-یک-کلیک) • [🎛️ پنل کنترل تعاملی](#️-پنل-کنترل-تعاملی-control-center) • [🔍 چکر کانفیگ](#-چکر-v2ray-پروکسی-و-clean-ip) • [👥 مدیریت اکانت](#-مدیریت-چند-اکانت) • [💻 دستورهای ترمینال](#-دستورهای-ترمینال-برای-کاربران-حرفه‌ای) • [🛠️ عیب‌یابی](#️-عیب‌یابی)

</div>

---

## 💡 AgyConnect چیه و چیکار می‌کنه؟

**AgyConnect** یک ابزار کامل و یکپارچه برای **Google Antigravity** (نسخه دسکتاپ و دستور `agy`) است. تمام کتابخانه‌های رابط کاربری داخل پوشه برنامه (`core/vendor/`) باندل شده‌اند و کاربر هیچ نیازی به نصب دستی پکیج یا `pip` ندارد:

| مشکل | راه‌حل AgyConnect |
| :--- | :--- |
| **خطای `UNSUPPORTED_LOCATION` / تحریم منطقه** | یک پروکسی سبک محلی (`127.0.0.1:8899`) با گواهی امنیتی محلی (CA) اجرا می‌کند که خطای محدودیت منطقه را در Antigravity و دستور `agy` برطرف می‌کند. |
| **خراب بودن یا فیلتر بودن سرورهای V2Ray** | چکر داخلی با هسته **Xray-core** لینک‌های `vless://`، `vmess://`، `trojan://`، `ss://`، `socks5://`، `http://`، سابسکریپشن‌ها و **Clean IP کلودفلر** را مستقیماً روی **Antigravity**، **Gemini API** و **Google AI Studio** تست می‌کند. |
| **VPN داخلی (بدون نیاز به فیلترشکن بیرونی)** | از باکس **Quick VPN** در داشبورد یکی از گزینه‌های **Free**، **Sub / Manual** یا **`configs.txt`** را بزنید؛ ۵ سرور برتر پیدا و تست سرعت می‌شوند و برنامه خودکار به سریع‌ترین سرور (#1) وصل می‌شود (همراه با جابه‌جایی خودکار در صورت قطعی). |
| **محدودیت DPI و اختلال TLS** | پشتیبانی از پروفایل **Anti-DPI TLS Fragmenting** و اتصال زنجیره‌ای (Chain / Clean IP). |
| **داشتن چند اکانت گوگل** | امکان ذخیره امن سشن اکانت‌ها و جابه‌جایی سریع بین آن‌ها از داخل داشبورد یا تب اکانت‌ها (همراه با بازگشت خودکار در صورت خطا). |
| **سخت بودن نصب دستی** | فایل‌های استارتر یک‌کلیکه (`Start-Mac.command`، `Start-Windows.bat`، `Start-Linux.sh`) همه فایل‌ها و شورتکات‌ها را خودکار آماده می‌کنند. |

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

> **نکته:** برای اجرای مستقیم از ترمینال (یا استفاده از منوی متنی کلاسیک):
> <div dir="ltr">
>
> ```bash
> python3 core/agy_panel.py            # رابط گرافیکی مدرن در ترمینال (بدون نیاز به نصب پکیج)
> python3 core/agy_panel.py --classic  # حالت منوی شماره‌دار کلاسیک
> ```
>
> </div>

---

## 🎛️ پنل کنترل تعاملی (Control Center)

در نسخه جدید، برنامه با یک رابط مدرن، رنگی و تب‌بندی‌شده باز می‌شود که با موس و کیبورد (`1` تا `4` برای تب‌ها، `r` رفرش، `c` قطع/وصل پروکسی، `q` خروج) کار می‌کند:

1. **صفحه شروع خودکار (Startup Gate):** هنگام اجرا، ابتدا تمام مراحل پیش‌بررسی، روشن کردن پروکسی محلی، اتصال به Antigravity و تست IP با نوار پیشرفت انجام می‌شود و پس از تکمیل خودکار بسته شده و داشبورد ظاهر می‌شود.
2. **نوار بالا (Top Bar):** شامل دکمه‌های سریع **💬 Telegram**، **⭐ Star GitHub**، دکمه چشمک‌زن **🔔 Update** (در صورت وجود نسخه جدید روی گیت‌هاب) و وضعیت زنده **● ONLINE :8899**.
3. **تب `1 · Dashboard`:**
   * ۳ کارت وضعیت زنده (**Proxy & Antigravity**، **Built-in VPN & IP**، **Active Account**).
   * باکس **Quick VPN (Top 5 Auto-Connect):** دکمه پاور دایره‌ای وسط (`⏻ ON / OFF`) + گزینه‌های **`🌐 Free`**، **`📋 Sub / Manual`** و **`📄 configs.txt`** برای پیدا کردن ۵ سرور برتر و اتصال خودکار به سریع‌ترین سرور.
   * باکس **Quick Account Switcher:** مشاهده اکانت‌ها و جابه‌جایی (`⇄`) یا افزودن اکانت جدید (`+`) مستقیماً از داخل داشبورد.
4. **تب `2 · VPN & Scanner`:** کنترل ساده VPN (**Connect / Turn OFF**، **Re-Test Top 5**، **Paste / Sub**، **Free Top 5**، **Clear**)، سوئیچ **Anti-DPI**، پنجره **⚙ Settings** و جدول سرورها (با کلیک روی هر ردیف متصل می‌شود).
5. **تب `3 · Accounts`:** مدیریت کامل اکانت‌ها، تشخیص تداخل سشن، مودال تایید حذف و ویزارد ۲ مرحله‌ای افزودن اکانت جدید.
6. **تب `4 · Diagnostics`:** بررسی عمیق IP و دسترسی به Gemini/Antigravity، نصب **Xray-core**، جزئیات سیستم و بررسی و نصب خودکار آپدیت.

---

## 🔍 چکر V2Ray، پروکسی و Clean IP

برای اینکه بفهمید کدام سرورها واقعاً **Antigravity** و **Gemini** را باز می‌کنند:

1. فایل **`configs.txt`** را باز کنید و کانفیگ‌ها (یا لینک سابسکریپشن) را خط‌به‌خط داخلش بگذارید، یا از دکمه **`📋 Sub / Manual`** / **`🌐 Free`** در داشبورد استفاده کنید.
2. برنامه در صورت نیاز هسته **Xray-core** را در `~/.config/agy-proxy/bin` دانلود می‌کند، سرورها را هم‌زمان در حالت سریع تست می‌گیرد، ۵ سرور برتر را سرعت‌سنجی می‌کند، سرورهای سالم را در **`healthy_configs.txt`** ذخیره کرده و خودکار به بهترین سرور وصل می‌شود.

### فرمت‌های پشتیبانی‌شده
* **لینک‌های V2Ray / Xray:** `vless://...`، `vmess://...`، `trojan://...`، `ss://...`
* **پروکسی مستقیم:** `socks5://127.0.0.1:1080`، `http://user:pass@host:port`
* **سابسکریپشن:** متن Base64 یا لینک `https://...`
* **Cloudflare Clean IP:** آی‌پی تمیز (مثلاً `188.114.97.6`) همراه با یک کانفیگ پایه (Base Config)

---

## 👥 مدیریت چند اکانت

برای جابه‌جایی راحت بین اکانت‌های مختلف گوگل در Antigravity:
1. داخل Antigravity با اکانت اول لاگین کنید.
2. در باکس **Quick Account Switcher** روی **`+`** بزنید (یا به تب **`3 · Accounts`** بروید و **`+ Add Account`** را بزنید).
3. داخل پنجره جدید Antigravity با اکانت بعدی لاگین کنید و نام پروفایل را ثبت کنید.
4. هر زمان خواستید، فقط روی ردیف اکانت یا دکمه **`⇄`** بزنید تا به‌صورت امن جابه‌جا شود.

---

## 💻 دستورهای ترمینال (برای کاربران حرفه‌ای)

<div dir="ltr">

```bash
# اجرای پنل گرافیکی یا منوی متنی کلاسیک
python3 core/agy_panel.py
python3 core/agy_panel.py --classic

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

# مدیریت VPN داخلی از ترمینال
python3 core/agy_panel.py vpn status
python3 core/agy_panel.py vpn setup --limit 40 --top 5
python3 core/agy_panel.py vpn off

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
