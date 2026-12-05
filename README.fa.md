<div align="center">

<img src="assets/logo.jpg" alt="لوگوی AgyConnect" width="140" />

# 🚀 AgyConnect

🌐 **زبان:** [فارسی](README.fa.md) • [English](README.md) • [Docs (EN)](docs/README.en.md) • [Русский](docs/README.ru.md)

**لانچر تک‌کلیک، پروکسی رفع محدودیت منطقه و دسترسی، VPN داخلی V2Ray، تستر Clean-IP و جابه‌جایی بین چند حساب کاربری برای Google Antigravity**

[![Platform: macOS](https://img.shields.io/badge/macOS-Supported-000000?style=flat-square&logo=apple&logoColor=white)](#-شروع-سریع--نصب-تککلیک-یا-تکخطی)
[![Platform: Windows](https://img.shields.io/badge/Windows-Supported-0078D6?style=flat-square&logo=windows&logoColor=white)](#-شروع-سریع--نصب-تککلیک-یا-تکخطی)
[![Platform: Linux](https://img.shields.io/badge/Linux-Supported-FCC624?style=flat-square&logo=linux&logoColor=black)](#-شروع-سریع--نصب-تککلیک-یا-تکخطی)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](#-راهنمای-cli-کاربران-حرفهای)
[![Telegram Group](https://img.shields.io/badge/Telegram-Join%20Group-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/+oaiLS5lL1bk3OTk0)
[![GitHub Stars](https://img.shields.io/github/stars/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Star%20on%20GitHub)](https://github.com/javadSharifi/AgyConnect)

*رفع خطای `UNSUPPORTED_LOCATION` در Antigravity، اتصال از طریق VPN داخلی V2Ray (انتخاب خودکار ۵ سرور برتر و سریع‌ترین نود)، تست Clean-IP و سابسکریپشن‌ها و جابه‌جایی بین حساب‌های گوگل با یک کلیک — در macOS، ویندوز و لینوکس.*

<br />

<img src="assets/control-center.jpg" alt="مرکز کنترل تعاملی AgyConnect" width="860" />

<br />

[⚡ شروع سریع](#-شروع-سریع--نصب-تککلیک-یا-تکخطی) • [🎛️ مرکز کنترل](#️-مرکز-کنترل-تعاملی) • [🔍 تستر کانفیگ](#-تستر-v2ray-پروکسی-و-clean-ip) • [👥 جابه‌جایی حساب](#️-مدیریت-چند-حساب-کاربری) • [💻 راهنمای CLI](#-راهنمای-cli-کاربران-حرفهای) • [🛠️ عیب‌یابی](#️-عیبیابی)

</div>

---

## 💡 AgyConnect چیست؟

**AgyConnect** یک جعبه‌ابزار جامع و کراس‌پلتفرم برای **Google Antigravity** (نسخه دسکتاپ و `agy` CLI) است که مشکلات اتصال، محدودیت منطقه‌ای و مدیریت چند حساب کاربری را به‌صورت خودکار حل می‌کند — بدون نیاز به نصب وابستگی‌های خارجی پایتون (کتابخانه‌های `textual` و رابط کاربری به‌صورت آفلاین در `core/vendor/` قرار دارند):

| مشکل | راه‌حل AgyConnect |
| :--- | :--- |
| **خطای `UNSUPPORTED_LOCATION` / محدودیت منطقه** | اجرای یک پروکسی سبک محلی (`127.0.0.1:8899`) با گواهی CA معتبر محلی که خطاهای دسترسی و محدودیت منطقه‌ای را برای Antigravity و `agy` CLI برطرف می‌کند. |
| **کانفیگ‌های خراب یا مسدودشده V2Ray / پروکسی** | اسکنر دسته‌ای داخلی **Xray-core** لینک‌های `vless://`، `vmess://`، `trojan://`، `ss://`، `socks5://`، `http://`، سابسکریپشن‌ها و **Cloudflare Clean IP**ها را مستقیماً در برابر **Antigravity**، **Gemini API** و **Google AI Studio** تست می‌کند. |
| **VPN داخلی (بدون نیاز به اپ VPN جداگانه)** | از داشبورد، یکی از گزینه‌های **Free**، **Sub / Manual** یا **`configs.txt`** را انتخاب کنید: AgyConnect سرورها را اسکن و تست سرعت می‌کند، **۵ سرور برتر** را می‌سنجد، به **شماره ۱** متصل می‌شود و در صورت قطع شدن، به‌صورت خودکار به نود بعدی سوئیچ می‌کند. |
| **ضد DPI / کاهش محدودیت TLS** | قابلیت اختیاری **Anti-DPI TLS Fragmenting** به همراه پروفایل سفارشی cipher/ALPN/fingerprint و زنجیره‌سازی Clean-IP. |
| **مدیریت چند حساب گوگل** | ابزار ایمن **Account Switcher** از نشست‌های واردشده در Antigravity اسنپ‌شات می‌گیرد و در صورت خطای تأیید، به‌صورت خودکار به حالت قبل برمی‌گردد (Rollback). |
| **دردسر نصب و تنظیم دستی** | اجراکننده‌های تک‌کلیک (`Start-Mac.command`، `Start-Windows.bat`، `Start-Linux.sh`) وابستگی‌های همراه را کپی کرده، میانبرهای دسکتاپ را می‌سازند و اتصال خودکار پس‌زمینه را تنظیم می‌کنند. |

---

## ⚡ شروع سریع — نصب تک‌کلیک یا تک‌خطی

### روش اول: کپی و پیست یک دستور (سریع‌ترین روش)

* **🍎 macOS (ترمینال):**
  ```bash
  d="$([ -d "$HOME/Desktop" ] && echo "$HOME/Desktop/AgyConnect" || echo "$HOME/AgyConnect")"; mkdir -p "$d" && curl -fsSL https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C "$d" && bash "$d/Start-Mac.command"
  ```
* **🪟 ویندوز (PowerShell):**
  ```powershell
  $dt=[Environment]::GetFolderPath('Desktop'); $base=if($dt -and (Test-Path $dt)){$dt}else{$env:USERPROFILE}; $d="$base\AgyConnect"; New-Item -ItemType Directory -Force -Path $d | Out-Null; irm https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.zip -OutFile "$env:TEMP\agy.zip"; Expand-Archive "$env:TEMP\agy.zip" "$env:TEMP\agy_ext" -Force; Copy-Item "$env:TEMP\agy_ext\AgyConnect-main\*" $d -Recurse -Force; & "$d\Start-Windows.bat"
  ```
* **🐧 لینوکس (ترمینال):**
  ```bash
  d="$([ -d "$HOME/Desktop" ] && echo "$HOME/Desktop/AgyConnect" || echo "$HOME/AgyConnect")"; mkdir -p "$d" && curl -fsSL https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C "$d" && bash "$d/Start-Linux.sh"
  ```

### روش دوم: دانلود فایل ZIP (بدون نیاز به ترمینال)

[**آخرین نسخه (Latest Release)**](https://github.com/javadSharifi/AgyConnect/releases/latest) (یا [**فایل ZIP مستقیم**](https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.zip)) را دانلود و استخراج کنید، سپس روی فایل اجرایی متناسب با سیستم‌عامل خود دابل‌کلیک کنید:

### 🍎 macOS
1. روی **`Start-Mac.command`** دابل‌کلیک کنید.
2. *(فقط بار اول)* اگر macOS پیام امنیتی نشان داد، روی `Start-Mac.command` راست‌کلیک کرده و **Open** را بزنید.
3. AgyConnect وضعیت Python/OpenSSL را بررسی می‌کند، برنامه `AgyConnect.app` را در `~/Applications` نصب می‌کند، میانبرهای دسکتاپ (`AgyConnect.app` و `AgyConnect Control Center.command`) را می‌سازد، اجرای خودکار را تنظیم کرده و **مرکز کنترل** را باز می‌کند.

### 🪟 ویندوز
1. روی **`Start-Windows.bat`** دابل‌کلیک کنید.
2. AgyConnect میانبرها (`AgyConnect`، `AgyConnect Control Center`، `AgyConnect Diagnostics`) را در دسکتاپ و منوی استارت می‌سازد، سرویس اتصال خودکار پس‌زمینه را اجرا می‌کند و **مرکز کنترل** را باز می‌کند.

### 🐧 لینوکس
1. فایل **`Start-Linux.sh`** را اجرا کنید (دابل‌کلیک یا در ترمینال):
   ```bash
   bash Start-Linux.sh
   ```
2. AgyConnect میانبرهای دسکتاپ (`AgyConnect` و `AgyConnect Control Center`) را نصب کرده، سرویس کاربری systemd را تنظیم می‌کند و **مرکز کنترل** را باز می‌کند.

> **نکته:** ترجیح می‌دهید مستقیماً از ترمینال بدون نصب‌کننده یا با منوی متنی کلاسیک کار کنید؟
> ```bash
> python3 core/agy_panel.py            # رابط کاربری تعاملی مدرن TUI (آفلاین)
> python3 core/agy_panel.py --classic  # منوی متنی شماره‌گذاری‌شده کلاسیک
> ```

---

## 🎛️ مرکز کنترل تعاملی

هنگام اجرای AgyConnect، ابتدا یک **دروازه شروع (Startup Gate)** بررسی‌های اولیه محیط را انجام می‌دهد، پروکسی محلی را روشن می‌کند، Antigravity را متصل کرده و وضعیت IP خروجی و سلامت VPN ذخیره‌شده را بررسی می‌کند — سپس به‌صورت خودکار **مرکز کنترل ۴ تب** را نمایش می‌دهد:

* **نوار بالا:** دسترسی سریع به **💬 تلگرام**، **⭐ ستاره در گیت‌هاب**، دکمه چشمک‌زن **🔔 Update** هنگام انتشار نسخه جدید در گیت‌هاب، و نشانگر زنده **`● ONLINE`**.
* **تب `1 · Dashboard`:**
  * **۳ کارت وضعیت زنده:** **Proxy & Antigravity**، **Built-in VPN & IP** و **Active Account**.
  * **جعبه Quick VPN:** دکمه مرکزی **`⏻` Power** به همراه دکمه‌های تک‌کلیک **`🌐 Free`**، **`📋 Sub / Manual`** و **`📄 configs.txt`** — به‌صورت خودکار سرورها را اسکن و تست سرعت کرده و به سریع‌ترین سرور (**#1**) متصل می‌شود.
  * **Quick Account Switcher:** مشاهده پروفایل‌های ذخیره‌شده و جابه‌جایی (`⇄`) یا افزودن (`+`) حساب مستقیماً از داشبورد.
* **تب `2 · VPN & Scanner`:** کنترل‌های یکپارچه (**Connect / Turn OFF**، **Re-Test Top 5**، **Paste / Sub**، **Free Top 5**، **Clear**)، کلید **Anti-DPI**، پنجره **⚙ Settings** و جدول تعاملی سرورها (با کلیک روی هر ردیف به آن متصل شوید).
* **تب `3 · Accounts`:** جدول کامل حساب‌ها، تشخیص تداخل هویت، پنجره تأیید حذف و ویزارد ۲ مرحله‌ای امن **Add Account**.
* **تب `4 · Diagnostics`:** بررسی عمیق IP / Gemini / Antigravity، تست اختیاری مرورگر Chromium، نصب‌کننده **Xray-core**، اطلاعات مسیرها و سرویس‌ها، و آپدیت خودکار تک‌کلیک.

*(کلیدهای میانبر: `1` تا `4` برای تغییر تب، `r` برای تازه‌سازی، `c` برای قطع/وصل پروکسی، `q` برای خروج. کلیک ماوس و اسکرول در تمام بخش‌ها فعال است.)*

---

## 🔍 تستر V2Ray، پروکسی و Clean-IP

به جای حدس زدن، پیدا کنید کدام سرورها واقعاً با **Antigravity** و **Gemini** کار می‌کنند:

1. فایل **`configs.txt`** را در پوشه اصلی باز کرده و کانفیگ‌های خود را (هر کدام در یک خط) وارد کنید، یا لینک سابسکریپشن را کپی کنید.
2. در تب **`1 · Dashboard`** (بخش Quick VPN) یا **`2 · VPN & Scanner`**، روی **`🌐 Free`**، **`📋 Sub / Manual`** یا **`📄 configs.txt`** کلیک کنید.
3. AgyConnect از نصب بودن **Xray-core** (`~/.config/agy-proxy/bin`) اطمینان حاصل می‌کند، کانفیگ‌ها را به‌صورت موازی تست کرده، ۵ سرور برتر را سرعت‌سنجی می‌کند، سرورهای سالم را در **`healthy_configs.txt`** ذخیره می‌کند و به‌صورت خودکار به بهترین سرور متصل می‌شود.

### فرمت‌های پشتیبانی‌شده
* **لینک‌های V2Ray / Xray:** `vless://...`، `vmess://...`، `trojan://...`، `ss://...`
* **پروکسی‌های مستقیم:** `socks5://127.0.0.1:1080`، `http://user:pass@host:port`
* **سابسکریپشن‌ها:** متن‌های Base64 یا لینک‌های `https://...`
* **Cloudflare Clean IPs:** آی‌پی‌های خام (مثلاً `188.114.97.6`) همراه با یک کانفیگ پایه (Base) — آی‌پی ورودی را جایگزین می‌کند در حالی که SNI/Host حفظ می‌شود.

### امکانات پیشرفته تستر (`2 · VPN & Scanner` → `⚙ Settings`)
* **پروفایل Anti-DPI Fragment:** فعال‌سازی قطعه‌بندی TLS و تنظیمات cipher/ALPN/fingerprint برای شبکه‌های محدود.
* **Base Config (Chain / Clean IP):** مسیریابی Clean IPها یا اتصالات زنجیره‌ای از طریق یک کانفیگ پایه V2Ray/Xray.
* **منبع و محدودیت لیست رایگان:** انتخاب منابع عمومی پیش‌فرض و تعداد اسکن.
* **تست مرورگر گوگل:** بررسی اختیاری با مرورگر ایزوله Chromium (`browser-login`) برای اطمینان از دسترسی حساب به **Gemini** و **Google AI Studio** (بخش Quick VPN / Free Top 5 همیشه در حالت Fast API اجرا می‌شود).

---

## 👥 مدیریت چند حساب کاربری

بین چندین حساب گوگل در Antigravity بدون نیاز به خروج و ورود دستی جابه‌جا شوید:

1. طبق معمول وارد یک حساب در Antigravity شوید.
2. AgyConnect را باز کنید ← در بخش **Quick Account Switcher** روی **`+`** کلیک کنید (یا به **`3 · Accounts`** ← **`+ Add Account`** بروید).
3. مراحل ویزارد ۲ مرحله‌ای را برای ورود به حساب بعدی و نام‌گذاری پروفایل دنبال کنید.
4. هر زمان که خواستید جابه‌جا شوید، روی ردیف مورد نظر یا **`⇄`** کلیک کنید — AgyConnect نشست محلی را به‌صورت امن تعویض می‌کند و در صورت خطا، به حالت قبل برمی‌گردد.

---

## 💻 راهنمای CLI (کاربران حرفه‌ای)

AgyConnect دارای دستورات کامل خط فرمان (CLI) برای اسکریپت‌نویسی، اتوماسیون و سرورهای بدون رابط گرافیکی است.

### دستورات مرکز کنترل و تستر (`core/agy_panel.py`)

```bash
# باز کردن TUI مدرن (یا --classic برای منوی متنی کلاسیک)
python3 core/agy_panel.py
python3 core/agy_panel.py --classic

# بررسی وضعیت پروکسی، برنامه Antigravity، سرویس و حساب فعال
python3 core/agy_panel.py status

# بررسی نسخه جدید AgyConnect در گیت‌هاب
python3 core/agy_panel.py update

# فعال / غیرفعال کردن پروکسی محلی و سرویس اجرای خودکار سیستم‌عامل
python3 core/agy_panel.py enable --launch
python3 core/agy_panel.py disable

# بررسی IP خروجی، کشور، Gemini API و اندپوینت‌های Antigravity
python3 core/agy_panel.py check-ip
python3 core/agy_panel.py check-ip --proxy socks5://127.0.0.1:1080

# اسکن دسته‌ای configs.txt و ذخیره لینک‌های سالم
python3 core/agy_panel.py scan configs.txt --only-ok --out healthy_configs.txt

# اسکن با قابلیت Anti-DPI و جایگزینی Clean IP
python3 core/agy_panel.py scan configs.txt --anti-dpi --clean-ip 188.114.97.6 --only-ok

# مدیریت CLI بخش VPN داخلی
python3 core/agy_panel.py vpn status
python3 core/agy_panel.py vpn setup --limit 40 --top 5
python3 core/agy_panel.py vpn switch 1
python3 core/agy_panel.py vpn off

# مدیریت حساب‌های ذخیره‌شده از طریق CLI
python3 core/agy_panel.py account list
python3 core/agy_panel.py account save
python3 core/agy_panel.py account switch <name-or-email>
python3 core/agy_panel.py account delete <name-or-email>
python3 core/agy_panel.py account doctor

# دانلود باینری رسمی XTLS/Xray-core
python3 core/agy_panel.py install-xray

# ورود / پاک‌سازی پروفایل کروم ایزوله برای تست منطقه‌ای AI Studio و Gemini
python3 core/agy_panel.py browser-login
python3 core/agy_panel.py browser-logout
```

### دستورات لانچر و عیب‌یابی (`core/agy_launcher.py`)

```bash
# اجرا و اتصال تک‌کلیک Antigravity از طریق پروکسی محلی
python3 core/agy_launcher.py

# اجرای عیب‌یابی کامل (انگلیسی یا فارسی)
python3 core/agy_launcher.py --doctor --no-gui
python3 core/agy_launcher.py --doctor --no-gui --lang fa

# اجرای ناظر اتصال خودکار در پس‌زمینه
python3 core/agy_launcher.py --watch
```

### رپر `agy` CLI
پس از نصب، دستور **`agy`** به‌صورت خودکار دستورات واقعی Antigravity CLI (`agy.real`) را از طریق پروکسی محلی و با گواهی CA معتبر هدایت می‌کند — بدون نیاز به هیچ فلگ اضافه‌ای.

### متغیرهای محیطی (Environment Variables)

| متغیر | پیش‌فرض | توضیحات |
| :--- | :--- | :--- |
| `AGY_PROXY_PORT` | `8899` | پورت پروکسی محلی (در صورت اشغال بودن، خودکار تغییر می‌کند) |
| `AGY_UPSTREAM_PROXY` | *(خالی)* | پروکسی بالادستی اختیاری (`socks5://...` یا `http://...`) |
| `AGY_PROXY_DIR` | `~/.config/agy-proxy` | مسیر ذخیره کانفیگ‌ها، گواهی CA، باینری Xray و حساب‌ها |
| `AGY_APP_PATH` | *(تشخیص خودکار)* | مسیر دلخواه برای فایل اجرایی برنامه Antigravity |
| `AGY_GITHUB_REPO` | `javadSharifi/AgyConnect` | مخزن گیت‌هاب (`owner/repo`) برای بررسی آپدیت |
| `AGY_CLASSIC_UI` | `0` | مقدار `1` برای اجبار به استفاده از منوی متنی کلاسیک |
| `AGY_LANG` | `en` | زبان گزارش عیب‌یابی (`en` یا `fa`) |

---

## 🛠️ عیب‌یابی

ابتدا ابزار عیب‌یابی داخلی را اجرا کنید — این ابزار تداخل پورت، حلقه‌های پروکسی، اعتبار CA، نصب Antigravity و سلامت حساب‌ها را بررسی کرده و یک گزارش HTML تولید می‌کند:

```bash
python3 core/agy_launcher.py --doctor
```

<details>
<summary><b>مشکلات رایج و راه‌حل‌های سریع</b></summary>

* **پورت `8899` در حال استفاده است:** AgyConnect به‌صورت خودکار به یک پورت آزاد منتقل می‌شود، یا می‌توانید با `AGY_PROXY_PORT=8900` پورت دلخواه را تعیین کنید.
* **برنامه Antigravity پیدا نشد:** Antigravity را به‌صورت عادی نصب کنید یا مسیر کامل `Antigravity.app` / `Antigravity.exe` را در `AGY_APP_PATH` قرار دهید.
* **IP خروجی کشور محدودشده را نشان می‌دهد:** از بخش **Quick VPN** در داشبورد (`🌐 Free` / `📋 Sub / Manual`) برای یافتن ۵ سرور سریع و سالم و اتصال خودکار استفاده کنید.
* **نیاز به بازنشانی کامل:** سرویس را با `python3 core/agy_panel.py disable` غیرفعال کنید و سپس فایل استارتر سیستم‌عامل خود (`Start-Mac.command` / `Start-Windows.bat` / `Start-Linux.sh`) را دوباره اجرا کنید.

</details>

---

## 📁 ساختار پروژه

```text
.
├── Start-Mac.command        # نصب و اجرای تک‌کلیک مرکز کنترل در macOS
├── Start-Windows.bat        # نصب و اجرای تک‌کلیک مرکز کنترل در ویندوز
├── Start-Linux.sh           # نصب و اجرای تک‌کلیک مرکز کنترل در لینوکس
├── configs.txt              # لیست ورودی کانفیگ‌های V2Ray / پروکسی / Clean-IP
├── healthy_configs.txt      # کانفیگ‌های سالم ذخیره‌شده توسط اسکنر
├── assets/
│   ├── logo.jpg             # لوگوی پروژه
│   └── control-center.jpg   # تصویر محیط تعاملی TUI
├── docs/
│   ├── README.en.md         # مستندات انگلیسی
│   └── README.ru.md         # مستندات روسی (Документация)
└── core/
    ├── agy_panel.py         # نقطه ورود مرکز کنترل، رابط کلاسیک و CLI
    ├── agy_tui.py           # رابط کاربری مدرن Textual TUI
    ├── agy_vpn.py           # مدیر VPN داخلی، تست سرعت ۵ سرور برتر و Failover
    ├── agy_proxy.py         # پروکسی محلی رفع محدودیت و مدیر گواهی CA
    ├── agy_checker.py       # تستر دسته‌ای V2Ray / Clean-IP / Gemini / Antigravity
    ├── agy_launcher.py      # لانچر تک‌کلیک، ناظر پس‌زمینه و --doctor
    ├── agy_accounts.py      # اسنپ‌شات و جابه‌جایی امن بین چند حساب
    ├── agy_browser_region.py# بررسی منطقه‌ای AI Studio و Gemini با کروم ایزوله
    ├── agy_version.py       # بررسی نسخه جدید در گیت‌هاب و آپدیت خودکار
    ├── vendor/              # وابستگی‌های پایتون همراه (آماده اجرای آفلاین)
    ├── agy / agy.cmd        # رپر شفاف برای Antigravity CLI
    ├── install.sh           # نصب‌کننده macOS و لینوکس (app bundle / systemd)
    └── install.ps1          # نصب‌کننده ویندوز (میانبرها و سرویس استارتاپ)
```

---

## 🔒 حریم خصوصی و طراحی کاملاً محلی

* **بدون تله‌متری:** AgyConnect هرگز کانفیگ‌ها، حساب‌ها یا داده‌های استفاده شما را به هیچ سرور خارجی ارسال نمی‌کند.
* **پروکسی محلی هدفمند:** فقط ترافیک مرتبط با Antigravity از طریق پروکسی پردازش می‌شود؛ سایر ترافیک‌ها به‌صورت عادی عبور می‌کنند.
* **پروفایل مرورگر ایزوله:** بررسی‌های منطقه‌ای گوگل در یک پروفایل ایزوله Chromium در مسیر `~/.config/agy-proxy/` انجام می‌شود و به مرورگر شخصی شما دست نمی‌زند.

---

## 🧪 اجرای تست‌ها

```bash
python3 -m unittest discover -s core -p "test_*.py" -v
```
