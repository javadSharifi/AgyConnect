# راهنمای نصب AgyConnect برای دوستت

این ابزار خطای `UNSUPPORTED_LOCATION` و محدودیت منطقه‌ای **Google Antigravity** را برطرف می‌کند و یک VPN داخلی + تستر کانفیگ هم دارد. همه‌چیز محلی اجرا می‌شود؛ هیچ داده‌ای به سرور بیرونی نمی‌رود.

---

## ۰) پیش‌نیازها

| لازم | توضیح |
| :--- | :--- |
| Google Antigravity | باید نصب باشد (نسخه دسکتاپ یا دستور `agy`). |
| Python 3.8+ | نصب‌کننده خودش تلاش می‌کند نصب کند؛ اگر نشد دستی نصب کن. |
| اینترنت | فقط برای دانلود اولیه و اتصال خود Antigravity. |

نیازی به `sudo` نیست. روی macOS درخواست رمز فقط برای نصب Python یا ساخت اپ در `/Applications` پیش می‌آید.

---

## ۱) نصب با یک دستور

**macOS** — ترمینال را باز کن و این را پیست کن:

```bash
d="$([ -d "$HOME/Desktop" ] && echo "$HOME/Desktop/AgyConnect" || echo "$HOME/AgyConnect")"; mkdir -p "$d" && curl -fsSL https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C "$d" && bash "$d/Start-Mac.command"
```

**لینوکس**:

```bash
d="$([ -d "$HOME/Desktop" ] && echo "$HOME/Desktop/AgyConnect" || echo "$HOME/AgyConnect")"; mkdir -p "$d" && curl -fsSL https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1 -C "$d" && bash "$d/Start-Linux.sh"
```

**ویندوز** — PowerShell (نه CMD) را باز کن:

```powershell
$dt=[Environment]::GetFolderPath('Desktop'); $base=if($dt -and (Test-Path $dt)){$dt}else{$env:USERPROFILE}; $d="$base\AgyConnect"; New-Item -ItemType Directory -Force -Path $d | Out-Null; irm https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.zip -OutFile "$env:TEMP\agy.zip"; Expand-Archive "$env:TEMP\agy.zip" "$env:TEMP\agy_ext" -Force; Copy-Item "$env:TEMP\agy_ext\AgyConnect-main\*" $d -Recurse -Force; & "$d\Start-Windows.bat"
```

### روش جایگزین: دانلود ZIP

1. [آخرین نسخه](https://github.com/javadSharifi/AgyConnect/releases/latest) یا [ZIP مستقیم](https://github.com/javadSharifi/AgyConnect/archive/refs/heads/main.zip) را دانلود و استخراج کن.
2. فایل مناسب سیستم‌عامل را دابل‌کلیک کن: `Start-Mac.command` / `Start-Windows.bat` / `Start-Linux.sh`.
3. **macOS فقط بار اول:** اگر پیام «برنامه از توسعه‌دهنده ناشناس است» آمد، روی فایل راست‌کلیک → **Open** → **Open** بزن. اگر باز هم نشد:
   ```bash
   xattr -dr com.apple.quarantine ~/Desktop/AgyConnect
   ```

نصب‌کننده این کارها را می‌کند: بررسی/نصب Python، کپی فایل‌ها در `~/.config/agy-proxy/`، ساخت میانبر دسکتاپ، تنظیم سرویس اجرای خودکار و باز کردن مرکز کنترل.

---

## ۲) اولین اجرا

یک پنجره ترمینال باز می‌شود (به اسم Control Center). مراحل خودکار:

1. پروکسی محلی روی `127.0.0.1:8899` بالا می‌آید.
2. اگر Antigravity باز باشد، بسته و با تنظیمات پروکسی دوباره باز می‌شود.
3. وضعیت IP و حساب فعال بررسی می‌شود.

بعد از آن منوی ۴ تبی می‌بینی:

| تب | کاربرد |
| :--- | :--- |
| `1 · Dashboard` | وضعیت پروکسی، VPN و حساب + دکمه‌های Quick VPN |
| `2 · VPN & Scanner` | اتصال/قطع VPN، اسکن و تست سرعت سرورها، Anti-DPI |
| `3 · Accounts` | جابه‌جایی بین حساب‌های گوگل |
| `4 · Diagnostics` | عیب‌یابی، تست IP و Gemini، نصب Xray، آپدیت |

کلیدها: `1`–`4` تغییر تب، `r` رفرش، `c` وصل/قطع پروکسی، `q` خروج.

---

## ۳) اگر هنوز خطای منطقه می‌دهد

پروکسی محلی فقط بخش `loadCodeAssist` را اصلاح می‌کند؛ اگر IP خروجی هم در کشور محدود باشد باید VPN داخلی را روشن کنی:

1. برو به تب `1 · Dashboard` → بخش **Quick VPN**.
2. روی **`🌐 Free`** بزن (لیست رایگان) یا کانفیگ‌های خودت را در فایل `configs.txt` در پوشه اصلی بگذار و **`📄 configs.txt`** را بزن.
3. ابزار خودش سرورها را اسکن می‌کند، ۵ تای برتر را تست سرعت می‌کند و به شماره ۱ وصل می‌شود. اگر قطع شد خودکار به نود بعدی سوییچ می‌کند.

بعد از اتصال، Antigravity را ببند و دوباره از میانبر دسکتاپ باز کن.

---

## ۴) چک کردن اینکه کار کرد

```bash
# پروکسی زنده است؟
curl -s http://127.0.0.1:8899/_agy_proxy_health

# آیا اصلاح منطقه اجرا شد؟ (باید حداقل یک خط برگرداند)
grep 'stripped ineligibleTiers' ~/.config/agy-proxy/proxy.log | tail -3

# وضعیت کلی
agy-panel status
```

اگر خط `[rewrite] stripped ineligibleTiers from loadCodeAssist` را دیدی، یعنی مشکل حل شده.

---

## ۵) عیب‌یابی سریع

| مشکل | راه‌حل |
| :--- | :--- |
| پورت ۸۸۹۹ اشغال است | خودش پورت آزاد پیدا می‌کند؛ یا `AGY_PROXY_PORT=8900` قبل از اجرا بگذار |
| Antigravity پیدا نشد | مسیر اپ را در `AGY_APP_PATH` بده |
| همه‌چیز خراب شده | `python3 core/agy_panel.py disable` و بعد دوباره `Start-Mac.command` |
| گزارش کامل خطا | `python3 core/agy_launcher.py --doctor` (خروجی HTML می‌سازد) |
| لاگ‌ها | `~/.config/agy-proxy/proxy.log` و `agy-kit.log` در پوشه پروژه |

روی macOS اگر VPN یا پروکسی دیگری (مثل Clash، Surge، agunlocker) هم روشن است و هر دو روی همان مسیر گوگل کار می‌کنند، اول آن یکی را خاموش کن؛ دو MITM همزمان روی یک هاست باعث خطای TLS می‌شود.

---

## ۶) حذف / غیرفعال‌سازی

```bash
# قطع سرویس و پروکسی
agy-panel disable

# حذف کامل
rm -rf ~/.config/agy-proxy
rm -rf ~/Desktop/AgyConnect
```

اگر از `agy` CLI استفاده می‌کردی و لانچر اصل `agy` را جابه‌جا کرده بود، در `~/.config/agy-proxy/backup/` دنبال نسخه اصلی بگرد و آن را به `~/.local/bin/agy` برگردان.

---

## ۷) نکته‌های مهم

- **هر بار Antigravity را از میانبر AgyConnect باز کن**، نه از Dock. تنظیمات پروکسی در لحظه اجرا تزریق می‌شوند.
- آپدیت خودکار Antigravity چیزی را نمی‌شکند؛ پروکسی و میانبر جدا از اپ هستند.
- برنامه فقط ترافیک مربوط به Antigravity/Gemini را از پروکسی رد می‌کند و سertificate محلی فقط برای همان هاست‌هاست.
- اگر شرکت/شبکه‌ای TLS inspection دارد، `AGY_PROXY_STRICT_SSL=0` را ست کن.
