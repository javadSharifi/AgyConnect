<div align="center">

<img src="assets/logo.jpg" alt="لوگوی AgyConnect v2" width="140" />

# AgyConnect v2

**زبان:** [English](README.md) • [فارسی](README.fa.md)

**رفع خطای `UNSUPPORTED_LOCATION` و تحریم Google Antigravity (`agy` CLI و دسکتاپ) — پروکسی انتخابی هوشمند (Selective MITM)، VPN داخلی Xray/V2Ray با Anti-DPI و مدیریت امن چند اکانت در یک فایل اجرایی Go**

[![Go Version](https://img.shields.io/badge/Go-1.23%2B%20(CI%201.25)-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Build: Static CGO=0](https://img.shields.io/badge/Build-Static%20Single%20Binary-2EA44F?style=flat-square)](INVARIANTS.md)
[![Platform: Windows](https://img.shields.io/badge/Windows-PC%20%7C%20Snapdragon-0078D6?style=flat-square&logo=windows&logoColor=white)](#-دانلود-و-نصب-سریع)
[![Platform: macOS](https://img.shields.io/badge/macOS-M--Series%20%7C%20Intel-000000?style=flat-square&logo=apple&logoColor=white)](#-دانلود-و-نصب-سریع)
[![Platform: Linux](https://img.shields.io/badge/Linux-PC%20%7C%20ARM%20%7C%20VPS-FCC624?style=flat-square&logo=linux&logoColor=black)](#-دانلود-و-نصب-سریع)
[![Telegram Group](https://img.shields.io/badge/Telegram-Join%20Group-26A5E4?style=flat-square&logo=telegram&logoColor=white)](https://t.me/+oaiLS5lL1bk3OTk0)
[![GitHub Stars](https://img.shields.io/github/stars/javadSharifi/AgyConnect?style=flat-square&logo=github&label=Star%20on%20GitHub)](https://github.com/javadSharifi/AgyConnect)

*بازنویسی کامل از صفر با زبان Go (`CGO_ENABLED=0`) — بدون نیاز به Python یا OpenSSL، انتخاب خودکار پورت، پنل وب داخلی و پشتیبانی کامل از سرورهای لینوکس (VPS / SSH).*

[چه مشکلاتی را حل می‌کند؟](#-agyconnect-v2-چه-مشکلاتی-را-حل-می‌کند) • [نحوه عملکرد و معماری](#-نحوه-عملکرد-معماری-فنی) • [دانلود و نصب](#-دانلود-و-نصب-سریع) • [پنل کنترل وب](#-پنل-کنترل-وب) • [مرجع کامل دستورات CLI](#-مرجع-کامل-دستورات-cli) • [سوالات متداول](#-سوالات-متداول-faq)

</div>

---

## معرفی

**AgyConnect v2** یک ابزار همه‌کاره و کراس‌پلتفرم برای **Google Antigravity** (اپلیکیشن دسکتاپ و ابزار خط فرمان `agy` CLI) است. این برنامه در قالب یک فایل اجرایی مستقل با زبان Go ساخته شده و سه مشکل اصلی کاربران در شبکه‌های محدود یا استفاده چنداکانتی را به‌صورت خودکار حل می‌کند:

1. **خطای تحریم و عدم دسترسی (`UNSUPPORTED_LOCATION` / `ineligibleTiers`)** — از طریق یک پروکسی محلی انتخابی (`127.0.0.1:8899`) با گواهی CA محلی.
2. **کانفیگ‌های قطع، فیلتر یا اختلال DPI / TLS** — از طریق اسکنر داخلی **Xray-core**، قابلیت **Anti-DPI TLS Fragmentation** (`chrome` uTLS + ALPN)، پشتیبانی از **Clean-IP**، **DNS-over-HTTPS (DoH)** و سوپروایزر VPN با Failover خودکار.
3. **جابه‌جایی امن بین چند اکانت گوگل** — از طریق ذخیره و همگام‌سازی اتمیک ۴ مخزن احراز هویت (OS Keyring، Windows DPAPI، `.gemini`، `app_storage.json` و SQLite `state.vscdb`) همراه با بازگشت خودکار (Rollback) در صورت خطا.

---

## AgyConnect v2 چه مشکلاتی را حل می‌کند؟

| مشکل یا خطا | علت فنی مشکل | راه‌حل دقیق AgyConnect v2 |
| :--- | :--- | :--- |
| **خطای `UNSUPPORTED_LOCATION` / عدم دسترسی به سطح رایگان** | سرویس Antigravity وضعیت منطقه و دسترسی را از پاسخ‌های CloudCode `loadCodeAssist` (`ineligibleTiers` / `ineligible_tiers`) بررسی می‌کند. | یک پروکسی محلی سبک (`127.0.0.1:8899` با fallback خودکار روی پورت‌های `8899..8909`) اجرا می‌کند و با گواهی CA محلی معتبر، فیلدهای `ineligibleTiers` و `ineligible_tiers` را در مسیر `/v1internal:loadCodeAssist` (با پشتیبانی از `gzip`، `deflate` و raw `deflate`) حذف می‌کند. |
| **نگرانی امنیتی از پروکسی‌های MITM عمومی** | پروکسی‌های MITM معمولی تمام ترافیک HTTPS سیستم را رمزگشایی می‌کنند. | **لیست سفید سخت‌گیرانه ۳ دامنه:** AgyConnect v2 *فقط* دامنه‌های `daily-cloudcode-pa.googleapis.com`، `cloudcode-pa.googleapis.com` و `autopush-cloudcode-pa.googleapis.com` را روی پورت `443` رمزگشایی می‌کند. تمام ترافیک دیگر به‌صورت Raw TCP بدون رمزگشایی عبور داده می‌شود. |
| **سرورها و کانفیگ‌های V2Ray خراب یا مسدود در سرویس‌های گوگل** | بسیاری از کانفیگ‌های عمومی روی Gemini یا Antigravity خطای `403` می‌دهند یا وسط کار قطع می‌شوند. | اسکنر داخلی **Xray-core** لینک‌های `vless://`، `vmess://`، `trojan://`، `ss://`، `socks5://`، `socks4://`، `http://`، `https://`، سابسکریپشن‌های Base64 و منابع رایگان (`top100`، `verified`، `fast`، `secure` و...) را مستقیم روی **Antigravity**، **Gemini API** و **Google AI Studio** همراه با تست سرعت و Geo-IP بررسی می‌کند. |
| **نیاز به برنامه VPN جداگانه و قطعی‌های ناگهانی** | اجرای هم‌زمان VPN خارجی با پروکسی محلی باعث تداخل پورت یا قطع شدن تونل می‌شود. | **VPN Supervisor داخلی** سرورهای سالم را رتبه‌بندی می‌کند، به سریع‌ترین نود وصل می‌شود، تداخل TUN (`172.19.0.*`، `198.18.*`، `198.19.*`) را تشخیص می‌دهد و در صورت قطعی خودکار به سرور بعدی سوییچ می‌کند. |
| **اختلال DPI و محدودیت TLS / نیاز به Clean-IP** | شبکه‌های محدودشده هندشیک TLS را کند یا مسدود می‌کنند. | پشتیبانی از پروفایل **Anti-DPI** (فینگرپرینت `chrome` uTLS، ALPN و تکه‌تکه‌سازی TLS از طریق `FragProxy`) و حالت زنجیره‌ای **Clean-IP** با `--base`. |
| **خراب شدن نشست یا تداخل هویت هنگام تغییر اکانت گوگل** | اطلاعات ورود Antigravity در چند فایل و Keyring سیستم پخش است؛ کپی دستی باعث تداخل و Logout می‌شود. | **سوئیچر اتمیک ۴ مخزنه** نشست‌ها را در Keyring سیستم (`go-keyring-base64:`)، فایل‌های `.gemini`، `app_storage.json` و دیتابیس SQLite `state.vscdb` با قفل فایل سیستم‌عامل همگام می‌کند (رمزنگاری DPAPI در ویندوز و سطح دسترسی `0600` در مک/لینوکس) و در صورت خطا از `.rollback.json` بازیابی می‌کند. |
| **استفاده در سرورهای لینوکس بدون رابط گرافیکی (VPS / SSH)** | ابزارهای گرافیکی در ترمینال سرور یا SSH قابل اجرا نیستند. | تشخیص خودکار محیط Headless (زمانی که `DISPLAY`/`WAYLAND_DISPLAY` خالی باشد، `SSH_CONNECTION`/`SSH_TTY` ست باشد یا `AGY_HEADLESS=1`) همراه با تمام دستورات CLI (`up`، `scan --connect`، `exec -- agy`، `account`، `web`). |
| **سختی نصب Python و وابستگی‌ها در نسخه قبلی** | نسخه قبلی نیازمند Python 3.8+، کتابخانه‌ها یا ابزار `openssl` بود. | **تک‌فایل باینری Go (`CGO_ENABLED=0`)** — بدون هیچ پیش‌نیاز خارجی، همراه با پنل وب داخلی و آپدیت خودکار تاییدشده با SHA-256 (`agyconnect update --apply`). |

---

## نحوه عملکرد (معماری فنی)

```mermaid
flowchart LR
    App["Antigravity Desktop / agy CLI"] -->|"HTTPS / Proxy (127.0.0.1:8899)"| Proxy["پروکسی انتخابی MITM"]
    Proxy -->|"فقط ۳ دامنه CloudCode\n(حذف ineligibleTiers)"| Upstream
    Proxy -->|"سایر دامنه‌ها\n(عبور مستقیم TCP بدون رمزگشایی)"| Upstream
    Upstream["مسیردهی خروجی\n(مستقیم یا Xray VPN داخلی)"] -->|"Anti-DPI / Clean IP اختیاری"| Internet["Google CloudCode / Gemini / AI Studio"]
    Sup["سوپروایزر VPN\n(پایش سلامت + Failover خودکار)"] -.->|"آپدیت زنده پروکسی"| Proxy
    Web["پنل وب داخلی و REST API\n(127.0.0.1:8990)"] -.->|"توکن نشست / رمز عبور"| Proxy
    Web -.->|"مدیریت استخر سرور و اکانت‌ها"| Sup
```

---

## دانلود و نصب سریع

فایل مناسب سیستم و پردازنده خود را از بخش [**Latest Releases**](https://github.com/javadSharifi/AgyConnect/releases/latest) دانلود کنید:

| سیستم‌عامل | نام فایل | مناسب چه دستگاه‌هایی؟ |
| :--- | :--- | :--- |
| **Windows (64-bit)** | `AgyConnect-Windows-PC.exe` | تمام کامپیوترها و لپ‌تاپ‌های استاندارد ویندوز (`amd64` — Intel و AMD) |
| **Windows (ARM64)** | `AgyConnect-Windows-Snapdragon.exe` | لپ‌تاپ‌های Snapdragon Copilot+ و Surface Pro X (`arm64`) |
| **macOS (اپل سیلیکون)** | `AgyConnect-macOS-M-Series.zip` | تمام مک‌های سری M (`arm64` — M1، M2، M3، M4، M5 و...) |
| **macOS (اینتل)** | `AgyConnect-macOS-Intel.zip` | مک‌های قدیمی‌تر با پردازنده Intel (`amd64`) |
| **Linux (64-bit)** | `AgyConnect-Linux-PC.tar.gz` | کامپیوترها و سرورهای استاندارد لینوکس (`amd64`) |
| **Linux (ARM64)** | `AgyConnect-Linux-ARM.tar.gz` | رزبری‌پای و سرورهای ARM64 لینوکس (`arm64`) |

### ویندوز
1. فایل `AgyConnect-Windows-PC.exe` (یا نسخه Snapdragon) را دانلود کنید.
2. روی فایل **دابل‌کلیک** کنید (نیازی به باز کردن `cmd` نیست). سرویس پروکسی در پس‌زمینه اجرا شده و **پنل کنترل وب** در مرورگر باز می‌شود.

### مک (macOS)
**روش اول — نصب تک‌خطی در ترمینال (پیشنهادی — حل خودکار خطای Gatekeeper):**
```bash
curl -fsSL https://raw.githubusercontent.com/javadSharifi/AgyConnect/main/scripts/install.sh | bash
agyconnect
```

**روش دوم — دانلود فایل ZIP:**
1. فایل `AgyConnect-macOS-M-Series.zip` (یا `Intel`) را دانلود و استخراج کنید.
2. روی **`Install-Mac.command`** دابل‌کلیک کنید *(در اجرای اول اگر مک هشدار داد، کلیک راست کرده و **Open** را بزنید)*.
3. اسکریپت محدودیت quarantine را برمی‌دارد، باینری را امضای محلی می‌کند، `agyconnect` و `~/Applications/AgyConnect.app` را نصب کرده و پنل وب را باز می‌کند.

### لینوکس (دسکتاپ و سرور VPS)
**روش اول — نصب تک‌خطی:**
```bash
curl -fsSL https://raw.githubusercontent.com/javadSharifi/AgyConnect/main/scripts/install.sh | bash
agyconnect
```

**روش دوم — دانلود فایل فشرده:**
1. فایل `AgyConnect-Linux-PC.tar.gz` (یا `ARM`) را استخراج کنید.
2. اسکریپت **`Install-Linux.sh`** (یا `Start-Linux.sh`) را اجرا کنید تا برنامه نصب شود و آیکون آن در منوی برنامه‌ها ساخته شود.

---

## پنل کنترل وب

با اجرای `agyconnect` (روی سیستم‌های دسکتاپ)، پنل وب داخلی در آدرس `http://127.0.0.1:8990/?token=<session-token>` باز می‌شود (اگر پورت `8990` اشغال باشد، پورت آزاد دیگری انتخاب می‌شود) و ۴ بخش دارد:

1. **Dashboard:** نمایش زنده وضعیت **پروکسی محلی** (پورت، گواهی CA، اتصال به Antigravity)، **VPN داخلی و IP خروجی**، **اکانت فعال**، **استخر سرورها** و سلامت اتصال به اندپوینت‌های Antigravity و Gemini.
2. **VPN & Scanner:** اسکن خودکار منابع رایگان، تست لینک سابسکریپشن یا کانفیگ دستی (`vless://`، `vmess://`، `trojan://`، `ss://`، `socks5://`، `http://`)، فعال‌سازی **Anti-DPI**، بنچمارک برترین سرورها و سوییچ تک‌کلیکی بین نودها.
3. **Accounts:** ذخیره نشست فعلی، تشخیص تداخل هویت بین مخزن‌های سیستم، و جابه‌جایی یا حذف امن اکانت‌ها با قابلیت Rollback خودکار.
4. **Diagnostics & Updates:** اجرای عیب‌یابی سیستم (`doctor`)، نصب/آپدیت **Xray-core** (با تایید SHA-256)، مشاهده لاگ‌ها و دریافت آپدیت‌های برنامه.

### دسترسی به پنل وب روی سرور ریموت (VPS)
- **از طریق SSH Tunnel (روش پیشنهادی و امن):**
  ```bash
  agyconnect web --no-browser
  # سپس در کامپیوتر خودتان اجرا کنید:
  ssh -N -L 8990:127.0.0.1:8990 user@your-vps
  ```
- **باز کردن مستقیم روی IP سرور (نیازمند رمز عبور):**
  ```bash
  agyconnect web --listen 0.0.0.0:8990 --password "your-strong-password"
  ```
  *(برای امنیت، اجرای پنل روی آدرس غیرلوپ‌بک بدون `--password` مسدود شده است.)*

---

## مرجع کامل دستورات CLI

### فلگ‌های عمومی (Global Flags)
- `--port <int>` — تعیین پورت ترجیحی پروکسی محلی (پیش‌فرض: `8899` یا متغیر `AGY_PROXY_PORT`).
- `--dir <path>` — تغییر پوشه ذخیره تنظیمات و داده‌ها (پیش‌فرض: `AGY_PROXY_DIR` یا `~/.config/agy-proxy`).

### دستورات اصلی و پروکسی
| دستور | توضیح | فلگ‌ها و مثال‌های کاربردی |
| :--- | :--- | :--- |
| `agyconnect` | اجرای پروکسی + پنل وب (دسکتاپ) یا خلاصه وضعیت (سرور Headless) | `agyconnect` |
| `agyconnect up` | اجرای سرویس پروکسی در پس‌زمینه | `--launch` (اجرای هم‌زمان Antigravity)، `--service` (فعال‌سازی اجرای خودکار سیستم) |
| `agyconnect down` | توقف سرویس پروکسی، واچر و تونل‌های VPN | `agyconnect down` |
| `agyconnect status` | نمایش وضعیت پروکسی، VPN، سرویس و اکانت فعال | `agyconnect status` |
| `agyconnect doctor` | عیب‌یابی کامل سیستم، گواهی CA، پورت و مخزن‌ها | `agyconnect doctor` |
| `agyconnect check-ip` | تست دسترسی به Google، Antigravity و نمایش Geo-IP خروجی | `--proxy <url>` |
| `agyconnect exec -- <cmd>` | اجرای هر دستور با تزریق خودکار متغیرهای پروکسی و CA | `agyconnect exec -- agy` |
| `agyconnect proxy` | اجرای پیش‌زمینه (Foreground) پروکسی + سوپروایزر VPN | `--strict-port`، `--upstream <url>` |
| `agyconnect watch` | اجرای واچر اتصال خودکار به Antigravity | `agyconnect watch` |
| `agyconnect web` | اجرای سرور پنل کنترل وب | `--listen 127.0.0.1:8990`، `--password <pass>`، `--no-browser` |
| `agyconnect install-xray` | دانلود و تایید SHA-256 هسته رسمی Xray-core | `--proxy <url>` |
| `agyconnect update` | بررسی و نصب خودکار آخرین نسخه از GitHub | `--apply`، `--proxy <url>` |
| `agyconnect version` | نمایش نسخه و کامیت فعلی | `agyconnect version` |

### دستورات اسکنر و VPN داخلی
```bash
# اسکن منابع رایگان و اتصال خودکار به سریع‌ترین سرور سالم
agyconnect scan --connect

# اسکن منبع مشخص با هم‌زمانی بالا و ذخیره خروجی در فایل
agyconnect scan --source top100 --concurrency 16 --top 5 --out healthy.txt --format links

# اسکن Clean-IP / زنجیره‌ای با یک کانفیگ پایه
agyconnect scan clean_ips.txt --base "vless://..." --anti-dpi --connect

# مدیریت استخر سرورهای VPN داخلی
agyconnect vpn status              # نمایش لیست سرورها و نود فعال
agyconnect vpn setup <links-or-url># ذخیره لینک‌ها/سابسکریپشن در استخر و اتصال
agyconnect vpn switch 2            # سوییچ به سرور شماره ۲
agyconnect vpn next                # سوییچ اضطراری (Failover) به سرور بعدی
agyconnect vpn off                 # خاموش کردن VPN داخلی
agyconnect vpn clear               # خاموش کردن VPN و پاک‌سازی استخر سرورها
```

منابع پیش‌فرض `--source`: `default`، `top100`، `verified`، `fast`، `secure`، `all`، `heavy`، `vless`، `vmess`، `trojan`، `ss`.
فرمت‌های خروجی `--format`: `links`، `base64`، `json`، `xray`.

### دستورات مدیریت اکانت‌ها
```bash
agyconnect account list                    # لیست اکانت‌های ذخیره‌شده و اکانت فعال
agyconnect account save [name]             # ذخیره نشست فعلی Antigravity
agyconnect account switch <name>           # سوییچ به اکانت دیگر و اجرای مجدد Antigravity
agyconnect account switch <name> --no-restart
agyconnect account delete <name>           # حذف پروفایل ذخیره‌شده
agyconnect account doctor                  # بررسی تداخل هویت در ۴ مخزن سیستم
```

---

## متغیرهای محیطی و ساختار فایل‌ها

| متغیر | کاربرد | مقدار پیش‌فرض |
| :--- | :--- | :--- |
| `AGY_PROXY_DIR` | تغییر مسیر پوشه تنظیمات و وضعیت AgyConnect | `~/.config/agy-proxy` |
| `AGY_PROXY_PORT` | پورت ترجیحی پروکسی محلی | `8899` (fallback روی `8899..8909`) |
| `AGY_HEADLESS` | اجبار به اجرای حالت بدون رابط گرافیکی (`1`) | تشخیص خودکار در لینوکس/SSH |

تمام فایل‌های زمان اجرا در مسیر `~/.config/agy-proxy/` (یا `AGY_PROXY_DIR`) نگهداری می‌شوند:
- `ca/` — گواهی Root CA تولیدشده به‌صورت محلی (`ca.crt`، `ca.key`، `ca-bundle.pem`) و گواهی‌های موقت (`leaves/`).
- `accounts/` — بکاپ نشست‌های اکانت (رمزنگاری‌شده یا با دسترسی محدود).
- `bin/` — فایل باینری `xray` تاییدشده با SHA-256.
- `vpn_state.json`، `vpn_runtime.json`، `configs.txt` — اطلاعات استخر سرورها و وضعیت VPN.
- `proxy.port`، `proxy.pid`، `proxy.token`، `proxy.log` — وضعیت سرویس پروکسی و توکن کنترل (`0600`).

---

## سوالات متداول (FAQ)

### AgyConnect v2 چطور خطای `UNSUPPORTED_LOCATION` را در Google Antigravity حل می‌کند؟
هنگامی که Antigravity یا `agy` CLI درخواست `/v1internal:loadCodeAssist` را به سرورهای CloudCode گوگل می‌فرستد، پروکسی محلی AgyConnect فیلدهای `ineligibleTiers` و `ineligible_tiers` را از پاسخ JSON حذف می‌کند. با عبور هم‌زمان ترافیک از یک نود سالم VPN/پروکسی، دسترسی به‌درستی برقرار می‌شود.

### آیا AgyConnect تمام ترافیک HTTPS سیستم من را رمزگشایی می‌کند؟
خیر. AgyConnect v2 یک **لیست سفید ۳ دامنه‌ای** دارد و *فقط* دامنه‌های `daily-cloudcode-pa.googleapis.com`، `cloudcode-pa.googleapis.com` و `autopush-cloudcode-pa.googleapis.com` را روی پورت `443` بازرسی می‌کند. سایر دامنه‌ها بدون رمزگشایی به‌صورت Raw TCP عبور می‌کنند و کلید خصوصی CA هرگز از دستگاه شما خارج نمی‌شود. جزئیات بیشتر در [SECURITY.md](SECURITY.md).

### چرا بعد از ری‌استارت سیستم، VPN داخلی به‌صورت خودکار خاموش می‌شود؟
این رفتار عمدی است (مطابق [INVARIANTS.md](INVARIANTS.md)) تا سیستم پس از روشن شدن مجدد، ناخواسته به یک تونل قدیمی یا قطع‌شده متصل نماند.

### چطور از AgyConnect روی سرور لینوکس (VPS) استفاده کنم؟
با دستور `curl -fsSL https://raw.githubusercontent.com/javadSharifi/AgyConnect/main/scripts/install.sh | bash` نصب کنید، سپس با `agyconnect scan --connect` بهترین سرور را وصل کنید و ابزارها را با `agyconnect exec -- agy` اجرا نمایید. برای دیدن داشبورد وب، `agyconnect web --no-browser` را اجرا و پورت `8990` را روی SSH فوروارد کنید.

---

## ساخت از سورس (Build from Source)

نیازمند **Go 1.23+** (نسخه CI: **Go 1.25**):

```bash
git clone https://github.com/javadSharifi/AgyConnect.git
cd AgyConnect

# بررسی کد و اجرای تست‌ها با race detector
make vet
make test

# ساخت فایل اجرایی استاتیک برای سیستم فعلی (خروجی در bin/agyconnect)
make build

# ساخت خروجی برای همه ۶ پلتفرم و معماری (خروجی در dist/)
make build-all
```

---

## مشارکت، امنیت و پشتیبانی

- **مشارکت در توسعه:** پیش از ارسال Pull Request فایل‌های [CONTRIBUTING.md](CONTRIBUTING.md) و [INVARIANTS.md](INVARIANTS.md) را بخوانید.
- **امنیت:** برای آشنایی با معماری امنیت و گزارش محرمانه باگ‌ها به [SECURITY.md](SECURITY.md) مراجعه کنید.
- **گروه تلگرام:** [عضویت در گروه پشتیبانی و گفتگو](https://t.me/+oaiLS5lL1bk3OTk0)
