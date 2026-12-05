# Security Policy

## Supported Versions

Security fixes are applied to the latest release and the `main` branch of **AgyConnect**.

| Version | Supported |
| :--- | :--- |
| Latest release / `main` | ✅ Supported |
| Older releases | ❌ Not supported |

## Reporting a Vulnerability

If you discover a security vulnerability in AgyConnect (for example, issues in the local proxy, CA certificate handling, account snapshot storage, or credential/config handling), please **do not** open a public GitHub Issue.

Instead, report it privately using one of the following channels:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   Open a private advisory at [Security Advisories](https://github.com/javadSharifi/AgyConnect/security/advisories/new).
2. **Email or Telegram:**
   Send details to [mohammadjavadsharifi98@gmail.com](mailto:mohammadjavadsharifi98@gmail.com) (subject: `[Security] AgyConnect`) or message [@javadsharifi_98](https://t.me/javadsharifi_98) directly on Telegram.

Please include:
* A clear description of the vulnerability and its potential impact.
* Steps to reproduce the issue (or a minimal proof-of-concept).
* Your OS and AgyConnect version.

We will acknowledge receipt and work with you to investigate and release a fix as soon as possible.

## Safe Usage Reminder

* Never share your personal `configs.txt`, subscription URLs, Google account credentials, or local CA private keys in public issues, Pull Requests, or screenshots.
* Always sanitize `agy-kit.log` before attaching logs to bug reports.
