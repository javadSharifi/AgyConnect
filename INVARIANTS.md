# AgyConnect Engineering Invariants

Every package in this repository (Go module `github.com/javadSharifi/AgyConnect/v2` at repo root) MUST obey these non-negotiable invariants:

## 1. Distribution & Runtime
- **Static Core Binary:** Build with `CGO_ENABLED=0` across macOS, Windows, and Linux (`amd64`/`arm64`).
- **Optional Installers, Zero Required Runtime Dependencies:** Optional Windows Setup (Inno Setup), macOS `.dmg`, and Linux install scripts are provided for convenience; the core binary itself requires no `openssl` CLI, no CGO, and no System Tray. (Optional built-in VPN/scanner downloads a pinned, SHA-256-verified `Xray-core` binary on demand.)
- **Standard Library First:** Minimize external dependencies; keep core packages `CGO_ENABLED=0` compatible.

## 2. Dual Mode (Desktop & Headless)
- **Desktop Mode:** Opens the embedded Web UI bound to `127.0.0.1` protected by a session token (delivered via `#token=` URL fragment), alongside the live terminal dashboard.
- **Headless Mode:** On headless Linux/VPS (`DISPLAY` and `WAYLAND_DISPLAY` empty, `SSH_CONNECTION`/`SSH_TTY` set, or `AGY_HEADLESS=1`), open the interactive numbered menu (`agyconnect menu`) on an interactive TTY or print status/run full CLI (`up`, `down`, `status`, `scan`, `account`, `exec -- agy ...`) and NEVER attempt to open a browser unless `web --listen 0.0.0.0:... --password ...` is explicitly requested.

## 3. Proxy & MITM
- **Strict MITM Allowlist:** Decrypt ONLY `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, and `autopush-cloudcode-pa.googleapis.com` on port `443`. All other hosts/ports MUST use raw TCP passthrough.
- **Scoped Local CA:** Generate a 1-year local root CA with critical X.509 `PermittedDNSDomains` Name Constraints restricted to those exact 3 CloudCode hosts. Never install it into the OS trust store automatically.
- **Payload Stripping:** Strip both `ineligibleTiers` and `ineligible_tiers` on `/v1internal:loadCodeAssist`, handling `gzip`, `deflate`, and raw `deflate` encodings.
- **Protocol & Port Resilience:** Support `Expect: 100-continue`, fallback ports `8899..8909`, and self-loop protection.
- **Control Endpoints:** Protect `POST /_agy_vpn_reload` and `GET /_agy_vpn_status` with both `Host` validation and `X-Agy-Token` matching `proxy.token` (persisted with mode `0600`).

## 4. Accounts & Credential Sync
- **Zero Network Calls for Token Decoding:** Decode JWT/OAuth tokens locally only (explicit quota checks query CloudCode via `QuotaClient`).
- **Encoding & Store Sync:** Support `go-keyring-base64:` and sync all 4 stores (Keyring + `.gemini` files + `app_storage.json` + SQLite `state.vscdb`), with graceful fallback when D-Bus/Keyring is absent on headless Linux.
- **Snapshot Storage & Locking:** Encrypt persisted tokens with **Windows DPAPI** on Windows; on macOS/Linux, persisted snapshots are **NOT encrypted at rest** and rely strictly on `0600` file permissions (including rollback files). Delete `.rollback.json` after a successful switch. Use OS-level file locking for state mutations.

## 5. Checker & Anti-DPI
- **Protocols & Subscriptions:** Support `vless`/`vmess`/`trojan`/`ss`, `http`/`https`/`socks5`/`socks4`, Base64 subscriptions, Clean IP, and Chained mode.
- **Pinned Presets:** Pin third-party community preset URLs (`FreeConfigRef`) to an immutable commit SHA.
- **FragProxy:** Clear connect timeout after dial completes (never drop idle tunnels) and cap concurrent connections.
- **Binary Integrity:** Download Xray-core from a pinned release tag and verify its archive SHA-256 against compiled-in hashes (custom test URLs fall back to `.dgst`). Record installed version in `bin/xray.version`.
- **Browser CDP:** Must pass `--lang=en-US` and MUST NOT pass `--remote-allow-origins=*`.

## 6. VPN Supervisor
- **Process I/O & Locking:** Redirect Xray `stderr` to a log file (never an unread pipe). Never hold a mutex during network I/O or tunnel startup.
- **Boot & Conflict Safety:** Auto-disable VPN if persisted state is from a previous OS boot. Detect TUN VPN conflicts (`172.19.0.*`, `198.18.*`, `198.19.*`).

## 7. Launcher & Services
- **Process Management:** Enumerate Windows process trees via Win32 Toolhelp API (never spawn PowerShell in a loop).
- **Single Instance & Markers:** Enforce system-wide single-instance takeover for primary daemons/UI (`AcquireSingleInstance`), respect `.disabled` markers, and stop/start BOTH proxy and watchdog services together on macOS/Linux.

## 8. Quality Gate
- **Checks:** Every PR and release MUST pass `go vet ./...`, `go test -race -count=1 ./...`, `golangci-lint`, `node --test ui/*.test.cjs`, and (for `docs/`) `python3 scripts/validate_seo.py docs --final`.
- **Code Discipline:** Keep files focused and modular (avoid growing existing large files such as `internal/accounts/quota.go` and `internal/api/handlers_status.go`). Always propagate `context.Context`, handle every error explicitly, and never leak goroutines or connections.
