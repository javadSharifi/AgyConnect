# Contributing to AgyConnect v2

Thank you for your interest in contributing to **AgyConnect v2**!

---

## Development Setup

1. Install **Go 1.23+** (CI runs **Go 1.25**; check with `go version`).
2. Clone the repository and enter the `v2/` module:
   ```bash
   git clone https://github.com/javadSharifi/AgyConnect.git
   cd AgyConnect
   ```
3. Run static analysis and race-detector tests before making changes:
   ```bash
   make vet
   make test
   ```
   Or directly:
   ```bash
   go vet ./...
   go test -race -count=1 ./...
   ```
4. Build the static binary (`CGO_ENABLED=0`):
   ```bash
   make build
   ```

---

## Project Architecture (`v2/`)

| Path | Responsibility |
| :--- | :--- |
| `cmd/agyconnect/` | Minimal CLI entrypoint (`main.go`) |
| `internal/cli/` | Cobra commands (`up`, `down`, `status`, `doctor`, `scan`, `vpn`, `account`, `exec`, `web`, `menu`, `proxy`, `watch`, `update`, etc.) & live terminal dashboard |
| `internal/config/` | State/path resolution (`AGY_PROXY_DIR`, `~/.config/agy-proxy`), headless detection, atomic file writes, structured logger |
| `internal/proxy/` | Selective MITM proxy (`127.0.0.1:8899..8909`), CloudCode `/v1internal:loadCodeAssist` rewriter, upstream routing, control endpoints |
| `internal/ca/` | Local Root CA & leaf certificate generation, OS trust-store integration |
| `internal/netutil/` | Proxy URL parsing, SOCKS/HTTP dialers, DNS-over-HTTPS (DoH) resolver |
| `internal/sysproxy/` | OS system-proxy state management (Windows, macOS, Linux) |
| `internal/checker/` | Parallel Xray/proxy config scanner, link/Base64 parser, Anti-DPI `FragProxy`, Antigravity/Gemini/Geo-IP/speed probes, CDP browser check |
| `internal/vpn/` | Built-in Xray/V2Ray VPN supervisor, Top-N benchmarking, TUN conflict detection, boot-safe runtime state, auto-failover |
| `internal/accounts/` | 4-store multi-account snapshot, atomic switcher (Keyring, `.gemini`, `app_storage.json`, SQLite `state.vscdb`) with DPAPI & rollback, and CloudCode quota/tier checker |
| `internal/launcher/` | Daemon lifecycle, single-instance enforcement, OS auto-start services (`systemd`, `launchd`, Windows), Antigravity auto-attach watcher, diagnostics |
| `internal/api/` | Embedded Web Control Center HTTP server, token/password auth, JSON `/api/*` endpoints |
| `internal/updater/` | GitHub Release checker, SHA-256 checksum verifier, self-update staging & replacement |
| `ui/dist/` | Embedded Web Control Center static assets (`index.html`, `style.css`, `app.js`, `i18n.js`) |
| `scripts/` | OS-specific installers and launchers (`install.sh`, `Install-Mac.command`, `Install-Linux.sh`, etc.) |

---

## Pull Request & Code Quality Guidelines

1. **Preserve Engineering Invariants:** Every change must obey all rules in [INVARIANTS.md](INVARIANTS.md) (including `CGO_ENABLED=0`, strict 3-host MITM allowlist, file size discipline, `context.Context` propagation, and zero leaked goroutines).
2. **Keep Changes Focused & Tested:** Add or update unit tests alongside bug fixes or new features.
3. **Pass All Checks Locally:** Ensure `go vet ./...` and `go test -race -count=1 ./...` pass cleanly before opening a PR.
4. **Never Commit Secrets or Local State:** Do not commit personal tokens, credentials, `proxy.log`, `agy-kit.log`, real `configs.txt`, or account snapshots.
