# Contributing to AgyConnect

Thank you for your interest in contributing to **AgyConnect**! All contributors are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md) and report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

---

## Issues & Discussions

- **Questions / setup help:** Use [GitHub Discussions](https://github.com/javadSharifi/AgyConnect/discussions).
- **Bugs & feature requests:** Open an issue using the structured templates in `.github/ISSUE_TEMPLATE/`.

---

## Development Setup

1. Install **Go 1.23+** (CI runs **Go 1.25**; check with `go version`).
2. Clone the repository (the Go module `github.com/javadSharifi/AgyConnect/v2` lives at the **repository root**):
   ```bash
   git clone https://github.com/javadSharifi/AgyConnect.git
   cd AgyConnect
   ```
3. Format, lint, and test locally:
   ```bash
   make fmt
   make vet
   make lint
   make test
   ```
   Or directly:
   ```bash
   gofmt -w .
   go vet ./...
   go test -race -count=1 ./...
   node --test ui/*.test.cjs
   ```
4. Build the static binary (`CGO_ENABLED=0`):
   ```bash
   make build
   ```
5. Validate the documentation site (`docs/`):
   ```bash
   make docs
   ```
   If you add Tailwind classes in `docs/*.html`, rebuild `docs/assets/site.css` with Tailwind CLI (`npx tailwindcss -i docs/assets/input.css -o docs/assets/site.css --minify`).

---

## Project Architecture (repo root)

| Path | Responsibility |
| :--- | :--- |
| `cmd/agyconnect/` | Minimal CLI entrypoint (`main.go`) |
| `internal/cli/` | Cobra commands (`up`, `down`, `status`, `doctor`, `scan`, `vpn`, `account`, `exec`, `web`, `menu`, `shim`, `service`, `update`, etc.) & live terminal dashboard |
| `internal/config/` | State/path resolution (`AGY_PROXY_DIR`, `~/.config/agy-proxy`), headless detection, atomic file writes, structured logger |
| `internal/proxy/` | Selective MITM proxy (`127.0.0.1:8899..8909`), CloudCode `/v1internal:loadCodeAssist` rewriter, upstream routing, control endpoints |
| `internal/ca/` | Scoped 1-year local Root CA (critical Name Constraints for the 3 CloudCode hosts) & leaf certificate generation |
| `internal/netutil/` | Proxy URL parsing, SOCKS/HTTP dialers, DNS-over-HTTPS (DoH) resolver |
| `internal/sysproxy/` | OS system-proxy state management (Windows, macOS, Linux) |
| `internal/checker/` | Parallel Xray/proxy config scanner, link/Base64 parser, pinned Xray-core downloader, Anti-DPI `FragProxy`, probes, CDP browser check |
| `internal/vpn/` | Built-in Xray/V2Ray VPN supervisor, Top-N benchmarking, TUN conflict detection, boot-safe runtime state, auto-failover |
| `internal/accounts/` | 4-store multi-account snapshot, atomic switcher (Keyring, `.gemini`, `app_storage.json`, SQLite `state.vscdb`) with Windows DPAPI / POSIX `0600` & rollback, quota/tier checker |
| `internal/launcher/` | Daemon lifecycle, single-instance enforcement, OS auto-start services (`systemd`, `launchd`, Windows), Antigravity auto-attach watcher, CLI shim |
| `internal/api/` | Embedded Web Control Center HTTP server, `#token=`/password auth, JSON `/api/*` endpoints |
| `internal/updater/` | GitHub Release checker, Ed25519 manifest + SHA-256 verifier, self-update staging & replacement |
| `ui/dist/` | Hand-maintained embedded Web Control Center source (`index.html`, `style.css`, `app.js`, `boot.js`, `i18n.js`) |
| `docs/` | GitHub Pages static site (21 indexed pages across 6 languages) |
| `scripts/` | Installers (`install.sh`, `Install-Mac.command`, `Install-Linux.sh`, `AgyConnect.iss`), manifest signer, SEO validator |

---

## Pull Request Process

1. **Preserve Engineering Invariants:** Every change must obey [INVARIANTS.md](INVARIANTS.md) (including `CGO_ENABLED=0`, strict 3-host MITM allowlist, `context.Context` propagation, and zero leaked goroutines).
2. **Keep Changes Focused & Tested:** Add or update unit tests alongside bug fixes or new features.
3. **Pass All Checks Locally:** Run `make vet`, `make test`, `make docs` (if touching `docs/`), and `golangci-lint run` (if installed).
4. **Never Commit Secrets or Local State:** Do not commit tokens, credentials, `*.pem`, `*.key`, `proxy.log`, `agy-kit.log`, real `configs.txt`, or account snapshots.

---

## Translations & Documentation

- **READMEs:** `README.md`, `README.fa.md`, `README.ru.md`, `README.zh-CN.md`, `README.tr.md`, `README.ar.md`. Keep feature tables, security disclosures, and uninstall steps aligned across languages.
- **Docs site (`docs/`):** 6 landing pages (`index.html`, `fa.html`, `ru.html`, `zh.html`, `tr.html`, `ar.html`). Run `make docs` after editing HTML.
- **Web UI:** Translations live in `ui/dist/i18n.js` (**EN / FA / RU**).

---

## Release Process

Releases are automated by `.github/workflows/release.yml` when a semver tag (`vX.Y.Z`) is pushed:
1. Full CI gate (`go vet`, `go test -race -count=1 ./...`, `node --test ui/*.test.cjs`, `golangci-lint`).
2. Cross-compile 6 raw static binaries and package Windows/Linux bundles.
3. Isolated `sign-manifest` job signs `release-manifest.json` using `AGY_RELEASE_SIGNING_KEY` (no third-party `go install` in that job).
4. macOS DMG/ZIP and Windows Inno Setup installers are built on native runners.
5. `checksums.txt` is generated and all assets are published to the GitHub Release.
