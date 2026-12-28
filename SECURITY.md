# Security Policy

## Supported Versions

Only the latest release of **AgyConnect** is actively supported with security updates.

---

## Security Architecture

**AgyConnect** is engineered around minimal privilege, strict traffic isolation, and local-only secret handling:

1. **Strict 3-Host Selective MITM Allowlist:**
   - The local proxy (`127.0.0.1:8899..8909`) decrypts **only** `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, and `autopush-cloudcode-pa.googleapis.com` on port `443`.
   - All other hosts and ports are forwarded as raw TCP passthrough without TLS interception.
2. **Scoped Local-Only Root CA:**
   - Generated on your device on first run under `~/.config/agy-proxy/ca/` (or `$AGY_PROXY_DIR/ca/`).
   - Private keys (`ca.key`, mode `0600`) never leave your machine.
   - The CA is **not** installed into your OS trust store by AgyConnect; it is passed to launched processes via `ca-bundle.pem` (`SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`).
   - Issued with **1-year validity** and **critical X.509 Name Constraints** (`PermittedDNSDomains`) restricted strictly to the 3 intercepted CloudCode hosts above — even if `ca.key` were leaked and the CA were manually trusted, it cannot forge valid certificates for arbitrary domains. Legacy unconstrained 10-year CAs are automatically regenerated on startup.
   - **Removal:** Delete `~/.config/agy-proxy/ca/` (or the whole state dir after `agyconnect down`). If you ever manually imported `ca.pem` into your OS trust store, remove `"agy-proxy local CA"` via `certmgr.msc` (Windows), Keychain Access (macOS), or your distro's CA store tool (Linux).
3. **Web Control Center & Control API Authentication:**
   - By default, the Web UI binds strictly to loopback (`127.0.0.1`) and requires a per-session random 32-character hex bearer token passed via URL fragment (`#token=...`) so it is never sent in HTTP request lines, `Referer` headers, or access logs, and immediately stripped via `history.replaceState`.
   - Non-loopback binds (`agyconnect web --listen 0.0.0.0:...`) are rejected unless an explicit `--password` is provided. Use an SSH tunnel instead of exposing the port publicly.
   - Internal proxy control endpoints (`POST /_agy_vpn_reload`, `GET /_agy_vpn_status`) enforce both `Host` validation and `X-Agy-Token` matching `proxy.token` (persisted with `0600` permissions).
4. **Account & Credential Protection (Per-OS Reality):**
   - JWT/OAuth tokens are decoded locally with zero network calls (explicit `account quota` checks query Google CloudCode APIs using the account's OAuth credentials).
   - **Windows:** Account snapshots and rollback files are encrypted with **Windows DPAPI** (bound to your Windows user profile).
   - **macOS & Linux:** Account snapshots and rollback files are **NOT encrypted at rest** — they are protected by `0600` POSIX file permissions only (owner read/write), mutated under OS-level file locks. Do not share or back up `~/.config/agy-proxy/accounts/` unencrypted.
5. **Binary & Xray-core Integrity:**
   - Release updates (`agyconnect update --apply`) and `scripts/install.sh` verify `release-manifest.json` against the **embedded Ed25519 public key** before verifying SHA-256 digests.
   - Release binaries are currently **unsigned** (no Windows EV Authenticode or Apple Developer ID notarization). Verify checksums / Ed25519 signatures before bypassing OS warnings (SmartScreen / Gatekeeper).
   - Automatic Xray-core downloads are **pinned** to a specific `XTLS/Xray-core` release tag (`v26.12.22`) with compiled-in SHA-256 hashes (not `latest`). The installed version is recorded in `bin/xray.version`. Manual Xray uploads are restricted to authenticated loopback sessions (disabled in remote mode) and checked for target OS executable magic headers.

---

## Third-Party Presets, External Probes & Telemetry

- **Free Community Preset Nodes:** Built-in free node presets fetch lists from a third-party GitHub repository (`0xRadikal/Free-v2ray-Configs`, pinned to commit `5c42a2f8698497f778a48893098df66393e45bab` via `raw.githubusercontent.com` and `cdn.jsdelivr.net`). AgyConnect does **not** operate those nodes. Anyone operating a free proxy node can observe your connection metadata, destination hostnames/IPs, traffic volume, and any unencrypted traffic (HTTPS/TLS payloads remain encrypted end-to-end, except that the 3 CloudCode hosts are re-encrypted locally *inside* your machine before leaving through the proxy). For sensitive accounts, use your own VPS/proxy.
- **Network Probes & DoH:** When you run scans or IP checks, AgyConnect contacts Google API reachability endpoints (`generativelanguage.googleapis.com`, `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`), IP geolocation services (`ipwho.is`, `ipinfo.io`, `1.1.1.1/cdn-cgi/trace`, `api4.ipify.org`), optional speed-test endpoint (`speed.cloudflare.com`), and DoH fallback resolvers (`1.1.1.1`, `8.8.8.8`).
- **Telemetry & Analytics:** The **AgyConnect desktop/CLI app** collects **zero telemetry**. The **documentation website** (`docs/` on GitHub Pages) loads **GoatCounter** (`agyconnect.goatcounter.com`, privacy-friendly, cookieless pageview analytics).

---

## Reporting a Vulnerability

If you discover a security vulnerability, **please do not open a public GitHub issue**.

Instead, report it privately via GitHub Security Advisories:
- `https://github.com/javadSharifi/AgyConnect/security/advisories/new`

Please include:
- Affected version and OS/architecture
- Clear steps to reproduce or proof-of-concept
- Potential impact assessment

**Response expectation:** Initial acknowledgment is targeted within 7 days (best-effort, volunteer-maintained open-source project).
