# Security Policy

## Supported Versions

Only the latest release of **AgyConnect v2** is actively supported with security updates.

---

## Security Architecture

**AgyConnect v2** is engineered around minimal privilege, strict traffic isolation, and local-only secret handling:

1. **Strict 3-Host Selective MITM Allowlist:**
   - The local proxy (`127.0.0.1:8899..8909`) decrypts **only** `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, and `autopush-cloudcode-pa.googleapis.com` on port `443`.
   - All other hosts and ports are forwarded as raw TCP passthrough without TLS interception.
2. **Local-Only Root CA:**
   - Generated on your device on first run under `~/.config/agy-proxy/ca/` (or `$AGY_PROXY_DIR/ca/`).
   - Private keys (`ca.key`) never leave your machine.
3. **Web Control Center & Control API Authentication:**
   - By default, the Web UI binds strictly to loopback (`127.0.0.1`) and requires a per-session random 32-character hex bearer token.
   - Non-loopback binds (`agyconnect web --listen 0.0.0.0:...`) are rejected unless an explicit `--password` is provided.
   - Internal proxy control endpoints (`POST /_agy_vpn_reload`, `GET /_agy_vpn_status`) enforce both `Host` validation and `X-Agy-Token` matching `proxy.token` (persisted with `0600` permissions).
4. **Account & Credential Protection:**
   - JWT/OAuth tokens are decoded locally with zero network calls (explicit `account quota` checks query Google CloudCode APIs using the account's OAuth credentials).
   - Account snapshots and rollback files are encrypted with **Windows DPAPI** on Windows or restricted with `0600` file permissions on macOS/Linux, mutated under OS-level file locks.
5. **Binary & Xray-core Integrity:**
   - `agyconnect update --apply` and `scripts/install.sh` verify release SHA-256 checksums against `checksums.txt`.
   - `agyconnect install-xray` verifies downloaded Xray-core archives against official `.dgst` SHA-256 digests.

---

## Reporting a Vulnerability

If you discover a security vulnerability, **please do not open a public GitHub issue**.

Instead, report it privately via GitHub Security Advisories:
- `https://github.com/javadSharifi/AgyConnect/security/advisories/new`

Please include:
- Affected version and OS/architecture
- Clear steps to reproduce or proof-of-concept
- Potential impact assessment
