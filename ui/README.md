# Embedded Web Control Center (`ui/`)

`ui/dist/` contains the **hand-maintained source files** for the embedded Web Control Center served by `internal/api`:

- `dist/index.html` — Dashboard HTML shell
- `dist/app.js` — Vanilla JS client logic (token read from `#token=` URL fragment or `?token=` fallback, stripped via `history.replaceState`)
- `dist/boot.js` — Initial session boot helper
- `dist/i18n.js` — Web UI translations (**English, Persian, Russian** — note the `docs/` marketing site covers 6 languages separately)
- `dist/style.css` — Dashboard stylesheet

There is **no separate build step or bundler**: `ui/embed.go` embeds `ui/dist/` directly into the Go binary via `//go:embed`. Edit files in `ui/dist/` directly and keep changes auditable and minimal.

## Testing

```bash
node --test ui/*.test.cjs
```
