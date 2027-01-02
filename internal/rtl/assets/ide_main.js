/**
 * AgyConnect Smart RTL Main-Process Hook for Antigravity IDE.
 * Imported from resources/app/out/main.js.
 */
import { app } from 'electron';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CONFIG_FILE = __AGY_RTL_CONFIG_PATH__ || path.join(os.homedir(), '.config', 'agy-proxy', 'rtl.json');
const SAFE_FONT_RE = /^[\p{L}\p{N} ._-]{0,64}$/u;
const MAX_MSG_LEN = 4096;
const SAVE_COOLDOWN_MS = 200;

let cachedFontBase64 = null;
function getFontBase64() {
    if (cachedFontBase64 === null) {
        try {
            const p = path.join(__dirname, 'agyconnect-vazirmatn.woff2');
            cachedFontBase64 = fs.existsSync(p) ? fs.readFileSync(p).toString('base64') : '';
        } catch (_) {
            cachedFontBase64 = '';
        }
    }
    return cachedFontBase64;
}

function sanitize(raw, allowAutoRepatch) {
    const out = {};
    if (!raw || typeof raw !== 'object') return out;
    if (typeof raw.isRTL === 'boolean') out.isRTL = raw.isRTL;
    if (typeof raw.forceRTL === 'boolean') out.forceRTL = raw.forceRTL;
    if (allowAutoRepatch && typeof raw.autoRepatch === 'boolean') out.autoRepatch = raw.autoRepatch;
    for (const k of ['faFont', 'enFont', 'codeFont']) {
        if (typeof raw[k] === 'string' && SAFE_FONT_RE.test(raw[k].trim())) {
            out[k] = raw[k].trim();
        }
    }
    if (raw.lh !== '' && raw.lh !== null && raw.lh !== undefined && (typeof raw.lh === 'number' || typeof raw.lh === 'string')) {
        const lh = Number(String(raw.lh).trim());
        if (Number.isFinite(lh)) {
            out.lh = String(Math.round(Math.min(2.2, Math.max(1.2, lh)) * 100) / 100);
        }
    }
    if (raw.fs !== '' && raw.fs !== null && raw.fs !== undefined && (typeof raw.fs === 'number' || typeof raw.fs === 'string')) {
        const fsVal = Number(String(raw.fs).trim());
        if (Number.isFinite(fsVal)) {
            out.fs = String(Math.min(24, Math.max(11, Math.round(fsVal))));
        }
    }
    return out;
}

function readConfig() {
    const defaults = { isRTL: true, forceRTL: false, faFont: '', enFont: '', codeFont: '', lh: '1.6', fs: '16' };
    try {
        if (fs.existsSync(CONFIG_FILE)) {
            const parsed = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8'));
            return Object.assign(defaults, sanitize(parsed, false));
        }
    } catch (_) {}
    return defaults;
}

function isAllowedIdeURL(rawUrl) {
    if (typeof rawUrl !== 'string' || !rawUrl) return false;
    try {
        const u = new URL(rawUrl);
        if (u.protocol === 'vscode-file:') return true;
        if (u.protocol === 'file:') {
            const base = path.posix.basename(u.pathname || '').toLowerCase();
            return base === 'workbench.html' || base === 'workbench-jetski-agent.html';
        }
        return false;
    } catch (_) {
        return false;
    }
}

let lastSave = 0;
let pendingSave = null;
let saveTimer = null;

function flushSave() {
    saveTimer = null;
    if (!pendingSave) return;
    const incoming = pendingSave;
    pendingSave = null;
    lastSave = Date.now();
    let tmp = '';
    try {
        const defaults = { isRTL: true, forceRTL: false, faFont: '', enFont: '', codeFont: '', lh: '1.6', fs: '16', autoRepatch: false };
        let existing = {};
        if (fs.existsSync(CONFIG_FILE)) {
            try {
                existing = sanitize(JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8')), true);
            } catch (_) {}
        }
        const merged = Object.assign(defaults, existing, incoming);
        if (typeof existing.autoRepatch === 'boolean') merged.autoRepatch = existing.autoRepatch;
        else merged.autoRepatch = false;

        const dir = path.dirname(CONFIG_FILE);
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        tmp = `${CONFIG_FILE}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
        fs.writeFileSync(tmp, JSON.stringify(merged, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
        fs.renameSync(tmp, CONFIG_FILE);
    } catch (_) {
        if (tmp) {
            try { fs.unlinkSync(tmp); } catch (_) {}
        }
    }
}

app.on('browser-window-created', (_event, win) => {
    const wc = win && win.webContents;
    if (!wc) return;

    wc.on('console-message', (_e, ...args) => {
        if (wc.isDestroyed()) return;
        if (!isAllowedIdeURL(wc.getURL() || '')) return;
        let msg = '';
        if (args.length === 1 && args[0] && typeof args[0] === 'object') {
            msg = args[0].message;
        } else {
            msg = args[1];
        }
        if (typeof msg !== 'string' || msg.length > MAX_MSG_LEN || !msg.startsWith('SAVE_AGY_RTL_CONFIG|')) return;
        try {
            pendingSave = sanitize(JSON.parse(msg.slice(20)), false);
            const elapsed = Date.now() - lastSave;
            if (elapsed >= SAVE_COOLDOWN_MS) {
                flushSave();
            } else if (!saveTimer) {
                saveTimer = setTimeout(flushSave, SAVE_COOLDOWN_MS - elapsed);
                if (typeof saveTimer.unref === 'function') saveTimer.unref();
            }
        } catch (_) {}
    });

    wc.on('dom-ready', () => {
        try {
            if (wc.isDestroyed()) return;
            const url = wc.getURL() || '';
            if (!isAllowedIdeURL(url)) return;
            const clientPath = path.join(__dirname, 'agyconnect-rtl-client.js');
            if (!fs.existsSync(clientPath)) return;
            const script = fs.readFileSync(clientPath, 'utf8')
                .replaceAll('__AGY_RTL_MODE__', () => 'ide')
                .replaceAll('__AGY_RTL_FONT_BASE64__', () => getFontBase64())
                .replaceAll('__AGY_RTL_CONFIG__', () => JSON.stringify(readConfig()));
            void wc.executeJavaScript(script).catch(() => {});
        } catch (_) {}
    });
});
