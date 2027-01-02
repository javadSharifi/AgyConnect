/* AGYCONNECT RTL PATCH */
if (!win.__agyConnectRtlHooked) {
    win.__agyConnectRtlHooked = true;
    const __agyRtlFS = require('fs');
    const __agyRtlPath = require('path');
    const __agyRtlOS = require('os');
    const __agyRtlCrypto = require('crypto');
    const __agyRtlConfigPath = __AGY_RTL_CONFIG_PATH__ || __agyRtlPath.join(__agyRtlOS.homedir(), '.config', 'agy-proxy', 'rtl.json');
    const __agyRtlSafeFont = /^[\p{L}\p{N} ._-]{0,64}$/u;
    const __agyRtlMaxMsgLen = 4096;
    const __agyRtlSaveCooldownMs = 200;
    const __agyRtlWebContents = typeof getHubWebContents === 'function' ? getHubWebContents(win) : win.webContents;

    let __agyRtlCachedFontBase64 = null;
    const __agyRtlGetFontBase64 = () => {
        if (__agyRtlCachedFontBase64 === null) {
            try {
                const fontPath = __agyRtlPath.join(__dirname, 'agyconnect-vazirmatn.woff2');
                __agyRtlCachedFontBase64 = __agyRtlFS.existsSync(fontPath) ? __agyRtlFS.readFileSync(fontPath).toString('base64') : '';
            } catch (_) {
                __agyRtlCachedFontBase64 = '';
            }
        }
        return __agyRtlCachedFontBase64;
    };

    const __agyRtlIsAllowedURL = (rawUrl) => {
        if (typeof rawUrl !== 'string' || !rawUrl) return false;
        try {
            const u = new URL(rawUrl);
            return (u.protocol === 'http:' || u.protocol === 'https:') && u.hostname === '127.0.0.1';
        } catch (_) {
            return false;
        }
    };

    const __agyRtlSanitize = (raw, allowAutoRepatch) => {
        const out = {};
        if (!raw || typeof raw !== 'object') return out;
        if (typeof raw.isRTL === 'boolean') out.isRTL = raw.isRTL;
        if (typeof raw.forceRTL === 'boolean') out.forceRTL = raw.forceRTL;
        if (allowAutoRepatch && typeof raw.autoRepatch === 'boolean') out.autoRepatch = raw.autoRepatch;
        for (const k of ['faFont', 'enFont', 'codeFont']) {
            if (typeof raw[k] === 'string' && __agyRtlSafeFont.test(raw[k].trim())) {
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
    };

    const __agyRtlReadConfig = () => {
        const defaults = { isRTL: true, forceRTL: false, faFont: '', enFont: '', codeFont: '', lh: '1.6', fs: '16' };
        try {
            if (__agyRtlFS.existsSync(__agyRtlConfigPath)) {
                const parsed = JSON.parse(__agyRtlFS.readFileSync(__agyRtlConfigPath, 'utf8'));
                return Object.assign(defaults, __agyRtlSanitize(parsed, false));
            }
        } catch (_) {}
        return defaults;
    };

    let __agyRtlLastSave = 0;
    let __agyRtlPendingSave = null;
    let __agyRtlSaveTimer = null;

    const __agyRtlFlushSave = () => {
        __agyRtlSaveTimer = null;
        if (!__agyRtlPendingSave) return;
        const incoming = __agyRtlPendingSave;
        __agyRtlPendingSave = null;
        __agyRtlLastSave = Date.now();
        let tmp = '';
        try {
            const defaults = { isRTL: true, forceRTL: false, faFont: '', enFont: '', codeFont: '', lh: '1.6', fs: '16', autoRepatch: false };
            let existing = {};
            if (__agyRtlFS.existsSync(__agyRtlConfigPath)) {
                try {
                    existing = __agyRtlSanitize(JSON.parse(__agyRtlFS.readFileSync(__agyRtlConfigPath, 'utf8')), true);
                } catch (_) {}
            }
            const merged = Object.assign(defaults, existing, incoming);
            if (typeof existing.autoRepatch === 'boolean') merged.autoRepatch = existing.autoRepatch;
            else merged.autoRepatch = false;

            const dir = __agyRtlPath.dirname(__agyRtlConfigPath);
            if (!__agyRtlFS.existsSync(dir)) __agyRtlFS.mkdirSync(dir, { recursive: true, mode: 0o700 });
            tmp = `${__agyRtlConfigPath}.${process.pid}.${__agyRtlCrypto.randomBytes(6).toString('hex')}.tmp`;
            __agyRtlFS.writeFileSync(tmp, JSON.stringify(merged, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
            __agyRtlFS.renameSync(tmp, __agyRtlConfigPath);
        } catch (_) {
            if (tmp) {
                try { __agyRtlFS.unlinkSync(tmp); } catch (_) {}
            }
        }
    };

    __agyRtlWebContents?.on('console-message', (_event, ...args) => {
        if (!__agyRtlWebContents || __agyRtlWebContents.isDestroyed()) return;
        if (!__agyRtlIsAllowedURL(__agyRtlWebContents.getURL() || '')) return;
        let msg = '';
        if (args.length === 1 && args[0] && typeof args[0] === 'object') {
            msg = args[0].message;
        } else {
            msg = args[1];
        }
        if (typeof msg !== 'string' || msg.length > __agyRtlMaxMsgLen || !msg.startsWith('SAVE_AGY_RTL_CONFIG|')) return;
        try {
            const nextPartial = __agyRtlSanitize(JSON.parse(msg.slice(20)), false);
            __agyRtlPendingSave = Object.assign(__agyRtlPendingSave || {}, nextPartial);
            const elapsed = Date.now() - __agyRtlLastSave;
            if (elapsed >= __agyRtlSaveCooldownMs) {
                __agyRtlFlushSave();
            } else if (!__agyRtlSaveTimer) {
                __agyRtlSaveTimer = setTimeout(__agyRtlFlushSave, __agyRtlSaveCooldownMs - elapsed);
                if (typeof __agyRtlSaveTimer.unref === 'function') __agyRtlSaveTimer.unref();
            }
        } catch (_) {}
    });

    __agyRtlWebContents?.on('dom-ready', () => {
        try {
            if (!__agyRtlWebContents || __agyRtlWebContents.isDestroyed()) return;
            if (!__agyRtlIsAllowedURL(__agyRtlWebContents.getURL() || '')) return;
            const fontBase64 = __agyRtlGetFontBase64();
            const cfg = __agyRtlReadConfig();
            const script = (__AGY_RTL_CORE__ + '\n' + __AGY_RTL_UI__)
                .replaceAll('__AGY_RTL_MODE__', () => 'app')
                .replaceAll('__AGY_RTL_FONT_BASE64__', () => fontBase64)
                .replaceAll('__AGY_RTL_CONFIG__', () => JSON.stringify(cfg));
            void __agyRtlWebContents.executeJavaScript(script).catch(() => {});
        } catch (_) {}
    });
}
__AGY_RTL_LOAD_URL_CALL__
/* END AGYCONNECT RTL PATCH */
