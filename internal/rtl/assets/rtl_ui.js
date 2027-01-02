/**
 * AgyConnect Smart RTL In-App Control & Live Typography Popover.
 * Supports light/dark auto-theme, EN/FA interface strings, quick font presets,
 * live preview, dock left/right, and persistent config sync to rtl.json.
 */
(function () {
    'use strict';
    if (window.__agyRtlUiLoaded) return;
    window.__agyRtlUiLoaded = true;

    const MODE = '__AGY_RTL_MODE__'; // 'app' | 'ide'
    const FONT_BASE64 = '__AGY_RTL_FONT_BASE64__';
    const INITIAL_CFG = __AGY_RTL_CONFIG__;

    const core = window.__agyRtlCore;
    if (!core) return;

    const state = core.sanitizeConfig(INITIAL_CFG);
    const SAVE_PREFIX = 'SAVE_AGY_RTL_CONFIG|';
    const DOCK_KEY = 'agy_rtl_dock_side';

    let dockSide = 'right';
    try {
        if (localStorage.getItem(DOCK_KEY) === 'left') dockSide = 'left';
    } catch (_) {}

    const isPersianUI = () => {
        try {
            return String(navigator.language || '').toLowerCase().startsWith('fa');
        } catch (_) {
            return false;
        }
    };

    const labels = isPersianUI() ? {
        title: 'راست‌چین هوشمند',
        mode: 'حالت RTL',
        enabled: 'فعال',
        disabled: 'خاموش',
        force: 'راست‌چین اجباری همه بلوک‌ها',
        size: 'اندازه فونت',
        lh: 'فاصله خطوط',
        faFont: 'فونت RTL (اختیاری)',
        enFont: 'فونت انگلیسی (اختیاری)',
        codeFont: 'فونت کد (اختیاری)',
        preview: 'نمونه فارسی • Mixed English • code()',
        reset: 'بازنشانی',
        dock: 'جابه‌جایی',
        close: 'بستن',
        pillOn: 'RTL روشن',
        pillOff: 'RTL خاموش',
        tip: 'AgyConnect Smart RTL (کلیک: تنظیمات | Alt+R: تغییر وضعیت)'
    } : {
        title: 'AgyConnect Smart RTL',
        mode: 'RTL Mode',
        enabled: 'Enabled',
        disabled: 'Disabled',
        force: 'Force RTL on all prose blocks',
        size: 'Font Size',
        lh: 'Line Height',
        faFont: 'RTL Font (optional)',
        enFont: 'English UI Font (optional)',
        codeFont: 'Code Font (optional)',
        preview: 'نمونه فارسی • Mixed English • code()',
        reset: 'Reset',
        dock: 'Move',
        close: 'Close',
        pillOn: 'RTL On',
        pillOff: 'RTL Off',
        tip: 'AgyConnect Smart RTL (Click for settings, Alt+R to toggle)'
    };

    function detectLightTheme() {
        try {
            if (document.body.classList.contains('vscode-light') || document.documentElement.classList.contains('light')) {
                return true;
            }
            const bg = getComputedStyle(document.body).backgroundColor || '';
            const m = bg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
            if (m) {
                const lum = 0.299 * Number(m[1]) + 0.587 * Number(m[2]) + 0.114 * Number(m[3]);
                return lum > 175;
            }
        } catch (_) {}
        return false;
    }

    function persistConfig(partial) {
        try {
            const payload = partial && typeof partial === 'object' ? partial : {
                isRTL: state.isRTL,
                forceRTL: state.forceRTL,
                faFont: state.faFont,
                enFont: state.enFont,
                codeFont: state.codeFont,
                lh: state.lh,
                fs: state.fs
            };
            console.info(SAVE_PREFIX + JSON.stringify(payload));
        } catch (_) {}
    }

    function el(tag, attrs, children) {
        const node = document.createElement(tag);
        if (attrs) {
            for (const [k, v] of Object.entries(attrs)) {
                if (v === undefined || v === null) continue;
                node.setAttribute(k, String(v));
            }
        }
        if (children) {
            for (const child of children) {
                if (typeof child === 'string') node.appendChild(document.createTextNode(child));
                else if (child) node.appendChild(child);
            }
        }
        return node;
    }

    function ensureStyle(id, css) {
        let el = document.getElementById(id);
        if (!el) {
            el = document.createElement('style');
            el.id = id;
            (document.head || document.documentElement).appendChild(el);
        }
        if (el.textContent !== css) el.textContent = css;
        return el;
    }

    function injectWidgetCSS() {
        ensureStyle('agy-rtl-widget-style', `
            #agy-rtl-pill {
                --agy-pill-bg: rgba(15, 23, 42, 0.78);
                --agy-pill-fg: #e2e8f0;
                --agy-pill-border: rgba(148, 163, 184, 0.28);
                position: fixed;
                bottom: 14px;
                right: 14px;
                z-index: 2147483640;
                display: inline-flex;
                align-items: center;
                gap: 6px;
                padding: 4px 10px;
                border-radius: 999px;
                border: 1px solid var(--agy-pill-border);
                background: var(--agy-pill-bg);
                color: var(--agy-pill-fg);
                font: 500 11px/1.2 ui-sans-serif, system-ui, -apple-system, sans-serif;
                cursor: pointer;
                opacity: 0.72;
                backdrop-filter: blur(10px);
                box-shadow: 0 4px 14px rgba(0, 0, 0, 0.22);
                transition: opacity 0.15s ease, border-color 0.15s ease;
                user-select: none;
            }
            #agy-rtl-pill[data-dock="left"] { right: auto; left: 14px; }
            #agy-rtl-pill[data-theme="light"] {
                --agy-pill-bg: rgba(248, 250, 252, 0.88);
                --agy-pill-fg: #0f172a;
                --agy-pill-border: rgba(15, 23, 42, 0.16);
                box-shadow: 0 4px 12px rgba(15, 23, 42, 0.12);
            }
            #agy-rtl-pill:hover {
                opacity: 1;
                border-color: rgba(16, 185, 129, 0.65);
            }
            .agy-rtl-dot {
                width: 7px;
                height: 7px;
                border-radius: 50%;
                background: #64748b;
                display: inline-block;
            }
            #agy-rtl-pill[data-active="1"] .agy-rtl-dot {
                background: #10b981;
                box-shadow: 0 0 6px #10b981;
            }
            #agy-rtl-panel {
                --agy-bg: #111827;
                --agy-fg: #f1f5f9;
                --agy-muted: #94a3b8;
                --agy-border: rgba(148, 163, 184, 0.24);
                --agy-surface: rgba(15, 23, 42, 0.62);
                position: fixed;
                bottom: 48px;
                right: 14px;
                z-index: 2147483641;
                width: 280px;
                padding: 14px;
                border-radius: 12px;
                border: 1px solid var(--agy-border);
                background: var(--vscode-editorWidget-background, var(--agy-bg));
                color: var(--vscode-editorWidget-foreground, var(--agy-fg));
                font: 400 12px/1.4 ui-sans-serif, system-ui, -apple-system, sans-serif;
                box-shadow: 0 12px 32px rgba(0, 0, 0, 0.36);
                display: none;
                direction: ltr !important;
                text-align: left !important;
            }
            #agy-rtl-panel[data-dock="left"] { right: auto; left: 14px; }
            #agy-rtl-panel[data-theme="light"] {
                --agy-bg: #ffffff;
                --agy-fg: #0f172a;
                --agy-muted: #475569;
                --agy-border: rgba(15, 23, 42, 0.14);
                --agy-surface: #f1f5f9;
                box-shadow: 0 12px 30px rgba(15, 23, 42, 0.16);
            }
            #agy-rtl-panel.is-open { display: block; }
            #agy-rtl-panel * {
                box-sizing: border-box;
                direction: ltr !important;
                unicode-bidi: normal !important;
            }
            .agy-rtl-head {
                display: flex;
                align-items: center;
                justify-content: space-between;
                margin-bottom: 10px;
                font-weight: 600;
                font-size: 12px;
            }
            .agy-rtl-kbd {
                font: 500 10px/1 ui-monospace, SFMono-Regular, Menlo, monospace;
                padding: 2px 6px;
                border-radius: 4px;
                border: 1px solid var(--agy-border);
                color: var(--agy-muted);
            }
            .agy-rtl-row {
                display: flex;
                align-items: center;
                justify-content: space-between;
                gap: 8px;
                margin-bottom: 9px;
            }
            .agy-rtl-presets {
                display: flex;
                gap: 6px;
                margin-bottom: 8px;
            }
            .agy-rtl-field { margin-bottom: 8px; }
            .agy-rtl-field label {
                display: flex;
                justify-content: space-between;
                font-size: 11px;
                color: var(--agy-muted);
                margin-bottom: 3px;
            }
            .agy-rtl-input {
                width: 100%;
                padding: 5px 8px;
                border-radius: 6px;
                border: 1px solid var(--agy-border);
                background: var(--agy-surface);
                color: var(--agy-fg);
                font-size: 11px;
                outline: none;
            }
            .agy-rtl-input:focus { border-color: #10b981; }
            .agy-rtl-range { width: 100%; accent-color: #10b981; cursor: pointer; }
            .agy-rtl-preview {
                margin: 8px 0 2px;
                padding: 7px 9px;
                border-radius: 7px;
                border: 1px solid var(--agy-border);
                background: var(--agy-surface);
                direction: rtl !important;
                unicode-bidi: plaintext !important;
                text-align: right !important;
                color: var(--agy-fg);
            }
            .agy-rtl-btn {
                padding: 4px 9px;
                border-radius: 6px;
                border: 1px solid var(--agy-border);
                background: var(--agy-surface);
                color: var(--agy-fg);
                font-size: 11px;
                cursor: pointer;
            }
            .agy-rtl-btn:hover { border-color: rgba(16, 185, 129, 0.55); }
            .agy-rtl-btn.is-primary {
                background: #10b981;
                border-color: #10b981;
                color: #052e16;
                font-weight: 600;
            }
            .agy-rtl-foot {
                display: flex;
                justify-content: space-between;
                align-items: center;
                gap: 6px;
                margin-top: 10px;
                padding-top: 8px;
                border-top: 1px solid var(--agy-border);
            }
            #agy-rtl-status-item {
                display: inline-flex;
                align-items: center;
                gap: 4px;
                height: 100%;
                padding: 0 8px;
                font-size: 12px;
                cursor: pointer;
                user-select: none;
                white-space: nowrap;
            }
            #agy-rtl-status-item:hover {
                background: var(--vscode-statusBarItem-hoverBackground, rgba(255, 255, 255, 0.12));
            }
        `);
    }

    function applyThemeAndDock() {
        const theme = detectLightTheme() ? 'light' : 'dark';
        const pill = document.getElementById('agy-rtl-pill');
        if (pill) {
            pill.setAttribute('data-theme', theme);
            pill.setAttribute('data-dock', dockSide);
        }
        const panel = document.getElementById('agy-rtl-panel');
        if (panel) {
            panel.setAttribute('data-theme', theme);
            panel.setAttribute('data-dock', dockSide);
        }
    }

    function applyState() {
        ensureStyle('agy-rtl-dynamic-style', core.buildCSS(state, FONT_BASE64));
        if (state.isRTL) {
            core.applyDirection(document, state.forceRTL);
        } else {
            core.clearManagedDirs(document);
        }
        updateControls();
    }

    function updateControls() {
        applyThemeAndDock();
        const pill = document.getElementById('agy-rtl-pill');
        if (pill) {
            pill.setAttribute('data-active', state.isRTL ? '1' : '0');
            const lbl = pill.querySelector('.agy-rtl-pill-text');
            if (lbl) lbl.textContent = state.isRTL ? labels.pillOn : labels.pillOff;
        }
        const statusItem = document.getElementById('agy-rtl-status-item');
        if (statusItem) {
            statusItem.textContent = state.isRTL ? '⇄ RTL: On' : '⇄ RTL: Off';
            statusItem.style.color = state.isRTL ? '#10b981' : 'inherit';
        }
        const panel = document.getElementById('agy-rtl-panel');
        if (!panel) return;
        const toggleBtn = panel.querySelector('#agy-rtl-toggle-btn');
        if (toggleBtn) {
            toggleBtn.textContent = state.isRTL ? labels.enabled : labels.disabled;
            toggleBtn.classList.toggle('is-primary', state.isRTL);
        }
        const forceChk = panel.querySelector('#agy-rtl-force');
        if (forceChk) forceChk.checked = state.forceRTL;
        const fsRange = panel.querySelector('#agy-rtl-fs');
        const fsVal = panel.querySelector('#agy-rtl-fs-val');
        if (fsRange) fsRange.value = state.fs;
        if (fsVal) fsVal.textContent = `${state.fs}px`;
        const lhRange = panel.querySelector('#agy-rtl-lh');
        const lhVal = panel.querySelector('#agy-rtl-lh-val');
        if (lhRange) lhRange.value = state.lh;
        if (lhVal) lhVal.textContent = state.lh;

        const preview = panel.querySelector('#agy-rtl-preview');
        if (preview) {
            preview.style.fontSize = `${state.fs}px`;
            preview.style.lineHeight = state.lh;
            preview.style.fontFamily = state.faFont
                ? `'${state.faFont}', 'AgyVazirmatn', ui-sans-serif, system-ui, sans-serif`
                : `'AgyVazirmatn', ui-sans-serif, system-ui, sans-serif`;
        }
        panel.querySelectorAll('[data-preset-fs]').forEach((b) => {
            b.classList.toggle('is-primary', b.getAttribute('data-preset-fs') === state.fs);
        });

        const faIn = panel.querySelector('#agy-rtl-fa');
        if (faIn && document.activeElement !== faIn) faIn.value = state.faFont;
        const enIn = panel.querySelector('#agy-rtl-en');
        if (enIn && document.activeElement !== enIn) enIn.value = state.enFont;
        const codeIn = panel.querySelector('#agy-rtl-code');
        if (codeIn && document.activeElement !== codeIn) codeIn.value = state.codeFont;
    }

    function setPanelOpen(open) {
        const panel = document.getElementById('agy-rtl-panel');
        if (!panel) return;
        applyThemeAndDock();
        panel.classList.toggle('is-open', open);
    }

    function togglePanel() {
        const panel = document.getElementById('agy-rtl-panel');
        if (!panel) return;
        setPanelOpen(!panel.classList.contains('is-open'));
    }

    function buildPanel() {
        if (document.getElementById('agy-rtl-panel')) return;
        const panel = el('div', { id: 'agy-rtl-panel' }, [
            el('div', { class: 'agy-rtl-head' }, [
                el('span', null, [labels.title]),
                el('span', { class: 'agy-rtl-kbd' }, ['Alt+R'])
            ]),
            el('div', { class: 'agy-rtl-row' }, [
                el('span', null, [labels.mode]),
                el('button', { id: 'agy-rtl-toggle-btn', type: 'button', class: 'agy-rtl-btn' })
            ]),
            el('div', { class: 'agy-rtl-row' }, [
                el('label', { for: 'agy-rtl-force' }, [labels.force]),
                el('input', { id: 'agy-rtl-force', type: 'checkbox' })
            ]),
            el('div', { class: 'agy-rtl-presets' }, [
                el('button', { type: 'button', class: 'agy-rtl-btn', 'data-preset-fs': '14' }, ['14px']),
                el('button', { type: 'button', class: 'agy-rtl-btn', 'data-preset-fs': '16' }, ['16px']),
                el('button', { type: 'button', class: 'agy-rtl-btn', 'data-preset-fs': '18' }, ['18px'])
            ]),
            el('div', { class: 'agy-rtl-field' }, [
                el('label', null, [
                    el('span', null, [labels.size]),
                    el('span', { id: 'agy-rtl-fs-val' })
                ]),
                el('input', { id: 'agy-rtl-fs', class: 'agy-rtl-range', type: 'range', min: '11', max: '24', step: '1' })
            ]),
            el('div', { class: 'agy-rtl-field' }, [
                el('label', null, [
                    el('span', null, [labels.lh]),
                    el('span', { id: 'agy-rtl-lh-val' })
                ]),
                el('input', { id: 'agy-rtl-lh', class: 'agy-rtl-range', type: 'range', min: '1.2', max: '2.2', step: '0.05' })
            ]),
            el('div', { class: 'agy-rtl-field' }, [
                el('label', { for: 'agy-rtl-fa' }, [labels.faFont]),
                el('input', { id: 'agy-rtl-fa', class: 'agy-rtl-input', type: 'text', placeholder: 'Vazirmatn' })
            ]),
            el('div', { class: 'agy-rtl-field' }, [
                el('label', { for: 'agy-rtl-en' }, [labels.enFont]),
                el('input', { id: 'agy-rtl-en', class: 'agy-rtl-input', type: 'text', placeholder: 'System' })
            ]),
            el('div', { class: 'agy-rtl-field' }, [
                el('label', { for: 'agy-rtl-code' }, [labels.codeFont]),
                el('input', { id: 'agy-rtl-code', class: 'agy-rtl-input', type: 'text', placeholder: 'Default' })
            ]),
            el('div', { id: 'agy-rtl-preview', class: 'agy-rtl-preview' }, [labels.preview]),
            el('div', { class: 'agy-rtl-foot' }, [
                el('button', { id: 'agy-rtl-reset', type: 'button', class: 'agy-rtl-btn' }, [labels.reset]),
                el('button', { id: 'agy-rtl-dock', type: 'button', class: 'agy-rtl-btn' }, [`⇄ ${labels.dock}`]),
                el('button', { id: 'agy-rtl-close', type: 'button', class: 'agy-rtl-btn' }, [labels.close])
            ])
        ]);
        document.body.appendChild(panel);

        panel.querySelector('#agy-rtl-toggle-btn').addEventListener('click', () => {
            state.isRTL = !state.isRTL;
            applyState();
            persistConfig({ isRTL: state.isRTL });
        });
        panel.querySelector('#agy-rtl-force').addEventListener('change', (e) => {
            state.forceRTL = Boolean(e.target.checked);
            applyState();
            persistConfig({ forceRTL: state.forceRTL });
        });
        panel.querySelectorAll('[data-preset-fs]').forEach((btn) => {
            btn.addEventListener('click', () => {
                state.fs = core.sanitizeConfig({ ...state, fs: btn.getAttribute('data-preset-fs') }).fs;
                applyState();
                persistConfig({ fs: state.fs });
            });
        });
        panel.querySelector('#agy-rtl-fs').addEventListener('input', (e) => {
            state.fs = core.sanitizeConfig({ ...state, fs: e.target.value }).fs;
            applyState();
        });
        panel.querySelector('#agy-rtl-fs').addEventListener('change', () => persistConfig({ fs: state.fs }));
        panel.querySelector('#agy-rtl-lh').addEventListener('input', (e) => {
            state.lh = core.sanitizeConfig({ ...state, lh: e.target.value }).lh;
            applyState();
        });
        panel.querySelector('#agy-rtl-lh').addEventListener('change', () => persistConfig({ lh: state.lh }));

        const bindFont = (sel, key) => {
            const el = panel.querySelector(sel);
            el.addEventListener('change', () => {
                const next = core.sanitizeConfig({ ...state, [key]: el.value });
                state[key] = next[key];
                el.value = next[key];
                applyState();
                persistConfig({ [key]: state[key] });
            });
        };
        bindFont('#agy-rtl-fa', 'faFont');
        bindFont('#agy-rtl-en', 'enFont');
        bindFont('#agy-rtl-code', 'codeFont');

        panel.querySelector('#agy-rtl-reset').addEventListener('click', () => {
            Object.assign(state, core.sanitizeConfig({ isRTL: true }));
            applyState();
            persistConfig();
        });
        panel.querySelector('#agy-rtl-dock').addEventListener('click', () => {
            dockSide = dockSide === 'right' ? 'left' : 'right';
            try { localStorage.setItem(DOCK_KEY, dockSide); } catch (_) {}
            applyThemeAndDock();
        });
        panel.querySelector('#agy-rtl-close').addEventListener('click', () => setPanelOpen(false));
    }

    function ensureTrigger() {
        if (MODE === 'ide') {
            const bar = document.querySelector('.part.statusbar .right-items') || document.querySelector('.part.statusbar');
            if (bar) {
                const existingPill = document.getElementById('agy-rtl-pill');
                if (existingPill) existingPill.remove();
                let item = document.getElementById('agy-rtl-status-item');
                let created = false;
                if (!item) {
                    item = el('a', { id: 'agy-rtl-status-item', role: 'button', tabindex: '0', title: labels.tip });
                    item.addEventListener('click', (e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        togglePanel();
                    });
                    item.addEventListener('keydown', (e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            e.stopPropagation();
                            togglePanel();
                        }
                    });
                    created = true;
                }
                if (!bar.contains(item)) {
                    bar.prepend(item);
                    created = true;
                }
                if (created) updateControls();
                return;
            }
        }
        if (!document.getElementById('agy-rtl-pill')) {
            const pill = el('button', { id: 'agy-rtl-pill', type: 'button', title: labels.tip }, [
                el('span', { class: 'agy-rtl-dot' }),
                el('span', { class: 'agy-rtl-pill-text' }, ['RTL'])
            ]);
            pill.addEventListener('click', (e) => {
                e.preventDefault();
                e.stopPropagation();
                togglePanel();
            });
            document.body.appendChild(pill);
            updateControls();
        }
    }

    function observeThemeChanges() {
        if (typeof MutationObserver !== 'function') return;
        let lastTheme = detectLightTheme() ? 'light' : 'dark';
        const sync = () => {
            const next = detectLightTheme() ? 'light' : 'dark';
            if (next !== lastTheme) {
                lastTheme = next;
                applyThemeAndDock();
            }
        };
        const mo = new MutationObserver(sync);
        mo.observe(document.documentElement, { attributes: true, attributeFilter: ['class', 'style'] });
        mo.observe(document.body, { attributes: true, attributeFilter: ['class', 'style'] });
    }

    function start() {
        if (!document.body) {
            setTimeout(start, 150);
            return;
        }
        injectWidgetCSS();
        buildPanel();
        ensureTrigger();
        applyState();
        observeThemeChanges();

        core.bindShortcut(() => {
            state.isRTL = !state.isRTL;
            applyState();
            persistConfig({ isRTL: state.isRTL });
        });
        core.observe(
            () => state.isRTL && state.forceRTL,
            () => {
                ensureTrigger();
            },
            () => state.isRTL
        );

        document.addEventListener('click', (e) => {
            const panel = document.getElementById('agy-rtl-panel');
            if (!panel || !panel.classList.contains('is-open')) return;
            const pill = document.getElementById('agy-rtl-pill');
            const statusItem = document.getElementById('agy-rtl-status-item');
            if (panel.contains(e.target)) return;
            if (pill && pill.contains(e.target)) return;
            if (statusItem && statusItem.contains(e.target)) return;
            setPanelOpen(false);
        });
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') setPanelOpen(false);
        });
    }

    start();
})();
