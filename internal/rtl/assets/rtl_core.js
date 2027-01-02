/**
 * AgyConnect Smart RTL Direction & Typography Core.
 * Pure client-side BiDi engine for Antigravity Desktop and Antigravity IDE.
 */
window.__agyRtlCore = window.__agyRtlCore || (() => {
    'use strict';

    const ATTR_DIR = 'data-agy-rtl-dir';
    const OWNED_ID_PREFIX = 'agy-rtl';
    const SAFE_FONT_RE = /^[\p{L}\p{N} ._-]{0,64}$/u;

    // Strip invisible format characters (LRM/RLM/ZWSP/ZWNJ/ZWJ/BOM/bidi isolates).
    const INVISIBLE_RE = /\p{Cf}/gu;
    // Strip leading URLs, @mentions, short inline-code spans, and markdown delimiters before checking script.
    const LEADING_NOISE_RE = /^(?:\s+|https?:\/\/\S+|www\.\S+|@[\w./-]+|`[^`\n]{1,64}`|[#>*\-+\d.)\]():[\]"'])+/giu;

    // Require \p{L} so digits (e.g. Persian/Arabic numerals) and punctuation never flip direction.
    const RTL_SCRIPT_RE = /(?=[\p{L}])[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}\p{Script=Adlam}]/u;
    const LTR_SCRIPT_RE = /(?=[\p{L}])[\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Armenian}\p{Script=Georgian}\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Devanagari}\p{Script=Thai}]/u;
    const ANY_STRONG_RE = /(?=[\p{L}])[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}\p{Script=Adlam}\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}\p{Script=Armenian}\p{Script=Georgian}\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Devanagari}\p{Script=Thai}]/u;

    const PROSE_SELECTOR = [
        '.prose :is(p, li, ul, ol, h1, h2, h3, h4, h5, h6, blockquote)',
        '.markdown-body :is(p, li, ul, ol, h1, h2, h3, h4, h5, h6, blockquote)',
        '[data-testid="chat-message"] :is(p, li, ul, ol, h1, h2, h3, h4, h5, h6, blockquote)',
        '[data-testid="user-input-step"] :is(p, li, .whitespace-pre-wrap)',
        '[data-testid="conversation-view"] :is(p, li, ul, ol, h1, h2, h3, h4, h5, h6, blockquote)',
        '[data-markdown-root] pre',
        '.prose pre',
        '.markdown-body pre',
        '[data-testid="chat-message"] pre',
        '[data-testid="conversation-view"] pre',
        'div:has(> [role="radiogroup"])',
        'label[for^="ask-opt-"]'
    ].join(', ');

    const INPUT_SELECTOR = '[contenteditable="true"] p, [contenteditable="true"], textarea[data-testid="ask-question-writein"]';
    const EXCLUDE_SELECTOR = '.monaco-editor, .monaco-diff-editor, .terminal, .part.terminal, .xterm, .mermaid, .katex, mjx-container';
    const PREVIEW_SELECTOR = '[data-testid="markdown-code-block-preview"]';
    const PROSE_LANGS = new Set(['markdown', 'md', 'text', 'txt', 'plaintext']);

    let activeObserverCleanup = null;
    let activeShortcutCleanup = null;

    function sanitizeConfig(raw) {
        const out = {
            isRTL: true,
            forceRTL: false,
            faFont: '',
            enFont: '',
            codeFont: '',
            lh: '1.6',
            fs: '16'
        };
        if (!raw || typeof raw !== 'object') return out;
        if (typeof raw.isRTL === 'boolean') out.isRTL = raw.isRTL;
        if (typeof raw.forceRTL === 'boolean') out.forceRTL = raw.forceRTL;
        for (const key of ['faFont', 'enFont', 'codeFont']) {
            if (typeof raw[key] === 'string') {
                const trimmed = raw[key].trim();
                if (SAFE_FONT_RE.test(trimmed)) out[key] = trimmed;
            }
        }
        if (raw.lh !== '' && raw.lh !== null && raw.lh !== undefined && (typeof raw.lh === 'number' || typeof raw.lh === 'string')) {
            const trimmedLh = String(raw.lh).trim();
            if (trimmedLh !== '') {
                const lh = Number(trimmedLh);
                if (Number.isFinite(lh)) {
                    const clamped = Math.min(2.2, Math.max(1.2, lh));
                    out.lh = clamped.toFixed(2).replace(/\.?0+$/, '');
                }
            }
        }
        if (raw.fs !== '' && raw.fs !== null && raw.fs !== undefined && (typeof raw.fs === 'number' || typeof raw.fs === 'string')) {
            const trimmedFs = String(raw.fs).trim();
            if (trimmedFs !== '') {
                const fs = Number(trimmedFs);
                if (Number.isFinite(fs)) {
                    const clamped = Math.min(24, Math.max(11, Math.round(fs)));
                    out.fs = String(clamped);
                }
            }
        }
        return out;
    }

    /**
     * Determines text direction ('rtl', 'ltr', or '') by inspecting the first
     * strong script letter after stripping invisible controls and leading URLs/mentions.
     */
    function detectDirection(text) {
        if (!text) return '';
        const cleaned = String(text).replace(INVISIBLE_RE, '');
        const stripped = cleaned.replace(LEADING_NOISE_RE, '');
        const match = (stripped || cleaned).match(ANY_STRONG_RE);
        if (!match) return '';
        if (RTL_SCRIPT_RE.test(match[0])) return 'rtl';
        if (LTR_SCRIPT_RE.test(match[0])) return 'ltr';
        return '';
    }

    function isRtl(text) {
        return detectDirection(text) === 'rtl';
    }

    function isOwnedNode(node) {
        if (!node) return false;
        const el = node.nodeType === 1 ? node : node.parentElement;
        if (!el) return false;
        return Boolean(el.id && el.id.startsWith(OWNED_ID_PREFIX)) || Boolean(el.closest && el.closest(`[id^="${OWNED_ID_PREFIX}"]`));
    }

    const ATTR_PREV_DIR = 'data-agy-prev-dir';

    function setManagedDir(el, dir) {
        if (!dir) {
            if (el.getAttribute(ATTR_DIR) === '1') {
                if (el.hasAttribute(ATTR_PREV_DIR)) {
                    const prev = el.getAttribute(ATTR_PREV_DIR);
                    if (prev) el.setAttribute('dir', prev);
                    else el.removeAttribute('dir');
                    el.removeAttribute(ATTR_PREV_DIR);
                } else {
                    el.removeAttribute('dir');
                }
                el.removeAttribute(ATTR_DIR);
            }
            return;
        }
        if (el.getAttribute('dir') !== dir) {
            if (el.getAttribute(ATTR_DIR) !== '1') {
                el.setAttribute(ATTR_PREV_DIR, el.hasAttribute('dir') ? (el.getAttribute('dir') || '') : '');
            }
            el.setAttribute('dir', dir);
            el.setAttribute(ATTR_DIR, '1');
        }
    }

    function clearManagedDirs(root) {
        const scope = root && root.querySelectorAll ? root : document;
        scope.querySelectorAll(`[${ATTR_DIR}="1"]`).forEach((el) => {
            if (el.hasAttribute(ATTR_PREV_DIR)) {
                const prev = el.getAttribute(ATTR_PREV_DIR);
                if (prev) el.setAttribute('dir', prev);
                else el.removeAttribute('dir');
                el.removeAttribute(ATTR_PREV_DIR);
            } else {
                el.removeAttribute('dir');
            }
            el.removeAttribute(ATTR_DIR);
        });
    }

    function extractPreLanguage(pre) {
        const marker = pre.querySelector('[data-language], code[class*="language-"]');
        if (!marker) return '';
        const attr = marker.getAttribute && marker.getAttribute('data-language');
        if (attr) return attr.trim().toLowerCase();
        const cls = typeof marker.className === 'string' ? marker.className : '';
        const m = cls.match(/language-([a-z0-9_-]+)/i);
        return m ? m[1].toLowerCase() : '';
    }

    function applyToInput(el, forceRTL) {
        if (!el || isOwnedNode(el) || (el.closest && el.closest(EXCLUDE_SELECTOR))) return;
        const raw = (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') ? el.value : el.textContent;
        const text = (raw || '').replace(INVISIBLE_RE, '').trim();
        if (!text) {
            setManagedDir(el, '');
            return;
        }
        const dir = forceRTL ? 'rtl' : (detectDirection(text) || 'ltr');
        setManagedDir(el, dir);
    }

    function applyToBlock(el, forceRTL) {
        if (!el || isOwnedNode(el) || (el.closest && el.closest(EXCLUDE_SELECTOR))) return;

        if (el.tagName === 'PRE') {
            const hasPreview = Boolean(el.querySelector && el.querySelector(PREVIEW_SELECTOR));
            const lang = extractPreLanguage(el);
            if (!hasPreview && !PROSE_LANGS.has(lang)) {
                setManagedDir(el, '');
                return;
            }
            const body = el.querySelector(`${PREVIEW_SELECTOR} :is(p, li, h1, h2, h3, h4, h5, h6, blockquote), .code-block, code`) || el;
            setManagedDir(el, isRtl(body.textContent) ? 'rtl' : '');
            return;
        }

        if (el.tagName === 'CODE' || (el.closest && el.closest('pre') && !el.closest(PREVIEW_SELECTOR))) {
            return;
        }
        if (el.closest && el.closest('.md-table-host')) {
            setManagedDir(el, '');
            return;
        }

        if (forceRTL) {
            setManagedDir(el, 'rtl');
            return;
        }
        setManagedDir(el, detectDirection(el.textContent) || 'auto');
    }

    function applyToTable(table, forceRTL) {
        if (!table || isOwnedNode(table) || (table.closest && table.closest(EXCLUDE_SELECTOR))) return;
        if (forceRTL) {
            setManagedDir(table, 'rtl');
            return;
        }
        setManagedDir(table, detectDirection(table.textContent) || 'auto');
    }

    function collectMatching(scope, selector) {
        const list = [];
        if (scope && scope.nodeType === 1 && scope.matches && scope.matches(selector)) {
            list.push(scope);
        }
        if (scope && scope.querySelectorAll) {
            scope.querySelectorAll(selector).forEach((el) => list.push(el));
        }
        return list;
    }

    function applyDirection(root, forceRTL) {
        const scope = root && (root.nodeType === 1 || root.nodeType === 9) ? root : document;
        collectMatching(scope, INPUT_SELECTOR).forEach((el) => applyToInput(el, forceRTL));
        collectMatching(scope, PROSE_SELECTOR).forEach((el) => applyToBlock(el, forceRTL));
        collectMatching(scope, 'table').forEach((el) => applyToTable(el, forceRTL));
    }

    // Backwards-compatible alias.
    function updateDir(forceRTL) {
        applyDirection(document, forceRTL);
    }

    function resolveDirtyRoot(node) {
        if (!node || isOwnedNode(node)) return null;
        const el = node.nodeType === 1 ? node : node.parentElement;
        if (!el) return null;
        if (el.closest) {
            const enclosing = el.closest(`${PROSE_SELECTOR}, table, blockquote, ul, ol, ${INPUT_SELECTOR}`);
            if (enclosing && !isOwnedNode(enclosing)) return enclosing;
        }
        return el;
    }

    /**
     * Subscribes to DOM mutations and input events with incremental subtree scheduling
     * via requestAnimationFrame + throttle to stay responsive during fast AI streaming.
     * Idempotent: calling again disconnects the previous observer before attaching.
     */
    function observe(getForceRTL, onTick, getIsEnabled) {
        if (typeof activeObserverCleanup === 'function') {
            activeObserverCleanup();
            activeObserverCleanup = null;
        }
        const dirtyRoots = new Set();
        let rafPending = false;
        let timer = null;
        let disposed = false;

        const checkEnabled = () => (typeof getIsEnabled === 'function' ? Boolean(getIsEnabled()) : true);

        const flush = () => {
            rafPending = false;
            timer = null;
            if (disposed) return;
            if (!checkEnabled()) {
                dirtyRoots.clear();
            } else {
                const forceRTL = Boolean(getForceRTL());
                if (dirtyRoots.size > 32) {
                    dirtyRoots.clear();
                    applyDirection(document, forceRTL);
                } else if (dirtyRoots.size > 0) {
                    const batch = Array.from(dirtyRoots);
                    dirtyRoots.clear();
                    const deduped = batch.filter((node) => {
                        if (!node || !node.isConnected) return false;
                        return !batch.some((other) => other !== node && other.contains && other.contains(node));
                    });
                    deduped.forEach((node) => applyDirection(node, forceRTL));
                }
            }
            if (typeof onTick === 'function') onTick();
        };

        const schedule = (target) => {
            if (disposed) return;
            const root = resolveDirtyRoot(target);
            if (!root) return;
            dirtyRoots.add(root);
            if (rafPending || timer) return;
            timer = setTimeout(() => {
                timer = null;
                if (disposed) return;
                if (typeof requestAnimationFrame === 'function') {
                    rafPending = true;
                    requestAnimationFrame(flush);
                } else {
                    flush();
                }
            }, 120);
        };

        const onInput = (e) => {
            if (disposed || !checkEnabled()) return;
            const target = e.target;
            if (!target || target.nodeType !== 1 || isOwnedNode(target)) return;
            if (target.matches && target.matches(INPUT_SELECTOR)) {
                applyToInput(target, Boolean(getForceRTL()));
            }
            const ce = target.closest && target.closest('[contenteditable="true"]');
            if (ce && !isOwnedNode(ce)) {
                applyToInput(ce, Boolean(getForceRTL()));
            }
        };

        const onFocusIn = (e) => {
            if (disposed || !checkEnabled()) return;
            schedule(e.target);
        };

        const observer = new MutationObserver((mutations) => {
            if (disposed) return;
            for (let i = 0; i < mutations.length; i++) {
                const m = mutations[i];
                if (isOwnedNode(m.target)) continue;
                if (m.type === 'characterData') {
                    schedule(m.target);
                } else {
                    if (m.addedNodes && m.addedNodes.length > 0) {
                        for (let j = 0; j < m.addedNodes.length; j++) {
                            const n = m.addedNodes[j];
                            if (!isOwnedNode(n)) {
                                schedule(n.nodeType === 1 ? n : m.target);
                            }
                        }
                    }
                    if (m.removedNodes && m.removedNodes.length > 0) {
                        schedule(m.target);
                    }
                }
            }
        });

        document.body.addEventListener('input', onInput, { capture: true });
        document.body.addEventListener('focusin', onFocusIn, { capture: true });
        observer.observe(document.body, { childList: true, subtree: true, characterData: true });

        const cleanup = () => {
            if (disposed) return;
            disposed = true;
            if (timer) {
                clearTimeout(timer);
                timer = null;
            }
            observer.disconnect();
            document.body.removeEventListener('input', onInput, { capture: true });
            document.body.removeEventListener('focusin', onFocusIn, { capture: true });
            dirtyRoots.clear();
            if (activeObserverCleanup === cleanup) activeObserverCleanup = null;
        };
        activeObserverCleanup = cleanup;
        return cleanup;
    }

    function bindShortcut(fn) {
        if (typeof activeShortcutCleanup === 'function') {
            activeShortcutCleanup();
            activeShortcutCleanup = null;
        }
        const onKeyDown = (e) => {
            if (!(e.altKey && !e.metaKey && !e.ctrlKey && !e.shiftKey && e.code === 'KeyR')) return;
            const target = e.target;
            if (target && target.nodeType === 1) {
                if (target.closest && target.closest('.find-widget, .monaco-editor')) return;
                const tag = target.tagName;
                if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable) return;
            }
            e.preventDefault();
            fn();
        };
        document.addEventListener('keydown', onKeyDown);
        const cleanup = () => {
            document.removeEventListener('keydown', onKeyDown);
            if (activeShortcutCleanup === cleanup) activeShortcutCleanup = null;
        };
        activeShortcutCleanup = cleanup;
        return cleanup;
    }

    function buildCSS(state, fontBase64) {
        if (!state || !state.isRTL) return '';
        const safe = sanitizeConfig(state);

        const rtlRange = 'U+0590-05FF, U+0600-06FF, U+0750-077F, U+08A0-08FF, U+FB1D-FDFF, U+FE70-FEFF, U+200C-200F';
        const embeddedFace = fontBase64 ? `
            @font-face {
                font-family: 'AgyVazirmatn';
                src: url(data:font/woff2;base64,${fontBase64}) format('woff2');
                font-weight: 100 900;
                font-style: normal;
                font-display: swap;
                unicode-range: ${rtlRange};
            }
        ` : '';

        let customFace = '';
        let rtlFamily = fontBase64 ? "'AgyVazirmatn'" : "'Vazirmatn'";
        if (safe.faFont) {
            const base = safe.faFont.replace(/[-\s]?Regular$/i, '');
            rtlFamily = fontBase64 ? "'AgyCustomRtl', 'AgyVazirmatn'" : "'AgyCustomRtl'";
            customFace = `
                @font-face {
                    font-family: 'AgyCustomRtl';
                    src: local('${safe.faFont}'), local('${base}');
                    font-weight: 400;
                    unicode-range: ${rtlRange};
                }
                @font-face {
                    font-family: 'AgyCustomRtl';
                    src: local('${base} Bold'), local('${base}-Bold'), local('${base}Bold');
                    font-weight: 700;
                    unicode-range: ${rtlRange};
                }
            `;
        }

        const enFamily = safe.enFont ? `'${safe.enFont}', ui-sans-serif, system-ui, sans-serif` : 'ui-sans-serif, system-ui, sans-serif';
        const fontStack = `${rtlFamily}, ${enFamily}, "Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji"`;
        const codeFontDecl = safe.codeFont
            ? `font-family: '${safe.codeFont}', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace !important;`
            : '';

        const forceBlock = safe.forceRTL ? `
            .prose > *:not(pre):not(code):not(.md-table-host),
            [data-testid="chat-message"] > *:not(pre):not(code):not(.md-table-host),
            .markdown-body > *:not(pre):not(code):not(.md-table-host),
            .leading-relaxed > *:not(pre):not(code):not(.md-table-host),
            [data-testid="user-input-step"],
            [data-testid="user-input-step"] > *:not(pre):not(code):not(.md-table-host),
            [data-testid="conversation-view"] > *:not(pre):not(code):not(.md-table-host),
            div:has(> [role="radiogroup"]),
            label[for^="ask-opt-"] {
                direction: rtl !important;
                text-align: right !important;
            }
        ` : '';

        return `
            ${embeddedFace}
            ${customFace}

            .prose, .markdown-body, [data-testid="chat-message"], [data-testid="user-input-step"],
            [data-testid="conversation-view"], .leading-relaxed,
            [contenteditable="true"], [contenteditable="true"] p,
            label[for^="ask-opt-"], textarea[data-testid="ask-question-writein"] {
                font-family: ${fontStack};
                font-size: ${safe.fs}px !important;
            }

            .prose :is(p, h1, h2, h3, h4, h5, h6, ul, ol, blockquote),
            .markdown-body :is(p, h1, h2, h3, h4, h5, h6, ul, ol, blockquote),
            [data-testid="chat-message"] :is(p, h1, h2, h3, h4, h5, h6, ul, ol, blockquote),
            [data-testid="user-input-step"] :is(p, h1, h2, h3, h4, h5, h6, ul, ol, blockquote),
            [data-testid="conversation-view"] :is(p, h1, h2, h3, h4, h5, h6, ul, ol, blockquote),
            label[for^="ask-opt-"], textarea[data-testid="ask-question-writein"] {
                unicode-bidi: plaintext;
                text-align: start;
            }

            label[for^="ask-opt-"][dir="rtl"] {
                direction: rtl;
                text-align: right;
            }

            ${forceBlock}

            ul[dir="rtl"], ol[dir="rtl"],
            [dir="rtl"] > ul, [dir="rtl"] > ol {
                padding-inline-start: 1.4rem !important;
                padding-inline-end: 0 !important;
            }

            .leading-relaxed,
            .prose :is(p, li), .markdown-body :is(p, li),
            [data-testid="chat-message"] :is(p, .leading-relaxed),
            [data-testid="user-input-step"], [data-testid="user-input-step"] div,
            [data-lexical-text="true"], [contenteditable="true"], [contenteditable="true"] p,
            label[for^="ask-opt-"], [data-testid="conversation-view"] p {
                line-height: ${safe.lh} !important;
            }

            [contenteditable="true"], [contenteditable="true"] p {
                unicode-bidi: plaintext !important;
                text-align: start !important;
            }
            [contenteditable="true"] [contenteditable="false"],
            [contenteditable="true"] [data-lexical-decorator="true"] {
                direction: ltr !important;
                text-align: left !important;
                unicode-bidi: isolate !important;
                display: inline-flex !important;
            }

            /* Keep table wrapper geometry neutral while aligning table content logically. */
            .md-table-host {
                direction: ltr !important;
                text-align: start !important;
            }
            table[dir="rtl"], .md-table-host table[dir="rtl"] {
                direction: rtl !important;
                text-align: right !important;
                unicode-bidi: isolate !important;
            }
            table[dir="rtl"] :is(th, td), .md-table-host table[dir="rtl"] :is(th, td) {
                text-align: right !important;
            }
            table[dir="ltr"] :is(th, td), .md-table-host table[dir="ltr"] :is(th, td) {
                text-align: left !important;
            }

            /* Keep reasoning/thinking UI, icon fonts, code, editors, terminals, diagrams & math strictly LTR. */
            .cursor-edit.text-secondary-foreground,
            .cursor-edit.text-secondary-foreground *,
            .mermaid, .mermaid *,
            .katex, .katex *, .katex-display, .katex-display *,
            mjx-container, mjx-container *, math, math *, .math, .math * {
                direction: ltr !important;
                unicode-bidi: isolate !important;
            }
            .katex-display, .math-block, mjx-container[display="true"] {
                display: block !important;
                text-align: center !important;
                max-width: 100% !important;
                overflow-x: auto !important;
                overflow-y: hidden !important;
                padding: 4px 0 !important;
            }

            .monaco-editor, .monaco-editor *,
            .monaco-diff-editor, .monaco-diff-editor *,
            .part.terminal, .part.terminal *,
            .terminal-wrapper, .terminal-wrapper *,
            .xterm, .xterm * {
                direction: ltr !important;
                text-align: left !important;
                unicode-bidi: normal !important;
            }

            pre:not([dir="rtl"]), pre:not([dir="rtl"]) *:not(.codicon):not([class*="codicon-"]):not(.google-symbols),
            code:not([dir="rtl"]), code:not([dir="rtl"]) *:not(.codicon):not([class*="codicon-"]):not(.google-symbols) {
                direction: ltr !important;
                text-align: left !important;
                unicode-bidi: normal !important;
                ${codeFontDecl}
            }

            pre[dir="rtl"] :is(.code-block, .code-block *, .code-line, .code-line *, .line-content, .line-content *, code, code *):not(.codicon):not([class*="codicon-"]):not(.google-symbols),
            code[dir="rtl"], code[dir="rtl"] *:not(.codicon):not([class*="codicon-"]):not(.google-symbols) {
                direction: rtl !important;
                text-align: right !important;
                unicode-bidi: normal !important;
                ${codeFontDecl}
            }

            .codicon, [class*="codicon-"] { font-family: codicon !important; }
            .google-symbols { font-family: "Google Symbols" !important; }
        `;
    }

    return { sanitizeConfig, detectDirection, isRtl, applyDirection, updateDir, clearManagedDirs, observe, bindShortcut, buildCSS };
})();
