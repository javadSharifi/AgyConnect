const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const assetsDir = path.join(__dirname, "../internal/rtl/assets");
const coreCode = fs.readFileSync(path.join(assetsDir, "rtl_core.js"), "utf8");
const uiCode = fs.readFileSync(path.join(assetsDir, "rtl_ui.js"), "utf8");
const appHookCode = fs.readFileSync(path.join(assetsDir, "app_hook.js"), "utf8");
const ideMainCode = fs.readFileSync(path.join(assetsDir, "ide_main.js"), "utf8");

function loadCore() {
  const ctx = vm.createContext({ window: {}, document: { body: null } });
  vm.runInContext(coreCode, ctx);
  return ctx.window.__agyRtlCore;
}

test("rtl_core detects Persian, Arabic, Hebrew, leading noise, and LTR scripts accurately", () => {
  const core = loadCore();
  assert.equal(core.isRtl("سلام دنیا"), true);
  assert.equal(core.isRtl("\u200Fمرحبا بالعالم"), true);
  assert.equal(core.isRtl("שלום עולם"), true);
  assert.equal(core.isRtl("https://example.com این لینک را ببین"), true);
  assert.equal(core.isRtl("@src/main.go فایل را بررسی کن"), true);
  assert.equal(core.isRtl("1. `foo` تست راست‌چین"), true);
  assert.equal(core.detectDirection("Hello سلام"), "ltr");
  assert.equal(core.detectDirection("Привет سلام"), "ltr");
  assert.equal(core.detectDirection("   12345  "), "");
  assert.equal(core.detectDirection(""), "");
  assert.equal(core.isRtl("   12345  "), false);
  assert.equal(core.isRtl(""), false);
});

test("rtl_core sanitizeConfig clamps ranges and blocks unsafe font names", () => {
  const core = loadCore();
  const safe = core.sanitizeConfig({
    isRTL: true,
    forceRTL: false,
    faFont: "Vazirmatn'; background:red;",
    enFont: "Inter",
    codeFont: "JetBrains Mono",
    lh: "9.5",
    fs: "99",
  });
  assert.equal(safe.faFont, "");
  assert.equal(safe.enFont, "Inter");
  assert.equal(safe.codeFont, "JetBrains Mono");
  assert.equal(safe.lh, "2.2");
  assert.equal(safe.fs, "24");

  const cssOff = core.buildCSS({ isRTL: false }, "AAA");
  assert.equal(cssOff, "");

  const cssOn = core.buildCSS({ isRTL: true, faFont: "", enFont: "Inter", lh: "1.7", fs: "15" }, "AAAA");
  assert.match(cssOn, /font-family: 'AgyVazirmatn'/);
  assert.match(cssOn, /font-size: 15px !important/);
  assert.match(cssOn, /line-height: 1\.7 !important/);
  assert.match(cssOn, /\.monaco-editor/);
});

test("injected JS assets parse cleanly without syntax errors", () => {
  const renderedUi = uiCode
    .replaceAll("__AGY_RTL_MODE__", () => "app")
    .replaceAll("__AGY_RTL_FONT_BASE64__", () => "")
    .replaceAll("__AGY_RTL_CONFIG__", () => "{}");
  assert.doesNotThrow(() => new vm.Script(renderedUi, { filename: "rtl_ui.js" }));

  const renderedHook = appHookCode
    .replaceAll("__AGY_RTL_CONFIG_PATH__", () => JSON.stringify("/tmp/rtl.json"))
    .replaceAll("__AGY_RTL_CORE__", () => JSON.stringify(coreCode))
    .replaceAll("__AGY_RTL_UI__", () => JSON.stringify(uiCode))
    .replaceAll("__AGY_RTL_LOAD_URL_CALL__", () => "void win.loadURL(url);");
  assert.doesNotThrow(() => new vm.Script(`(function(win, require, __dirname){${renderedHook}})`, { filename: "app_hook.js" }));

  assert.match(ideMainCode, /import \{ app \} from 'electron';/);
  assert.doesNotMatch(appHookCode, /devTools:\s*true/);
  assert.doesNotMatch(uiCode, /cachedStars|toastStage/);
});

const appCode = fs.readFileSync(path.join(__dirname, "dist/app.js"), "utf8");
const rtlAndBypassBlock = appCode.slice(
  appCode.indexOf("  function renderRTLBadge("),
  appCode.indexOf("  loadRTLStatus();")
);

function makeElement(id, initial = {}) {
  const classes = new Set(initial.classes || []);
  const attrs = new Map();
  const listeners = new Map();
  const el = {
    id,
    value: initial.value ?? "",
    checked: Boolean(initial.checked),
    disabled: Boolean(initial.disabled),
    textContent: initial.textContent ?? "",
    title: "",
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      toggle(c, on) {
        const next = on === undefined ? !classes.has(c) : Boolean(on);
        if (next) classes.add(c);
        else classes.delete(c);
        return next;
      },
      contains(c) { return classes.has(c); },
    },
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.get(k) ?? null; },
    addEventListener(ev, fn) {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    async dispatch(ev, extra = {}) {
      const event = { target: el, currentTarget: el, ...extra };
      for (const fn of listeners.get(ev) || []) {
        await fn(event);
      }
    },
    focus() { el._doc.activeElement = el; },
  };
  return el;
}

function createAppRTLHarness(fetchImpl, opts = {}) {
  const ids = [
    "rtl-app-badge", "rtl-app-path", "rtl-ide-badge", "rtl-ide-path",
    "rtl-modal-app-badge", "rtl-modal-ide-badge",
    "rtl-target-select", "rtl-modal-target",
    "btn-rtl-enable", "btn-rtl-disable", "btn-rtl-modal-enable", "btn-rtl-modal-disable",
    "btn-rtl-save-cfg", "btn-rtl-modal-save", "btn-rtl-refresh",
    "btn-dash-rtl-toggle", "btn-dash-rtl-text", "dash-rtl-hint", "btn-dash-rtl-settings",
    "rtl-note", "rtl-modal-note", "rtl-settings-modal", "btn-rtl-modal-close", "btn-rtl-modal-cancel",
    "sysproxy-bypass-select", "btn-sysproxy-bypass-refresh", "sysproxy-hint",
  ];
  for (const prefix of ["rtl-cfg", "rtl-modal"]) {
    for (const s of ["force", "autorepatch", "fs", "lh", "fa", "en", "code"]) {
      ids.push(`${prefix}-${s}`);
    }
  }
  const elements = new Map();
  const winListeners = new Map();
  const doc = {
    activeElement: null,
    getElementById(id) { return elements.get(id) || null; },
  };
  for (const id of ids) {
    const el = makeElement(id, {
      value: id.endsWith("-target") || id === "rtl-target-select" ? "auto" : "",
      classes: id === "rtl-settings-modal" ? ["hidden"] : [],
    });
    el._doc = doc;
    elements.set(id, el);
  }
  const toasts = [];
  let lang = opts.lang || "en";
  const dict = {
    "rtl.restartNote": () => lang === "fa" ? "دوباره باز کنید" : "Restart Antigravity.",
    "rtl.statusOutdated": () => "Update ready",
    "rtl.statusExternal": () => "External patch",
    "rtl.statusNotFound": () => "Not found",
    "rtl.statusPatched": () => "Patched",
    "rtl.statusUnpatched": () => "Not patched",
    "rtl.statusError": () => "Error",
    "rtl.upgrade": () => "Update Patch",
    "rtl.enable": () => "Enable RTL",
    "rtl.dashHint": () => "Default hint",
    "rtl.externalWarning": () => "External warning",
    "rtl.notWritable": () => "Not writable",
    "rtl.enabledToast": () => "Enabled",
    "rtl.restoredToast": () => "Restored",
    "rtl.savedToast": () => "Saved",
    "rtl.savedAdjustedToast": () => "Saved adjusted",
    "rtl.opFailed": (v) => `Failed: ${v?.err}`,
    "dash.proxy.toggleOn": () => "On",
    "dash.proxy.toggleOff": () => "Off",
    "dash.proxy.bypassIR": () => "Iran",
    "dash.proxy.bypassRU": () => "Russia",
    "dash.proxy.bypassCN": () => "China",
    "dash.proxy.bypassNone": () => "None",
    "dash.proxy.bypassStageGeoip": () => "IP rules",
    "dash.proxy.bypassStageGeosite": () => "domain rules",
    "dash.proxy.bypassStageValidating": () => "validating",
    "dash.proxy.bypassDownloading": (v) => `${v.region}|${v.stage}|${v.pct}%`,
    "dash.proxy.bypassDownloadingNoPct": (v) => `${v.region}|${v.stage}`,
    "dash.proxy.bypassValidating": (v) => `val:${v.region}`,
    "dash.proxy.bypassActive": (v) => `active:${v.region}:${v.size}`,
    "dash.proxy.bypassActiveWaitingVpn": (v) => `waiting:${v.region}:${v.size}`,
    "dash.proxy.bypassFailed": (v) => `dlfail:${v.err}`,
    "dash.proxy.bypassClearFailed": (v) => `clearfail:${v.err}`,
    "dash.proxy.bypassReloadFailed": (v) => `reloadfail:${v.err}`,
    "dash.proxy.bypassToastOn": (v) => `bypOn:${v.region}`,
    "dash.proxy.bypassToastOff": () => "bypOff",
    "dash.proxy.sysProxyHint": () => "sysHint",
  };
  const windowObj = {
    addEventListener(ev, fn) {
      if (!winListeners.has(ev)) winListeners.set(ev, []);
      winListeners.get(ev).push(fn);
    },
    async dispatch(ev) {
      for (const fn of winListeners.get(ev) || []) await fn();
    },
  };
  const apiSnippet = appCode.slice(appCode.indexOf("  async function api("), appCode.indexOf("  async function copyText("));
  const ctx = vm.createContext({
    window: windowObj,
    document: doc,
    AbortController,
    Date,
    console: { warn() {} },
    setTimeout: opts.setTimeout || ((fn) => 1),
    clearTimeout: opts.clearTimeout || (() => {}),
    apiToken: "",
    sessionExpiredNotified: false,
    fetch: fetchImpl,
    t: (key, vars) => (dict[key] ? dict[key](vars || {}) : key),
    toast: (msg, isErr) => toasts.push({ msg, isErr }),
    setLang(next) { lang = next; },
  });
  vm.runInContext(apiSnippet + "\n" + rtlAndBypassBlock, ctx);
  return { ctx, doc, elements, toasts, windowObj, setLang: (l) => { lang = l; } };
}

function jsonResp(status, body) {
  return { ok: status >= 200 && status < 300, status, text: async () => JSON.stringify(body) };
}

test("RTL toasts pass boolean isErr and repeated toggle never duplicates notes", async () => {
  const baseStatus = {
    any_detected: true,
    app: { detected: true, writable: true, patch_kind: "unpatched", has_backup: false, needs_upgrade: false },
    ide: { detected: false },
    config: { fs: "16", lh: "1.6" },
  };
  const patchedStatus = {
    any_detected: true,
    app: { detected: true, writable: true, patch_kind: "agyconnect", has_backup: true, needs_upgrade: true },
    ide: { detected: false },
    config: { fs: "16", lh: "1.6" },
  };
  let call = 0;
  const h = createAppRTLHarness(async (url) => {
    if (url === "/api/rtl/status") return jsonResp(200, call === 0 ? baseStatus : patchedStatus);
    if (url === "/api/rtl/enable") {
      call++;
      return jsonResp(200, { status: patchedStatus, needs_restart: true });
    }
    if (url === "/api/rtl/disable") {
      return jsonResp(200, { status: baseStatus, needs_restart: true });
    }
    if (url === "/api/rtl/config") {
      return jsonResp(200, { config: { fs: "24", lh: "1.6", faFont: "", enFont: "", codeFont: "" } });
    }
    return jsonResp(200, {});
  });
  await h.ctx.loadRTLStatus();
  const dashBtn = h.elements.get("btn-dash-rtl-toggle");
  await dashBtn.dispatch("click");
  assert.strictEqual(h.toasts[0].isErr, false);
  assert.equal(h.elements.get("rtl-note").textContent, "Restart Antigravity.");
  // restartNote must take precedence over needs_upgrade on dashboard hint
  assert.equal(h.elements.get("dash-rtl-hint").textContent, "Restart Antigravity.");

  // Refreshing and changing language preserve & re-translate restartNote without duplicating
  await h.ctx.loadRTLStatus();
  h.setLang("fa");
  await h.windowObj.dispatch("agy:lang-change");
  assert.equal(h.elements.get("rtl-note").textContent, "دوباره باز کنید");
  h.setLang("en");
  await h.windowObj.dispatch("agy:lang-change");

  // Second toggle (disable) must not compound notes
  await dashBtn.dispatch("click");
  assert.strictEqual(h.toasts[1].isErr, false);
  assert.equal(h.elements.get("rtl-note").textContent, "Restart Antigravity.");

  // Saving out-of-range fs reports adjusted toast and preserves restartNote
  h.elements.get("rtl-cfg-fs").value = "99";
  h.elements.get("rtl-cfg-lh").value = "1.6";
  await h.ctx.saveRTLConfigFromPrefix("rtl-cfg");
  assert.equal(h.toasts[2].msg, "Saved adjusted");
  assert.strictEqual(h.toasts[2].isErr, false);
  assert.equal(h.elements.get("rtl-note").textContent, "Restart Antigravity.");
});

test("RTL button states respect selected target, dirty forms, and HTTP 422 partial status", async () => {
  const status = {
    any_detected: true,
    app: { detected: true, writable: true, patch_kind: "legacy_external", has_backup: true, needs_upgrade: false },
    ide: { detected: true, writable: true, patch_kind: "agyconnect", has_backup: true, needs_upgrade: true },
    config: { fs: "16", lh: "1.6" },
  };
  const after422 = {
    ...status,
    ide: { detected: true, writable: true, patch_kind: "agyconnect", has_backup: true, needs_upgrade: false },
  };
  const h = createAppRTLHarness(async (url) => {
    if (url === "/api/rtl/enable") {
      return jsonResp(422, { error: "app skipped", status: after422, needs_restart: true });
    }
    return jsonResp(200, status);
  });
  h.ctx.renderRTLStatus(status, "");

  // Target = app (legacy_external) -> disabled
  const sel = h.elements.get("rtl-target-select");
  sel.value = "app";
  await sel.dispatch("change");
  assert.equal(h.elements.get("btn-rtl-enable").disabled, true);
  assert.equal(h.elements.get("btn-rtl-disable").disabled, true);

  // Target = ide (agyconnect, needs_upgrade, has_backup) -> enabled with Update Patch
  sel.value = "ide";
  await sel.dispatch("change");
  assert.equal(h.elements.get("btn-rtl-enable").disabled, false);
  assert.equal(h.elements.get("btn-rtl-enable").textContent, "Update Patch");
  assert.equal(h.elements.get("btn-rtl-disable").disabled, false);

  // Modal select is independent
  h.elements.get("rtl-modal-target").value = "app";
  await h.elements.get("rtl-modal-target").dispatch("change");
  assert.equal(h.elements.get("btn-rtl-modal-enable").disabled, true);

  // Dirty form input is not overwritten on status re-render
  h.elements.get("rtl-cfg-fs").value = "20";
  await h.elements.get("rtl-cfg-fs").dispatch("input");
  h.ctx.renderRTLStatus(status, "");
  assert.equal(h.elements.get("rtl-cfg-fs").value, "20");

  // HTTP 422 still updates status and shows restartNote + boolean error toast
  await h.ctx.runRTLEnable("ide");
  assert.strictEqual(h.toasts.at(-1).isErr, true);
  assert.equal(h.elements.get("rtl-note").textContent, "Restart Antigravity. External warning");
  assert.equal(h.elements.get("btn-rtl-enable").textContent, "Enable RTL");
});

test("bypass UI aborts stale status fetch, locks select, localizes stages, and surfaces reload_error", async () => {
  let resolveOldStatus;
  let statusSignal;
  const h = createAppRTLHarness(async (url, opts) => {
    if (url === "/api/bypass/status") {
      statusSignal = opts?.signal;
      return new Promise((resolve) => { resolveOldStatus = resolve; });
    }
    if (url === "/api/bypass/set") {
      const body = JSON.parse(opts.body);
      if (!body.region) return jsonResp(500, { error: "disk busy" });
      return jsonResp(200, {
        region: "ir",
        active: true,
        total_size: 2048,
        reload_error: "xray reload failed",
        download: { active: false, stage: "done", region: "ir" },
      });
    }
    return jsonResp(200, {});
  });

  const staleLoad = h.ctx.loadBypassStatus();
  const applyOp = h.ctx.applyBypassRegion("ir");
  assert.equal(statusSignal?.aborted, true);
  // While applyOp is in flight, renderBypassStatus must not snap select value back
  const sel = h.elements.get("sysproxy-bypass-select");
  sel.value = "ir";
  h.ctx.renderBypassStatus({ region: "", download: { active: false } });
  assert.equal(sel.value, "ir");
  assert.equal(sel.disabled, true);

  await applyOp;
  resolveOldStatus(jsonResp(200, { region: "ru", active: true, download: { active: false } }));
  await staleLoad;
  assert.equal(sel.value, "ir");
  assert.equal(h.toasts.some((x) => x.msg === "reloadfail:xray reload failed" && x.isErr === true), true);

  // Stage label localization
  h.ctx.renderBypassStatus({ region: "ir", download: { active: true, region: "ir", stage: "geosite", total_bytes: 100, percent: 50 } });
  assert.equal(h.elements.get("sysproxy-hint").textContent, "Iran|domain rules|50%");

  // Clearing failure uses bypassClearFailed
  const clearOp = h.ctx.applyBypassRegion("");
  await new Promise((r) => setTimeout(r, 0));
  resolveOldStatus(jsonResp(200, { region: "ir", active: true, download: { active: false } }));
  await clearOp;
  assert.equal(h.toasts.some((x) => x.msg === "clearfail:disk busy" && x.isErr === true), true);
});
