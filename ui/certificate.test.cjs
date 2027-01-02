const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const app = fs.readFileSync(path.join(__dirname, "dist/app.js"), "utf8");

test("certificate alerts persist, notify once with accurate severity, allow info dismiss, and clear after recovery", () => {
  const sent = [];
  const attrs = {};
  const banner = {
    hidden: true,
    textContent: "",
    className: "",
    dataset: {},
    children: [],
    replaceChildren(...nodes) {
      this.children = nodes;
      this.textContent = nodes.map((n) => n.textContent || "").join("");
    },
  };
  const makeNode = (tag) => ({
    tag,
    className: "",
    textContent: "",
    type: "",
    setAttribute(k, v) { attrs[k] = v; },
    addEventListener(ev, fn) { this[ev] = fn; },
  });
  const ctx = vm.createContext({
    document: { getElementById: () => banner, createElement: makeNode },
    window: {}, monitorState: {},
    t: key => key, sendAlertNotification: (...args) => sent.push(args),
  });
  vm.runInContext(app.slice(app.indexOf("  function evaluateStatusAlerts("),
    app.indexOf("  function evaluateIPAlerts(")), ctx);
  const issue = {proxy_healthy:true,diagnostics:[{name:"ca",ok:false,code:"CA_EXPIRED"}]};
  ctx.evaluateStatusAlerts(issue);
  ctx.evaluateStatusAlerts(issue);
  assert.equal(sent.length, 1);
  assert.strictEqual(sent[0][3], true);
  assert.equal(banner.hidden, false);
  assert.equal(banner.className, "dash-alert-banner is-error");
  assert.match(banner.textContent, /CA_EXPIRED/);
  assert.equal(banner.children.length, 1);

  ctx.evaluateStatusAlerts({proxy_healthy:true,diagnostics:[{name:"ca",ok:true,code:"LEAF_RENEWED"}]});
  assert.equal(sent.length, 2);
  assert.strictEqual(sent[1][3], false);
  assert.equal(banner.className, "dash-alert-banner is-info");
  assert.match(banner.textContent, /LEAF_RENEWED/);
  // Info recovery banner is dismissible and stays dismissed across polls
  assert.equal(banner.children.length, 2);
  banner.children[1].click();
  assert.equal(banner.hidden, true);
  ctx.evaluateStatusAlerts({proxy_healthy:true,diagnostics:[{name:"ca",ok:true,code:"LEAF_RENEWED"}]});
  assert.equal(banner.hidden, true);

  ctx.evaluateStatusAlerts({proxy_healthy:true,diagnostics:[{name:"ca",ok:true}]});
  assert.equal(banner.hidden, true);
});

test("every supported language explains certificate failure and automatic recovery", () => {
  const ctx = vm.createContext({window:{}, document:{addEventListener(){}}});
  vm.runInContext(fs.readFileSync(path.join(__dirname, "dist/i18n.js"), "utf8"), ctx);
  for (const [lang, dict] of Object.entries(ctx.window.AGY_I18N.DICT)) {
    for (const code of ["title","CA_EXPIRED","CA_NOT_YET_VALID","CA_MISSING","CA_RENEWED","CA_LEGACY","LEAF_FAILED","LEAF_RENEWED"]) {
      assert.ok(dict["cert." + code], lang + " lacks " + code);
    }
  }
});

test("opening the dashboard waits for live confirmation before replaying a certificate alert", () => {
  const sent = [];
  const cached = {proxy_healthy:true,diagnostics:[{name:"ca",ok:false,code:"LEAF_FAILED"}]};
  const ctx = vm.createContext({
    document: { getElementById: () => null }, window: {}, monitorState: {},
    t: key => key, sendAlertNotification: (...args) => sent.push(args),
    readSessionJSON: key => key === "agy_cache_status" ? cached : null,
    renderStatus: st => ctx.evaluateStatusAlerts(st), applyStarPromptLinks() {},
  });
  vm.runInContext(app.slice(app.indexOf("  function evaluateStatusAlerts("),
    app.indexOf("  function evaluateIPAlerts(")), ctx);
  vm.runInContext(app.slice(app.indexOf("  function hydrateFromCache()"),
    app.indexOf("  function shouldCheckUpdatesNow()")), ctx);
  ctx.hydrateFromCache();
  assert.equal(sent.length, 0);
  ctx.renderStatus(cached);
  assert.equal(sent.length, 1);
  assert.strictEqual(sent[0][3], true);
});

test("info-level certificate notice does not light up the alert bell dot", () => {
  const dotClasses = new Set(["hidden"]);
  const dot = {
    classList: {
      toggle(c, on) { on ? dotClasses.add(c) : dotClasses.delete(c); },
      contains(c) { return dotClasses.has(c); },
    },
  };
  const listEl = { innerHTML: "", querySelectorAll: () => [] };
  const ctx = vm.createContext({
    document: { getElementById: (id) => (id === "notif-dot" ? dot : (id === "notif-list" ? listEl : null)) },
    window: { __lastStatus: { proxy_healthy: true, diagnostics: [{ name: "ca", ok: true, code: "CA_RENEWED" }] } },
    t: (k) => k,
    esc: (s) => String(s),
    activateTab() {},
    quotaRefreshIssue: () => null,
    needsVerificationWarning: () => false,
  });
  vm.runInContext(app.slice(app.indexOf("  function certificateNotice("), app.indexOf("  function evaluateIPAlerts(")), ctx);
  vm.runInContext(app.slice(app.indexOf("  function collectActiveNotices()"), app.indexOf("  // Real Traffic Sparkline")), ctx);
  ctx.renderNotificationsPopover();
  assert.equal(dot.classList.contains("hidden"), true);
  assert.match(listEl.innerHTML, /notif-item is-info/);
});
