const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const app = fs.readFileSync(path.join(__dirname, "dist/app.js"), "utf8");
const coreBlock = app.slice(
  app.indexOf("  let quotaRefreshInFlight = false;"),
  app.indexOf("  function isDirectIPClean()")
);
const quotaBlock = app.slice(
  app.indexOf("  function quotaRefreshIssue(quota)"),
  app.indexOf("  function formatMB(bytes)")
);

function createQuotaHarness(api, activeTab = "accounts") {
  const elements = new Map();
  const makeEl = () => {
    const classes = new Set();
    return {
      disabled: false,
      textContent: "",
      innerHTML: "",
      dataset: {},
      classList: {
        add(c) { classes.add(c); },
        remove(c) { classes.delete(c); },
        toggle(c, on) { on ? classes.add(c) : classes.delete(c); },
        contains(c) { return classes.has(c); },
      },
      addEventListener(ev, fn) { this[ev] = fn; },
    };
  };
  const refreshBtn = makeEl();
  const refreshQuotaBtn = makeEl();
  elements.set("btn-refresh", refreshBtn);
  elements.set("btn-refresh-quota", refreshQuotaBtn);

  const document = {
    hidden: false,
    getElementById(id) {
      return elements.get(id) || null;
    },
    querySelector(sel) {
      if (sel === ".tab.active") return { dataset: { tab: activeTab } };
      return null;
    },
    querySelectorAll() {
      return [];
    },
  };

  const toasts = [];
  const renderedAccounts = [];
  const store = new Map([["agy_last_quota_at", String(Date.now())]]);
  const ctx = vm.createContext({
    api: async (url, opts) => {
      if (opts?.signal?.aborted) {
        const err = new Error("Aborted");
        err.name = "AbortError";
        throw err;
      }
      const res = await api(url, opts);
      if (opts?.signal?.aborted) {
        const err = new Error("Aborted");
        err.name = "AbortError";
        throw err;
      }
      return res;
    },
    document,
    window: {},
    Date,
    setInterval: () => 0,
    esc: (s) => String(s),
    t: (key, vars) => (vars ? `${key}:${JSON.stringify(vars)}` : key),
    toast: (msg, isErr) => toasts.push({ msg, isErr: Boolean(isErr) }),
    writeSessionJSON() {},
    renderStatus() {},
    renderPool() {},
    renderAccounts(data) { renderedAccounts.push(data); },
    refreshLogs() {},
    refreshTraffic() {},
    sessionStorage: {
      getItem(k) { return store.has(k) ? store.get(k) : null; },
      setItem(k, v) { store.set(k, String(v)); },
    },
  });
  vm.runInContext(coreBlock + "\n" + quotaBlock, ctx);
  return { ctx, toasts, renderedAccounts, refreshBtn, refreshQuotaBtn };
}

test("explicit refreshAll on accounts tab forces live quota fetch bypassing 45s throttle", async () => {
  const calls = [];
  const h = createQuotaHarness(async (url, opts) => {
    calls.push({ url, body: opts?.body ? JSON.parse(opts.body) : null });
    if (url === "/api/status") return {};
    if (url === "/api/vpn/pool") return {};
    if (url === "/api/accounts") {
      return {
        active: { signed_in: true, profile_name: "work", email: "work@example.com" },
        accounts: [{
          name: "work",
          email: "work@example.com",
          active: true,
          quota: { observed_at: "2026-12-15T00:00:00Z", groups: [{ id: "gemini", buckets: [{ window: "weekly", remaining_percent: 90 }] }] },
        }],
      };
    }
    if (url === "/api/accounts/quota") {
      return {
        active: { signed_in: true, profile_name: "work", email: "work@example.com" },
        accounts: [{
          name: "work",
          email: "work@example.com",
          active: true,
          quota: { observed_at: "2026-12-15T06:00:00Z", groups: [{ id: "gemini", buckets: [{ window: "weekly", remaining_percent: 45 }] }] },
        }],
      };
    }
    return {};
  }, "accounts");

  await h.ctx.refreshAll({ forceQuota: true });

  const quotaCall = calls.find((c) => c.url === "/api/accounts/quota");
  assert.ok(quotaCall, "expected /api/accounts/quota to be called even within 45s throttle");
  assert.deepEqual(quotaCall.body, { if_stale: false });
  const last = h.renderedAccounts[h.renderedAccounts.length - 1];
  assert.equal(last.accounts[0].quota.groups[0].buckets[0].remaining_percent, 45);
});

test("Refresh Credits button preserves unsaved active quota and reports deferred active account", async () => {
  const calls = [];
  const h = createQuotaHarness(async (url) => {
    calls.push(url);
    if (url === "/api/accounts/quota") {
      return {
        active: {
          signed_in: true,
          email: "unsaved@example.com",
          fingerprint: "fp-unsaved",
          quota: {
            observed_at: "2026-12-15T06:00:00Z",
            groups: [{ id: "gemini", buckets: [{ window: "weekly", remaining_percent: 60 }] }],
          },
        },
        accounts: [{
          name: "active",
          email: "active@example.com",
          active: true,
          quota: {
            observed_at: "2026-12-15T04:00:00Z",
            refresh_error: "OAuth refresh deferred while Antigravity is running or changing accounts",
            groups: [{ id: "gemini", buckets: [{ window: "weekly", remaining_percent: 80 }] }],
          },
        }],
      };
    }
    return {};
  }, "accounts");

  await h.refreshQuotaBtn.click();

  assert.equal(calls.includes("/api/accounts"), false, "should not overwrite quota response with cached /api/accounts");
  const last = h.renderedAccounts[h.renderedAccounts.length - 1];
  assert.equal(last.active.quota.groups[0].buckets[0].remaining_percent, 60);
  assert.deepEqual(h.toasts, [{ msg: "acct.quotaPartialDeferred", isErr: true }]);

  const html = h.ctx.renderQuotaCell(last.accounts[0].quota);
  assert.match(html, /80%/);
  assert.match(html, /acct\.refreshDeferred/);
});

test("late manual quota response cannot undo a completed switch", async () => {
  let finish;
  const pending = new Promise(resolve => { finish = resolve; });
  let quotaCalls = 0;
  const h = createQuotaHarness(async (url, opts) => {
    if (url === "/api/accounts/quota") {
      quotaCalls++;
      if (quotaCalls === 1) return pending;
      return { active: { profile_name: "new" }, accounts: [] };
    }
    if (url === "/api/accounts") return { active: { profile_name: "new" }, accounts: [] };
    return {};
  });
  const refresh = h.refreshQuotaBtn.click();
  await h.ctx.switchAccountProfile("new");
  finish({ active: { profile_name: "old" }, accounts: [] });
  await refresh;
  assert.equal(h.renderedAccounts.at(-1).active.profile_name, "new");
  assert.equal(h.refreshQuotaBtn.disabled, false);
  assert.equal(h.toasts.length, 1);
});

test("dashboard marks cached quota after a refresh failure", () => {
  const h = createQuotaHarness(async () => ({}));
  const html = h.ctx.renderDashQuotaPills({
    refresh_error: "timeout",
    groups: [{id: "gemini", buckets: [{window: "weekly", remaining_percent: 66}]}],
  });
  assert.match(html, /66%/);
  assert.match(html, /acct\.cachedRefreshFailed/);
});

test("stale GET /api/accounts response cannot undo a completed switch", async () => {
  let resolveOldAccounts;
  const oldAccountsPromise = new Promise((resolve) => { resolveOldAccounts = resolve; });
  let acctCall = 0;
  const h = createQuotaHarness(async (url) => {
    if (url === "/api/accounts") {
      acctCall++;
      if (acctCall === 1) return oldAccountsPromise;
      return {
        state_revision: 5,
        active: { signed_in: true, profile_name: "acct-b", email: "b@example.com" },
        accounts: [{ name: "acct-b", active: true }],
      };
    }
    if (url === "/api/accounts/switch") {
      return { switched_to: "acct-b", status: "verified", state_revision: 5 };
    }
    if (url === "/api/accounts/quota") {
      return {
        state_revision: 6,
        active: { signed_in: true, profile_name: "acct-b", email: "b@example.com" },
        accounts: [{ name: "acct-b", active: true }],
      };
    }
    return {};
  });

  const slowRefresh = h.ctx.refreshAll({ skipQuota: true });
  await h.ctx.switchAccountProfile("acct-b");
  resolveOldAccounts({
    state_revision: 2,
    active: { signed_in: true, profile_name: "acct-a", email: "a@example.com" },
    accounts: [{ name: "acct-a", active: true }],
  });
  await slowRefresh;
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(h.renderedAccounts.at(-1).active.profile_name, "acct-b");
});

test("successful switch triggers an immediate post-switch quota refresh bypassing throttle", async () => {
  const quotaCalls = [];
  const h = createQuotaHarness(async (url, opts) => {
    if (url === "/api/accounts/switch") {
      return { switched_to: "acct-b", status: "verified", state_revision: 3 };
    }
    if (url === "/api/accounts") {
      return {
        state_revision: 3,
        active: { signed_in: true, profile_name: "acct-b", email: "b@example.com" },
        accounts: [{ name: "acct-b", active: true }],
      };
    }
    if (url === "/api/accounts/quota") {
      quotaCalls.push(opts?.body ? JSON.parse(opts.body) : {});
      return {
        state_revision: 4,
        active: { signed_in: true, profile_name: "acct-b", email: "b@example.com" },
        accounts: [{ name: "acct-b", active: true, quota: { groups: [{ id: "gemini", buckets: [{ window: "weekly", remaining_percent: 55 }] }] } }],
      };
    }
    return {};
  });

  await h.ctx.switchAccountProfile("acct-b");
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(quotaCalls.length, 1, "expected immediate post-switch quota refresh");
  assert.equal(quotaCalls[0].name, "acct-b");
});

test("empty quota response does not show success notification", () => {
  const h = createQuotaHarness(async () => ({}));
  h.ctx.notifyQuotaRefreshOutcome({ accounts: [] });
  assert.equal(h.toasts.length, 1);
  assert.equal(h.toasts[0].msg, "acct.quotaEmpty");
  assert.equal(h.toasts[0].isErr, true);
});

test("synthetic buckets and unavailable pools never display fabricated 100%", () => {
  const h = createQuotaHarness(async () => ({}));
  const quota = {
    groups: [{
      id: "third_party",
      buckets: [{ id: "3p-weekly", window: "weekly", remaining_percent: 100, synthetic: true }],
    }],
    unavailable_pools: ["argon"],
  };
  const cell = h.ctx.renderQuotaCell(quota);
  const pills = h.ctx.renderDashQuotaPills(quota);
  const badges = h.ctx.renderQuotaBadges(quota);
  for (const html of [cell, pills, badges]) {
    assert.doesNotMatch(html, /100%/);
    assert.match(html, /acct\.quotaUnavailable/);
  }
});

test("identity conflict renders conflict message instead of close-Antigravity deferred hint", () => {
  const h = createQuotaHarness(async () => ({}));
  const quota = {
    identity_conflict: true,
    error: "multiple emails across stores: [a@example.com b@example.com]",
  };
  const html = h.ctx.renderQuotaCell(quota);
  assert.match(html, /acct\.quotaConflict/);
  assert.doesNotMatch(html, /acct\.refreshDeferred/);
});

test("failed launch or mismatch does not refresh the target", async () => {
  for (const status of ["launch_failed", "app_exited", "post_launch_mismatch"]) {
    let calls = 0;
    const h = createQuotaHarness(async url => {
      if (url === "/api/accounts/switch") return { status };
      if (url === "/api/accounts/quota") calls++;
      return {};
    });
    await h.ctx.switchAccountProfile("new");
    assert.equal(calls, 0, status);
  }
});

test("late aborted quota cannot clear a newer request", async () => {
  const pending = [];
  const h = createQuotaHarness(async url => {
    if (url === "/api/accounts/quota") return new Promise(resolve => pending.push(resolve));
    if (url === "/api/accounts/switch") return { status: "verified" };
    return {};
  });
  h.ctx.AbortController = AbortController;
  const old = h.ctx.autoRefreshQuota(true);
  await h.ctx.switchAccountProfile("new");
  assert.equal(pending.length, 2);
  pending[0]({});
  await old;
  assert.equal(vm.runInContext("quotaRefreshInFlight", h.ctx), true);
  const latest = vm.runInContext("quotaRefreshPromise", h.ctx);
  pending[1]({});
  await latest;
  assert.equal(vm.runInContext("quotaRefreshInFlight", h.ctx), false);
});

test("switch cancels a single-account quota request", async () => {
  let signal, finish;
  const h = createQuotaHarness(async (url, opts) => {
    if (url === "/api/accounts/quota") {
      signal = opts.signal;
      return new Promise(resolve => { finish = resolve; });
    }
    if (url === "/api/accounts/switch") return { status: "launch_failed" };
    return {};
  });
  h.ctx.AbortController = AbortController;
  const old = h.ctx.refreshSingleAccountQuota("old");
  await h.ctx.switchAccountProfile("new");
  assert.equal(signal?.aborted, true);
  finish({});
  await old;
});

test("account mutations cancel bulk refresh, reject overlap and ignore stale snapshots", async () => {
  for (const action of ["save", "delete", "add/begin", "add/finish", "add/cancel"]) {
    let signal, finish;
    const posts = [];
    const h = createQuotaHarness(async (url, opts) => {
      if (url === "/api/accounts/quota") {
        signal = opts.signal;
        return new Promise(resolve => { finish = resolve; });
      }
      if (opts?.method === "POST") {
        posts.push(url);
        return { state_revision: 10 };
      }
      if (url === "/api/accounts") return { state_revision: 10, accounts: [{ name: "after-" + action }] };
      return {};
    });
    h.ctx.AbortController = AbortController;
    const old = h.refreshQuotaBtn.click();
    const path = "/api/accounts/" + action;
    const mutation = h.ctx.mutateAccount(path, {}, () => {});
    await h.ctx.switchAccountProfile("other");
    await mutation;
    assert.deepEqual(posts, [path]);
    assert.equal(signal.aborted, true);
    finish({ state_revision: 9, accounts: [{ name: "stale" }] });
    await old;
    assert.equal(h.renderedAccounts.length, 1);
    assert.equal(h.renderedAccounts[0].accounts[0].name, "after-" + action);
    assert.equal(h.refreshQuotaBtn.disabled, false);
  }
});

test("cached revision cannot suppress data from a restarted server", () => {
  const h = createQuotaHarness(async () => ({}));
  h.ctx.readSessionJSON = key => key === "agy_cache_accounts" ? { state_revision: 900, accounts: [] } : null;
  vm.runInContext(app.slice(app.indexOf("  function hydrateFromCache()"),
    app.indexOf("  function shouldCheckUpdatesNow()")), h.ctx);
  h.ctx.hydrateFromCache();
  h.ctx.applyAccountsSnapshot({ state_revision: 3, accounts: [{ name: "fresh" }] });
  assert.equal(h.renderedAccounts.at(-1).accounts[0].name, "fresh");
});

test("deferred quota retries just the active account and stops when the app renews", async () => {
  const timers = new Map();
  const calls = [];
  const h = createQuotaHarness(async (url, opts) => {
    if (url !== "/api/accounts/quota") return {};
    calls.push(JSON.parse(opts.body));
    const quota = calls.length === 1
      ? { refresh_deferred: true, error: "waiting for token" }
      : { groups: [{ buckets: [{ remaining_percent: 67 }] }] };
    return { active: { signed_in: true, profile_name: "work", quota }, accounts: [{ name: "work", quota }] };
  });
  h.ctx.setTimeout = fn => { timers.set(fn, fn); return fn; };
  h.ctx.clearTimeout = id => timers.delete(id);
  await h.refreshQuotaBtn.click();
  assert.equal(timers.size, 1);
  const retry = timers.keys().next().value;
  timers.delete(retry);
  await retry();
  assert.deepEqual(calls, [{}, { name: "work" }]);
  assert.equal(h.renderedAccounts.at(-1).active.quota.groups[0].buckets[0].remaining_percent, 67);
  assert.equal(timers.size, 0);
});

test("starting an account change cancels a pending quota retry", async () => {
  const timers = new Set();
  const h = createQuotaHarness(async url => {
    if (url === "/api/accounts/switch") return { status: "app_exited" };
    return {};
  });
  h.ctx.setTimeout = fn => { timers.add(fn); return fn; };
  h.ctx.clearTimeout = id => timers.delete(id);
  h.ctx.applyAccountsSnapshot({ active: { signed_in: true, profile_name: "old",
    quota: { refresh_deferred: true, refresh_error: "waiting" } } });
  assert.equal(timers.size, 1);
  await h.ctx.switchAccountProfile("new");
  assert.equal(timers.size, 0);
});

test("a late refreshAll cannot force quota after an unsuccessful switch", async () => {
  let finish, count = 0, quotas = 0;
  const h = createQuotaHarness(async url => {
    if (url === "/api/accounts" && ++count === 1) return new Promise(resolve => { finish = resolve; });
    if (url === "/api/accounts/switch") return { status: "launch_failed" };
    if (url === "/api/accounts/quota") quotas++;
    return {};
  });
  const slow = h.ctx.refreshAll({ forceQuota: true });
  await h.ctx.switchAccountProfile("new");
  finish({ accounts: [] });
  await slow;
  assert.equal(quotas, 0);
});

test("stale quota responses cannot display a false success or replace a newer snapshot", async () => {
  const h = createQuotaHarness(async () => ({
    state_revision: 0, active: { profile_name: "old" }, accounts: [{ name: "old", quota: {} }], quota: {},
  }));
  h.ctx.applyAccountsSnapshot({ state_revision: 10, active: { profile_name: "new" }, accounts: [] });
  await h.ctx.refreshSingleAccountQuota("old");
  await h.refreshQuotaBtn.click();
  assert.equal(h.renderedAccounts.at(-1).active.profile_name, "new");
  assert.equal(h.toasts.length, 0);
});

test("late list cannot undo a manual refresh of an unsaved account with the same revision", async () => {
  let finish;
  const h = createQuotaHarness(async url => {
    if (url === "/api/accounts") return new Promise(resolve => { finish = resolve; });
    if (url === "/api/accounts/quota") {
      return { state_revision: 4, active: { signed_in: true, fingerprint: "current", quota: { groups: [] } }, accounts: [] };
    }
    return {};
  });
  const slow = h.ctx.refreshAll({ skipQuota: true });
  await h.refreshQuotaBtn.click();
  finish({ state_revision: 4, active: { signed_in: true, fingerprint: "previous" }, accounts: [] });
  await slow;
  assert.equal(h.renderedAccounts.at(-1).active.fingerprint, "current");
});

test("single-account refresh with a newer revision survives bulk completion", async () => {
  const pending = [];
  const h = createQuotaHarness(async url => url === "/api/accounts/quota"
    ? new Promise(resolve => pending.push(resolve)) : {});
  const bulk = h.refreshQuotaBtn.click();
  const one = h.ctx.refreshSingleAccountQuota("work");
  pending[0]({ state_revision: 10, accounts: [{ name: "work", quota: { groups: [] } }] });
  await bulk;
  pending[1]({ state_revision: 11, accounts: [{ name: "work", quota: { groups: [] } }], quota: { groups: [] } });
  await one;
  assert.equal(h.renderedAccounts.at(-1).state_revision, 11);
});

test("late single refresh cannot replace an unsaved session at the same revision", async () => {
  let finish;
  const h = createQuotaHarness(async (url, opts) => {
    if (url !== "/api/accounts/quota") return {};
    if (JSON.parse(opts.body).name) return new Promise(resolve => { finish = resolve; });
    return { state_revision: 10, active: { signed_in: true, fingerprint: "current" }, accounts: [] };
  });
  const slow = h.ctx.refreshSingleAccountQuota("work");
  await h.refreshQuotaBtn.click();
  finish({ state_revision: 10, active: { signed_in: true, fingerprint: "old" }, accounts: [] });
  await slow;
  assert.equal(h.renderedAccounts.at(-1).active.fingerprint, "current");
});

test("active-quota-strip renders identity_conflict, refresh_error, refresh_deferred, and unavailable_pools without groups", () => {
  const stripClasses = new Set(["hidden"]);
  const strip = {
    innerHTML: "",
    classList: {
      toggle(c, on) { on ? stripClasses.add(c) : stripClasses.delete(c); },
      contains(c) { return stripClasses.has(c); },
    },
  };
  const h = createQuotaHarness(async () => ({}));
  const origGet = h.ctx.document.getElementById;
  h.ctx.document.getElementById = (id) => (id === "active-quota-strip" ? strip : origGet(id));
  // Run only the active quota strip snippet against each state
  const stripSnippet = app.slice(
    app.indexOf("    if (quotaStripEl) {"),
    app.indexOf("    if (footerDot) {")
  );
  const cases = [
    { quota: { identity_conflict: true, error: "mismatch", groups: [] }, expect: /acct\.quotaConflict/ },
    { quota: { refresh_error: "timeout", groups: [] }, expect: /acct\.cachedRefreshFailed/ },
    { quota: { refresh_deferred: true, groups: [] }, expect: /acct\.refreshDeferred/ },
    { quota: { unavailable_pools: ["argon"], groups: [] }, expect: /Argon/ },
  ];
  for (const tc of cases) {
    h.ctx.quotaStripEl = strip;
    h.ctx.isSignedIn = true;
    h.ctx.activeQuota = tc.quota;
    vm.runInContext(stripSnippet, h.ctx);
    assert.equal(strip.classList.contains("hidden"), false);
    assert.match(strip.innerHTML, tc.expect);
  }
  // Empty/non-numeric remaining_percent never produces NaN%
  const badges = h.ctx.renderQuotaBadges({
    groups: [{ id: "gemini", buckets: [{ window: "weekly", remaining_percent: "not-a-number", remaining_fraction: 0.25 }] }],
  });
  assert.doesNotMatch(badges, /NaN%/);
  assert.match(badges, /25%/);
});
