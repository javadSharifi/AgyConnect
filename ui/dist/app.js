(() => {
  const params = new URLSearchParams(window.location.search);
  let apiToken = params.get("token") || "";

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    if (apiToken) headers["X-Agy-Token"] = apiToken;
    const res = await fetch(path, Object.assign({}, opts, { headers, credentials: "same-origin" }));
    const text = await res.text();
    let data = {};
    try { data = JSON.parse(text); } catch { data = { raw: text }; }
    if (!res.ok) throw new Error(data.error || text || `HTTP ${res.status}`);
    return data;
  }

  async function copyText(text) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
  }

  function toast(msg, isErr = false) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.style.borderColor = isErr ? "var(--danger)" : "var(--primary)";
    el.classList.remove("hidden");
    setTimeout(() => el.classList.add("hidden"), 4500);
  }

  // Tabs
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
    });
  });

  async function refreshAll() {
    const refreshBtn = document.getElementById("btn-refresh");
    if (refreshBtn) {
      refreshBtn.classList.add("is-spinning");
      refreshBtn.disabled = true;
    }
    try {
      const [st, pool, accts] = await Promise.all([
        api("/api/status"),
        api("/api/vpn/pool"),
        api("/api/accounts"),
      ]);
      window.__lastStatus = st;
      window.__lastPool = pool;
      renderStatus(st);
      renderPool(pool);
      renderAccounts(accts);
    } catch (e) {
      toast("Refresh failed: " + e.message, true);
    } finally {
      if (refreshBtn) {
        refreshBtn.classList.remove("is-spinning");
        refreshBtn.disabled = false;
      }
    }
  }

  function renderStatus(st) {
    evaluateStatusAlerts(st);
    window.__xrayPath = st.xray_path || "";
    document.getElementById("version-badge").textContent = st.version || "v2";

    const proxyBadge = document.getElementById("dash-proxy-badge");
    const proxyStatusText = document.getElementById("dash-proxy-status-text");
    const proxyPortEl = document.getElementById("dash-proxy-port");
    const caCertEl = document.getElementById("dash-ca-cert");
    const agyPidsEl = document.getElementById("dash-agy-pids");

    if (proxyBadge) {
      proxyBadge.className = "dash-pill " + (st.proxy_healthy ? "is-primary" : "is-error");
    }
    if (proxyStatusText) {
      proxyStatusText.textContent = st.proxy_healthy ? "Running" : "Stopped";
    }
    if (proxyPortEl) {
      proxyPortEl.textContent = st.proxy_port ? String(st.proxy_port) : "-";
    }
    if (caCertEl) {
      caCertEl.textContent = st.ca_ready ? "Ready" : "Missing";
      caCertEl.className = "dash-metric-md " + (st.ca_ready ? "dash-text-primary" : "dash-text-error");
    }
    if (agyPidsEl) {
      const pidCount = (st.app_pids || []).length;
      agyPidsEl.textContent = `${pidCount} ${pidCount === 1 ? "PID" : "PIDs"}`;
    }

    const rt = st.vpn_runtime || {};
    const vpnState = st.vpn_state || {};
    const vpnBadge = document.getElementById("dash-vpn-badge");
    const vpnStatusText = document.getElementById("dash-vpn-status-text");
    const vpnBtn = document.getElementById("btn-dash-vpn-connect");
    const wizardBtn = document.getElementById("btn-start-wizard");
    const activeNodeEl = document.getElementById("dash-vpn-active-node");
    const exitOrgEl = document.getElementById("dash-exit-org");

    const vpnRunning = !!rt.running;
    const vpnEnabled = !!vpnState.enabled;
    const hasServers = Array.isArray(vpnState.servers) ? vpnState.servers.length > 0 : ((window.__lastPool?.servers || []).length > 0);
    window.__dashVpnRunning = vpnRunning || vpnEnabled;

    if (vpnBadge && vpnStatusText) {
      if (vpnRunning) {
        vpnBadge.className = "dash-pill is-primary";
        vpnStatusText.textContent = "Connected";
      } else if (vpnEnabled) {
        vpnBadge.className = "dash-pill is-secondary";
        vpnStatusText.textContent = rt.status || "Connecting...";
      } else if (rt.last_error) {
        vpnBadge.className = "dash-pill is-error";
        vpnStatusText.textContent = "Error";
      } else {
        vpnBadge.className = "dash-pill is-muted";
        vpnStatusText.textContent = "Disconnected";
      }
    }
    if (vpnBtn) {
      if (vpnRunning || vpnEnabled) {
        vpnBtn.textContent = "Disconnect VPN";
        vpnBtn.classList.remove("hidden");
      } else if (hasServers) {
        vpnBtn.textContent = "Connect Top Node";
        vpnBtn.classList.remove("hidden");
      } else {
        vpnBtn.classList.add("hidden");
      }
    }
    if (wizardBtn) {
      wizardBtn.classList.toggle("hidden", vpnRunning || vpnEnabled);
      wizardBtn.textContent = hasServers ? "Setup Wizard" : "Setup VPN Wizard";
    }
    if (activeNodeEl) {
      if (vpnRunning && rt.server_name) {
        const poolServers = window.__lastPool?.servers || vpnState.servers || [];
        const activeSrv = (rt.active_index >= 0 && rt.active_index < poolServers.length) ? poolServers[rt.active_index] : null;
        const meta = activeSrv ? [activeSrv.protocol, activeSrv.country_code, activeSrv.latency_ms ? `${activeSrv.latency_ms} ms` : ""].filter(Boolean).join(" · ") : "";
        activeNodeEl.textContent = meta ? `Connected: ${rt.server_name} (${meta})` : `Connected: ${rt.server_name}`;
        activeNodeEl.className = "dash-vpn-active-node";
      } else if (vpnEnabled && !vpnRunning) {
        activeNodeEl.textContent = "Connecting to VPN node...";
        activeNodeEl.className = "dash-vpn-active-node is-warn";
      } else {
        activeNodeEl.textContent = "";
        activeNodeEl.className = "dash-vpn-active-node hidden";
      }
    }
    if (exitOrgEl && !window.__lastExitOrg) {
      exitOrgEl.textContent = vpnRunning && rt.server_name
        ? `VPN Exit · Click Check IP to verify`
        : (rt.last_error ? `Error: ${rt.last_error}` : "Disconnected · Click Setup Wizard or Connect Top Node");
    }
    updateAlertBanner();

    const coreVer = document.getElementById("diag-core-version");
    const coreCA = document.getElementById("diag-core-ca");
    const coreChan = document.getElementById("diag-core-channel");
    const verStr = st.version || "v2";
    if (coreVer) coreVer.textContent = verStr;
    if (coreCA) {
      coreCA.textContent = st.ca_ready ? "Trusted" : "Missing";
      coreCA.className = "diag-metric-val " + (st.ca_ready ? "is-primary" : "is-bad");
    }
    if (coreChan) {
      coreChan.textContent = verStr.toLowerCase().includes("dev") ? "dev" : "stable";
    }

    const diagLabels = {
      proxy: "Local MITM Proxy",
      ca: "Root CA Certificate",
      antigravity_app: "Antigravity App",
      unlockers: "Conflicting Unlockers",
      xray: "Xray Core",
    };
    const diags = st.diagnostics || [];
    const diagBody = document.getElementById("diag-body");
    if (diagBody) {
      diagBody.innerHTML = diags.map((d) => {
        const label = diagLabels[d.name] || d.name;
        const summaryText = d.summary || (d.ok ? "OK" : (d.code || "FAIL"));
        return `<div class="diag-list-row">
          <div class="diag-list-left">
            <span class="diag-dot ${d.ok ? "is-ok" : "is-bad"}"></span>
            <span class="diag-list-name">${esc(label)}</span>
          </div>
          <span class="diag-list-summary">${esc(summaryText)}</span>
        </div>`;
      }).join("");
    }

    const allDiagOk = diags.length > 0 && diags.every((d) => d.ok);
    const diagDot = document.getElementById("diag-footer-dot");
    const diagFooter = document.getElementById("diag-footer-status");
    if (diagDot) {
      diagDot.classList.toggle("is-ok", allDiagOk);
      diagDot.classList.toggle("is-bad", diags.length > 0 && !allDiagOk);
    }
    if (diagFooter && !window.__diagProbeFooterSet) {
      diagFooter.textContent = allDiagOk
        ? "All diagnostics passed · Local services healthy"
        : "Some diagnostics need attention · Check items above";
    }

    const xrayBtn = document.getElementById("btn-install-xray");
    if (xrayBtn) xrayBtn.classList.toggle("hidden", !!st.xray_installed);
    const enBtn = document.getElementById("btn-proxy-enable");
    const disBtn = document.getElementById("btn-proxy-disable");
    if (enBtn) enBtn.classList.toggle("hidden", !!st.proxy_healthy);
    if (disBtn) disBtn.classList.toggle("hidden", !st.proxy_healthy);

    const sp = st.system_proxy || {};
    const spBtn = document.getElementById("btn-sysproxy-toggle");
    const spText = document.getElementById("btn-sysproxy-text");
    window.__sysProxyActive = !!sp.active;
    if (spBtn) {
      spBtn.classList.toggle("hidden", sp.supported === false);
      spBtn.classList.toggle("dash-btn-active", !!sp.active);
    }
    if (spText) {
      spText.textContent = sp.active ? "System Proxy: On" : "System Proxy: Off";
    }
  }

  let activeProtoFilter = "all";
  let dashProtoFilter = "all";
  let poolSearchQuery = "";

  function normalizeProto(proto) {
    const p = String(proto || "").trim().toLowerCase();
    if (p === "ss") return "shadowsocks";
    return p;
  }

  function formatSpeed(kbps) {
    if (!kbps) return "-";
    if (kbps >= 1024) return (kbps / 1024).toFixed(1) + " MB/s";
    return Math.round(kbps) + " KB/s";
  }

  function applyPoolFilters() {
    const rows = document.querySelectorAll("#vpn-pool-body tr[data-proto]");
    rows.forEach((row) => {
      const matchesProto = activeProtoFilter === "all" || row.dataset.proto === activeProtoFilter;
      const matchesSearch = !poolSearchQuery || row.textContent.toLowerCase().includes(poolSearchQuery);
      row.classList.toggle("hidden", !(matchesProto && matchesSearch));
    });
  }

  function applyDashPoolFilters() {
    const rows = document.querySelectorAll("#dash-vpn-pool-tbody tr[data-proto]");
    rows.forEach((row) => {
      const matchesProto = dashProtoFilter === "all" || row.dataset.proto === dashProtoFilter;
      row.classList.toggle("hidden", !matchesProto);
    });
  }

  function renderPool(pool) {
    const isOn = !!(pool.running || pool.enabled);
    const stBadge = document.getElementById("vpn-pool-status");
    if (stBadge) {
      stBadge.textContent = pool.running ? "Connected" : (pool.enabled ? (pool.status || "Connecting...") : "Disconnected");
      stBadge.className = "badge " + (pool.running ? "ok" : (pool.enabled ? "muted" : "bad"));
    }
    const conBtn = document.getElementById("btn-vpn-connect");
    const disBtn = document.getElementById("btn-vpn-disconnect");
    if (conBtn) conBtn.classList.toggle("hidden", isOn);
    if (disBtn) disBtn.classList.toggle("hidden", !isOn);

    const tbody = document.getElementById("vpn-pool-body");
    const servers = pool.servers || [];
    const activeIdx = pool.active_index ?? -1;
    const running = !!pool.running;

    const allFilterBtn = document.querySelector('.vpn-filter-btn[data-proto-filter="all"]');
    if (allFilterBtn) allFilterBtn.textContent = `All (${servers.length})`;

    if (!servers.length) {
      tbody.innerHTML = `<tr class="vpn-empty-row"><td colspan="8">No VPN nodes in pool. Run a scan above to populate nodes.</td></tr>`;
    } else {
      tbody.innerHTML = servers.map((s, i) => {
        const isActive = i === activeIdx && running;
        const state = isActive ? "Active" : (s.status || "ok");
        const protoRaw = s.protocol || "-";
        const protoNorm = normalizeProto(protoRaw);
        const cc = s.country_code || "-";
        const pingMs = Number(s.latency_ms || 0);
        const pingText = pingMs ? `${pingMs} ms` : "-";
        const pingClass = !pingMs ? "vpn-cell-outline" : (pingMs < 1000 ? "vpn-cell-primary" : "vpn-cell-secondary");
        const speedText = formatSpeed(s.speed_kbps);
        const speedClass = isActive && s.speed_kbps ? "vpn-cell-primary" : "";
        const stateClass = isActive ? "vpn-cell-primary" : "";
        return `<tr data-proto="${esc(protoNorm)}" class="${isActive ? "is-active-row" : ""}">
          <td class="vpn-num vpn-cell-outline">${i + 1}</td>
          <td class="vpn-cell-name">${esc(s.name || s.link)}</td>
          <td>${esc(protoRaw)}</td>
          <td class="${cc === "-" ? "vpn-cell-outline" : "vpn-cell-on"}">${esc(cc)}</td>
          <td class="vpn-num ${pingClass}">${esc(pingText)}</td>
          <td class="vpn-num ${speedClass}">${esc(speedText)}</td>
          <td class="${stateClass}">${esc(state)}</td>
          <td class="vpn-td-right">
            <div class="vpn-row-actions">
              <button type="button" class="vpn-btn-use ${isActive ? "is-active" : ""}" data-switch-idx="${i}">${isActive ? "Active" : "Use"}</button>
              <button type="button" class="vpn-btn-copy-icon" data-copy-link="${esc(s.link)}" title="Copy config link" aria-label="Copy config link">
                <svg class="vpn-btn-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                  <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                </svg>
              </button>
            </div>
          </td>
        </tr>`;
      }).join("");
    }

    const footerDot = document.getElementById("vpn-footer-dot");
    const footerStatus = document.getElementById("vpn-footer-status");
    const activeNode = (activeIdx >= 0 && activeIdx < servers.length) ? servers[activeIdx] : null;
    if (footerDot) footerDot.classList.toggle("is-active", !!(activeNode && running));
    if (footerStatus) {
      if (activeNode && running) {
        const name = activeNode.name || activeNode.link || "Node";
        const proto = activeNode.protocol || "-";
        const cc = activeNode.country_code || "-";
        const ping = activeNode.latency_ms ? `${activeNode.latency_ms} ms` : "-";
        footerStatus.textContent = `Active node: ${name} (${proto} · ${cc} · ${ping})`;
      } else {
        footerStatus.textContent = "No active VPN node — Disconnected";
      }
    }

    applyPoolFilters();

    tbody.querySelectorAll("[data-copy-link]").forEach((b) => {
      b.addEventListener("click", async () => {
        await copyText(b.dataset.copyLink);
        toast("Copied config link");
      });
    });
    tbody.querySelectorAll("[data-switch-idx]").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api("/api/vpn/switch", { method: "POST", body: JSON.stringify({ index: Number(b.dataset.switchIdx) }) });
          toast("Switched VPN server");
          refreshAll();
        } catch (e) { toast(e.message, true); }
      });
    });

    // Dashboard Minimal VPN Pool
    const dashCountEl = document.getElementById("dash-pool-count");
    if (dashCountEl && !dashCountEl.classList.contains("is-running")) {
      dashCountEl.textContent = `${servers.length} ${servers.length === 1 ? "node" : "nodes"} ready`;
    }
    const dashTbody = document.getElementById("dash-vpn-pool-tbody");
    if (dashTbody) {
      if (!servers.length) {
        dashTbody.innerHTML = `<tr class="dash-empty-row"><td colspan="4">No VPN nodes in pool. Click Scan to populate.</td></tr>`;
      } else {
        dashTbody.innerHTML = servers.map((s, i) => {
          const isActive = i === activeIdx && running;
          const protoRaw = s.protocol || "-";
          const protoNorm = normalizeProto(protoRaw);
          const pingMs = Number(s.latency_ms || 0);
          const pingText = pingMs ? `${pingMs} ms` : "-";
          const pingColor = !pingMs ? "#86948A" : (pingMs < 1000 ? "#4EDEA3" : "#FFB95F");
          return `<tr data-proto="${esc(protoNorm)}" class="${isActive ? "is-active-row" : ""}">
            <td class="dash-node-name" title="${esc(s.name || s.link)}">${esc(s.name || s.link)}</td>
            <td class="dash-node-proto">${esc(protoRaw)}</td>
            <td class="dash-node-ping" style="color:${pingColor}">${esc(pingText)}</td>
            <td class="dash-td-right">
              <button type="button" class="dash-use-btn ${isActive ? "is-active" : ""}" data-dash-switch-idx="${i}">${isActive ? "Active" : "Use"}</button>
            </td>
          </tr>`;
        }).join("");

        dashTbody.querySelectorAll("[data-dash-switch-idx]").forEach((b) => {
          b.addEventListener("click", async () => {
            try {
              await api("/api/vpn/switch", { method: "POST", body: JSON.stringify({ index: Number(b.dataset.dashSwitchIdx) }) });
              toast("Switched VPN server");
              refreshAll();
            } catch (e) { toast(e.message, true); }
          });
        });
      }
      applyDashPoolFilters();
    }
  }

  function renderAccounts(data) {
    const banner = document.getElementById("account-conflict-banner");
    const doc = data.doctor || {};
    if (doc.conflicts && doc.conflicts.length > 0) {
      banner.textContent = "Identity conflict: " + doc.conflicts.join("; ");
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }

    const accounts = data.accounts || [];
    const active = data.active || {};
    const activeAcct = accounts.find((a) => a.active);
    const displayName = active.profile_name || (activeAcct && activeAcct.name) || (active.email ? active.email.split("@")[0] : "");
    const displayEmail = active.email || (activeAcct && activeAcct.email) || "";
    const isSignedIn = Boolean(active.signed_in || displayName || displayEmail);

    const avatarEl = document.getElementById("active-avatar");
    const nameEl = document.getElementById("active-name");
    const emailEl = document.getElementById("active-email");
    const pillEl = document.getElementById("active-status-pill");
    const footerDot = document.getElementById("accounts-footer-dot");
    const footerStatus = document.getElementById("accounts-footer-status");
    const countEl = document.getElementById("accounts-count");

    if (avatarEl) {
      avatarEl.textContent = isSignedIn && displayName ? displayName.charAt(0).toUpperCase() : "-";
    }
    if (nameEl) {
      nameEl.textContent = isSignedIn ? (displayName || displayEmail || "Active Session") : "No active account";
    }
    if (emailEl) {
      emailEl.textContent = isSignedIn
        ? (displayEmail || "Active Antigravity session")
        : "Sign in inside Antigravity or switch to a saved profile";
    }
    if (pillEl) {
      pillEl.textContent = isSignedIn ? "Active" : "Inactive";
      pillEl.classList.toggle("is-active", isSignedIn);
    }
    if (footerDot) {
      footerDot.classList.toggle("is-active", isSignedIn);
    }
    if (footerStatus) {
      footerStatus.textContent = isSignedIn
        ? `Signed in as ${displayName || displayEmail} · Credentials stored locally`
        : "No active account · Credentials stored locally";
    }
    if (countEl) {
      countEl.textContent = `${accounts.length} ${accounts.length === 1 ? "profile" : "profiles"}`;
    }

    const dashAcctList = document.getElementById("dash-accounts-list");
    const dashAcctStatus = document.getElementById("dash-account-status");
    if (dashAcctStatus) {
      dashAcctStatus.textContent = isSignedIn
        ? `Signed in as ${displayName || displayEmail}`
        : "No active account";
    }
    if (dashAcctList) {
      if (accounts.length === 0) {
        dashAcctList.innerHTML = `<div class="dash-empty-acct">No saved accounts yet</div>`;
      } else {
        dashAcctList.innerHTML = accounts.map((a) => `<div class="dash-acct-row">
          <div class="dash-acct-info">
            <div class="dash-acct-name-row">
              <span class="dash-acct-name">${esc(a.name)}</span>
              ${a.active ? `<span class="dash-acct-active-tag">Active</span>` : ""}
            </div>
            <span class="dash-acct-email">${esc(a.email || "-")}</span>
          </div>
          <button type="button" class="dash-use-btn ${a.active ? "is-active" : ""}" data-dash-acct-switch="${esc(a.name)}">${a.active ? "Active" : "Switch"}</button>
        </div>`).join("");

        dashAcctList.querySelectorAll("[data-dash-acct-switch]").forEach((b) => {
          b.addEventListener("click", async () => {
            try {
              await api("/api/accounts/switch", { method: "POST", body: JSON.stringify({ name: b.dataset.dashAcctSwitch, restart: true }) });
              toast("Switched account to " + b.dataset.dashAcctSwitch);
              refreshAll();
            } catch (e) { toast(e.message, true); }
          });
        });
      }
    }

    const tbody = document.getElementById("accounts-body");
    if (accounts.length === 0) {
      tbody.innerHTML = `<tr class="acct-empty-row"><td colspan="5">No saved accounts yet</td></tr>`;
      return;
    }

    tbody.innerHTML = accounts.map((a) => `<tr>
      <td><span class="acct-cell-name">${esc(a.name)}</span></td>
      <td><span class="acct-cell-email">${esc(a.email || "-")}</span></td>
      <td><span class="acct-cell-saved">${esc(a.saved_at || "-")}</span></td>
      <td>
        <span class="acct-status-pill ${a.active ? "is-active" : ""}">${a.active ? "Active" : "Saved"}</span>
      </td>
      <td class="acct-td-right">
        <div class="acct-row-actions">
          <button type="button" class="acct-btn-switch ${a.active ? "is-active" : ""}" data-acct-switch="${esc(a.name)}">${a.active ? "Active" : "Switch"}</button>
          <button type="button" class="acct-btn-delete" data-acct-del="${esc(a.name)}">Delete</button>
        </div>
      </td>
    </tr>`).join("");

    tbody.querySelectorAll("[data-acct-switch]").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api("/api/accounts/switch", { method: "POST", body: JSON.stringify({ name: b.dataset.acctSwitch, restart: true }) });
          toast("Switched account to " + b.dataset.acctSwitch);
          refreshAll();
        } catch (e) { toast(e.message, true); }
      });
    });
    tbody.querySelectorAll("[data-acct-del]").forEach((b) => {
      b.addEventListener("click", async () => {
        try {
          await api("/api/accounts/delete", { method: "POST", body: JSON.stringify({ name: b.dataset.acctDel }) });
          toast("Deleted " + b.dataset.acctDel);
          refreshAll();
        } catch (e) { toast(e.message, true); }
      });
    });
  }

  // Event bindings
  document.getElementById("btn-refresh").addEventListener("click", refreshAll);
  document.getElementById("btn-shutdown").addEventListener("click", async () => {
    monitorState.userInitiatedShutdown = true;
    await api("/api/shutdown", { method: "POST" });
    toast("Shutting down...");
  });
  document.getElementById("btn-proxy-enable").addEventListener("click", async () => {
    try { await api("/api/proxy/enable", { method: "POST", body: JSON.stringify({ launch: false }) }); toast("Proxy enabled"); refreshAll(); } catch (e) { toast(e.message, true); }
  });
  document.getElementById("btn-proxy-disable").addEventListener("click", async () => {
    monitorState.userInitiatedProxyStop = true;
    try { await api("/api/proxy/disable", { method: "POST" }); toast("Proxy disabled"); refreshAll(); } catch (e) { monitorState.userInitiatedProxyStop = false; toast(e.message, true); }
  });
  const sysProxyBtn = document.getElementById("btn-sysproxy-toggle");
  if (sysProxyBtn) {
    sysProxyBtn.addEventListener("click", async () => {
      sysProxyBtn.disabled = true;
      try {
        if (window.__sysProxyActive) {
          await api("/api/system-proxy/disable", { method: "POST" });
          toast("System Proxy disabled");
        } else {
          await api("/api/system-proxy/enable", { method: "POST" });
          toast("System Proxy enabled — browser & system traffic routed via AgyConnect");
        }
        await refreshAll();
      } catch (e) {
        toast(e.message, true);
      } finally {
        sysProxyBtn.disabled = false;
      }
    });
  }
  document.getElementById("btn-app-launch").addEventListener("click", async () => {
    try { await api("/api/app/launch", { method: "POST" }); toast("Launched Antigravity"); refreshAll(); } catch (e) { toast(e.message, true); }
  });
  function renderIPReport(res) {
    const el = document.getElementById("ip-report");
    const diagBadge = document.getElementById("diag-probe-badge");
    const diagBadgeText = document.getElementById("diag-probe-badge-text");
    const diagGeo = document.getElementById("diag-probe-geo");
    const diagPills = document.getElementById("diag-probe-pills");
    const diagFooter = document.getElementById("diag-footer-status");
    const dashExitIp = document.getElementById("dash-exit-ip");
    const dashExitLat = document.getElementById("dash-exit-latency");
    const dashExitOrg = document.getElementById("dash-exit-org");
    const dashHealthDot = document.getElementById("dash-health-dot");
    const dashHealthText = document.getElementById("dash-health-text");
    const wizardBtn = document.getElementById("btn-start-wizard");

    window.__lastIPReport = res;
    evaluateIPAlerts(res);
    if (!res || res.error) {
      const errMsg = (res && res.error) || "Probe failed";
      if (el) el.innerHTML = `<span class="badge bad">Error</span> ${esc(errMsg)}`;
      if (diagBadge) diagBadge.className = "diag-status-pill is-bad";
      if (diagBadgeText) diagBadgeText.textContent = "Error";
      if (diagGeo) diagGeo.textContent = errMsg;
      if (diagPills) diagPills.innerHTML = "";
      if (dashHealthDot) dashHealthDot.className = "dash-health-dot is-err";
      if (dashHealthText) dashHealthText.textContent = `Endpoint probe failed: ${errMsg}`;
      if (wizardBtn) wizardBtn.classList.remove("hidden");
      updateAlertBanner();
      return;
    }
    const st = res.status || "error";
    if (wizardBtn) wizardBtn.classList.toggle("hidden", st === "ok");
    let badgeCls = "bad";
    let summary = "Connection failed — check your internet or enable Built-in VPN.";
    if (st === "ok") {
      badgeCls = "ok";
      summary = "Connected — Google & Antigravity endpoints are reachable.";
    } else if (st === "blocked") {
      summary = "Blocked (403 or restricted region) — enable Built-in VPN or switch server.";
    } else if (st === "reachable") {
      badgeCls = "muted";
      summary = "Partially reachable — Google responded, but Antigravity probes did not match.";
    }
    if (res.err) summary += ` (${res.err})`;

    const geo = res.geo || {};
    if (geo.ip) {
      window.__lastExitIP = `${geo.ip} (${geo.country_code || "-"})`;
      const exitEl = document.getElementById("dash-exit-ip");
      if (exitEl) exitEl.textContent = window.__lastExitIP;
    }
    const tags = [];
    if (geo.is_datacenter) tags.push("Datacenter");
    if (geo.is_ipv6) tags.push("IPv6");
    if (geo.is_restricted) tags.push("Restricted");
    const geoLine = geo.ip
      ? `${esc(geo.ip)} — ${esc(geo.country || geo.country_code || "Unknown")} (${esc(geo.country_code || "-")})${geo.org ? " · " + esc(geo.org) : ""}${tags.length ? " [" + esc(tags.join(", ")) + "]" : ""}`
      : "Unknown";

    const probes = res.probe_results || {};
    const expected = { "cloudcode-pa": 401, "daily-cloudcode-pa": 401, "daily-sandbox": 401, "ag-updater": 200 };
    const probeKeys = Object.keys(probes);
    let okCount = 0;
    const probeLine = probeKeys.map((k) => {
      const code = probes[k];
      const ok = expected[k] ? code === expected[k] : code < 500 && code !== 403;
      if (ok) okCount++;
      return `<span class="badge ${ok ? "ok" : "bad"}">${esc(k)}: ${esc(code)} ${ok ? "✓" : "✗"}</span>`;
    }).join(" ");

    if (el) {
      el.innerHTML =
        `<div><span class="badge ${badgeCls}">${esc(st.toUpperCase())}</span> <b>${esc(summary)}</b></div>` +
        `<div>Exit IP: <b>${geoLine}</b> · Latency: <b>${esc(res.latency_ms || 0)} ms</b></div>` +
        (probeLine ? `<div style="margin-top:6px">${probeLine}</div>` : "");
    }

    if (dashExitIp) {
      dashExitIp.textContent = geo.ip ? `${geo.ip} (${geo.country_code || "-"})` : "Unknown";
    }
    if (dashExitLat) {
      const lat = Number(res.latency_ms || 0);
      dashExitLat.textContent = lat ? `${lat} ms` : "-";
      dashExitLat.className = "dash-metric-md " + (lat && lat < 800 ? "dash-text-primary" : "dash-text-secondary");
    }
    if (dashExitOrg) {
      const modeLabel = window.__dashVpnRunning ? "VPN Exit" : "Direct Exit";
      const orgPart = geo.org || geo.country || "Unknown ISP";
      window.__lastExitOrg = `${orgPart} · ${modeLabel}`;
      dashExitOrg.textContent = window.__lastExitOrg;
    }
    if (dashHealthDot) {
      dashHealthDot.className = "dash-health-dot " + (st === "ok" ? "is-ok" : (st === "reachable" ? "is-warn" : "is-err"));
    }
    if (dashHealthText) {
      dashHealthText.textContent = probeKeys.length
        ? `Google & Antigravity endpoints ${st === "ok" ? "reachable" : st} (${okCount}/${probeKeys.length} OK)`
        : summary;
    }

    const allProbesOk = probeKeys.length > 0 && okCount === probeKeys.length;
    if (diagBadge) {
      diagBadge.className = "diag-status-pill " + (allProbesOk ? "is-ok" : "is-bad");
    }
    if (diagBadgeText) {
      diagBadgeText.textContent = probeKeys.length ? `${okCount}/${probeKeys.length} OK` : st.toUpperCase();
    }
    if (diagGeo) {
      diagGeo.textContent = geo.ip
        ? `${geo.ip} — ${geo.country || geo.country_code || "Unknown"} (${geo.country_code || "-"})${geo.org ? " · " + geo.org : ""} · ${res.latency_ms || 0} ms`
        : summary;
    }
    if (diagPills) {
      diagPills.innerHTML = probeKeys.map((k) => {
        const code = probes[k];
        const ok = expected[k] ? code === expected[k] : code < 500 && code !== 403;
        return `<span class="diag-probe-chip ${ok ? "is-ok" : "is-bad"}">${esc(k)}: ${esc(code)} ${ok ? "✓" : "✗"}</span>`;
      }).join("");
    }
    if (diagFooter && probeKeys.length) {
      window.__diagProbeFooterSet = true;
      diagFooter.textContent = `Probe completed · ${okCount}/${probeKeys.length} endpoints reachable (${res.latency_ms || 0} ms)`;
    }
    updateAlertBanner();
  }

  async function runEndpointProbe() {
    const out = document.getElementById("ip-report");
    const diagBadgeText = document.getElementById("diag-probe-badge-text");
    const diagGeo = document.getElementById("diag-probe-geo");
    if (out) out.textContent = "Probing...";
    if (diagBadgeText) diagBadgeText.textContent = "Probing...";
    if (diagGeo) diagGeo.textContent = "Probing Exit IP and Antigravity endpoints...";
    try {
      const res = await api("/api/ip/check", { method: "POST" });
      renderIPReport(res);
    } catch (e) {
      renderIPReport({ error: e.message });
    }
  }

  document.getElementById("btn-check-ip").addEventListener("click", runEndpointProbe);
  const reprobeBtn = document.getElementById("btn-reprobe");
  if (reprobeBtn) reprobeBtn.addEventListener("click", runEndpointProbe);
  const dashReprobeBtn = document.getElementById("btn-dash-reprobe");
  if (dashReprobeBtn) dashReprobeBtn.addEventListener("click", runEndpointProbe);

  const dashVpnBtn = document.getElementById("btn-dash-vpn-connect");
  if (dashVpnBtn) {
    dashVpnBtn.addEventListener("click", async () => {
      dashVpnBtn.disabled = true;
      const wasRunning = !!window.__dashVpnRunning;
      dashVpnBtn.textContent = wasRunning ? "Disconnecting..." : "Connecting...";
      try {
        if (wasRunning) {
          monitorState.userInitiatedVpnDisconnect = true;
          await api("/api/vpn/disconnect", { method: "POST" });
          toast("VPN disconnected");
        } else {
          await api("/api/vpn/connect", { method: "POST" });
          toast("VPN connecting to top node");
        }
        window.__lastExitOrg = "";
        await refreshAll();
      } catch (e) {
        monitorState.userInitiatedVpnDisconnect = false;
        toast(e.message, true);
      } finally {
        dashVpnBtn.disabled = false;
      }
    });
  }

  const dashScanMode = document.getElementById("dash-scan-mode");
  const dashScanInputWrap = document.getElementById("dash-scan-input-wrap");
  const dashScanInput = document.getElementById("dash-scan-input");
  const tabScanMode = document.getElementById("scan-mode");
  const tabScanInput = document.getElementById("scan-input");

  if (dashScanMode) {
    if (dashScanInputWrap) dashScanInputWrap.classList.toggle("hidden", dashScanMode.value !== "paste");
    dashScanMode.addEventListener("change", () => {
      const mode = dashScanMode.value;
      if (dashScanInputWrap) dashScanInputWrap.classList.toggle("hidden", mode !== "paste");
      if (tabScanMode) {
        tabScanMode.value = mode;
        tabScanMode.dispatchEvent(new Event("change"));
      }
      if (mode === "paste") {
        dashScanInput?.focus();
      }
    });
  }
  if (dashScanInput && tabScanInput) {
    dashScanInput.addEventListener("input", () => {
      tabScanInput.value = dashScanInput.value;
    });
    dashScanInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        document.getElementById("btn-dash-scan")?.click();
      }
    });
  }

  const dashAddAcctBtn = document.getElementById("btn-dash-add-account");
  if (dashAddAcctBtn) {
    dashAddAcctBtn.addEventListener("click", async () => {
      try {
        await api("/api/accounts/add/begin", { method: "POST" });
        document.getElementById("add-account-modal").classList.remove("hidden");
      } catch (e) { toast(e.message, true); }
    });
  }

  const dashScanBtn = document.getElementById("btn-dash-scan");
  if (dashScanBtn) {
    dashScanBtn.addEventListener("click", () => {
      const scanStopBtn = document.getElementById("btn-scan-stop");
      const scanStartBtn = document.getElementById("btn-scan-start");
      if (scanStopBtn && !scanStopBtn.classList.contains("hidden")) {
        scanStopBtn.click();
        return;
      }
      if (dashScanMode) {
        const mode = dashScanMode.value;
        if (tabScanMode) {
          tabScanMode.value = mode;
          tabScanMode.dispatchEvent(new Event("change"));
        }
        if (mode === "paste") {
          const val = (dashScanInput?.value || tabScanInput?.value || "").trim();
          if (!val) {
            toast("Paste a subscription URL or config links first", true);
            dashScanInput?.focus();
            return;
          }
          if (tabScanInput) tabScanInput.value = val;
        }
      }
      if (scanStartBtn) {
        scanStartBtn.click();
      }
    });
  }

  document.getElementById("scan-mode").addEventListener("change", (e) => {
    document.getElementById("scan-input").classList.toggle("hidden", e.target.value !== "paste");
    document.getElementById("scan-source").classList.toggle("hidden", e.target.value !== "free");
  });
  function updateScanProgress(state, done, total, okCount, errMsg) {
    const progressEl = document.getElementById("scan-progress");
    const barEl = document.getElementById("scan-progress-bar");
    const dashCountEl = document.getElementById("dash-pool-count");
    const dashScanText = document.getElementById("dash-scan-btn-text");
    const isRunning = state === "running";
    const isError = state === "error";
    const label = state ? (state.charAt(0).toUpperCase() + state.slice(1)) : "Idle";
    if (progressEl) {
      progressEl.textContent = isError && errMsg
        ? `Error: ${errMsg}`
        : (total ? `${label} · ${done}/${total} (${okCount || 0} ok)` : label);
      progressEl.classList.toggle("is-running", isRunning);
      progressEl.classList.toggle("is-error", isError);
    }
    if (dashCountEl) {
      dashCountEl.classList.toggle("is-running", isRunning);
      dashCountEl.classList.toggle("is-error", isError);
      if (isRunning) {
        dashCountEl.textContent = total ? `Scanning · ${done}/${total} (${okCount || 0} ok)` : "Scanning...";
      } else if (isError && errMsg) {
        dashCountEl.textContent = `Scan failed: ${errMsg}`;
      }
    }
    if (dashScanText) {
      dashScanText.textContent = isRunning ? "Stop" : "Scan";
    }
    if (barEl) {
      const pct = total > 0 ? Math.min(100, Math.max(0, Math.round((done / total) * 100))) : 0;
      barEl.style.width = `${pct}%`;
    }
  }

  let scanTimer = null;
  document.getElementById("btn-scan-start").addEventListener("click", async () => {
    try {
      const mode = document.getElementById("scan-mode").value;
      const source = document.getElementById("scan-source").value;
      const input = document.getElementById("scan-input").value;
      const antiDpi = document.getElementById("scan-antidpi").checked;
      const connect = document.getElementById("scan-connect").checked;
      await api("/api/vpn/scan", { method: "POST", body: JSON.stringify({ mode, source, input, anti_dpi: antiDpi, connect }) });
      toast("Scan started");
      document.getElementById("btn-scan-start").classList.add("hidden");
      document.getElementById("btn-scan-stop").classList.remove("hidden");
      updateScanProgress("running", 0, 0, 0);
      if (scanTimer) clearInterval(scanTimer);
      scanTimer = setInterval(async () => {
        try {
          const st = await api("/api/vpn/scan/status");
          updateScanProgress(st.state, st.done || 0, st.total || 0, st.ok_count || 0, st.error || "");
          if (st.state !== "running") {
            clearInterval(scanTimer);
            document.getElementById("btn-scan-stop").classList.add("hidden");
            document.getElementById("btn-scan-start").classList.remove("hidden");
            if (st.state === "error") {
              toast(st.error || "Scan failed", true);
            } else if (st.state === "done") {
              toast(`Scan finished · ${st.ok_count || 0} healthy node(s) found`);
            }
            await refreshAll();
            if (st.state === "error" && st.error) {
              const dashCountEl = document.getElementById("dash-pool-count");
              if (dashCountEl) {
                dashCountEl.classList.add("is-error");
                dashCountEl.textContent = `Scan failed: ${st.error}`;
              }
            }
          }
        } catch (pollErr) {
          clearInterval(scanTimer);
          document.getElementById("btn-scan-stop").classList.add("hidden");
          document.getElementById("btn-scan-start").classList.remove("hidden");
          toast("Scan status error: " + pollErr.message, true);
        }
      }, 1000);
    } catch (e) { toast(e.message, true); }
  });
  document.getElementById("btn-scan-stop").addEventListener("click", async () => {
    try {
      await api("/api/vpn/scan/stop", { method: "POST" });
      if (scanTimer) clearInterval(scanTimer);
      document.getElementById("btn-scan-stop").classList.add("hidden");
      document.getElementById("btn-scan-start").classList.remove("hidden");
      const progressEl = document.getElementById("scan-progress");
      if (progressEl) {
        progressEl.textContent = "Stopped";
        progressEl.classList.remove("is-running");
      }
      toast("Scan stopped");
      refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  document.querySelectorAll(".vpn-filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeProtoFilter = btn.dataset.protoFilter || "all";
      document.querySelectorAll(".vpn-filter-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      applyPoolFilters();
    });
  });

  const poolSearchInput = document.getElementById("input-pool-search");
  if (poolSearchInput) {
    poolSearchInput.addEventListener("input", (e) => {
      poolSearchQuery = (e.target.value || "").trim().toLowerCase();
      applyPoolFilters();
    });
  }

  const copyExclusionBtn = document.getElementById("btn-copy-exclusion");
  if (copyExclusionBtn) {
    copyExclusionBtn.addEventListener("click", async () => {
      const target = window.__xrayPath || "xray";
      await copyText(target);
      toast(`Copied exclusion path: ${target}`);
    });
  }
  document.getElementById("btn-vpn-connect").addEventListener("click", async () => {
    try { await api("/api/vpn/connect", { method: "POST" }); toast("VPN connecting"); refreshAll(); } catch (e) { toast(e.message, true); }
  });
  document.getElementById("btn-vpn-disconnect").addEventListener("click", async () => {
    const disBtn = document.getElementById("btn-vpn-disconnect");
    if (disBtn) {
      disBtn.disabled = true;
      disBtn.textContent = "Disconnecting...";
    }
    monitorState.userInitiatedVpnDisconnect = true;
    try {
      await api("/api/vpn/disconnect", { method: "POST" });
      toast("VPN disconnected");
      window.__lastExitOrg = "";
      await refreshAll();
    } catch (e) {
      monitorState.userInitiatedVpnDisconnect = false;
      toast(e.message, true);
    } finally {
      if (disBtn) {
        disBtn.disabled = false;
        disBtn.textContent = "Disconnect";
      }
    }
  });
  document.getElementById("btn-vpn-clear").addEventListener("click", async () => {
    try { await api("/api/vpn/clear", { method: "POST" }); toast("VPN pool cleared"); refreshAll(); } catch (e) { toast(e.message, true); }
  });

  document.getElementById("btn-account-save").addEventListener("click", async () => {
    try {
      const name = document.getElementById("save-account-name").value;
      await api("/api/accounts/save", { method: "POST", body: JSON.stringify({ name }) });
      toast("Saved current account");
      refreshAll();
    } catch (e) { toast(e.message, true); }
  });
  document.getElementById("btn-account-add").addEventListener("click", async () => {
    try {
      await api("/api/accounts/add/begin", { method: "POST" });
      document.getElementById("add-account-modal").classList.remove("hidden");
    } catch (e) { toast(e.message, true); }
  });
  document.getElementById("btn-add-finish").addEventListener("click", async () => {
    try {
      const name = document.getElementById("add-account-name").value;
      await api("/api/accounts/add/finish", { method: "POST", body: JSON.stringify({ name }) });
      document.getElementById("add-account-modal").classList.add("hidden");
      toast("Added new account");
      refreshAll();
    } catch (e) { toast(e.message, true); }
  });
  document.getElementById("btn-add-cancel").addEventListener("click", async () => {
    try {
      await api("/api/accounts/add/cancel", { method: "POST" });
      document.getElementById("add-account-modal").classList.add("hidden");
      toast("Restored previous account");
      refreshAll();
    } catch (e) { toast(e.message, true); }
  });

  document.getElementById("btn-install-xray").addEventListener("click", async () => {
    try { const r = await api("/api/xray/install", { method: "POST" }); toast("Installed Xray: " + r.path); refreshAll(); } catch (e) { toast(e.message, true); }
  });
  let latestUpdate = null;

  function renderUpdateResult(res, showRaw) {
    if (!res) return;
    latestUpdate = res;
    const outEl = document.getElementById("update-output");
    if (outEl && showRaw) {
      outEl.textContent = JSON.stringify(res, null, 2);
      outEl.classList.remove("hidden");
    }
    const applyBtn = document.getElementById("btn-apply-update");
    if (applyBtn) {
      applyBtn.classList.toggle("hidden", !res.update_available);
      applyBtn.textContent = res.staged ? "Install Update (Ready)" : "Apply Update";
    }
    const latestVer = res.latest || res.latest_version || "new";
    const currentVer = res.current || res.current_version || document.getElementById("diag-core-version")?.textContent || "latest";
    const badgeEl = document.getElementById("update-badge");
    if (badgeEl) {
      badgeEl.textContent = res.update_available
        ? (res.staged ? `Update ready (${latestVer})` : `Update available (${latestVer})`)
        : `Up to date (${currentVer})`;
      badgeEl.classList.toggle("is-warn", !!res.update_available);
    }
    const diagFooter = document.getElementById("diag-footer-status");
    if (diagFooter) {
      diagFooter.textContent = res.update_available
        ? (res.staged ? `Update ${latestVer} downloaded — ready to install` : `Update available: ${latestVer}`)
        : "No updates available · Running latest version";
    }
  }

  let stagingInProgress = false;
  async function stageUpdateInBackground(res) {
    if (!res || !res.update_available || !res.asset_url || res.staged || stagingInProgress) {
      return;
    }
    stagingInProgress = true;
    try {
      await api("/api/update/stage", { method: "POST", body: JSON.stringify(res) });
      res.staged = true;
      renderUpdateResult(res, false);
      toast(`Update ${res.latest || res.latest_version || "new"} downloaded in background — click Install Update!`);
    } catch (_) {
      // Non-fatal: user can still click Apply Update to retry download & install.
    } finally {
      stagingInProgress = false;
    }
  }

  async function checkForUpdatesOnStartup() {
    try {
      const res = await api("/api/update/check", { method: "POST" });
      renderUpdateResult(res, false);
      if (res && res.update_available) {
        if (res.staged) {
          toast(`Update ${res.latest || res.latest_version || "new"} is ready to install!`);
        } else {
          toast(`Update available: ${res.latest || res.latest_version || "new release"} (downloading...)`);
          stageUpdateInBackground(res);
        }
      }
    } catch (_) {
      // Non-fatal on startup if offline or GitHub is unreachable.
    }
  }

  document.getElementById("btn-check-update").addEventListener("click", async () => {
    try {
      const res = await api("/api/update/check", { method: "POST" });
      renderUpdateResult(res, true);
      if (res && res.update_available && !res.staged) {
        stageUpdateInBackground(res);
      }
    } catch (e) { toast(e.message, true); }
  });
  const diagCopyBtn = document.getElementById("btn-diag-copy-exclusion");
  if (diagCopyBtn) {
    diagCopyBtn.addEventListener("click", async () => {
      if (!window.__xrayPath) {
        toast("Xray binary path is not available yet (install Xray first)", true);
        return;
      }
      await copyText(window.__xrayPath);
      toast("Copied VPN exclusion path: " + window.__xrayPath);
      const diagFooter = document.getElementById("diag-footer-status");
      if (diagFooter) {
        diagFooter.textContent = "Copied Xray executable path for external VPN split-tunneling";
      }
    });
  }
  document.getElementById("btn-apply-update").addEventListener("click", async () => {
    if (!latestUpdate) return;
    try {
      const res = await api("/api/update/apply", { method: "POST", body: JSON.stringify(latestUpdate) });
      toast(res?.installed_path ? `Update installed at ${res.installed_path}; restart AgyConnect.` : "Update applied; restart AgyConnect.");
    } catch (e) { toast(e.message, true); }
  });

  async function refreshLogs() {
    try {
      const res = await api("/api/logs");
      document.getElementById("logs-path").textContent = res.path ? `(${res.path})` : "";
      document.getElementById("logs-output").textContent = (res.lines && res.lines.length) ? res.lines.join("\n") : "No log entries yet.";
    } catch (e) {
      document.getElementById("logs-output").textContent = "Failed to load logs: " + e.message;
    }
  }
  document.getElementById("btn-refresh-logs").addEventListener("click", async () => {
    await refreshLogs();
    toast("Logs refreshed");
  });
  document.getElementById("btn-clear-logs").addEventListener("click", async () => {
    try {
      await api("/api/logs", { method: "DELETE" });
      document.getElementById("logs-output").textContent = "No log entries yet.";
      toast("Logs cleared");
    } catch (e) { toast(e.message, true); }
  });

  let starPromptChecked = false;
  let starAlreadyConfirming = false;
  let starGithubUrl = "https://github.com/javadSharifi/AgyConnect";

  function openStarModal() {
    const modal = document.getElementById("star-support-modal");
    if (!modal) return;
    starAlreadyConfirming = false;
    const reaction = document.getElementById("star-reaction");
    if (reaction) {
      reaction.textContent = "";
      reaction.classList.add("hidden");
    }
    const alreadyBtn = document.getElementById("btn-star-already");
    if (alreadyBtn) {
      alreadyBtn.textContent = "I Already Starred ⭐";
    }
    modal.classList.remove("hidden");
  }

  async function completeStarPrompt(action) {
    const modal = document.getElementById("star-support-modal");
    if (modal) modal.classList.add("hidden");
    try {
      await api("/api/star-prompt/complete", {
        method: "POST",
        body: JSON.stringify({ action }),
      });
    } catch (_) {}
    maybePromptNotifications();
  }

  document.getElementById("btn-star-close")?.addEventListener("click", () => completeStarPrompt("dismissed"));
  document.getElementById("btn-star-cancel")?.addEventListener("click", () => completeStarPrompt("dismissed"));
  document.getElementById("btn-star-already")?.addEventListener("click", async () => {
    if (!starAlreadyConfirming) {
      starAlreadyConfirming = true;
      const reaction = document.getElementById("star-reaction");
      if (reaction) {
        reaction.textContent = "🧐 Are you suuure???? Be honest — did you really hit that ⭐ Star button?";
        reaction.classList.remove("hidden");
      }
      const btn = document.getElementById("btn-star-already");
      if (btn) btn.textContent = "Yes, I really starred! 😇";
      return;
    }
    await completeStarPrompt("already_starred");
    toast("Alright, I trust you... mostly 😉❤️");
  });
  document.getElementById("btn-star-go")?.addEventListener("click", async () => {
    window.open(starGithubUrl, "_blank", "noopener,noreferrer");
    await completeStarPrompt("starred");
    toast("Thank you so much for the ⭐ Star! You're awesome ❤️");
  });

  // VPN Connection Wizard
  let wizardTimer = null;
  const wizardModal = document.getElementById("vpn-wizard-modal");
  const wizardChoiceStep = document.getElementById("wizard-step-choice");
  const wizardProgressStep = document.getElementById("wizard-step-progress");
  const wizardChoiceGrid = wizardModal?.querySelector(".wizard-choice-grid");
  const wizardCustomPanel = document.getElementById("wizard-custom-panel");
  const wizardUseConfigsFile = document.getElementById("wizard-use-configs-file");
  const wizardCustomInput = document.getElementById("wizard-custom-input");

  function resetWizardUI() {
    if (wizardTimer) {
      clearInterval(wizardTimer);
      wizardTimer = null;
    }
    wizardChoiceStep?.classList.remove("hidden");
    wizardProgressStep?.classList.add("hidden");
    wizardChoiceGrid?.classList.remove("hidden");
    wizardCustomPanel?.classList.add("hidden");
    document.getElementById("wizard-result-box")?.classList.add("hidden");
    document.getElementById("wizard-error-box")?.classList.add("hidden");
    document.getElementById("btn-wizard-stop")?.classList.remove("hidden");
    document.getElementById("btn-wizard-retry")?.classList.add("hidden");
    document.getElementById("btn-wizard-done")?.classList.add("hidden");
  }

  function setWizardStageState(el, state, metaText) {
    if (!el) return;
    el.classList.remove("is-active", "is-done", "is-err");
    if (state) el.classList.add(state);
    const meta = el.querySelector(".wizard-stage-meta");
    if (meta && metaText !== undefined) meta.textContent = metaText;
  }

  function updateWizardProgress(st) {
    const stageScan = document.getElementById("wizard-stage-scan");
    const stageBench = document.getElementById("wizard-stage-bench");
    const stageConnect = document.getElementById("wizard-stage-connect");
    const bar = document.getElementById("wizard-progress-bar");
    const statusText = document.getElementById("wizard-status-text");

    const phase = st.phase || "scanning";
    const okCount = st.ok_count || 0;
    const targetOK = st.target_ok || 10;
    const done = st.done || 0;
    const total = st.total || 0;

    if (phase === "scanning") {
      setWizardStageState(stageScan, "is-active", `${okCount}/${targetOK} OK`);
      setWizardStageState(stageBench, "", "Pending");
      setWizardStageState(stageConnect, "", "Pending");
      const pct = Math.min(60, Math.round((okCount / targetOK) * 60));
      if (bar) bar.style.width = `${pct}%`;
      if (statusText) statusText.textContent = total
        ? `Scanning configs (${done}/${total} checked, ${okCount}/${targetOK} healthy)...`
        : "Fetching & scanning configs...";
    } else if (phase === "benchmarking") {
      setWizardStageState(stageScan, "is-done", `${okCount} OK`);
      setWizardStageState(stageBench, "is-active", "Testing top 3");
      setWizardStageState(stageConnect, "", "Pending");
      if (bar) bar.style.width = "80%";
      if (statusText) statusText.textContent = "Speed-testing the top 3 lowest-ping nodes...";
    } else if (phase === "connecting") {
      setWizardStageState(stageScan, "is-done", `${okCount} OK`);
      setWizardStageState(stageBench, "is-done", "Ranked");
      setWizardStageState(stageConnect, "is-active", "Connecting...");
      if (bar) bar.style.width = "92%";
      if (statusText) statusText.textContent = "Connecting to the fastest node...";
    } else if (st.state === "done") {
      setWizardStageState(stageScan, "is-done", `${okCount} OK`);
      setWizardStageState(stageBench, "is-done", "Done");
      setWizardStageState(stageConnect, "is-done", "Connected");
      if (bar) bar.style.width = "100%";
      if (statusText) statusText.textContent = "Wizard completed!";
    }
  }

  async function startWizardScan(payload) {
    wizardChoiceStep?.classList.add("hidden");
    wizardProgressStep?.classList.remove("hidden");
    document.getElementById("wizard-result-box")?.classList.add("hidden");
    document.getElementById("wizard-error-box")?.classList.add("hidden");
    document.getElementById("btn-wizard-stop")?.classList.remove("hidden");
    document.getElementById("btn-wizard-retry")?.classList.add("hidden");
    document.getElementById("btn-wizard-done")?.classList.add("hidden");
    updateWizardProgress({ phase: "scanning", ok_count: 0, target_ok: 10, done: 0, total: 0 });

    try {
      await api("/api/vpn/scan", {
        method: "POST",
        body: JSON.stringify({
          ...payload,
          connect: true,
          wizard: true,
          max_ok: 10,
          benchmark_top_n: 3,
        }),
      });
      if (wizardTimer) clearInterval(wizardTimer);
      wizardTimer = setInterval(async () => {
        try {
          const st = await api("/api/vpn/scan/status");
          updateWizardProgress(st);
          if (st.state !== "running") {
            clearInterval(wizardTimer);
            wizardTimer = null;
            document.getElementById("btn-wizard-stop")?.classList.add("hidden");
            if (st.state === "done") {
              document.getElementById("btn-wizard-done")?.classList.remove("hidden");
              const resBox = document.getElementById("wizard-result-box");
              const node = st.selected_node;
              if (resBox) {
                const speedStr = node && node.speed_kbps ? `${Math.round(node.speed_kbps)} Kbps` : "N/A";
                const pingStr = node && node.latency_ms ? `${node.latency_ms} ms` : "N/A";
                resBox.innerHTML = node
                  ? `Connected to <b>${esc(node.name || node.protocol || "Best Node")}</b> · Ping: <b>${esc(pingStr)}</b> · Speed: <b>${esc(speedStr)}</b>`
                  : "Connected to the fastest healthy node.";
                resBox.classList.remove("hidden");
              }
              await refreshAll();
              runEndpointProbe();
            } else {
              document.getElementById("btn-wizard-retry")?.classList.remove("hidden");
              document.getElementById("btn-wizard-done")?.classList.remove("hidden");
              const errBox = document.getElementById("wizard-error-box");
              if (errBox) {
                errBox.textContent = st.error || (st.state === "stopped" ? "Wizard stopped by user." : "Wizard failed.");
                errBox.classList.remove("hidden");
              }
            }
          }
        } catch (pollErr) {
          clearInterval(wizardTimer);
          wizardTimer = null;
          toast(pollErr.message, true);
        }
      }, 800);
    } catch (e) {
      document.getElementById("btn-wizard-stop")?.classList.add("hidden");
      document.getElementById("btn-wizard-retry")?.classList.remove("hidden");
      document.getElementById("btn-wizard-done")?.classList.remove("hidden");
      const errBox = document.getElementById("wizard-error-box");
      if (errBox) {
        errBox.textContent = e.message;
        errBox.classList.remove("hidden");
      }
    }
  }

  document.getElementById("btn-start-wizard")?.addEventListener("click", () => {
    resetWizardUI();
    wizardModal?.classList.remove("hidden");
  });
  document.getElementById("btn-wizard-close")?.addEventListener("click", () => {
    if (wizardTimer) {
      clearInterval(wizardTimer);
      wizardTimer = null;
    }
    wizardModal?.classList.add("hidden");
  });
  document.getElementById("btn-wizard-done")?.addEventListener("click", () => {
    wizardModal?.classList.add("hidden");
  });
  document.getElementById("btn-wizard-retry")?.addEventListener("click", () => {
    resetWizardUI();
  });
  document.getElementById("btn-wizard-free")?.addEventListener("click", () => {
    startWizardScan({ mode: "free", source: "top100", input: "", anti_dpi: true });
  });
  document.getElementById("btn-wizard-custom")?.addEventListener("click", () => {
    wizardChoiceGrid?.classList.add("hidden");
    wizardCustomPanel?.classList.remove("hidden");
  });
  document.getElementById("btn-wizard-back")?.addEventListener("click", () => {
    wizardCustomPanel?.classList.add("hidden");
    wizardChoiceGrid?.classList.remove("hidden");
  });
  wizardUseConfigsFile?.addEventListener("change", () => {
    if (wizardCustomInput) {
      wizardCustomInput.classList.toggle("hidden", wizardUseConfigsFile.checked);
    }
  });
  document.getElementById("btn-wizard-run-custom")?.addEventListener("click", () => {
    const useFile = Boolean(wizardUseConfigsFile?.checked);
    const input = (wizardCustomInput?.value || "").trim();
    if (!useFile && !input) {
      toast("Paste your VPN links / subscription URL or select configs.txt", true);
      return;
    }
    const antiDpi = Boolean(document.getElementById("wizard-antidpi")?.checked);
    startWizardScan({
      mode: useFile ? "configs_file" : "paste",
      source: "",
      input,
      anti_dpi: antiDpi,
    });
  });
  document.getElementById("btn-wizard-stop")?.addEventListener("click", async () => {
    try {
      await api("/api/vpn/scan/stop", { method: "POST" });
    } catch (e) {
      toast(e.message, true);
    }
  });

  // Instant Disconnect & Dirty IP Alerts
  const NOTIF_PROMPT_KEY = "agy_notif_prompt_seen";
  const monitorState = {
    online: typeof navigator !== "undefined" ? navigator.onLine : true,
    apiReachable: null,
    proxyHealthy: null,
    vpnRunning: null,
    ipStatus: null,
    ipAlerted: false,
    userInitiatedShutdown: false,
    userInitiatedProxyStop: false,
    userInitiatedVpnDisconnect: false,
    statusPolling: false,
    ipPolling: false,
  };

  function notifSupported() {
    return typeof window !== "undefined" && "Notification" in window;
  }

  function updateNotifButton() {
    const btn = document.getElementById("btn-notif-toggle");
    if (!btn) return;
    if (!notifSupported()) {
      btn.classList.add("hidden");
      return;
    }
    const perm = Notification.permission;
    btn.classList.toggle("is-notif-on", perm === "granted");
    btn.classList.toggle("is-notif-off", perm === "denied");
    if (perm === "granted") {
      btn.title = "Disconnect & IP Alerts: Enabled (click to test)";
    } else if (perm === "denied") {
      btn.title = "Disconnect & IP Alerts: Blocked in browser settings";
    } else {
      btn.title = "Enable Disconnect & IP Alerts";
    }
  }

  function sendAlertNotification(tag, title, body) {
    toast(`${title}: ${body}`, true);
    if (!notifSupported() || Notification.permission !== "granted") return;
    try {
      const n = new Notification(title, { body, tag, renotify: true });
      n.onclick = () => {
        try { window.focus(); } catch (_) {}
        n.close();
      };
    } catch (_) {}
  }

  function openNotifModal() {
    const modal = document.getElementById("notif-prompt-modal");
    if (modal) modal.classList.remove("hidden");
  }

  function closeNotifModal(markSeen = true) {
    const modal = document.getElementById("notif-prompt-modal");
    if (modal) modal.classList.add("hidden");
    if (markSeen) {
      try { localStorage.setItem(NOTIF_PROMPT_KEY, "1"); } catch (_) {}
    }
  }

  function maybePromptNotifications() {
    if (!notifSupported()) return;
    if (Notification.permission !== "default") return;
    try {
      if (localStorage.getItem(NOTIF_PROMPT_KEY)) return;
    } catch (_) {}
    const starModal = document.getElementById("star-support-modal");
    if (starModal && !starModal.classList.contains("hidden")) return;
    openNotifModal();
  }

  async function requestNotifPermission() {
    if (!notifSupported()) {
      closeNotifModal(true);
      return;
    }
    try {
      const perm = await Notification.requestPermission();
      closeNotifModal(true);
      updateNotifButton();
      if (perm === "granted") {
        toast("Notifications enabled — you'll be alerted on disconnects or dirty IP");
        try {
          new Notification("AgyConnect Alerts Enabled", {
            body: "You will be notified immediately if the app disconnects, your IP gets blocked/dirty, or your internet drops.",
            tag: "agy-notif-enabled",
          });
        } catch (_) {}
      } else if (perm === "denied") {
        toast("Notifications blocked. Enable them in your browser site settings if needed.", true);
      }
    } catch (e) {
      closeNotifModal(true);
      toast("Could not request notification permission: " + e.message, true);
    }
  }

  document.getElementById("btn-notif-close")?.addEventListener("click", () => closeNotifModal(true));
  document.getElementById("btn-notif-later")?.addEventListener("click", () => closeNotifModal(true));
  document.getElementById("btn-notif-allow")?.addEventListener("click", requestNotifPermission);
  document.getElementById("btn-notif-toggle")?.addEventListener("click", () => {
    if (!notifSupported()) return;
    const perm = Notification.permission;
    if (perm === "granted") {
      toast("Disconnect & IP alerts are active");
      try {
        new Notification("AgyConnect Alerts Active", {
          body: "Monitoring app connection, Exit IP health, and internet status.",
          tag: "agy-notif-test",
          renotify: true,
        });
      } catch (_) {}
    } else if (perm === "denied") {
      toast("Notifications are blocked in your browser. Allow them in site settings to get disconnect alerts.", true);
    } else {
      requestNotifPermission();
    }
  });

  function updateAlertBanner() {
    const banner = document.getElementById("dash-alert-banner");
    const titleEl = document.getElementById("dash-alert-title");
    const descEl = document.getElementById("dash-alert-desc");
    const actionsEl = document.getElementById("dash-alert-actions");
    if (!banner || !titleEl || !descEl || !actionsEl) return;

    const st = window.__lastStatus || {};
    const pool = window.__lastPool || {};
    const ipRes = window.__lastIPReport || null;
    const rt = st.vpn_runtime || {};
    const vpnState = st.vpn_state || {};
    const servers = pool.servers || vpnState.servers || [];
    const vpnRunning = !!rt.running;
    const vpnEnabled = !!vpnState.enabled;

    let kind = "";
    let title = "";
    let desc = "";
    const actions = [];

    if (st.proxy_healthy === false) {
      kind = "is-error";
      title = "Local MITM Proxy is Stopped";
      desc = "Antigravity cannot route traffic through AgyConnect until the local proxy is running.";
      actions.push({ label: "Enable Proxy", cls: "dash-btn-primary", onClick: () => document.getElementById("btn-proxy-enable")?.click() });
    } else if (ipRes && (ipRes.status === "blocked" || ipRes.geo?.is_restricted)) {
      kind = "is-error";
      const ipInfo = ipRes.geo?.ip ? `${ipRes.geo.ip} (${ipRes.geo.country_code || "-"})` : "Your current IP";
      title = "403 Blocked / Dirty IP Detected";
      desc = `${ipInfo} is blocked by Google / Antigravity (HTTP 403 or restricted region). Switch to another VPN node or scan for clean IPs.`;
      if (servers.length > 1) {
        const nextIdx = ((rt.active_index ?? 0) + 1) % servers.length;
        actions.push({
          label: "Switch Next Node",
          cls: "dash-btn-primary",
          onClick: async () => {
            try {
              await api("/api/vpn/switch", { method: "POST", body: JSON.stringify({ index: nextIdx }) });
              toast("Switched to next VPN node");
              window.__lastExitOrg = "";
              await refreshAll();
              runEndpointProbe();
            } catch (e) { toast(e.message, true); }
          },
        });
      }
      actions.push({ label: "Setup Wizard", cls: "dash-btn-secondary", onClick: () => document.getElementById("btn-start-wizard")?.click() });
    } else if (rt.last_error && !vpnRunning) {
      kind = "is-error";
      title = "VPN Connection Error";
      desc = rt.last_error;
      if (servers.length > 0) {
        actions.push({ label: "Reconnect", cls: "dash-btn-primary", onClick: () => document.getElementById("btn-dash-vpn-connect")?.click() });
      }
      actions.push({ label: "Setup Wizard", cls: "dash-btn-secondary", onClick: () => document.getElementById("btn-start-wizard")?.click() });
    } else if (!vpnRunning && !vpnEnabled && ipRes && (ipRes.status === "error" || ipRes.error)) {
      kind = "is-error";
      title = "Not Connected to Antigravity";
      desc = "Your direct connection cannot reach Google / Antigravity endpoints. Connect a VPN node or run the Setup Wizard.";
      if (servers.length > 0) {
        actions.push({ label: "Connect Top Node", cls: "dash-btn-primary", onClick: () => document.getElementById("btn-dash-vpn-connect")?.click() });
      }
      actions.push({ label: "Setup Wizard", cls: servers.length > 0 ? "dash-btn-secondary" : "dash-btn-primary", onClick: () => document.getElementById("btn-start-wizard")?.click() });
    } else if (!vpnRunning && !vpnEnabled && servers.length === 0) {
      kind = "is-warn";
      title = "VPN Disconnected · No Nodes in Pool";
      desc = "Click Setup Wizard to scan free VPN nodes or paste your subscription URL / config links.";
      actions.push({ label: "Setup VPN Wizard", cls: "dash-btn-primary", onClick: () => document.getElementById("btn-start-wizard")?.click() });
    }

    if (!title) {
      banner.classList.add("hidden");
      return;
    }

    banner.className = `dash-alert-banner ${kind}`;
    titleEl.textContent = title;
    descEl.textContent = desc;
    actionsEl.innerHTML = "";
    actions.forEach((a) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `dash-btn-sm ${a.cls}`;
      btn.textContent = a.label;
      btn.addEventListener("click", a.onClick);
      actionsEl.appendChild(btn);
    });
  }

  function evaluateStatusAlerts(st) {
    if (!st) return;
    monitorState.apiReachable = true;

    const proxyHealthy = !!st.proxy_healthy;
    if (monitorState.proxyHealthy === true && !proxyHealthy) {
      if (!monitorState.userInitiatedProxyStop && !monitorState.userInitiatedShutdown) {
        sendAlertNotification(
          "agy-proxy-down",
          "AgyConnect Proxy Disconnected",
          "The local MITM proxy stopped running."
        );
      }
      monitorState.userInitiatedProxyStop = false;
    } else if (proxyHealthy) {
      monitorState.userInitiatedProxyStop = false;
    }
    monitorState.proxyHealthy = proxyHealthy;

    const rt = st.vpn_runtime || {};
    const vpnRunning = !!rt.running;
    if (monitorState.vpnRunning === true && !vpnRunning) {
      if (!monitorState.userInitiatedVpnDisconnect && !monitorState.userInitiatedShutdown) {
        const reason = rt.last_error ? `: ${rt.last_error}` : ".";
        sendAlertNotification(
          "agy-vpn-down",
          "VPN Disconnected",
          `Built-in VPN connection dropped${reason}`
        );
      }
      monitorState.userInitiatedVpnDisconnect = false;
    } else if (vpnRunning) {
      monitorState.userInitiatedVpnDisconnect = false;
    }
    monitorState.vpnRunning = vpnRunning;
  }

  function evaluateIPAlerts(res) {
    if (!res || res.error) {
      if (monitorState.online && monitorState.ipStatus === "ok" && !monitorState.ipAlerted) {
        monitorState.ipAlerted = true;
        sendAlertNotification(
          "agy-ip-error",
          "Connection Lost",
          (res && res.error) ? `Endpoint probe failed: ${res.error}` : "Cannot reach Google or Antigravity endpoints."
        );
      }
      monitorState.ipStatus = "error";
      return;
    }

    const st = res.status || "error";
    const geo = res.geo || {};
    const isDirty = st === "blocked" || !!geo.is_restricted;

    if (isDirty) {
      if (!monitorState.ipAlerted || monitorState.ipStatus !== "blocked") {
        monitorState.ipAlerted = true;
        const ipPart = geo.ip ? `${geo.ip} (${geo.country_code || "-"})` : "Current Exit IP";
        sendAlertNotification(
          "agy-ip-dirty",
          "Dirty / Blocked IP Detected",
          `${ipPart} is blocked (403) or restricted. Switch VPN server or reconnect.`
        );
      }
      monitorState.ipStatus = "blocked";
      return;
    }

    if (st === "error") {
      if (monitorState.online && monitorState.ipStatus === "ok" && !monitorState.ipAlerted) {
        monitorState.ipAlerted = true;
        sendAlertNotification(
          "agy-ip-error",
          "Connection Failed",
          "Exit IP probe failed — check your internet or VPN node."
        );
      }
      monitorState.ipStatus = "error";
      return;
    }

    // Healthy ("ok" or "reachable")
    monitorState.ipStatus = st;
    if (st === "ok") {
      monitorState.ipAlerted = false;
    }
  }

  async function pollHealthStatus() {
    if (monitorState.statusPolling) return;
    monitorState.statusPolling = true;
    try {
      const st = await api("/api/status");
      renderStatus(st);
    } catch (_) {
      if (monitorState.online && monitorState.apiReachable === true && !monitorState.userInitiatedShutdown) {
        monitorState.apiReachable = false;
        sendAlertNotification(
          "agy-app-down",
          "AgyConnect Disconnected",
          "The AgyConnect local service stopped or became unreachable."
        );
      }
    } finally {
      monitorState.statusPolling = false;
    }
  }

  async function pollIPHealth() {
    if (monitorState.ipPolling || !monitorState.online || monitorState.apiReachable === false) return;
    monitorState.ipPolling = true;
    try {
      const ipRes = await api("/api/ip/check", { method: "POST" });
      renderIPReport(ipRes);
    } catch (e) {
      renderIPReport({ error: e.message });
    } finally {
      monitorState.ipPolling = false;
    }
  }

  window.addEventListener("offline", () => {
    monitorState.online = false;
    sendAlertNotification(
      "agy-net-offline",
      "Internet Disconnected",
      "Your internet connection dropped."
    );
  });

  window.addEventListener("online", () => {
    monitorState.online = true;
    toast("Internet connection restored");
    pollHealthStatus();
    pollIPHealth();
  });

  function startHealthMonitoring() {
    updateNotifButton();
    setInterval(pollHealthStatus, 5000);
    setInterval(pollIPHealth, 30000);
  }

  async function runStartupChecks() {
    const overlay = document.getElementById("startup-overlay");
    const stepEl = document.getElementById("startup-step");
    let initialStatus = null;
    try {
      stepEl.textContent = "Checking proxy, VPN, and accounts...";
      const st = await api("/api/status");
      initialStatus = st;
      renderStatus(st);
      if (st.star_prompt) {
        if (st.star_prompt.github_url) {
          starGithubUrl = st.star_prompt.github_url;
          const ghLink = document.getElementById("link-top-gh");
          if (ghLink) ghLink.href = st.star_prompt.github_url;
        }
        if (st.star_prompt.telegram_url) {
          const tgLink = document.getElementById("link-top-tg");
          if (tgLink) tgLink.href = st.star_prompt.telegram_url;
        }
      }
      if (!st.proxy_healthy) {
        stepEl.textContent = "Starting local MITM proxy...";
        await api("/api/proxy/enable", { method: "POST", body: JSON.stringify({ launch: false }) });
      }
      stepEl.textContent = "Probing Exit IP & Antigravity endpoints...";
      try {
        const ipRes = await api("/api/ip/check", { method: "POST" });
        renderIPReport(ipRes);
      } catch (ipErr) {
        renderIPReport({ error: ipErr.message });
      }
      await refreshAll();
      await refreshLogs();
    } catch (e) {
      toast("Startup check error: " + e.message, true);
    } finally {
      if (overlay) overlay.classList.add("hidden");
      if (!starPromptChecked && initialStatus?.star_prompt?.show) {
        starPromptChecked = true;
        openStarModal();
      } else {
        maybePromptNotifications();
      }
      startHealthMonitoring();
      checkForUpdatesOnStartup();
    }
  }

  runStartupChecks();
})();
