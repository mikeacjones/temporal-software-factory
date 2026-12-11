"use strict";

(function () {
  const state = {
    authenticated: false,
    csrfToken: null,
    cursor: 0,
    showIdleChannels: false,
    activeView: { kind: "inbox" }, // {kind: "inbox"} | {kind: "workitems"} | {kind: "channel", path} | {kind: "blackboard", projectId}
    channelTree: { projects: [], global_channels: [] },
    attentionInbox: [],
    eventsByCursor: new Map(),
    channelEventsCache: new Map(),
    workitems: [],
    quotaGauges: [],
    blackboards: {},
    pollGeneration: 0,
    inboxIndex: 0,
    showAllInbox: false,
    allInboxItems: [],
    composerOpen: false,
    cmdkOpen: false,
    cmdkItems: [],
    cmdkIndex: 0,
  };

  const els = {
    connPill: document.getElementById("conn-pill"),
    quotaGauges: document.getElementById("quota-gauges"),
    drawerToggle: document.getElementById("drawer-toggle"),
    drawerBackdrop: document.getElementById("drawer-backdrop"),
    channelDrawer: document.getElementById("channel-drawer"),
    primaryNav: document.getElementById("primary-nav"),
    projectsTree: document.getElementById("projects-tree"),
    globalChannels: document.getElementById("global-channels"),
    toggleIdleBtn: document.getElementById("toggle-idle-btn"),
    viewTitle: document.getElementById("view-title"),
    viewSubtitle: document.getElementById("view-subtitle"),
    cursorBadge: document.getElementById("cursor-badge"),
    authGate: document.getElementById("auth-gate"),
    authForm: document.getElementById("auth-form"),
    authTokenInput: document.getElementById("auth-token-input"),
    authError: document.getElementById("auth-error"),
    actionBanner: document.getElementById("action-banner"),
    feedContainer: document.getElementById("feed-container"),
    newProjectBtn: document.getElementById("new-project-btn"),
    newProjectBackdrop: document.getElementById("new-project-backdrop"),
    newProjectForm: document.getElementById("new-project-form"),
    newProjectClose: document.getElementById("new-project-close"),
    newProjectCancel: document.getElementById("new-project-cancel"),
    newProjectIdea: document.getElementById("new-project-idea"),
    newProjectOwner: document.getElementById("new-project-owner"),
    newProjectVisibility: document.getElementById("new-project-visibility"),
    newProjectAuto: document.getElementById("new-project-auto"),
    logoutBtn: document.getElementById("logout-btn"),
    cmdkTrigger: document.getElementById("cmdk-trigger"),
    cmdkBackdrop: document.getElementById("cmdk-backdrop"),
    cmdkInput: document.getElementById("cmdk-input"),
    cmdkResults: document.getElementById("cmdk-results"),
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function svgEl(tag, attrs) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      node.setAttribute(k, String(v));
    }
    return node;
  }

  function formatTime(ms) {
    if (!ms) return "—";
    try {
      const d = new Date(ms);
      return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    } catch (_) {
      return String(ms);
    }
  }

  function setConnStatus(mode, label) {
    els.connPill.className = "conn-pill conn-" + mode;
    els.connPill.textContent = label;
  }

  function extractAndScrubHashToken() {
    const rawHash = window.location.hash || "";
    if (!rawHash.startsWith("#")) return null;
    const params = new URLSearchParams(rawHash.slice(1));
    const tok = params.get("token");
    if (tok) {
      history.replaceState(null, "", window.location.pathname + window.location.search);
      return tok.trim();
    }
    return null;
  }

  async function exchangeBootstrapToken(token) {
    const resp = await fetch("/ui/api/session", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify({ token }),
    });
    if (!resp.ok) {
      const errJson = await resp.json().catch(() => ({}));
      throw new Error(errJson.error || "Invalid operator bootstrap token");
    }
    const data = await resp.json();
    state.csrfToken = resp.headers.get("x-tsf-csrf") || data.csrf_token || null;
    state.authenticated = true;
  }

  async function probeExistingSession() {
    const resp = await fetch("/ui/api/session", {
      method: "GET",
      credentials: "same-origin",
    });
    if (!resp.ok) return false;
    const data = await resp.json();
    state.csrfToken = resp.headers.get("x-tsf-csrf") || data.csrf_token || null;
    state.authenticated = Boolean(data.authenticated);
    return state.authenticated;
  }

  function showAuthGate(errMsg) {
    state.authenticated = false;
    state.pollGeneration += 1;
    setConnStatus("locked", "AUTH REQUIRED");
    els.logoutBtn.classList.add("hidden");
    if (els.newProjectBtn) els.newProjectBtn.classList.add("hidden");
    els.authGate.classList.remove("hidden");
    els.feedContainer.replaceChildren();
    if (errMsg) {
      els.authError.textContent = errMsg;
      els.authError.classList.remove("hidden");
    } else {
      els.authError.classList.add("hidden");
    }
  }

  function showActionBanner(message, isConflict) {
    if (!els.actionBanner) return;
    els.actionBanner.textContent = message;
    els.actionBanner.className = "action-banner " + (isConflict ? "action-banner-conflict" : "action-banner-ok");
    els.actionBanner.classList.remove("hidden");
  }

  async function postAuthedJson(url, payload) {
    const headers = { "Content-Type": "application/json" };
    if (state.csrfToken) headers["x-tsf-csrf"] = state.csrfToken;
    const resp = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers,
      body: JSON.stringify(payload),
    });
    const csrf = resp.headers.get("x-tsf-csrf");
    if (csrf) state.csrfToken = csrf;
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 401) {
      showAuthGate("Session expired; please re-authenticate.");
      throw new Error("Session expired");
    }
    if (resp.status === 409) {
      showActionBanner("Conflict: " + (data.error || "Ticket or PR advanced; refresh state."), true);
      await loadInitialSnapshot().catch(() => {});
      throw new Error(data.error || "Concurrency conflict");
    }
    if (!resp.ok) {
      showActionBanner("Action error: " + (data.error || "HTTP " + resp.status), true);
      throw new Error(data.error || "HTTP " + resp.status);
    }
    return data;
  }

  async function triageInboxThread(payload, okNotice) {
    try {
      const data = await postAuthedJson("/ui/api/inbox", payload);
      if (Array.isArray(data.attention_inbox)) {
        state.attentionInbox = data.attention_inbox;
        if (state.inboxIndex >= state.attentionInbox.length) {
          state.inboxIndex = Math.max(0, state.attentionInbox.length - 1);
        }
      }
      if (state.showAllInbox) {
        await refreshFullInbox();
      }
      if (okNotice) showActionBanner(okNotice, false);
      renderSidebar();
      renderMainView();
    } catch (_) {}
  }

  async function refreshFullInbox() {
    try {
      const resp = await fetch("/ui/api/inbox?include_all=true&limit=100", { credentials: "same-origin" });
      if (!resp.ok) return;
      const body = await resp.json();
      if (Array.isArray(body.attention_inbox)) {
        state.allInboxItems = body.attention_inbox;
      }
    } catch (_) {}
  }

  function parseWorkItemRef(workitemId) {
    if (!workitemId || typeof workitemId !== "string") return null;
    const parts = workitemId.split("/");
    // workitem/<owner>/<repo>/issue/<n> or workitem/<owner>/<repo>/pr/<m>
    if (parts.length === 5 && parts[0] === "workitem" && (parts[3] === "issue" || parts[3] === "pr")) {
      const num = Number(parts[4]);
      if (Number.isFinite(num) && num > 0) {
        return { owner: parts[1], repo: parts[2], kind: parts[3], number: num };
      }
    }
    return null;
  }

  function ingestEvents(events) {
    if (!Array.isArray(events)) return;
    for (const evt of events) {
      if (evt && typeof evt.cursor_id === "number") {
        state.eventsByCursor.set(evt.cursor_id, evt);
        const ch = evt.canonical_channel || evt.channel_path;
        if (state.channelEventsCache.has(ch)) {
          const arr = state.channelEventsCache.get(ch);
          if (!arr.some((e) => e.cursor_id === evt.cursor_id)) {
            arr.push(evt);
            arr.sort((a, b) => a.cursor_id - b.cursor_id);
          }
        }
      }
    }
  }

  function applyPayload(data, isInitial) {
    if (typeof data.cursor === "number" && data.cursor >= state.cursor) {
      state.cursor = data.cursor;
    }
    if (isInitial && Array.isArray(data.recent_events)) {
      ingestEvents(data.recent_events);
    }
    if (Array.isArray(data.events)) {
      ingestEvents(data.events);
    }
    if (data.channel_tree) state.channelTree = data.channel_tree;
    if (Array.isArray(data.attention_inbox)) state.attentionInbox = data.attention_inbox;
    if (Array.isArray(data.workitems)) state.workitems = data.workitems;
    if (Array.isArray(data.quota_gauges)) state.quotaGauges = data.quota_gauges;
    if (data.blackboards) state.blackboards = data.blackboards;

    els.cursorBadge.textContent = "cursor #" + state.cursor;
    renderQuotaGauges();
    renderSidebar();
    renderMainView();
  }

  async function loadInitialSnapshot() {
    const resp = await fetch("/ui/api/snapshot", { credentials: "same-origin" });
    if (resp.status === 401) {
      showAuthGate();
      return false;
    }
    if (!resp.ok) throw new Error("Snapshot HTTP " + resp.status);
    const csrf = resp.headers.get("x-tsf-csrf");
    if (csrf) state.csrfToken = csrf;
    const snap = await resp.json();
    els.authGate.classList.add("hidden");
    els.logoutBtn.classList.remove("hidden");
    if (els.newProjectBtn) els.newProjectBtn.classList.remove("hidden");
    applyPayload(snap, true);
    setConnStatus("live", "LIVE · #" + state.cursor);
    return true;
  }

  async function runLongPollLoop(gen) {
    let backoffMs = 500;
    while (state.authenticated && state.pollGeneration === gen) {
      try {
        const url = "/ui/api/events?after=" + encodeURIComponent(String(state.cursor)) + "&timeout_ms=25000";
        const resp = await fetch(url, { credentials: "same-origin" });
        if (state.pollGeneration !== gen) return;
        if (resp.status === 401) {
          showAuthGate("Session expired; please re-authenticate.");
          return;
        }
        if (!resp.ok) throw new Error("Poll HTTP " + resp.status);
        const csrf = resp.headers.get("x-tsf-csrf");
        if (csrf) state.csrfToken = csrf;
        const delta = await resp.json();
        applyPayload(delta, false);
        setConnStatus("live", "LIVE · #" + state.cursor);
        backoffMs = 500;
      } catch (_) {
        if (state.pollGeneration !== gen || !state.authenticated) return;
        setConnStatus("reconnecting", "RECONNECTING");
        await new Promise((r) => setTimeout(r, backoffMs));
        backoffMs = Math.min(backoffMs * 2, 5000);
      }
    }
  }

  async function loadChannelOnDemand(channelPath) {
    try {
      const resp = await fetch("/ui/api/channel?path=" + encodeURIComponent(channelPath) + "&limit=100", {
        credentials: "same-origin",
      });
      if (!resp.ok) return;
      const body = await resp.json();
      if (Array.isArray(body.events)) {
        state.channelEventsCache.set(body.channel_path || channelPath, body.events);
        ingestEvents(body.events);
        renderMainView();
      }
    } catch (_) {
      // Keep cached events on transient network blip
    }
  }

  function selectView(view) {
    state.activeView = view;
    closeDrawer();
    if (view.kind === "channel") {
      loadChannelOnDemand(view.path);
    }
    renderSidebar();
    renderMainView();
  }

  function renderQuotaGauges() {
    els.quotaGauges.replaceChildren();
    for (const g of state.quotaGauges.slice(0, 3)) {
      const chip = el("div", "quota-chip");
      const head = el("div", "quota-chip-head");
      head.appendChild(el("span", null, g.label || g.pool));

      let pctVal = 0;
      let fillClass = "quota-bar-fill-ok";
      if (typeof g.remaining_fraction === "number") {
        pctVal = Math.max(0, Math.min(100, Math.round(g.remaining_fraction * 100)));
        const pctClass = g.available_above_reserve === false ? "quota-pct-low" : "quota-pct-ok";
        head.appendChild(el("span", pctClass, pctVal + "%"));
        if (g.available_above_reserve === false || pctVal <= 15) fillClass = "quota-bar-fill-low";
        else if (pctVal <= 30) fillClass = "quota-bar-fill-warn";
      } else {
        head.appendChild(el("span", "quota-pct-na", "n/a"));
      }

      const svg = svgEl("svg", { viewBox: "0 0 100 5", preserveAspectRatio: "none", class: "quota-bar-svg" });
      svg.appendChild(svgEl("rect", { x: 0, y: 0, width: 100, height: 5, class: "quota-bar-track" }));
      if (pctVal > 0) {
        svg.appendChild(svgEl("rect", { x: 0, y: 0, width: pctVal, height: 5, class: fillClass }));
      }
      if (typeof g.reserve_fraction === "number" && g.reserve_fraction > 0) {
        const rx = Math.round(g.reserve_fraction * 100);
        svg.appendChild(svgEl("line", { x1: rx, y1: 0, x2: rx, y2: 5, class: "quota-bar-reserve" }));
      }

      chip.appendChild(head);
      chip.appendChild(svg);
      els.quotaGauges.appendChild(chip);
    }
  }

  function makeNavButton(label, active, badgeCount, actionable, onClick) {
    const btn = el("button", "nav-item" + (active ? " active" : ""));
    btn.type = "button";
    btn.appendChild(el("span", null, label));
    if (badgeCount > 0) {
      btn.appendChild(el("span", actionable ? "pill pill-action" : "pill", badgeCount));
    }
    btn.addEventListener("click", onClick);
    return btn;
  }

  function renderSidebar() {
    els.primaryNav.replaceChildren();
    els.primaryNav.appendChild(
      makeNavButton(
        "Attention Inbox",
        state.activeView.kind === "inbox",
        state.attentionInbox.length,
        state.attentionInbox.length > 0,
        () => selectView({ kind: "inbox" })
      )
    );
    els.primaryNav.appendChild(
      makeNavButton(
        "Work Items",
        state.activeView.kind === "workitems",
        state.workitems.length,
        false,
        () => selectView({ kind: "workitems" })
      )
    );

    els.toggleIdleBtn.textContent = state.showIdleChannels ? "Fold idle" : "Show idle";

    els.projectsTree.replaceChildren();
    for (const proj of state.channelTree.projects || []) {
      const group = el("div", "project-group");
      const hdr = el("div", "project-header");
      hdr.appendChild(el("span", null, proj.project_id));
      const badges = el("div", "project-badges");
      if (proj.autonomy_mode === "autonomous_squash") {
        badges.appendChild(el("span", "pill pill-auto", "auto"));
      }
      if (!proj.enabled) {
        badges.appendChild(el("span", "pill pill-warn", "paused"));
      }
      if (proj.actionable_count > 0) {
        badges.appendChild(el("span", "pill pill-action", proj.actionable_count));
      }
      hdr.appendChild(badges);
      group.appendChild(hdr);

      let foldedNames = [];
      for (const ch of proj.channels || []) {
        const isBlackboard = ch.label === "blackboard";
        const isSelected =
          (state.activeView.kind === "channel" && state.activeView.path === ch.channel_path) ||
          (isBlackboard && state.activeView.kind === "blackboard" && state.activeView.projectId === proj.project_id);

        if (ch.compacted_idle && !state.showIdleChannels && !isSelected) {
          foldedNames.push(ch.label);
          continue;
        }

        const badge = isBlackboard
          ? ch.event_count || proj.active_discoveries + proj.ci_health_steps
          : ch.actionable_count || ch.event_count;
        group.appendChild(
          makeNavButton(
            "# " + ch.label,
            isSelected,
            badge,
            ch.actionable_count > 0,
            () => {
              if (isBlackboard) selectView({ kind: "blackboard", projectId: proj.project_id });
              else selectView({ kind: "channel", path: ch.channel_path });
            }
          )
        );
      }

      if (foldedNames.length > 0) {
        group.appendChild(el("div", "compacted-summary", "idle: " + foldedNames.join(" · ")));
      }
      els.projectsTree.appendChild(group);
    }

    els.globalChannels.replaceChildren();
    for (const gch of state.channelTree.global_channels || []) {
      const isSelected = state.activeView.kind === "channel" && state.activeView.path === gch.channel_path;
      els.globalChannels.appendChild(
        makeNavButton(
          "# " + gch.label,
          isSelected,
          gch.actionable_count || gch.event_count,
          gch.actionable_count > 0,
          () => selectView({ kind: "channel", path: gch.channel_path })
        )
      );
    }
  }

  function renderKvGrid(pairs) {
    const grid = el("div", "kv-grid");
    for (const [label, val] of pairs) {
      if (val === undefined || val === null || val === "") continue;
      const cell = el("div", "kv-pair");
      cell.appendChild(el("span", "kv-label", label));
      cell.appendChild(el("span", "kv-val", val));
      grid.appendChild(cell);
    }
    return grid;
  }

  function schemaAccentClass(schema) {
    switch (schema) {
      case "check-failure@1":
      case "ops-fault@1":
      case "adversarial-proof@1":
        return "schema-danger";
      case "review-finding@1":
      case "flake-sighting@1":
      case "release-gate@1":
        return "schema-warn";
      case "climb-result@1":
        return "schema-ok";
      case "discovery@1":
      case "inception-options@1":
        return "schema-purple";
      default:
        return "";
    }
  }

  function renderTypedBlockBody(evt) {
    const p = evt.payload && typeof evt.payload === "object" ? evt.payload : {};
    const wrap = el("div", "card-body");

    switch (evt.block_schema) {
      case "check-failure@1": {
        wrap.appendChild(
          el("div", "card-headline", "Failing step: " + (p.failing_step || p.step_name || "check"))
        );
        wrap.appendChild(
          renderKvGrid([
            ["Fault Code", p.fault_code || "CheckFailed"],
            ["Head SHA", p.head_sha],
            ["Exit Code", p.exit_code],
          ])
        );
        if (p.summary || p.excerpt || p.error) {
          wrap.appendChild(el("pre", "code-pre", p.summary || p.excerpt || p.error));
        }
        break;
      }
      case "review-finding@1": {
        const anchor = [p.path, p.start_line ? ":" + p.start_line : ""].join("");
        wrap.appendChild(
          el("div", "card-headline", "[" + (p.severity || "finding") + "] " + (anchor || p.repo || "PR review"))
        );
        if (p.message || p.body) wrap.appendChild(el("div", null, p.message || p.body));
        if (p.suggestion) wrap.appendChild(el("pre", "code-pre", p.suggestion));
        break;
      }
      case "adversarial-proof@1": {
        wrap.appendChild(
          el("div", "card-headline", "Adversarial outcome: " + (p.outcome || p.stage || "counterexample"))
        );
        wrap.appendChild(renderKvGrid([["Stage", p.stage], ["Failing Step", p.failing_step]]));
        if (p.counterexample_summary) wrap.appendChild(el("div", null, p.counterexample_summary));
        if (p.test_diff || p.failure_excerpt) {
          wrap.appendChild(el("pre", "code-pre", p.test_diff || p.failure_excerpt));
        }
        break;
      }
      case "climb-result@1": {
        wrap.appendChild(
          el("div", "card-headline", "Climb " + (p.climb_name || p.name || "objective") + " · " + (p.disposition || p.status || "evaluated"))
        );
        wrap.appendChild(
          renderKvGrid([
            ["Base Score", p.base_score !== undefined ? p.base_score + " " + (p.unit || "") : null],
            ["Candidate Score", p.candidate_score !== undefined ? p.candidate_score + " " + (p.unit || "") : null],
            ["Hypothesis", p.hypothesis],
          ])
        );
        break;
      }
      case "discovery@1": {
        wrap.appendChild(
          el("div", "card-headline", "[" + (p.kind || "note") + "] " + (p.symbol || p.repo || evt.project_id))
        );
        if (p.summary) wrap.appendChild(el("div", null, p.summary));
        const paths = Array.isArray(p.paths) ? p.paths.join(", ") : p.paths_json;
        wrap.appendChild(renderKvGrid([["Repo", p.repo], ["Anchored Paths", paths], ["Status", p.status]]));
        break;
      }
      case "flake-sighting@1": {
        wrap.appendChild(
          el("div", "card-headline", "Gate-4 Flaky Rerun Resolved · " + (p.step_name || p.failing_step || "check"))
        );
        wrap.appendChild(
          renderKvGrid([
            ["Repo", p.repo],
            ["Signature", p.failure_sig_hash],
            ["Duration", p.duration_ms ? p.duration_ms + " ms" : null],
          ])
        );
        break;
      }
      case "inception-options@1": {
        wrap.appendChild(el("div", "card-headline", p.summary_md || "Greenfield Repository Candidates"));
        if (Array.isArray(p.candidates)) {
          const ul = el("ul", "slug-list");
          const bar = el("div", "action-bar");
          p.candidates.forEach((cand, idx) => {
            const slug = typeof cand === "string" ? cand : cand.slug || JSON.stringify(cand);
            const rationale = cand && cand.rationale ? " — " + cand.rationale : "";
            ul.appendChild(el("li", "slug-option", (idx + 1) + ". " + slug + rationale));
            if (evt.workitem_id) {
              const pickBtn = el("button", "tiny-btn", "Pick #" + (idx + 1) + " (" + slug + ")");
              pickBtn.type = "button";
              pickBtn.addEventListener("click", async () => {
                try {
                  const res = await postAuthedJson("/ui/api/actions/inception/pick", {
                    workflow_id: evt.workitem_id,
                    thread_id: evt.thread_id,
                    cursor_id: evt.cursor_id,
                    choice: String(idx + 1),
                  });
                  showActionBanner("Selected slug '" + res.selected_slug + "' as " + res.actor, false);
                  await loadInitialSnapshot();
                } catch (_) {}
              });
              bar.appendChild(pickBtn);
            }
          });
          wrap.appendChild(ul);
          if (bar.childNodes.length) wrap.appendChild(bar);
        }
        break;
      }
      case "clarification-request@1": {
        wrap.appendChild(el("div", "card-headline", p.question_md || "Clarification needed"));
        if (Array.isArray(p.options) && p.options.length) {
          const ul = el("ul", "slug-list");
          p.options.forEach((opt, idx) => {
            ul.appendChild(el("li", "slug-option", (idx + 1) + ". " + opt));
          });
          wrap.appendChild(ul);
        }
        break;
      }
      case "release-gate@1": {
        wrap.appendChild(
          el("div", "card-headline", "Public Release Merge Gate · " + (p.tag || p.version || "vX.Y.Z"))
        );
        wrap.appendChild(
          renderKvGrid([
            ["Public Repo", p.public_repo],
            ["PR", p.pr_url || (p.pr_number ? "#" + p.pr_number : null)],
            ["Leak Scan", p.leak_scan || "passed"],
          ])
        );
        break;
      }
      case "ops-fault@1": {
        wrap.appendChild(
          el("div", "card-headline", "Factory Ops Fault · " + (p.fault_code || p.code || "Alert"))
        );
        if (p.detail || p.message) wrap.appendChild(el("pre", "code-pre", p.detail || p.message));
        break;
      }
      default: {
        wrap.appendChild(el("div", "card-headline", evt.schema_title || evt.block_schema));
        wrap.appendChild(el("pre", "code-pre", JSON.stringify(p, null, 2)));
      }
    }
    return wrap;
  }

  function renderHitlActionBar(evt, inboxItem) {
    const bar = el("div", "action-bar");
    const p = evt.payload && typeof evt.payload === "object" ? evt.payload : {};
    const wiRef = parseWorkItemRef(evt.workitem_id);
    const hasConcurrency =
      typeof evt.prompt_rev === "number" && typeof evt.issue_body_sha256 === "string" && evt.issue_body_sha256.length > 0;
    const concurrencyObj = hasConcurrency
      ? { prompt_rev: evt.prompt_rev, issue_body_sha256: evt.issue_body_sha256 }
      : undefined;

    if (inboxItem) {
      if (inboxItem.is_unread) {
        const readBtn = el("button", "tiny-btn", "Mark read");
        readBtn.type = "button";
        readBtn.addEventListener("click", () =>
          triageInboxThread(
            { action: "mark_read", thread_id: inboxItem.thread_id, cursor_id: evt.cursor_id },
            "Marked thread read"
          )
        );
        bar.appendChild(readBtn);
      } else {
        const unreadBtn = el("button", "tiny-btn", "Mark unread");
        unreadBtn.type = "button";
        unreadBtn.addEventListener("click", () =>
          triageInboxThread(
            { action: "mark_unread", thread_id: inboxItem.thread_id, unread_from_cursor: evt.cursor_id },
            "Marked thread unread"
          )
        );
        bar.appendChild(unreadBtn);
      }

      for (const [lbl, durMs] of [["Snooze 1h", 3600000], ["Snooze 4h", 14400000]]) {
        const snz = el("button", "tiny-btn", lbl);
        snz.type = "button";
        snz.addEventListener("click", () =>
          triageInboxThread(
            { action: "snooze", thread_id: inboxItem.thread_id, duration_ms: durMs, cursor_id: evt.cursor_id },
            "Snoozed thread (" + lbl + "; wakes early on newer actionable events)"
          )
        );
        bar.appendChild(snz);
      }
      if (inboxItem.is_snoozed) {
        const unsnz = el("button", "tiny-btn", "Unsnooze");
        unsnz.type = "button";
        unsnz.addEventListener("click", () =>
          triageInboxThread({ action: "unsnooze", thread_id: inboxItem.thread_id }, "Unsnoozed thread")
        );
        bar.appendChild(unsnz);
      }
    }

    if (wiRef && wiRef.kind === "issue") {
      if (evt.block_schema === "clarification-request@1" && hasConcurrency) {
        const input = el("input", "text-input inline-input");
        input.type = "text";
        input.placeholder = "Answer clarification as mikeacjones…";
        const sendBtn = el("button", "tiny-btn", "Send Answer");
        sendBtn.type = "button";
        sendBtn.addEventListener("click", async () => {
          const val = input.value.trim();
          if (!val) return;
          try {
            await postAuthedJson("/ui/api/actions/clarification", {
              owner: wiRef.owner,
              repo: wiRef.repo,
              issue_number: wiRef.number,
              answer: val,
              concurrency: concurrencyObj,
              thread_id: evt.thread_id,
              cursor_id: evt.cursor_id,
            });
            input.value = "";
            showActionBanner("Posted clarification reply on #" + wiRef.number, false);
            await loadInitialSnapshot();
          } catch (_) {}
        });
        bar.appendChild(input);
        bar.appendChild(sendBtn);
      }

      const promoteBtn = el("button", "tiny-btn", "Promote tsf:ready");
      promoteBtn.type = "button";
      promoteBtn.addEventListener("click", async () => {
        try {
          await postAuthedJson("/ui/api/actions/promote-intake", {
            owner: wiRef.owner,
            repo: wiRef.repo,
            issue_number: wiRef.number,
            concurrency: concurrencyObj,
            thread_id: evt.thread_id,
            cursor_id: evt.cursor_id,
          });
          showActionBanner("Promoted #" + wiRef.number + " to tsf:ready", false);
          await loadInitialSnapshot();
        } catch (_) {}
      });
      bar.appendChild(promoteBtn);
    }

    if (wiRef) {
      for (const cmd of ["/tsf retry", "/tsf review", "/tsf verify", "/tsf pause"]) {
        const btn = el("button", "tiny-btn", cmd);
        btn.type = "button";
        btn.addEventListener("click", async () => {
          try {
            await postAuthedJson("/ui/api/actions/slash-command", {
              owner: wiRef.owner,
              repo: wiRef.repo,
              target_number: wiRef.number,
              is_pr: wiRef.kind === "pr",
              command: cmd,
              concurrency: wiRef.kind === "issue" ? concurrencyObj : undefined,
              thread_id: evt.thread_id,
              cursor_id: evt.cursor_id,
            });
            showActionBanner("Posted " + cmd + " as mikeacjones", false);
            await loadInitialSnapshot();
          } catch (_) {}
        });
        bar.appendChild(btn);
      }
    }

    const prNumber = p.pr_number || (wiRef && wiRef.kind === "pr" ? wiRef.number : null);
    if (prNumber && (wiRef || evt.project_id)) {
      const targetPayloadBase = wiRef
        ? { owner: wiRef.owner, repo: wiRef.repo, pr_number: Number(prNumber) }
        : { project_id: evt.project_id, pr_number: Number(prNumber) };

      const approveBtn = el("button", "tiny-btn", "Approve PR #" + prNumber);
      approveBtn.type = "button";
      approveBtn.addEventListener("click", async () => {
        try {
          await postAuthedJson("/ui/api/actions/pr/review", {
            ...targetPayloadBase,
            decision: "approve",
            expected_head_sha: p.head_sha || undefined,
            thread_id: evt.thread_id,
            cursor_id: evt.cursor_id,
          });
          showActionBanner("Approved PR #" + prNumber + " as mikeacjones", false);
          await loadInitialSnapshot();
        } catch (_) {}
      });
      bar.appendChild(approveBtn);

      const mergeBtn = el("button", "tiny-btn", "Squash Merge #" + prNumber);
      mergeBtn.type = "button";
      mergeBtn.addEventListener("click", async () => {
        try {
          await postAuthedJson("/ui/api/actions/pr/merge", {
            ...targetPayloadBase,
            merge_method: "squash",
            expected_head_sha: p.head_sha || undefined,
            thread_id: evt.thread_id,
            cursor_id: evt.cursor_id,
          });
          showActionBanner("Merged PR #" + prNumber + " as mikeacjones", false);
          await loadInitialSnapshot();
        } catch (_) {}
      });
      bar.appendChild(mergeBtn);
    }

    return bar.childNodes.length ? bar : null;
  }

  function renderEventCard(evt, extraBadgeText, inboxItem, isFocused) {
    const cls = ("block-card " + schemaAccentClass(evt.block_schema) + (isFocused ? " inbox-focused" : "")).trim();
    const card = el("article", cls);
    const meta = el("div", "card-meta");
    const left = el("div", "card-meta-left");
    left.appendChild(el("span", "pill", evt.block_schema));
    left.appendChild(el("span", null, evt.canonical_channel || evt.channel_path));
    if (evt.actionable) left.appendChild(el("span", "pill pill-action", "actionable"));
    if (extraBadgeText) left.appendChild(el("span", "pill pill-warn", extraBadgeText));
    if (evt.prompt_rev !== null && evt.prompt_rev !== undefined) {
      const shaShort = evt.issue_body_sha256 ? ":" + String(evt.issue_body_sha256).slice(0, 8) : "";
      left.appendChild(el("span", "pill", "rev#" + evt.prompt_rev + shaShort));
    }

    const right = el("div", "card-meta-right");
    if (evt.workitem_id) right.appendChild(el("span", null, evt.workitem_id));
    if (evt.run_ulid) right.appendChild(el("span", null, "run/" + String(evt.run_ulid).slice(0, 10)));
    right.appendChild(el("span", null, "#" + evt.cursor_id + " · " + formatTime(evt.created_at_ms)));

    meta.appendChild(left);
    meta.appendChild(right);
    card.appendChild(meta);
    card.appendChild(renderTypedBlockBody(evt));
    if (evt.actionable || inboxItem) {
      const bar = renderHitlActionBar(evt, inboxItem);
      if (bar) card.appendChild(bar);
    }
    return card;
  }

  function renderBlackboardView(projectId) {
    const bb = state.blackboards[projectId] || {
      active_discoveries: [],
      stale_discoveries: [],
      ci_health_rollups: [],
    };
    const grid = el("div", "blackboard-grid");

    const discPanel = el("section", "bb-panel");
    discPanel.appendChild(el("h3", null, projectId + "/discoveries (Active <= 20 · 30d TTL)"));
    discPanel.appendChild(
      el(
        "p",
        "bb-note",
        "Role-gated Evidence blackboard notes; physically hidden in Rust from cold Automated Review and Stage-2 Adversarial Brakes."
      )
    );
    if (!bb.active_discoveries.length && !bb.stale_discoveries.length) {
      discPanel.appendChild(el("div", "empty-state", "No discoveries recorded for " + projectId + " yet."));
    } else {
      const tbl = el("table", "data-table");
      const thead = el("thead");
      const hr = el("tr");
      for (const col of ["Status", "Kind", "Repo / Paths", "Summary"]) hr.appendChild(el("th", null, col));
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tbody = el("tbody");
      for (const d of [...bb.active_discoveries, ...bb.stale_discoveries]) {
        const tr = el("tr");
        tr.appendChild(
          el("td", null).appendChild(
            el("span", d.status === "active" ? "pill pill-auto" : "pill pill-warn", d.status)
          ).parentNode
        );
        tr.appendChild(el("td", null, d.kind));
        tr.appendChild(el("td", null, d.repo + " " + d.paths_json + (d.symbol ? " · " + d.symbol : "")));
        tr.appendChild(el("td", null, d.summary));
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      discPanel.appendChild(tbl);
    }
    grid.appendChild(discPanel);

    const ciPanel = el("section", "bb-panel");
    ciPanel.appendChild(el("h3", null, projectId + "/ci-health (Rolling 30d Brake Telemetry)"));
    ciPanel.appendChild(
      el("p", "bb-note", "Aggregated Check step outcomes across pass, Gate-4 flake, fail, and Gate-0/2 refused.")
    );
    if (!bb.ci_health_rollups.length) {
      ciPanel.appendChild(el("div", "empty-state", "No rolling 30d Check sightings for " + projectId + " yet."));
    } else {
      const tbl = el("table", "data-table");
      const thead = el("thead");
      const hr = el("tr");
      for (const col of ["Repo", "Step", "Pass", "Flake", "Fail", "Refused"]) hr.appendChild(el("th", null, col));
      thead.appendChild(hr);
      tbl.appendChild(thead);
      const tbody = el("tbody");
      for (const s of bb.ci_health_rollups) {
        const tr = el("tr");
        tr.appendChild(el("td", null, s.repo));
        tr.appendChild(el("td", null, s.step_name));
        tr.appendChild(el("td", null, s.pass_count));
        tr.appendChild(el("td", null, s.flake_count));
        tr.appendChild(el("td", null, s.fail_count));
        tr.appendChild(el("td", null, s.refused_count));
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      ciPanel.appendChild(tbl);
    }
    grid.appendChild(ciPanel);
    return grid;
  }

  function renderWorkItemsView() {
    const wrap = el("div", "feed-container");
    if (!state.workitems.length) {
      wrap.appendChild(el("div", "empty-state", "No tracked Work items in runs-ledger.db yet."));
      return wrap;
    }
    for (const wi of state.workitems) {
      const accent =
        wi.status === "action_required" || wi.status === "failed"
          ? "schema-danger"
          : wi.status === "running"
          ? "schema-warn"
          : "schema-ok";
      const card = el("article", "block-card " + accent);
      const head = el("div", "card-meta");
      const left = el("div", "card-meta-left");
      left.appendChild(el("span", "pill", wi.status));
      left.appendChild(el("span", "card-headline", wi.workitem_id));
      const right = el("div", "card-meta-right");
      right.appendChild(el("span", null, "runs: " + wi.total_runs + " · " + formatTime(wi.updated_at_ms)));
      head.appendChild(left);
      head.appendChild(right);
      card.appendChild(head);
      card.appendChild(
        renderKvGrid([
          ["Project", wi.project_id],
          ["Task / Pool", [wi.latest_task, wi.runner_pool].filter(Boolean).join(" · ")],
          ["Harness / Model", [wi.harness, wi.model].filter(Boolean).join(" ")],
          ["Epoch / SHA", wi.epoch_id ? "epoch " + wi.epoch_id + (wi.head_sha ? " @ " + wi.head_sha : "") : wi.head_sha],
          ["Fault", wi.fault_code],
        ])
      );
      wrap.appendChild(card);
    }
    return wrap;
  }

  function renderMainView() {
    if (!state.authenticated) return;
    els.feedContainer.replaceChildren();
    const view = state.activeView;

    if (view.kind === "inbox") {
      els.viewTitle.textContent = "Attention Inbox";
      els.viewSubtitle.textContent = "Actionable brakes, clarifications, release gates, and ops alerts";

      const items = state.showAllInbox ? state.allInboxItems : state.attentionInbox;
      const toolbar = el("div", "inbox-toolbar");
      toolbar.appendChild(
        el(
          "span",
          null,
          "Keyboard triage: ← / → focus item (" +
            (items.length ? Math.min(state.inboxIndex + 1, items.length) + "/" + items.length : "0/0") +
            ")"
        )
      );
      const toggleHistoryBtn = el(
        "button",
        "tiny-btn",
        state.showAllInbox ? "Active unread only" : "Show read & snoozed"
      );
      toggleHistoryBtn.type = "button";
      toggleHistoryBtn.addEventListener("click", async () => {
        state.showAllInbox = !state.showAllInbox;
        state.inboxIndex = 0;
        if (state.showAllInbox) await refreshFullInbox();
        renderMainView();
      });
      toolbar.appendChild(toggleHistoryBtn);
      els.feedContainer.appendChild(toolbar);

      if (!items.length) {
        els.feedContainer.appendChild(el("div", "empty-state", "Inbox zero — no actionable Work items waiting on human input."));
        return;
      }
      if (state.inboxIndex >= items.length) state.inboxIndex = items.length - 1;
      items.forEach((item, idx) => {
        let badge = item.early_woken_from_snooze ? "early-woken snooze" : null;
        if (!badge && item.is_snoozed) badge = "snoozed";
        if (!badge && !item.is_unread) badge = "read";
        els.feedContainer.appendChild(renderEventCard(item.latest_event, badge, item, idx === state.inboxIndex));
      });
      return;
    }

    if (view.kind === "workitems") {
      els.viewTitle.textContent = "Work Items";
      els.viewSubtitle.textContent = "Live Orchestrator ledger snapshots across active and completed Work items";
      els.feedContainer.appendChild(renderWorkItemsView());
      return;
    }

    if (view.kind === "blackboard") {
      els.viewTitle.textContent = view.projectId + " / blackboard";
      els.viewSubtitle.textContent = "Two-stream Evidence blackboard (discoveries + rolling 30d ci-health)";
      els.feedContainer.appendChild(renderBlackboardView(view.projectId));
      return;
    }

    if (view.kind === "channel") {
      els.viewTitle.textContent = "# " + view.path;
      els.viewSubtitle.textContent = "Monotonic cursor-ordered typed event blocks";
      let events = state.channelEventsCache.get(view.path);
      if (!events) {
        events = Array.from(state.eventsByCursor.values())
          .filter((e) => (e.canonical_channel || e.channel_path) === view.path)
          .sort((a, b) => a.cursor_id - b.cursor_id);
      }
      if (!events.length) {
        els.feedContainer.appendChild(el("div", "empty-state", "No event blocks recorded in " + view.path + " yet."));
        return;
      }
      for (const evt of events.slice().reverse()) {
        els.feedContainer.appendChild(renderEventCard(evt, null));
      }
    }
  }

  // --- Mobile WireGuard Drawer ---
  function openDrawer() {
    els.channelDrawer.classList.add("drawer-open");
    els.drawerBackdrop.classList.remove("hidden");
    els.drawerToggle.setAttribute("aria-expanded", "true");
  }

  function closeDrawer() {
    els.channelDrawer.classList.remove("drawer-open");
    els.drawerBackdrop.classList.add("hidden");
    els.drawerToggle.setAttribute("aria-expanded", "false");
  }

  // --- Cmd+K Quick Switcher Palette & New Project Composer ---
  function openNewProjectComposer() {
    if (!els.newProjectBackdrop) return;
    state.composerOpen = true;
    els.newProjectBackdrop.classList.remove("hidden");
    if (els.newProjectIdea) els.newProjectIdea.focus();
  }

  function closeNewProjectComposer() {
    state.composerOpen = false;
    if (els.newProjectBackdrop) els.newProjectBackdrop.classList.add("hidden");
  }

  function buildCmdkCatalog() {
    const items = [
      { label: "Attention Inbox", hint: "view", action: () => selectView({ kind: "inbox" }) },
      { label: "Work Items", hint: "view", action: () => selectView({ kind: "workitems" }) },
      { label: "New Project (Greenfield Inception)", hint: "action", action: () => openNewProjectComposer() },
    ];
    for (const proj of state.channelTree.projects || []) {
      for (const ch of proj.channels || []) {
        if (ch.label === "blackboard") {
          items.push({
            label: proj.project_id + "/blackboard",
            hint: "Evidence blackboard",
            action: () => selectView({ kind: "blackboard", projectId: proj.project_id }),
          });
        } else {
          items.push({
            label: ch.channel_path,
            hint: ch.event_count + " events",
            action: () => selectView({ kind: "channel", path: ch.channel_path }),
          });
        }
      }
    }
    for (const gch of state.channelTree.global_channels || []) {
      items.push({
        label: gch.channel_path,
        hint: "global channel",
        action: () => selectView({ kind: "channel", path: gch.channel_path }),
      });
    }
    for (const wi of state.workitems || []) {
      items.push({
        label: wi.workitem_id,
        hint: wi.status,
        action: () => selectView({ kind: "workitems" }),
      });
    }
    return items;
  }

  function openCmdk() {
    state.cmdkOpen = true;
    els.cmdkBackdrop.classList.remove("hidden");
    els.cmdkInput.value = "";
    filterCmdk("");
    els.cmdkInput.focus();
  }

  function closeCmdk() {
    state.cmdkOpen = false;
    els.cmdkBackdrop.classList.add("hidden");
  }

  function filterCmdk(query) {
    const needle = query.trim().toLowerCase();
    const all = buildCmdkCatalog();
    state.cmdkItems = needle
      ? all.filter((i) => i.label.toLowerCase().includes(needle) || i.hint.toLowerCase().includes(needle))
      : all;
    state.cmdkIndex = 0;
    renderCmdkList();
  }

  function renderCmdkList() {
    els.cmdkResults.replaceChildren();
    state.cmdkItems.forEach((item, idx) => {
      const li = el("li", "cmdk-option" + (idx === state.cmdkIndex ? " selected" : ""));
      li.setAttribute("role", "option");
      li.appendChild(el("span", null, item.label));
      li.appendChild(el("span", "pill", item.hint));
      li.addEventListener("click", () => {
        closeCmdk();
        item.action();
      });
      els.cmdkResults.appendChild(li);
    });
  }

  function wireEvents() {
    els.drawerToggle.addEventListener("click", () => {
      if (els.channelDrawer.classList.contains("drawer-open")) closeDrawer();
      else openDrawer();
    });
    els.drawerBackdrop.addEventListener("click", closeDrawer);

    els.toggleIdleBtn.addEventListener("click", () => {
      state.showIdleChannels = !state.showIdleChannels;
      renderSidebar();
    });

    els.cmdkTrigger.addEventListener("click", openCmdk);
    els.cmdkBackdrop.addEventListener("click", (e) => {
      if (e.target === els.cmdkBackdrop) closeCmdk();
    });
    els.cmdkInput.addEventListener("input", () => filterCmdk(els.cmdkInput.value));

    if (els.newProjectBtn) {
      els.newProjectBtn.addEventListener("click", openNewProjectComposer);
    }
    if (els.newProjectClose) {
      els.newProjectClose.addEventListener("click", closeNewProjectComposer);
    }
    if (els.newProjectCancel) {
      els.newProjectCancel.addEventListener("click", closeNewProjectComposer);
    }
    if (els.newProjectBackdrop) {
      els.newProjectBackdrop.addEventListener("click", (e) => {
        if (e.target === els.newProjectBackdrop) closeNewProjectComposer();
      });
    }
    if (els.newProjectForm) {
      els.newProjectForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const idea = (els.newProjectIdea.value || "").trim();
        if (!idea) return;
        try {
          const res = await postAuthedJson("/ui/api/actions/inception/new", {
            idea,
            owner: els.newProjectOwner ? els.newProjectOwner.value : "mikeacjones",
            visibility: els.newProjectVisibility ? els.newProjectVisibility.value : "private",
            auto_accept_first: Boolean(els.newProjectAuto && els.newProjectAuto.checked),
          });
          els.newProjectIdea.value = "";
          closeNewProjectComposer();
          showActionBanner("Started greenfield inception " + res.workflow_id + " as " + res.actor, false);
        } catch (_) {}
      });
    }

    document.addEventListener("keydown", (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (state.cmdkOpen) closeCmdk();
        else openCmdk();
        return;
      }
      if (state.composerOpen) {
        if (e.key === "Escape") {
          e.preventDefault();
          closeNewProjectComposer();
        }
        return;
      }
      if (state.cmdkOpen) {
        if (e.key === "Escape") {
          e.preventDefault();
          closeCmdk();
        } else if (e.key === "ArrowDown" && state.cmdkItems.length) {
          e.preventDefault();
          state.cmdkIndex = (state.cmdkIndex + 1) % state.cmdkItems.length;
          renderCmdkList();
        } else if (e.key === "ArrowUp" && state.cmdkItems.length) {
          e.preventDefault();
          state.cmdkIndex = (state.cmdkIndex - 1 + state.cmdkItems.length) % state.cmdkItems.length;
          renderCmdkList();
        } else if (e.key === "Enter" && state.cmdkItems[state.cmdkIndex]) {
          e.preventDefault();
          const chosen = state.cmdkItems[state.cmdkIndex];
          closeCmdk();
          chosen.action();
        }
        return;
      }

      // Keyboard triage (`→` / `←`) in Attention Inbox when not typing in an input control
      const activeTag = document.activeElement ? document.activeElement.tagName : "";
      if (activeTag === "INPUT" || activeTag === "TEXTAREA" || activeTag === "SELECT") return;
      if (state.authenticated && state.activeView.kind === "inbox") {
        const list = state.showAllInbox ? state.allInboxItems : state.attentionInbox;
        if (!list.length) return;
        if (e.key === "ArrowRight") {
          e.preventDefault();
          state.inboxIndex = (state.inboxIndex + 1) % list.length;
          renderMainView();
        } else if (e.key === "ArrowLeft") {
          e.preventDefault();
          state.inboxIndex = (state.inboxIndex - 1 + list.length) % list.length;
          renderMainView();
        }
      }
    });

    els.authForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const tok = els.authTokenInput.value.trim();
      if (!tok) return;
      els.authTokenInput.value = "";
      try {
        await exchangeBootstrapToken(tok);
        if (await loadInitialSnapshot()) {
          state.pollGeneration += 1;
          runLongPollLoop(state.pollGeneration);
        }
      } catch (err) {
        showAuthGate(err.message || "Authentication failed");
      }
    });

    els.logoutBtn.addEventListener("click", async () => {
      try {
        await fetch("/ui/api/logout", {
          method: "POST",
          credentials: "same-origin",
          headers: state.csrfToken ? { "x-tsf-csrf": state.csrfToken } : {},
        });
      } catch (_) {}
      state.csrfToken = null;
      showAuthGate();
    });
  }

  async function boot() {
    wireEvents();
    const fragmentToken = extractAndScrubHashToken();
    try {
      if (fragmentToken) {
        await exchangeBootstrapToken(fragmentToken);
      } else {
        const ok = await probeExistingSession();
        if (!ok) {
          showAuthGate();
          return;
        }
      }
      if (await loadInitialSnapshot()) {
        state.pollGeneration += 1;
        runLongPollLoop(state.pollGeneration);
      }
    } catch (err) {
      showAuthGate(err.message || "Authentication required");
    }
  }

  boot();
})();
