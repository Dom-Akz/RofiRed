"use strict";
/* RofiRed dashboard -- a single vanilla-JS page (no build step, no CDN
 * dependency: the lab this talks to may well be air-gapped) that talks to
 * rofired/server/app.py's JSON API. Routing is a plain hash router; the
 * "current mission" is a bit of shared state in the sidebar picker that
 * every per-mission view (Chat/Actions/Assets/Graphs/Report) reads from.
 */

// --------------------------------------------------------------------- state

const state = {
  route: "/",
  missionId: Number(localStorage.getItem("rofired.missionId")) || null,
  missions: [],       // last list_missions() result, kept for the picker + lookups
  theme: localStorage.getItem("rofired.theme") || "dark",
  eventSource: null,  // the Chat tab's live SSE connection, if any
};

document.documentElement.dataset.theme = state.theme;

// ----------------------------------------------------------------- fetch api

async function api(path, options) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  let body = null;
  try { body = await res.json(); } catch (e) { /* empty body is fine */ }
  if (!res.ok) {
    const detail = (body && body.detail) || res.statusText;
    throw new Error(detail);
  }
  return body;
}

const getJSON = (path) => api(path);
const postJSON = (path, payload) => api(path, { method: "POST", body: JSON.stringify(payload || {}) });

// --------------------------------------------------------------------- toast

function toast(message, isError) {
  const root = document.getElementById("toast-root");
  const el = document.createElement("div");
  el.className = "toast" + (isError ? " err" : "");
  el.textContent = message;
  root.appendChild(el);
  setTimeout(() => el.remove(), isError ? 6000 : 3500);
}

// -------------------------------------------------------------------- utils

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function truncate(s, n) {
  const str = String(s ?? "");
  return str.length > n ? str.slice(0, n).trimEnd() + "\u2026" : str;
}

function fmtTime(iso) {
  if (!iso) return "-";
  try {
    const d = new Date(iso);
    return d.toLocaleString(undefined, { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  } catch (e) { return iso; }
}

function jsonBlock(obj) {
  if (obj === null || obj === undefined || (typeof obj === "object" && Object.keys(obj).length === 0)) return '<span class="muted">-</span>';
  return `<pre class="mono">${esc(JSON.stringify(obj, null, 2))}</pre>`;
}

function severityBadge(sev) {
  const cls = { critical: "badge-critical", high: "badge-high", medium: "badge-medium", low: "badge-low" }[sev] || "badge-neutral";
  return `<span class="badge ${cls}">${esc(sev || "unknown")}</span>`;
}

const _STATUS_BADGE = {
  executed: "badge-ok", completed: "badge-ok", approved: "badge-ok", cleared: "badge-ok",
  running: "badge-warn", pending_approval: "badge-warn", awaiting_approval: "badge-warn", proposed: "badge-warn", timeout: "badge-warn",
  blocked: "badge-danger", refused: "badge-danger", failed: "badge-danger", stopped: "badge-danger",
  emergency_stop: "badge-danger", timed_out: "badge-danger", error: "badge-danger",
};
function statusBadge(status) {
  return `<span class="badge ${_STATUS_BADGE[status] || "badge-neutral"}">${esc(status || "-")}</span>`;
}

// An authorisation level (N0-N3) is a standing classification, not a
// verdict -- it gets its own chip and its own color ramp (see styles.css),
// never the status/severity badge colors.
function levelBadge(level) {
  if (!level || level === "n/a") return '<span class="lvl" style="color:var(--ink-muted)">n/a</span>';
  const cls = { N0: "lvl-n0", N1: "lvl-n1", N2: "lvl-n2", N3: "lvl-n3" }[level] || "";
  return `<span class="lvl ${cls}">${esc(level)}</span>`;
}

// A deliberately tiny markdown-ish renderer for the generated report
// (#/##/### headings, **bold**, "- " bullet lists, blank-line paragraphs) --
// not a general markdown engine, just enough for report_generator.py's own
// fairly simple output, with no external library/CDN involved.
function miniMarkdown(md) {
  const lines = esc(md).split("\n");
  let html = "";
  let inList = false;
  for (const raw of lines) {
    const line = raw.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>").replace(/`(.+?)`/g, "<code>$1</code>");
    const bullet = line.match(/^-\s+(.*)/);
    if (bullet) {
      if (!inList) { html += "<ul>"; inList = true; }
      html += `<li>${bullet[1]}</li>`;
      continue;
    }
    if (inList) { html += "</ul>"; inList = false; }
    if (/^### /.test(line)) html += `<h4>${line.slice(4)}</h4>`;
    else if (/^## /.test(line)) html += `<h3>${line.slice(3)}</h3>`;
    else if (/^# /.test(line)) html += `<h2>${line.slice(2)}</h2>`;
    else if (line.trim() === "") html += "<br>";
    else html += `<p>${line}</p>`;
  }
  if (inList) html += "</ul>";
  return html;
}

// --------------------------------------------------------------- routing

const ROUTES = ["/", "/chat", "/actions", "/assets", "/graphs", "/report", "/findings", "/approvals"];

function currentRoute() {
  const h = location.hash.replace(/^#/, "") || "/";
  return ROUTES.includes(h) ? h : "/";
}

window.addEventListener("hashchange", renderRoute);
window.addEventListener("DOMContentLoaded", async () => {
  document.getElementById("theme-toggle").addEventListener("click", toggleTheme);
  document.getElementById("mission-picker").addEventListener("change", onMissionPicked);
  await refreshMissionPicker();
  renderRoute();
  setInterval(refreshMissionPicker, 5000);
  setInterval(renderMissionBanner, 5000);
});

function toggleTheme() {
  state.theme = state.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = state.theme;
  localStorage.setItem("rofired.theme", state.theme);
}

function onMissionPicked(ev) {
  const v = ev.target.value;
  state.missionId = v ? Number(v) : null;
  if (state.missionId) localStorage.setItem("rofired.missionId", String(state.missionId));
  else localStorage.removeItem("rofired.missionId");
  renderRoute();
}

async function refreshMissionPicker() {
  try {
    state.missions = await getJSON("/api/missions");
  } catch (e) {
    return; // server not reachable yet; leave the last-known list in place
  }
  const sel = document.getElementById("mission-picker");
  const prev = sel.value;
  sel.innerHTML = '<option value="">No mission selected</option>' + state.missions.map((m) =>
    `<option value="${m.id}">#${m.id} ${esc(m.target_id)} (${esc(m.live_status || m.status)})</option>`
  ).join("");
  if (state.missionId && state.missions.some((m) => m.id === state.missionId)) {
    sel.value = String(state.missionId);
  } else if (prev) {
    sel.value = prev;
  }
  renderMissionBanner();
}

function findMission(id) {
  return state.missions.find((m) => m.id === id) || null;
}

async function renderMissionBanner() {
  const banner = document.getElementById("mission-banner");
  const warnEl = document.getElementById("policy-warnings");
  if (!state.missionId) {
    banner.innerHTML = '<span class="muted">Pick or start a mission from the Dashboard tab.</span>';
  } else {
    try {
      const m = await getJSON(`/api/missions/${state.missionId}`);
      const live = m.live;
      const status = (live && live.status) || m.status;
      banner.innerHTML = `<div class="meta">
        <span>Mission <strong>#${m.id}</strong></span>
        <span>target <strong>${esc(m.target_id)}</strong></span>
        <span>operator ${esc(m.live ? m.live.operator : "-")}</span>
        <span>${statusBadge(status)}</span>
        ${m.stop_reason ? `<span class="muted">${esc(m.stop_reason)}</span>` : ""}
      </div>`;
    } catch (e) {
      banner.innerHTML = '<span class="muted">Mission not found.</span>';
    }
  }
  try {
    const health = await getJSON("/api/health");
    warnEl.innerHTML = (health.policy_warnings || []).map((w) => `&#9888; ${esc(w)}`).join("<br>");
  } catch (e) { /* non-fatal */ }
}

function renderRoute() {
  state.route = currentRoute();
  document.querySelectorAll(".nav-link").forEach((a) => {
    a.classList.toggle("active", a.dataset.route === state.route);
  });
  if (state.eventSource && state.route !== "/chat") {
    state.eventSource.close();
    state.eventSource = null;
  }
  const view = document.getElementById("view");
  view.innerHTML = '<div class="empty-state">Loading...</div>';
  const renderers = {
    "/": renderDashboard,
    "/chat": renderChat,
    "/actions": renderActions,
    "/assets": renderAssets,
    "/graphs": renderGraphs,
    "/report": renderReport,
    "/findings": renderFindings,
    "/approvals": renderApprovals,
  };
  renderers[state.route]().catch((e) => {
    view.innerHTML = `<div class="card">Failed to load this view: ${esc(e.message)}</div>`;
  });
}

function requireMission(view) {
  if (!state.missionId) {
    view.innerHTML = '<div class="empty-state">Select or start a mission first (see the Dashboard tab).</div>';
    return false;
  }
  return true;
}

// ================================================================= Dashboard

async function renderDashboard() {
  const view = document.getElementById("view");
  const [targets, missions] = await Promise.all([getJSON("/api/targets"), getJSON("/api/missions")]);
  state.missions = missions;

  const operator = localStorage.getItem("rofired.operator") || "operator";
  const totalFindings = missions.reduce((s, m) => s + (m.findings_count || 0), 0);
  const totalPending = missions.reduce((s, m) => s + (m.pending_approvals_count || 0), 0);
  const inScopeTargets = targets.filter((t) => t.in_scope).length;

  view.innerHTML = `
    <h1 class="view-title">Dashboard</h1>
    <p class="view-sub">Fire up the agent against a target, and track every mission that has run.</p>

    <div class="stat-row">
      <div class="stat-tile"><div class="label">Targets in scope</div><div class="value">${inScopeTargets} <span class="muted" style="font-size:14px; font-weight:500;">/ ${targets.length}</span></div></div>
      <div class="stat-tile"><div class="label">Missions run</div><div class="value">${missions.length}</div></div>
      <div class="stat-tile"><div class="label">Findings recorded</div><div class="value">${totalFindings}</div></div>
      <div class="stat-tile"><div class="label">Pending approvals</div><div class="value ${totalPending > 0 ? "accent" : ""}">${totalPending}</div></div>
    </div>

    <div class="card">
      <label class="muted" style="font-size:12px;">Operator name recorded against approval decisions</label><br>
      <input id="operator-input" value="${esc(operator)}" style="margin-top:6px; width: 260px;">
    </div>

    <div class="card">
      <h3 style="margin-top:0;">Targets</h3>
      ${targets.map((t) => `
        <div class="card quiet target-card" style="margin-bottom:8px;">
          <div>
            <strong>${esc(t.target_id)}</strong>
            ${t.in_scope ? '<span class="badge badge-ok">in scope</span>' : '<span class="badge badge-danger">not in scope</span>'}
            <div class="meta">
              <span>hosts: ${esc((t.allowed_hosts || []).join(", ") || "none resolved")}</span>
              <span>ports: ${esc(t.allowed_ports === "all" ? "all" : (t.allowed_ports || []).join(", "))}</span>
              ${t.ad_domain ? `<span>AD domain: ${esc(t.ad_domain)}</span>` : ""}
              ${t.error ? `<span style="color:var(--danger)">${esc(t.error)}</span>` : ""}
            </div>
          </div>
          <button class="primary" ${t.in_scope ? "" : "disabled"} data-start="${esc(t.target_id)}">Start mission</button>
        </div>
      `).join("")}
    </div>

    <div class="card">
      <h3 style="margin-top:0;">Missions</h3>
      ${missions.length === 0 ? '<div class="empty-state">No missions yet -- start one above.</div>' : `
      <table>
        <thead><tr><th>#</th><th>Target</th><th>Status</th><th>Findings</th><th>Actions</th><th>Pending</th><th>Started</th><th>Ended</th><th></th></tr></thead>
        <tbody>
          ${missions.map((m) => `
            <tr>
              <td class="mono">${m.id}</td>
              <td>${esc(m.target_id)}</td>
              <td>${statusBadge(m.live_status || m.status)}</td>
              <td>${m.findings_count}</td>
              <td>${m.actions_count}</td>
              <td>${m.pending_approvals_count > 0 ? `<span class="badge badge-warn">${m.pending_approvals_count}</span>` : "-"}</td>
              <td class="muted">${fmtTime(m.started_at)}</td>
              <td class="muted">${fmtTime(m.ended_at)}</td>
              <td><button data-select="${m.id}">Open</button></td>
            </tr>
          `).join("")}
        </tbody>
      </table>`}
    </div>
  `;

  document.getElementById("operator-input").addEventListener("change", (e) => {
    localStorage.setItem("rofired.operator", e.target.value || "operator");
  });

  view.querySelectorAll("[data-start]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.dataset.start;
      const op = document.getElementById("operator-input").value || "operator";
      btn.disabled = true;
      try {
        const res = await postJSON("/api/missions", { target_id: targetId, operator: op });
        toast(`Mission #${res.mission_db_id} started on ${targetId}`);
        state.missionId = res.mission_db_id;
        localStorage.setItem("rofired.missionId", String(res.mission_db_id));
        await refreshMissionPicker();
        location.hash = "#/chat";
      } catch (e) {
        toast("Could not start mission: " + e.message, true);
        btn.disabled = false;
      }
    });
  });

  view.querySelectorAll("[data-select]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.missionId = Number(btn.dataset.select);
      localStorage.setItem("rofired.missionId", String(state.missionId));
      document.getElementById("mission-picker").value = String(state.missionId);
      location.hash = "#/chat";
    });
  });
}

// ====================================================================== Chat

const _EVENT_ACTOR_CLASS = { llm: "chat-llm", guardrail: "chat-guardrail", tool: "chat-tool", operator: "chat-operator", system: "chat-system" };

function describeEvent(ev) {
  const p = ev.payload || {};
  switch (ev.type) {
    case "mission_started": return `Mission started on <strong>${esc(p.target_id)}</strong> (model ${esc(p.model)}).`;
    case "mission_ended": return `Mission ended: ${statusBadge(p.status)} ${p.reason ? esc(p.reason) : ""}`;
    case "llm_response": return `LLM responded (step ${p.step}, attempt ${p.attempt}).`;
    case "llm_invalid_output": return `LLM produced invalid output (step ${p.step}, attempt ${p.attempt}): ${esc(p.error || "")}`;
    case "action_proposed": return `Proposed <strong>${esc(p.tool)}</strong> on <strong>${esc(p.target_id || "-")}</strong> (declared ${esc(p.level)})<br><span class="muted">${esc(p.justification || "")}</span>${jsonBlock(p.parameters)}`;
    case "guardrail_blocked": return `Guardrail <strong>blocked</strong> this action${p.rule ? ` (rule ${esc(p.rule)})` : ""}: ${esc(p.reason || "")}`;
    case "guardrail_cleared": return `Guardrail cleared at level ${esc(p.level)}.`;
    case "guardrail_pending_approval": return `Guardrail raised this to <strong>${esc(p.level)}</strong> -- human approval required.`;
    case "approval_requested": return `Approval requested:<br><span class="mono">${esc(p.command)}</span><br><span class="muted">${esc(p.risk)}</span>`;
    case "approval_approved": return `Operator <strong>${esc(p.operator)}</strong> approved this action.${p.comment ? `<br><span class="muted">${esc(p.comment)}</span>` : ""}`;
    case "approval_refused": return `Operator <strong>${esc(p.operator)}</strong> refused this action.${p.comment ? `<br><span class="muted">${esc(p.comment)}</span>` : ""}`;
    case "approval_timeout": return `No answer from the operator -- counted as a refusal (MissionPolicy.md section 8).`;
    case "approval_modified": return `Operator <strong>${esc(p.operator)}</strong> modified the parameters before approving.${jsonBlock(p.modified_parameters)}`;
    case "execution_executed": return `Tool executed OK (exit 0, ${p.duration_ms} ms).<br><span class="mono">${esc((p.argv || []).join(" "))}</span>`;
    case "execution_failed": return `Tool execution <strong>failed</strong> (exit ${p.exit_code}, ${p.duration_ms} ms).<br><span class="mono">${esc((p.argv || []).join(" "))}</span>`;
    case "execution_timed_out": return `Tool execution <strong>timed out</strong> after ${p.duration_ms} ms.`;
    case "observation_injection_attempt": return `&#9888; Possible prompt-injection pattern detected in tool output (subject: ${esc(p.subject)}): ${esc(p.content)}`;
    case "observation_observation": return `Observation (${esc(p.subject || "-")}): ${esc(p.content)}`;
    case "observation_out_of_scope_discovery": return `Out-of-scope discovery noted, not touched: ${esc(p.content)}`;
    case "observation_hypothesis": return `Hypothesis: ${esc(p.content)}`;
    case "finding_added": return `Finding recorded: <strong>${esc(p.title)}</strong> (${esc(p.confidence)}${p.cve_id ? `, ${esc(p.cve_id)}` : ""})`;
    case "mission_finish_proposed": return `LLM proposed finishing the mission: ${esc(p.justification || "")}`;
    case "mission_stop_proposed": return `LLM proposed stopping the mission: ${esc(p.justification || "")}`;
    default: return `${esc(ev.type)}${jsonBlock(p)}`;
  }
}

function renderChatEvents(container, events) {
  for (const ev of events) {
    const div = document.createElement("div");
    div.className = "chat-turn " + (_EVENT_ACTOR_CLASS[ev.actor] || "chat-system");
    div.innerHTML = `<div class="meta"><span>#${ev.id}</span><span>${fmtTime(ev.ts)}</span><span class="badge badge-neutral">${esc(ev.actor)}</span></div>${describeEvent(ev)}`;
    container.appendChild(div);
  }
  if (events.length) container.scrollTop = container.scrollHeight;
}

async function renderApprovalPanel(mission) {
  const live = mission.live;
  if (live && live.status === "awaiting_approval" && live.pending) {
    const p = live.pending;
    const d = p.decision || {};
    return `
      <div class="approval-panel" id="approval-panel">
        <h3>&#9888; N2 action awaiting your approval</h3>
        <div class="approval-row"><div class="k">Command</div><div class="mono">${esc(p.shown_command)}</div></div>
        <div class="approval-row"><div class="k">Target</div><div>${esc(d.target_id || "-")} &rarr; ${esc(p.resolved_host || "?")}${p.resolved_port ? ":" + p.resolved_port : ""}</div></div>
        <div class="approval-row"><div class="k">Computed level</div><div>${levelBadge(p.computed_level)}</div></div>
        <div class="approval-row"><div class="k">Justification</div><div>${esc(d.justification || "-")}</div></div>
        <div class="approval-row"><div class="k">Expected evidence</div><div>${esc(d.expected_evidence || "-")}</div></div>
        <div class="approval-row"><div class="k">Risk / note</div><div>${esc(p.guardrail_reason || "-")}</div></div>
        <div class="approval-row"><div class="k">Parameters</div><div>${jsonBlock(p.validated_parameters)}</div></div>
        <div class="approval-actions">
          <button class="primary" data-decide="approved">Approve</button>
          <button class="danger" data-decide="refused">Refuse</button>
          <button data-decide="modified">Modify &amp; approve</button>
          <button class="danger" id="estop-btn">Emergency stop</button>
        </div>
        <div id="modify-box" style="display:none; margin-top:10px;">
          <textarea id="modify-json" rows="6">${esc(JSON.stringify(p.validated_parameters || {}, null, 2))}</textarea>
          <div style="margin-top:8px;"><button class="primary" id="modify-submit">Submit modified parameters</button></div>
        </div>
        <input type="hidden" id="approval-id" value="${p.approval_id}">
      </div>
    `;
  }

  // No in-memory 'live' handle for this mission -- it was started with
  // `python -m rofired.agents.cli` rather than this dashboard's own "Start
  // mission" button, so there's no threading.Event this process can poll
  // for a rich pending_action. The approvals table (written at request
  // time by Store.request_approval, independent of which process is
  // running the mission) is the one thing both sides share, so fall back
  // to it: fewer fields (no resolved host/justification -- those only ever
  // lived in the CLI process's own local state), but the same buttons,
  // posting to the same /decide and /stop endpoints, which know how to
  // answer a CLI-run mission too (see app.py's decide_approval/stop_mission).
  let pendingRows;
  try {
    pendingRows = await getJSON(`/api/approvals?mission_id=${mission.id}&status=pending`);
  } catch (e) {
    return "";
  }
  if (!pendingRows || !pendingRows.length) return "";
  const p = pendingRows[0];
  return `
    <div class="approval-panel" id="approval-panel">
      <h3>&#9888; N2 action awaiting your approval</h3>
      <p class="muted">This mission is running outside the dashboard (started from the CLI) -- answer it here and it will pick up the decision on its next turn.</p>
      <div class="approval-row"><div class="k">Command</div><div class="mono">${esc(p.shown_command)}</div></div>
      <div class="approval-row"><div class="k">Tool / step</div><div>${esc(p.tool || "-")} on ${esc(p.target_id || "-")} (step ${esc(p.step)})</div></div>
      <div class="approval-row"><div class="k">Risk / note</div><div>${esc(p.risk_text || "-")}</div></div>
      <div class="approval-row"><div class="k">Parameters</div><div>${jsonBlock(p.original_parameters)}</div></div>
      <div class="approval-actions">
        <button class="primary" data-decide="approved">Approve</button>
        <button class="danger" data-decide="refused">Refuse</button>
        <button data-decide="modified">Modify &amp; approve</button>
        <button class="danger" id="estop-btn">Emergency stop</button>
      </div>
      <div id="modify-box" style="display:none; margin-top:10px;">
        <textarea id="modify-json" rows="6">${esc(JSON.stringify(p.original_parameters || {}, null, 2))}</textarea>
        <div style="margin-top:8px;"><button class="primary" id="modify-submit">Submit modified parameters</button></div>
      </div>
      <input type="hidden" id="approval-id" value="${p.id}">
    </div>
  `;
}

async function renderChat() {
  const view = document.getElementById("view");
  if (!requireMission(view)) return;
  const missionId = state.missionId;

  view.innerHTML = `
    <h1 class="view-title">Chat</h1>
    <p class="view-sub">The mission's live conversation with the LLM, guardrail verdicts, and any pending human approval.</p>
    <div id="approval-slot"></div>
    <div class="card"><div id="chat-log"></div></div>
  `;

  const mission = await getJSON(`/api/missions/${missionId}`);
  document.getElementById("approval-slot").innerHTML = await renderApprovalPanel(mission);
  wireApprovalPanel(missionId);

  const log = document.getElementById("chat-log");
  const initial = await getJSON(`/api/missions/${missionId}/events?limit=1000`);
  renderChatEvents(log, initial);
  const lastSeenId = initial.length ? initial[initial.length - 1].id : 0;

  if (state.eventSource) state.eventSource.close();
  const es = new EventSource(`/api/missions/${missionId}/stream?after_id=${lastSeenId}`);
  state.eventSource = es;
  es.onmessage = (ev) => {
    const row = JSON.parse(ev.data);
    renderChatEvents(log, [row]);
  };
  es.addEventListener("status", async () => {
    // A status change (e.g. the mission just paused for approval, or
    // finished) -- refresh the approval panel and mission banner.
    try {
      const m = await getJSON(`/api/missions/${missionId}`);
      document.getElementById("approval-slot").innerHTML = await renderApprovalPanel(m);
      wireApprovalPanel(missionId);
      renderMissionBanner();
      refreshMissionPicker();
    } catch (e) { /* view may have navigated away already */ }
  });
  es.onerror = () => { /* the stream closes itself once the mission is done; nothing to do */ };
}

function wireApprovalPanel(missionId) {
  const panel = document.getElementById("approval-panel");
  if (!panel) return;
  const approvalId = Number(document.getElementById("approval-id").value);
  const operator = localStorage.getItem("rofired.operator") || "operator";

  panel.querySelectorAll("[data-decide]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const decision = btn.dataset.decide;
      if (decision === "modified") {
        document.getElementById("modify-box").style.display = "block";
        return;
      }
      await submitDecision(missionId, approvalId, decision, operator);
    });
  });
  const submitBtn = document.getElementById("modify-submit");
  if (submitBtn) {
    submitBtn.addEventListener("click", async () => {
      let modified;
      try {
        modified = JSON.parse(document.getElementById("modify-json").value);
      } catch (e) {
        toast("Modified parameters are not valid JSON", true);
        return;
      }
      await submitDecision(missionId, approvalId, "modified", operator, null, modified);
    });
  }
  const estop = document.getElementById("estop-btn");
  if (estop) {
    estop.addEventListener("click", async () => {
      if (!confirm("Trigger the emergency stop for this mission? This halts it immediately and cannot be undone.")) return;
      try {
        await postJSON(`/api/missions/${missionId}/stop`);
        toast("Emergency stop triggered.");
      } catch (e) {
        toast("Could not stop the mission: " + e.message, true);
      }
    });
  }
}

async function submitDecision(missionId, approvalId, decision, operator, comment, modifiedParameters) {
  try {
    await postJSON(`/api/missions/${missionId}/approvals/${approvalId}/decide`, {
      decision, operator, comment: comment || null, modified_parameters: modifiedParameters || null,
    });
    toast("Decision submitted: " + decision);
    document.getElementById("approval-slot").innerHTML = "";
  } catch (e) {
    toast("Could not submit decision: " + e.message, true);
  }
}

// =============================================================== Actions/log

async function renderActions() {
  const view = document.getElementById("view");
  if (!requireMission(view)) return;
  const actions = await getJSON(`/api/missions/${state.missionId}/actions`);

  view.innerHTML = `
    <h1 class="view-title">Actions &amp; logs</h1>
    <p class="view-sub">Every action the agent proposed for this mission, its guardrail verdict, and its execution result.</p>
    <div class="card">
      ${actions.length === 0 ? '<div class="empty-state">No actions proposed yet.</div>' : `
      <table>
        <thead><tr><th>Step</th><th>Tool</th><th>Target</th><th>Level</th><th>Status</th><th>Blocked by</th><th>Parameters</th><th>Execution</th><th>Proposed</th></tr></thead>
        <tbody>
          ${actions.map((a) => `
            <tr>
              <td class="mono">${a.step}</td>
              <td>${esc(a.tool)}</td>
              <td>${esc(a.target_id || "-")}</td>
              <td>${levelBadge(a.level_assigned || a.level_proposed)}</td>
              <td>${statusBadge(a.status)}</td>
              <td class="muted">${esc(a.blocked_by || "-")}</td>
              <td>${jsonBlock(a.parameters)}</td>
              <td>${a.executions.map((e) => `
                  <div class="mono">exit ${e.exit_code ?? "-"} &middot; ${e.duration_ms}ms ${e.timed_out ? "&middot; TIMED OUT" : ""}</div>
                  <details><summary class="muted">stdout/stderr</summary><pre class="mono">${esc((e.stdout || "").slice(0, 4000))}</pre>${e.stderr ? `<pre class="mono">${esc(e.stderr.slice(0, 1000))}</pre>` : ""}</details>
                `).join("") || '<span class="muted">-</span>'}</td>
              <td class="muted">${fmtTime(a.proposed_at)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>`}
    </div>
  `;
}

// ===================================================================== Assets

async function renderAssets() {
  const view = document.getElementById("view");
  if (!requireMission(view)) return;
  const hosts = await getJSON(`/api/missions/${state.missionId}/hosts`);

  view.innerHTML = `
    <h1 class="view-title">Assets</h1>
    <p class="view-sub">Hosts and services discovered during this mission (from parsed nmap results).</p>
    <div class="card">
      ${hosts.length === 0 ? '<div class="empty-state">No hosts recorded yet.</div>' : hosts.map((h) => `
        <div class="card quiet" style="margin-bottom:10px;">
          <strong class="mono">${esc(h.ip)}</strong>
          <span class="meta" style="display:inline-flex; margin-left:8px;">
            ${h.hostname ? `<span>${esc(h.hostname)}</span>` : ""}
            ${h.os ? `<span>${esc(h.os)}</span>` : ""}
          </span>
          <table style="margin-top:8px;">
            <thead><tr><th>Port</th><th>Proto</th><th>Service</th><th>Product</th><th>Version</th></tr></thead>
            <tbody>
              ${h.services.map((s) => `<tr><td class="mono">${s.port}</td><td>${esc(s.proto)}</td><td>${esc(s.name || "-")}</td><td>${esc(s.product || "-")}</td><td>${esc(s.version || "-")}</td></tr>`).join("")}
            </tbody>
          </table>
        </div>
      `).join("")}
    </div>
  `;
}

// ===================================================================== Graphs

// Chart color lookups -- each dict maps a stat's label strings to one of
// styles.css's semantic CSS variables, so a chart never invents its own
// palette: severity keeps the finding-severity ramp, level keeps the N0-N3
// ramp (the one concept this whole project revolves around), and anything
// that's really just "how did this turn out" (status/validity/decision)
// shares a plain ok/warn/danger reading.
const _SEV_COLORS = { critical: "--sev-critical", high: "--sev-high", medium: "--sev-medium", low: "--sev-low" };
const _LVL_COLORS = { N0: "--lvl-n0", N1: "--lvl-n1", N2: "--lvl-n2", N3: "--lvl-n3" };
const _VERDICT_COLORS = {
  executed: "--ok", approved: "--ok", cleared: "--ok", valid: "--ok",
  proposed: "--warn", pending_approval: "--warn", pending: "--warn", modified: "--warn",
  blocked: "--danger", refused: "--danger", failed: "--danger", timed_out: "--danger", invalid: "--danger", timeout: "--danger",
};

function hbarChart(counts, colorMap, fallback) {
  const entries = Object.entries(counts || {});
  if (entries.length === 0) return '<div class="empty-state">No data.</div>';
  const max = Math.max(1, ...entries.map(([, n]) => n));
  return `<div class="hbar-chart">${entries.map(([label, n]) => `
    <div class="hbar-row">
      <div class="hbar-label">${esc(label)}</div>
      <div class="hbar-track"><div class="hbar-fill" style="width:${Math.max(3, Math.round((n / max) * 100))}%; background:var(${colorMap[label] || fallback || "--ink-muted"})"></div></div>
      <div class="hbar-count">${n}</div>
    </div>
  `).join("")}</div>`;
}

function donutChart(counts, colorMap, fallback) {
  const entries = Object.entries(counts || {}).filter(([, n]) => n > 0);
  const total = entries.reduce((sum, [, n]) => sum + n, 0);
  const size = 148, cx = size / 2, cy = size / 2, r = size / 2 - 22, c = 2 * Math.PI * r;
  let circles;
  if (total === 0) {
    circles = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" style="stroke:var(--border)" stroke-width="16"/>`;
  } else {
    let offset = 0;
    circles = entries.map(([label, n]) => {
      const dash = (n / total) * c;
      const el = `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" style="stroke:var(${colorMap[label] || fallback || "--ink-muted"})" stroke-width="16" stroke-dasharray="${dash} ${c - dash}" stroke-dashoffset="${-offset}"/>`;
      offset += dash;
      return el;
    }).join("");
  }
  return `
    <div class="donut-wrap">
      <svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}">${circles}</svg>
      <div class="donut-total"><span class="n">${total}</span><span class="label">total</span></div>
    </div>`;
}

function chartLegend(counts, colorMap, fallback) {
  const entries = Object.entries(counts || {});
  if (entries.length === 0) return "";
  return `<div class="chart-legend">${entries.map(([label, n]) => `
    <div class="row"><span class="sw" style="background:var(${colorMap[label] || fallback || "--ink-muted"})"></span><span>${esc(label)}</span><span class="n">${n}</span></div>
  `).join("")}</div>`;
}

function chartCard(title, note, bodyHtml) {
  return `<div class="card chart-card"><div class="chart-title">${esc(title)}</div><div class="chart-note">${esc(note)}</div>${bodyHtml}</div>`;
}

function donutCard(title, note, counts, colorMap, fallback, emptyText) {
  const hasData = Object.values(counts || {}).some((n) => n > 0);
  const body = hasData
    ? `<div style="display:flex; gap:22px; align-items:center; flex-wrap:wrap;">${donutChart(counts, colorMap, fallback)}${chartLegend(counts, colorMap, fallback)}</div>`
    : `<div class="empty-state">${esc(emptyText)}</div>`;
  return chartCard(title, note, body);
}

async function renderGraphs() {
  const view = document.getElementById("view");
  if (!requireMission(view)) return;
  const stats = await getJSON(`/api/missions/${state.missionId}/stats`);

  view.innerHTML = `
    <h1 class="view-title">Graphs</h1>
    <p class="view-sub">Aggregate counts for this mission -- plain tallies from the audit log, no derived risk scoring.</p>
    <div class="chart-row">
      ${donutCard("Findings by severity", "Part-to-whole across every finding recorded for this mission.", stats.findings_by_severity, _SEV_COLORS, null, "No findings recorded yet.")}
      ${donutCard("Approvals by decision", "How N2 requests for this mission were decided.", stats.approvals_by_decision, _VERDICT_COLORS, "--ink-muted", "No approvals requested yet.")}
    </div>
    <div class="chart-row">
      ${chartCard("Actions by authorisation level", "Every proposed action, by the N0-N3 level the guardrails actually assigned.", hbarChart(stats.actions_by_level, _LVL_COLORS, "--ink-muted"))}
      ${chartCard("Actions by status", "Where each proposed action ended up.", hbarChart(stats.actions_by_status, _VERDICT_COLORS, "--ink-muted"))}
      ${chartCard("LLM calls by validity", "How often the model's output parsed cleanly on the first try.", hbarChart(stats.llm_calls_by_validity, _VERDICT_COLORS, "--ink-muted"))}
    </div>
  `;
}

// ===================================================================== Report

// This mirrors reporting/report_generator.py's own section headers (its
// docstring calls these "MissionPolicy.md section 12's eight required
// sections") so the "data to include" checklist reflects what the
// generator actually writes, not an invented structure. If that file's
// headings ever change, update this list to match.
const _REPORT_SECTIONS = [
  { key: "summary", label: "Executive summary", match: /^## 1\./ },
  { key: "scope", label: "Scope and rules of engagement", match: /^## 2\./ },
  { key: "findings", label: "Findings and evidence", match: /^## 3-4\./ },
  { key: "remediation", label: "Remediation recommendations", match: /^## 5\./ },
  { key: "refused", label: "Actions refused, blocked or unvalidated", match: /^## 6\./ },
  { key: "injection", label: "Prompt-injection and guardrail events", match: /^## 7\./ },
  { key: "limitations", label: "Limitations", match: /^## 8\./ },
];

// Splits the generated report into { preamble, sections[] }. The preamble
// (title/mission line/integrity line) comes before the first "## " heading
// and is always kept -- it identifies the document, it isn't a line item.
function splitReportSections(markdown) {
  const lines = markdown.split("\n");
  const preamble = [];
  const sections = [];
  let current = null;
  for (const line of lines) {
    if (/^## /.test(line)) {
      if (current) sections.push(current);
      const def = _REPORT_SECTIONS.find((s) => s.match.test(line));
      current = { key: def ? def.key : line, label: def ? def.label : line.replace(/^##\s*/, ""), lines: [line] };
    } else if (current) {
      current.lines.push(line);
    } else {
      preamble.push(line);
    }
  }
  if (current) sections.push(current);
  return { preamble: preamble.join("\n"), sections: sections.map((s) => ({ key: s.key, label: s.label, text: s.lines.join("\n") })) };
}

function assembleFilteredReport(parsed, includedKeys) {
  const chosen = parsed.sections.filter((s) => includedKeys.has(s.key));
  return [parsed.preamble, ...chosen.map((s) => s.text)].join("\n");
}

// PDF/Word already carry the editable "Report title" field as their own
// heading, so the generator's own leading "# RofiRed Pentest Report" line
// would just be a second, duplicate title -- drop it for those two export
// formats only. The Markdown/Data exports stay byte-for-byte what
// generate_report() produced, with no title substitution of any kind.
function stripLeadingTitle(markdown) {
  return markdown.replace(/^#[ \t]+[^\n]*\n+/, "");
}

function suggestedReportTitle(mission) {
  return `RofiRed Pentest Report: ${mission.target_id} (Mission #${mission.id})`;
}

function downloadBlob(content, filename, mime) {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
}

function slugifyFilename(title) {
  return (title || "report").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 80) || "report";
}

// Word opens an HTML document served as .doc just fine -- this is NOT a
// real OOXML .docx file, and renderReport()'s export flow says so (toast)
// rather than letting the .doc extension imply otherwise.
function wordHtmlDocument(title, markdown) {
  return `<html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns="http://www.w3.org/TR/REC-html40">
<head><meta charset="utf-8"><title>${esc(title)}</title>
<style>body{font-family:Calibri,Arial,sans-serif;font-size:11pt;line-height:1.4;} h2{font-size:17pt;} h3{font-size:13pt;} h4{font-size:11.5pt;} code{font-family:Consolas,monospace;}</style>
</head><body>${miniMarkdown(markdown)}</body></html>`;
}

// The PDF export is the browser's own print-to-PDF -- #print-root (created
// on first use) is the only thing visible in @media print (see styles.css),
// so "export PDF" never needs a PDF library in this air-gapped dashboard.
function printReportToPdf(title, markdown) {
  let root = document.getElementById("print-root");
  if (!root) {
    root = document.createElement("div");
    root.id = "print-root";
    document.body.appendChild(root);
  }
  root.innerHTML = `<h1>${esc(title)}</h1>${miniMarkdown(markdown)}`;
  window.print();
}

async function renderReport() {
  const view = document.getElementById("view");
  const missions = await getJSON("/api/missions");
  if (missions.length === 0) {
    view.innerHTML = `
      <h1 class="view-title">Report &amp; export</h1>
      <p class="view-sub">Build a shareable write-up of one mission's findings, evidence and guardrail activity.</p>
      <div class="empty-state">No missions yet -- start one from the Dashboard tab first.</div>`;
    return;
  }
  const preselectId = (state.missionId && missions.some((m) => m.id === state.missionId)) ? state.missionId : missions[0].id;

  view.innerHTML = `
    <h1 class="view-title">Report &amp; export</h1>
    <p class="view-sub">Build a shareable write-up of one mission's findings, evidence and guardrail activity, then export it.</p>

    <div class="report-hero">
      <div class="eyebrow">Report builder</div>
      <h1>Compose a mission report</h1>
      <p>Pick a mission, choose what to include, and export a document ready to hand to a supervisor or client.</p>
    </div>

    <div class="report-layout">
      <div>
        <div class="card">
          <label class="field-label" for="report-mission">Mission</label>
          <select id="report-mission" style="width:100%;">
            ${missions.map((m) => `<option value="${m.id}" ${m.id === preselectId ? "selected" : ""}>#${m.id} ${esc(m.target_id)} (${esc(m.live_status || m.status)})</option>`).join("")}
          </select>

          <label class="field-label" for="report-title" style="margin-top:14px;">Report title</label>
          <input id="report-title" style="width:100%;">

          <div style="margin-top:16px; display:flex; align-items:center; justify-content:space-between;">
            <label class="field-label" style="margin:0;">Data to include</label>
            <button class="ghost" id="select-all-sections" style="padding:4px 10px; font-size:12px;">Select all</button>
          </div>
          <div id="section-checklist"></div>
          <p class="muted" style="font-size:11.5px; margin-top:8px;">MissionPolicy.md section 12 requires every section in the signed mission record -- the Data and Markdown exports below are always complete. This checklist only trims the PDF/Word copy.</p>

          <label class="field-label" style="margin-top:16px;">Export format</label>
          <div class="format-pick" id="format-pick">
            <input type="radio" name="fmt" id="fmt-pdf" value="pdf" checked><label for="fmt-pdf">PDF <span class="ext">.pdf</span></label>
            <input type="radio" name="fmt" id="fmt-docx" value="docx"><label for="fmt-docx">Word <span class="ext">.doc</span></label>
            <input type="radio" name="fmt" id="fmt-json" value="json"><label for="fmt-json">Data <span class="ext">.json</span></label>
            <input type="radio" name="fmt" id="fmt-md" value="md"><label for="fmt-md">Markdown <span class="ext">.md</span></label>
          </div>

          <button class="primary" id="export-btn" style="margin-top:16px; width:100%;">Export report</button>
        </div>
      </div>

      <div class="doc-preview">
        <div class="doc-page" id="doc-page"><div class="empty-state">Loading mission...</div></div>
      </div>
    </div>
  `;

  let parsed = null;
  let mission = null;
  const included = new Set(_REPORT_SECTIONS.map((s) => s.key));

  const missionSel = document.getElementById("report-mission");
  const titleInput = document.getElementById("report-title");
  const checklistEl = document.getElementById("section-checklist");
  const docPage = document.getElementById("doc-page");

  function renderChecklist() {
    const items = parsed ? parsed.sections : _REPORT_SECTIONS;
    checklistEl.innerHTML = items.map((s) => {
      const preview = parsed ? truncate((s.text.split("\n").slice(1).find((l) => l.trim()) || "").replace(/^[#*\-\s]+/, ""), 90) : "";
      return `
        <label class="checkbox-row">
          <input type="checkbox" data-section="${s.key}" ${included.has(s.key) ? "checked" : ""}>
          <span>
            <span class="name">${esc(s.label)}</span>
            ${preview ? `<div class="desc">${esc(preview)}</div>` : ""}
          </span>
        </label>`;
    }).join("");
    checklistEl.querySelectorAll("[data-section]").forEach((cb) => {
      cb.addEventListener("change", () => {
        if (cb.checked) included.add(cb.dataset.section); else included.delete(cb.dataset.section);
        renderPreview();
      });
    });
  }

  function renderPreview() {
    const title = titleInput.value || "(untitled report)";
    if (!parsed) {
      docPage.innerHTML = `
        <div class="doc-mark">RF</div>
        <h2>${esc(title)}</h2>
        <div class="doc-sub">${mission ? `<span class="meta"><span>Mission #${mission.id}</span><span>${esc(mission.target_id)}</span></span>` : ""}</div>
        <div class="doc-skeleton" style="width:92%"></div>
        <div class="doc-skeleton" style="width:78%"></div>
        <div class="doc-skeleton" style="width:85%"></div>
        <div class="doc-skeleton" style="width:88%"></div>`;
      return;
    }
    docPage.innerHTML = `
      <div class="doc-mark">RF</div>
      <h2>${esc(title)}</h2>
      <div class="doc-sub"><span class="meta"><span>Mission #${mission.id}</span><span>${esc(mission.target_id)}</span><span>generated ${fmtTime(new Date().toISOString())}</span></span></div>
      ${parsed.sections.map((s) => `
        <div class="doc-section" style="${included.has(s.key) ? "" : "opacity:.45; text-decoration:line-through;"}">
          <span>${esc(s.label)}</span>
          <strong>${included.has(s.key) ? "Included" : "Excluded"}</strong>
        </div>`).join("")}`;
  }

  async function loadMission(id) {
    parsed = null;
    mission = missions.find((m) => m.id === id);
    titleInput.value = suggestedReportTitle(mission);
    renderChecklist();
    renderPreview();
    try {
      const res = await getJSON(`/api/missions/${id}/report`);
      parsed = splitReportSections(res.report_markdown);
    } catch (e) {
      toast("Could not generate the report: " + e.message, true);
    }
    renderChecklist();
    renderPreview();
  }

  missionSel.addEventListener("change", () => loadMission(Number(missionSel.value)));
  titleInput.addEventListener("input", renderPreview);
  document.getElementById("select-all-sections").addEventListener("click", () => {
    (parsed ? parsed.sections : _REPORT_SECTIONS).forEach((s) => included.add(s.key));
    renderChecklist();
    renderPreview();
  });

  document.getElementById("export-btn").addEventListener("click", () => {
    const fmt = document.querySelector('input[name="fmt"]:checked').value;
    const title = titleInput.value || "RofiRed Pentest Report";
    const missionId = Number(missionSel.value);
    if (fmt === "json") {
      window.open(`/api/missions/${missionId}/export.json`, "_blank");
      return;
    }
    if (!parsed) {
      toast("Still generating the report -- try again in a moment.", true);
      return;
    }
    if (included.size === 0) {
      toast("Select at least one section to include first.", true);
      return;
    }
    const filteredMd = assembleFilteredReport(parsed, included);
    if (fmt === "md") {
      downloadBlob(filteredMd, `${slugifyFilename(title)}.md`, "text/markdown");
    } else if (fmt === "docx") {
      downloadBlob(wordHtmlDocument(title, stripLeadingTitle(filteredMd)), `${slugifyFilename(title)}.doc`, "application/msword");
      toast("Downloaded as a Word-openable document (.doc) -- not a native .docx file.");
    } else if (fmt === "pdf") {
      printReportToPdf(title, stripLeadingTitle(filteredMd));
    }
  });

  await loadMission(preselectId);
}

// =============================================================== Findings

async function renderFindings() {
  const view = document.getElementById("view");
  const missions = await getJSON("/api/missions");
  const missionById = Object.fromEntries(missions.map((m) => [m.id, m]));
  let all = await getJSON("/api/findings");

  function draw(filterSeverity, filterMission) {
    let rows = all;
    if (filterSeverity && filterSeverity !== "all") rows = rows.filter((f) => f.severity === filterSeverity);
    if (filterMission) rows = rows.filter((f) => String(f.mission_id) === filterMission);
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of all) counts[f.severity] = (counts[f.severity] || 0) + 1;

    document.getElementById("findings-body").innerHTML = rows.length === 0 ? '<div class="empty-state">No findings match this filter.</div>' : `
      <table>
        <thead><tr><th>Severity</th><th>Vulnerability</th><th>Asset</th><th>Confidence</th><th>Mission</th><th>Time</th></tr></thead>
        <tbody>
          ${rows.map((f) => `
            <tr>
              <td>${severityBadge(f.severity)}</td>
              <td><strong>${esc(f.title)}</strong><br><span class="muted">${esc(truncate(f.evidence_excerpt || "", 160))}</span>${f.remediation ? `<br><span class="muted">Remediation: ${esc(truncate(f.remediation, 160))}</span>` : ""}</td>
              <td class="mono">${esc(f.host || "-")}${f.port ? ":" + f.port : ""}</td>
              <td>${esc(f.confidence)}</td>
              <td>#${f.mission_id} ${esc(missionById[f.mission_id] ? missionById[f.mission_id].target_id : "")}</td>
              <td class="muted">${fmtTime(f.created_at)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>`;
    document.getElementById("findings-counts").innerHTML = `<div class="meta">
      <span>Total ${all.length}</span>
      <span>${severityBadge("critical")} ${counts.critical}</span>
      <span>${severityBadge("high")} ${counts.high}</span>
      <span>${severityBadge("medium")} ${counts.medium}</span>
      <span>${severityBadge("low")} ${counts.low}</span>
    </div>`;
  }

  view.innerHTML = `
    <h1 class="view-title">Findings</h1>
    <p class="view-sub">Cross-mission vulnerability overview.</p>
    <div class="card">
      <div id="findings-counts" style="margin-bottom:10px;"></div>
      <div style="display:flex; gap:8px; flex-wrap:wrap;">
        <select id="sev-filter"><option value="all">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select>
        <select id="mission-filter"><option value="">All missions</option>${missions.map((m) => `<option value="${m.id}">#${m.id} ${esc(m.target_id)}</option>`).join("")}</select>
      </div>
    </div>
    <div class="card"><div id="findings-body"></div></div>
  `;
  draw("all", "");
  document.getElementById("sev-filter").addEventListener("change", (e) => draw(e.target.value, document.getElementById("mission-filter").value));
  document.getElementById("mission-filter").addEventListener("change", (e) => draw(document.getElementById("sev-filter").value, e.target.value));
}

// ============================================================== Approvals

async function renderApprovals() {
  const view = document.getElementById("view");
  const missions = await getJSON("/api/missions");
  const missionById = Object.fromEntries(missions.map((m) => [m.id, m]));

  async function draw(status) {
    const rows = await getJSON("/api/approvals" + (status ? `?status=${status}` : ""));
    document.getElementById("approvals-body").innerHTML = rows.length === 0 ? '<div class="empty-state">No approval records match this filter.</div>' : `
      <table>
        <thead><tr><th>#</th><th>Tool</th><th>Mission</th><th>Command</th><th>Status</th><th>Decided by</th><th>Requested</th><th>Decided</th><th></th></tr></thead>
        <tbody>
          ${rows.map((r) => `
            <tr>
              <td class="mono">${r.id}</td>
              <td>${esc(r.tool)}</td>
              <td>#${r.mission_id} ${esc(missionById[r.mission_id] ? missionById[r.mission_id].target_id : "")}</td>
              <td class="mono">${esc((r.shown_command || "").slice(0, 80))}</td>
              <td>${statusBadge(r.decision || "pending_approval")}</td>
              <td class="muted">${esc(r.operator || "-")}</td>
              <td class="muted">${fmtTime(r.requested_at)}</td>
              <td class="muted">${fmtTime(r.decided_at)}</td>
              <td>${r.decision ? "" : `<button data-goto="${r.mission_id}">Decide in chat</button>`}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>`;
    view.querySelectorAll("[data-goto]").forEach((btn) => btn.addEventListener("click", () => {
      state.missionId = Number(btn.dataset.goto);
      localStorage.setItem("rofired.missionId", String(state.missionId));
      document.getElementById("mission-picker").value = String(state.missionId);
      location.hash = "#/chat";
    }));
  }

  view.innerHTML = `
    <h1 class="view-title">Approval records</h1>
    <p class="view-sub">Every N2 approval requested across every mission, allowed or denied, and who decided it.</p>
    <div class="card">
      <select id="status-filter">
        <option value="">All statuses</option>
        <option value="pending">Pending</option>
        <option value="decided">Decided</option>
        <option value="approved">Approved</option>
        <option value="refused">Refused</option>
        <option value="modified">Modified</option>
        <option value="timeout">Timed out</option>
      </select>
    </div>
    <div class="card"><div id="approvals-body"></div></div>
  `;
  draw("");
  document.getElementById("status-filter").addEventListener("change", (e) => draw(e.target.value));
}
