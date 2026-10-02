/* Sarathy Clients — SC shell
 *
 * Vanilla ES modules, no bundler, no framework. Tauri-ready: the shell is a
 * static document that talks to the local daemon control surface over relative
 * URLs, so wrapping it in a webview needs no UI change (job spec section F).
 */

export const API_BASE = "./api";
export const VERSION = "0.1.0";

const state = {
  snapshot: null,
  capabilities: [],
  allowlist: [],
  grants: [],
  jobs: [],
  logs: [],
  services: [],
  approvals: [],
  errors: [],
  screen: "status",
};

/* ------------------------------------------------------------------ transport */

async function api(path, options = {}) {
  const url = `${API_BASE}/${path}`;
  const res = await fetch(url, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  const text = await res.text();
  let body = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      throw new Error(`${path}: response was not JSON (${res.status})`);
    }
  }
  if (!res.ok) {
    throw new Error((body && body.error) || `${path} failed with ${res.status}`);
  }
  return body;
}

function pushError(message) {
  state.errors.unshift({ at: new Date().toISOString(), message });
  state.errors = state.errors.slice(0, 20);
  renderErrorBar();
}

/* --------------------------------------------------------------------- router */

const SCREENS = [
  { id: "status", label: "Status", blurb: "daemon health, gateway link, last heartbeat" },
  { id: "capabilities", label: "Capabilities", blurb: "registered surface, state and risk class" },
  { id: "policy", label: "Allowlist & Grants", blurb: "what this node will accept, and under which grant" },
  { id: "jobs", label: "Jobs", blurb: "local job table and A2A state" },
  { id: "logs", label: "Logs", blurb: "append-only local audit log" },
];

function screenFromHash() {
  const id = (window.location.hash || "").replace(/^#\/?/, "").split("?")[0];
  return SCREENS.some((s) => s.id === id) ? id : "status";
}

function navigate(id) {
  window.location.hash = `#/${id}`;
}

/* --------------------------------------------------------------------- render */

const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};

function renderErrorBar() {
  const bar = document.getElementById("errorbar");
  bar.innerHTML = "";
  if (state.errors.length === 0) {
    bar.hidden = true;
    return;
  }
  bar.hidden = false;
  const first = state.errors[0];
  bar.appendChild(el("span", "errorbar-dot"));
  bar.appendChild(el("span", "errorbar-text", `${first.message}`));
  bar.appendChild(el("span", "errorbar-count", `${state.errors.length}`));
}

function renderNav() {
  const nav = document.getElementById("nav");
  nav.innerHTML = "";
  for (const screen of SCREENS) {
    const active = screen.id === state.screen;
    const btn = el("button", `nav-item${active ? " is-active" : ""}`);
    btn.type = "button";
    btn.dataset.screen = screen.id;
    btn.appendChild(el("span", "nav-label", screen.label));
    btn.appendChild(el("span", "nav-blurb", screen.blurb));
    btn.addEventListener("click", () => navigate(screen.id));
    nav.appendChild(btn);
  }
}

function card(title, subtitle) {
  const section = el("section", "card");
  const head = el("div", "card-head");
  head.appendChild(el("h2", "card-title", title));
  if (subtitle) head.appendChild(el("p", "card-sub", subtitle));
  section.appendChild(head);
  const body = el("div", "card-body");
  section.appendChild(body);
  section.body = body;
  return section;
}

function kvGrid(pairs) {
  const grid = el("div", "kv");
  for (const [label, value, tone] of pairs) {
    const cell = el("div", `kv-cell${tone ? ` tone-${tone}` : ""}`);
    cell.appendChild(el("span", "kv-key", label));
    cell.appendChild(el("span", "kv-val", value === undefined || value === null || value === "" ? "—" : String(value)));
    grid.appendChild(cell);
  }
  return grid;
}

function badge(text, tone) {
  return el("span", `badge badge-${tone || "neutral"}`, text);
}

/**
 * Build a table. A row may be an array of cells (string or Node) or an already
 * built <tr>, so a screen that needs per-row markup (a badge, a revoke button)
 * composes it directly instead of going through cell coercion.
 */
function table(headers, rows) {
  const t = el("table", "table");
  const thead = el("thead");
  const hrow = el("tr");
  for (const h of headers) hrow.appendChild(el("th", null, h));
  thead.appendChild(hrow);
  t.appendChild(thead);
  const tbody = el("tbody");
  for (const row of rows) {
    if (row instanceof Node) {
      tbody.appendChild(row);
      continue;
    }
    const tr = el("tr");
    for (const cell of row) {
      const td = el("td");
      if (cell instanceof Node) td.appendChild(cell);
      else td.textContent = cell === undefined || cell === null || cell === "" ? "—" : String(cell);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  t.appendChild(tbody);
  return t;
}

function emptyState(title, detail) {
  const box = el("div", "empty");
  box.appendChild(el("div", "empty-title", title));
  box.appendChild(el("div", "empty-detail", detail));
  return box;
}

/** Grant state as the daemon reports it; never guessed from the wire document. */
function grantState(g) {
  return g.state || (g.revoked ? "revoked" : "unknown");
}

function grantTone(g) {
  switch (grantState(g)) {
    case "active":
      return "ok";
    case "spent":
    case "expired":
      return "warn";
    default:
      return "bad";
  }
}

function riskTone(risk) {
  if (risk === "auto") return "ok";
  if (risk === "ask") return "warn";
  return "bad";
}

function stateTone(stateName) {
  if (stateName === "enabled" || stateName === "ready") return "ok";
  if (stateName === "registered" || stateName === "submitted" || stateName === "running") return "info";
  if (stateName === "deprecated" || stateName === "input-required" || stateName === "draining") return "warn";
  return "bad";
}

function linkTone(stateName) {
  if (stateName === "ready") return "ok";
  if (stateName === "pairing" || stateName === "connecting") return "warn";
  return "bad";
}

/* --------------------------------------------------------------------- screens */

function renderStatus(root) {
  const s = state.snapshot;
  if (!s) {
    root.appendChild(emptyState("Daemon unreachable", "The control surface answered but returned no status. Is the sc daemon running?"));
    return;
  }

  const hero = el("div", `hero hero-${linkTone(s.state)}`);
  const heroLeft = el("div", "hero-left");
  heroLeft.appendChild(el("div", "hero-node", s.name || s.node));
  heroLeft.appendChild(el("div", "hero-state", `${s.state} · ${s.platform}`));
  hero.appendChild(heroLeft);
  const heroRight = el("div", "hero-right");
  heroRight.appendChild(badge(s.connected ? "linked" : "link down", linkTone(s.state)));
  heroRight.appendChild(badge(s.paired ? "paired" : "unpaired", s.paired ? "ok" : "warn"));
  hero.appendChild(heroRight);
  root.appendChild(hero);

  const link = card("Gateway link", "the node dials out; there is no inbound path to this machine");
  link.body.appendChild(kvGrid([
    ["Gateway URL", s.gateway_url],
    ["Protocol", `envelope v1 · registry v${(state.snapshot && state.snapshot.protocol_version) || 1}`],
    ["Node id", s.node],
    ["Session", s.session_id],
    ["Paired at", s.paired_at],
    ["Capabilities hash", s.capabilities_hash],
    ["Last heartbeat", s.last_heartbeat],
    ["Last frame in", s.last_recv],
    ["Last frame out", s.last_send],
    ["Uptime", `${s.uptime_s}s`],
    ["Active calls", s.active_calls],
    ["Last error", s.last_error || "none"],
  ]));
  root.appendChild(link);

  const policy = card("Policy", "enforced here, on the node — the gateway cannot widen it");
  const pol = s.policy || {};
  policy.body.appendChild(kvGrid([
    ["Allowlist rows", pol.allowlist],
    ["Grants total", pol.grants],
    ["Grants active", pol.grants_active],
    ["Grants revoked", pol.grants_revoked],
    ["Grants expired", pol.grants_expired],
    ["Policy source", pol.source || "unknown"],
  ]));
  root.appendChild(policy);

  const appr = card("Pending approvals", "elevation requests waiting on Viswa");
  if (state.approvals.length === 0) {
    appr.body.appendChild(emptyState("No pending approvals", "Nothing is blocked waiting on a decision."));
  } else {
    appr.body.appendChild(table(
      ["Approval", "Capability", "Scope", "Raised"],
      state.approvals.map((a) => [a.id, a.capability, a.scope, a.raised_at]),
    ));
  }
  root.appendChild(appr);

  const svc = card("Node-local services", "declared in config.yaml; only these can be exposed");
  if (state.services.length === 0) {
    svc.body.appendChild(emptyState("No services declared", "Add services: to config.yaml, then restart the daemon."));
  } else {
    svc.body.appendChild(table(
      ["Service", "Type", "Port", "Exposed", "Listening"],
      state.services.map((d) => [
        d.name,
        d.type,
        d.port,
        badge(d.registered ? "exposed" : "declared", d.registered ? "ok" : "neutral"),
        badge(d.running ? "up" : "down", d.running ? "ok" : "bad"),
      ]),
    ));
    svc.body.appendChild(el("p", "hint",
      "Declared services are the only ones the gateway can ever advertise \u2014 a node does not let the gateway invent a local port."));
  }
  root.appendChild(svc);
}

function renderCapabilities(root) {
  const section = card(
    "Capability surface",
    "every registered capability; nothing outside this list can execute on this node",
  );
  if (state.capabilities.length === 0) {
    section.body.appendChild(emptyState("No capabilities registered", "The daemon should register its compiled-in set at startup."));
  } else {
    const rows = state.capabilities.map((c) => {
      const row = el("tr");
      const nameCell = el("td");
      nameCell.appendChild(el("div", "cap-name", c.name));
      nameCell.appendChild(el("div", "cap-desc", c.description || c.title || ""));
      row.appendChild(nameCell);
      row.appendChild(el("td", null, c.version));
      row.appendChild(el("td", null, c.kind));
      const riskCell = el("td");
      riskCell.appendChild(badge(c.risk, riskTone(c.risk)));
      row.appendChild(riskCell);
      const stateCell = el("td");
      stateCell.appendChild(badge(c.state, stateTone(c.state)));
      row.appendChild(stateCell);
      row.appendChild(el("td", "mono", (c.scopes || []).join(", ") || "no scopes"));
      return row;
    });
    const t = table(["Capability", "Version", "Kind", "Risk", "State", "Scopes"], rows);
    section.body.appendChild(t);
  }
  root.appendChild(section);

  const legend = card("Risk classes", "spec section 6.1 — set by the capability, not by configuration");
  const list = el("ul", "legend");
  for (const [name, tone, detail] of [
    ["auto", "ok", "read-only and safe; allowed when allowlisted and in scope"],
    ["ask", "warn", "effect on the world; requires a grant or an approval"],
    ["deny", "bad", "never allowed, regardless of any grant"],
  ]) {
    const item = el("li", "legend-item");
    item.appendChild(badge(name, tone));
    item.appendChild(el("span", "legend-text", detail));
    list.appendChild(item);
  }
  legend.body.appendChild(list);
  root.appendChild(legend);
}

function renderPolicy(root) {
  const allow = card("Allowlist", "per-capability scopes; narrowing only — a row cannot widen a capability");
  if (state.allowlist.length === 0) {
    allow.body.appendChild(emptyState(
      "Allowlist is empty",
      "Nothing is allowed yet. Add rows with 'scctl allowlist add <capability> --scope <path>'.",
    ));
  } else {
    const rows = state.allowlist.map((e) => {
      const row = el("tr");
      row.appendChild(el("td", "mono", e.capability));
      row.appendChild(el("td", null, (e.scopes || []).join(", ") || "any"));
      const en = el("td");
      en.appendChild(badge(e.enabled ? "enabled" : "disabled", e.enabled ? "ok" : "neutral"));
      row.appendChild(en);
      row.appendChild(el("td", null, e.source));
      row.appendChild(el("td", null, e.added_at || "—"));
      return row;
    });
    allow.body.appendChild(table(["Capability", "Scopes", "State", "Source", "Added"], rows));
  }
  root.appendChild(allow);

  const grants = card("Grants", "capability-bound elevation; mode one | session | task | time | perpetual");
  if (state.grants.length === 0) {
    grants.body.appendChild(emptyState(
      "No grants yet",
      "Un-granted 'ask' capabilities will raise an approval request instead of running.",
    ));
  } else {
    // The daemon states each grant's local state (active / spent / expired /
    // revoked). The UI does not infer it: a spent one-shot and a live perpetual
    // grant look identical in the wire document, and guessing "active" for both
    // is how an operator ends up trusting an elevation that no longer exists.
    const rows = state.grants.map((g) => {
      const row = el("tr");
      row.appendChild(el("td", "mono", g.id));
      row.appendChild(el("td", "mono", g.capability));
      row.appendChild(el("td", null, g.mode));
      row.appendChild(el("td", "mono", g.scope || "any"));
      const st = el("td");
      st.appendChild(badge(grantState(g), grantTone(g)));
      row.appendChild(st);
      row.appendChild(el("td", null, g.source || "policy"));
      const act = el("td");
      if (g.state !== "revoked") {
        const btn = el("button", "btn btn-danger", "revoke");
        btn.type = "button";
        btn.dataset.grant = g.id;
        act.appendChild(btn);
      } else {
        act.textContent = "—";
      }
      row.appendChild(act);
      return row;
    });
    grants.body.appendChild(table(["Grant", "Capability", "Mode", "Scope", "State", "Source", ""], rows));
    grants.body.addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-grant]");
      if (!btn) return;
      btn.disabled = true;
      try {
        await api("grants/revoke", { method: "POST", body: JSON.stringify({ id: btn.dataset.grant }) });
        await refresh();
      } catch (err) {
        pushError(err.message);
        btn.disabled = false;
      }
    });
  }
  root.appendChild(grants);
}

function renderJobs(root) {
  const section = card("Local jobs", "job types are registered; runners for sdd/run land in Phase 4");
  if (state.jobs.length === 0) {
    section.body.appendChild(emptyState("No jobs on this node", "job.submit from the gateway will appear here."));
  } else {
    const rows = state.jobs.map((j) => {
      const row = el("tr");
      row.appendChild(el("td", "mono", j.id));
      row.appendChild(el("td", null, j.type));
      const st = el("td");
      st.appendChild(badge(j.state, stateTone(j.state)));
      row.appendChild(st);
      const bar = el("td");
      const track = el("div", "progress");
      const fill = el("div", "progress-fill");
      fill.style.width = `${Math.max(0, Math.min(100, j.progress || 0))}%`;
      track.appendChild(fill);
      bar.appendChild(track);
      row.appendChild(bar);
      row.appendChild(el("td", null, j.progress || 0));
      row.appendChild(el("td", "mono", j.workspace || "—"));
      row.appendChild(el("td", null, j.message || "—"));
      return row;
    });
    section.body.appendChild(table(["Job", "Type", "State", "Progress", "%", "Workspace", "Message"], rows));
  }
  root.appendChild(section);
}

function renderLogs(root) {
  const section = card("Audit log", "append-only, local to this node; entries name every enforcement decision");
  if (state.logs.length === 0) {
    section.body.appendChild(emptyState("Audit log is empty", "Decisions appear here the moment they are made."));
  } else {
    const list = el("div", "log");
    for (const entry of state.logs) {
      const line = el("div", `log-line log-${entry.outcome || "ok"}`);
      line.appendChild(el("span", "log-ts", entry.ts || ""));
      line.appendChild(el("span", "log-action", entry.action || ""));
      line.appendChild(el("span", `log-outcome log-outcome-${entry.outcome || "ok"}`, entry.outcome || ""));
      const subject = el("span", "log-subject");
      subject.textContent = entry.capability || entry.job_id || entry.node || "—";
      line.appendChild(subject);
      line.appendChild(el("span", "log-detail", entry.detail || ""));
      list.appendChild(line);
    }
    section.body.appendChild(list);
  }
  root.appendChild(section);
}

function renderMain() {
  const root = document.getElementById("content");
  root.innerHTML = "";
  switch (state.screen) {
    case "capabilities":
      renderCapabilities(root);
      break;
    case "policy":
      renderPolicy(root);
      break;
    case "jobs":
      renderJobs(root);
      break;
    case "logs":
      renderLogs(root);
      break;
    default:
      renderStatus(root);
  }
  document.getElementById("screen-title").textContent =
    (SCREENS.find((s) => s.id === state.screen) || SCREENS[0]).label;
}

/* ------------------------------------------------------------------ data load */

async function refresh() {
  const jobs = [
    api("status").then((d) => (state.snapshot = d)).catch((e) => pushError(e.message)),
    api("capabilities").then((d) => (state.capabilities = d.capabilities || [])).catch((e) => pushError(e.message)),
    api("allowlist").then((d) => (state.allowlist = d.allowlist || [])).catch((e) => pushError(e.message)),
    api("grants").then((d) => (state.grants = d.grants || [])).catch((e) => pushError(e.message)),
    api("jobs").then((d) => (state.jobs = d.jobs || [])).catch((e) => pushError(e.message)),
    api("logs?limit=200").then((d) => (state.logs = d.entries || [])).catch((e) => pushError(e.message)),
    api("services").then((d) => (state.services = d.services || [])).catch((e) => pushError(e.message)),
    api("approvals").then((d) => (state.approvals = d.approvals || [])).catch((e) => pushError(e.message)),
  ];
  await Promise.all(jobs);
  renderNav();
  renderMain();
}

/* ---------------------------------------------------------------------- start */

function boot() {
  document.getElementById("shell-version").textContent = `sc shell ${VERSION}`;
  window.addEventListener("hashchange", () => {
    state.screen = screenFromHash();
    renderNav();
    renderMain();
  });
  state.screen = screenFromHash();
  renderNav();
  renderErrorBar();
  renderMain();
  refresh();
  // The daemon is local, so a short poll keeps the status screen honest without
  // being a busy loop. Paused when the tab is hidden.
  window.setInterval(() => {
    if (document.visibilityState === "visible") refresh();
  }, 4000);
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", boot);
} else {
  boot();
}
