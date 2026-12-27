/* Sarathy Clients — SC shell
 *
 * Vanilla ES modules, no bundler, no framework. Tauri-ready: the shell is a
 * static document that talks to the local daemon control surface over relative
 * URLs, so wrapping it in a webview needs no UI change (job spec section F).
 */

export const API_BASE = "./api";
export const VERSION = "0.2.0";

const state = {
  snapshot: null,
  tools: [],
  workspaces: [],
  toolErrors: [],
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
  { id: "approvals", label: "Approvals", blurb: "requests waiting for you" },
  { id: "tools", label: "Tools", blurb: "what the gateway may use on this machine" },
  { id: "grants", label: "Grants", blurb: "tools that run without asking" },
  { id: "jobs", label: "Jobs", blurb: "commands run on this machine" },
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
    const waiting = screen.id === "approvals" ? state.approvals.length : 0;
    btn.appendChild(el("span", "nav-label", waiting ? `${screen.label} (${waiting})` : screen.label));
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

/**
 * What the owner is asked to approve comes from the gateway. Control characters
 * and text-direction marks could make it read as something else, so show them.
 */
function plain(value) {
  return String(value).replace(/[\p{Cc}\p{Cf}]/gu, "\uFFFD");
}

/** Perform one change, then show the daemon's new state. */
async function change(path, body, btn) {
  if (btn) btn.disabled = true;
  try {
    await api(path, { method: "POST", body: JSON.stringify(body) });
  } catch (err) {
    pushError(err.message);
    if (btn) btn.disabled = false;
  }
  await refresh();
}

function button(label, onClick, danger) {
  const btn = el("button", `btn${danger ? " btn-danger" : ""}`, label);
  btn.type = "button";
  btn.addEventListener("click", () => onClick(btn));
  return btn;
}

function buttons(...list) {
  const box = el("div", "actions");
  for (const b of list) box.appendChild(b);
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
  if (stateName === "unpaired" || stateName === "disconnected") return "warn";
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
    ["Protocol", `v${s.protocol_version}`],
    ["Node id", s.node],
    ["Tools on", s.tools_on],
    ["Last heartbeat", s.last_heartbeat],
    ["Last frame in", s.last_recv],
    ["Last frame out", s.last_send],
    ["Uptime", `${s.uptime_s}s`],
    ["Active calls", s.active_calls],
    ["Last error", s.last_error || "none"],
  ]));
  if (!s.paired) {
    link.body.appendChild(el("p", "hint", "Not paired with a gateway. Run 'sc pair --gateway <address>' in a terminal."));
  }
  root.appendChild(link);

  const policy = card("Policy", "enforced here, on the node — the gateway cannot widen it");
  const pol = s.policy || {};
  policy.body.appendChild(kvGrid([
    ["Tools turned on", pol.allowlist],
    ["Grants total", pol.grants],
    ["Grants active", pol.grants_active],
    ["Grants revoked", pol.grants_revoked],
    ["Grants expired", pol.grants_expired],
  ]));
  root.appendChild(policy);

  const svc = card("Node-local services", "declared in config.yaml; shown here only, not offered to the gateway");
  if (state.services.length === 0) {
    svc.body.appendChild(emptyState("No services declared", "Add services: to config.yaml, then restart the daemon."));
  } else {
    svc.body.appendChild(table(
      ["Service", "Type", "Port"],
      state.services.map((d) => [d.name, d.type, d.port]),
    ));
  }
  root.appendChild(svc);
}

const EIGHT_HOURS = 8 * 60 * 60;

function renderApprovals(root) {
  const section = card("Waiting for you", "nothing here runs until you decide; the gateway cannot answer for you");
  if (state.approvals.length === 0) {
    section.body.appendChild(emptyState("Nothing is waiting", "Requests that need your consent appear here."));
  } else {
    const rows = state.approvals.map((a) => {
      const what = el("div");
      what.appendChild(el("div", "cap-name", a.tool));
      let detail = (a.command || []).length
        ? a.command.map((part) => JSON.stringify(part)).join(" ")
        : JSON.stringify(a.arguments || {}, null, 2);
      if (a.stdin) detail += "\n\nIt is told:\n" + a.stdin;
      what.appendChild(el("pre", "request", plain(detail.replace(/\n/g, "\u2028")).replace(/\u2028/g, "\n")));
      const decide = (body) => (btn) => change("approvals/decide", { id: a.id, ...body }, btn);
      return [what, a.workspace, new Date(a.expires_at).toLocaleTimeString(), buttons(
        button("Approve once", decide({ approve: true })),
        button("Approve for 8 hours", decide({ approve: true, for_seconds: EIGHT_HOURS })),
        button("Always approve", decide({ approve: true, always: true })),
        button("Deny", decide({ approve: false }), true),
      )];
    });
    section.body.appendChild(table(["Request", "Workspace", "Expires", ""], rows));
    section.body.appendChild(el("p", "hint",
      "\"Approve for 8 hours\" and \"Always approve\" also allow later requests for the same tool and workspace, whatever their input."));
  }
  root.appendChild(section);
}

function renderTools(root) {
  const section = card("Tools", "the gateway sees only tools that are on, and can run nothing else");
  const rows = state.tools.map((t) => {
    const name = el("div");
    name.appendChild(el("div", "cap-name", t.name));
    name.appendChild(el("div", "cap-desc", t.description || t.title || ""));
    const status = t.missing ? badge(t.missing, "neutral") : badge(t.on ? "on" : "off", t.on ? "ok" : "neutral");
    let toggle = "";
    if (t.on) toggle = button("Turn off", (btn) => change("tools", { name: t.name, on: false }, btn));
    else if (!t.missing) toggle = button("Turn on", (btn) => change("tools", { name: t.name, on: true }, btn));
    return [
      name,
      status,
      badge(t.risk === "ask" ? "asks you" : "runs freely", riskTone(t.risk)),
      t.needs_workspace ? t.workspaces.join(", ") : "none needed",
      [t.software, t.software_version].filter(Boolean).join(" "),
      toggle,
    ];
  });
  section.body.appendChild(rows.length
    ? table(["Tool", "State", "Consent", "Workspaces", "Software", ""], rows)
    : emptyState("No tools", "The client registered nothing. See its log."));
  section.body.appendChild(el("p", "hint",
    `Turning a tool on here opens it in every workspace (${state.workspaces.join(", ") || "none configured"}). ` +
    "To choose one, use 'sc tools on <tool> --workspace <name>'."));
  for (const message of state.toolErrors) section.body.appendChild(el("p", "hint", `Left out: ${message}`));
  root.appendChild(section);
}

function renderGrants(root) {
  const section = card("Grants", "permissions you gave to run a tool without asking");
  if (state.grants.length === 0) {
    section.body.appendChild(emptyState("No grants", "Tools that need consent ask every time."));
  } else {
    // The daemon states each grant's local state. The UI does not infer it:
    // guessing "active" is how someone trusts a permission that no longer exists.
    section.body.appendChild(table(["Tool", "Workspace", "State", "Expires", ""], state.grants.map((g) => [
      g.tool,
      g.workspace,
      badge(grantState(g), grantTone(g)),
      g.expires || "never",
      grantState(g) === "active"
        ? button("Revoke", (btn) => change("grants/revoke", { id: g.id }, btn), true)
        : "",
    ])));
  }
  root.appendChild(section);
}

function renderJobs(root) {
  const section = card("Jobs", "fixed commands the gateway started, newest first");
  if (state.jobs.length === 0) {
    section.body.appendChild(emptyState("No jobs on this node", "Commands started by the gateway appear here."));
  } else {
    section.body.appendChild(table(["Job", "Tool", "State", "Workspace", "Message"], state.jobs.map((j) => [
      j.id, j.tool, badge(j.state, stateTone(j.state)), j.workspace, j.message,
    ])));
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
    case "approvals":
      renderApprovals(root);
      break;
    case "tools":
      renderTools(root);
      break;
    case "grants":
      renderGrants(root);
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

/** What the current screen shows, so an unchanged screen is left alone. */
function shown() {
  const { approvals, tools, workspaces, toolErrors, grants, jobs, logs, services, snapshot } = state;
  const data = {
    approvals: [approvals],
    tools: [tools, workspaces, toolErrors],
    grants: [grants],
    jobs: [jobs],
    logs: [logs],
    status: [snapshot, services],
  };
  return JSON.stringify([state.screen, approvals.length, data[state.screen]]);
}

let drawn = "";

async function refresh() {
  const jobs = [
    api("status").then((d) => (state.snapshot = d)).catch((e) => pushError(e.message)),
    api("tools").then((d) => {
      state.tools = d.tools || [];
      state.workspaces = d.workspaces || [];
      state.toolErrors = d.errors || [];
    }).catch((e) => pushError(e.message)),
    api("grants").then((d) => (state.grants = d.grants || [])).catch((e) => pushError(e.message)),
    api("jobs").then((d) => (state.jobs = d.jobs || [])).catch((e) => pushError(e.message)),
    api("logs?limit=200").then((d) => (state.logs = d.entries || [])).catch((e) => pushError(e.message)),
    api("services").then((d) => (state.services = d.services || [])).catch((e) => pushError(e.message)),
    api("approvals").then((d) => (state.approvals = d.approvals || [])).catch((e) => pushError(e.message)),
  ];
  await Promise.all(jobs);
  // Redrawing replaces every button. Doing it on each poll would swallow a click
  // that lands at that moment and drop keyboard focus.
  if (shown() !== drawn) {
    drawn = shown();
    renderNav();
    renderMain();
  }
}

/* ---------------------------------------------------------------------- start */

function boot() {
  document.getElementById("shell-version").textContent = `sc shell ${VERSION}`;
  window.addEventListener("hashchange", () => {
    state.screen = screenFromHash();
    drawn = shown();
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
