/* The Sarathy Client's own page (docs/DESIGN.md section 7).
 *
 * Plain ES modules, no bundler, no framework. It talks only to the client on this
 * machine, over relative addresses, so the Mac app can show it unchanged.
 */

import { icon } from "./icons.js";

export const API_BASE = "./api";

const state = {
  snapshot: null,
  tools: [],
  toolErrors: [],
  jobs: [],
  logs: [],
  services: [],
  approvals: [],
  folders: [],
  unusedExclusions: [],
  pairing: { phase: "idle" },
  tree: {}, // listed levels, by "folder:path"
  open: {}, // opened levels, by the same key
  draft: {}, // what is typed but not sent
  activity: "commands",
  error: "",
  route: { screen: "status" },
};

/* ------------------------------------------------------------------ transport */

async function api(path, options = {}) {
  const res = await fetch(`${API_BASE}/${path}`, {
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
  if (!res.ok) throw new Error((body && body.error) || `${path} failed with ${res.status}`);
  return body;
}

function showError(message) {
  state.error = message;
  const bar = document.getElementById("errorbar");
  bar.hidden = !message;
  bar.replaceChildren();
  if (!message) return;
  bar.append(icon("circle-alert"), el("span", "grow", message), iconButton("x", "Dismiss", () => showError("")));
}

/** Perform one change, then show the client's new state. */
async function change(path, body, btn) {
  if (btn) btn.disabled = true;
  let done = true;
  let problem = "";
  try {
    await api(path, { method: "POST", body: JSON.stringify(body) });
  } catch (err) {
    done = false;
    problem = err.message;
  }
  drawn = ""; // a refused switch must fall back to what is really in force
  await refresh();
  showError(problem);
  return done;
}

/* ------------------------------------------------------------------ elements */

const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
};

const box = (className, ...parts) => {
  const node = el("div", className);
  node.append(...parts.filter(Boolean));
  return node;
};

/** key lets keyboard focus survive a redraw. */
function button(label, onClick, { kind = "", iconName = "", key = label } = {}) {
  const btn = el("button", `btn ${kind}`.trim());
  btn.type = "button";
  btn.dataset.key = key;
  if (iconName) btn.append(icon(iconName));
  btn.append(label);
  btn.addEventListener("click", () => onClick(btn));
  return btn;
}

function iconButton(iconName, label, onClick, key = label) {
  const btn = el("button", "icon-btn");
  btn.type = "button";
  btn.title = label;
  btn.setAttribute("aria-label", label);
  btn.dataset.key = key;
  btn.append(icon(iconName));
  btn.addEventListener("click", () => onClick(btn));
  return btn;
}

/** A button that asks before it acts. */
function askFirst(label, question, act, iconName) {
  const first = button(label, () => {
    holder.classList.add("asking");
    holder.replaceChildren(el("span", "", question), button(label, act, { kind: "danger" }), button("Cancel", () => {
      holder.classList.remove("asking");
      holder.replaceChildren(first);
      first.focus();
    }));
  }, { kind: "quiet", iconName });
  const holder = box("row", first);
  return holder;
}

/** A labelled text box whose content survives a redraw. */
function field(key, label, placeholder, initial) {
  const input = el("input", "text");
  input.setAttribute("aria-label", label);
  input.placeholder = placeholder;
  input.spellcheck = false;
  input.autocapitalize = "off";
  input.value = state.draft[key] ?? initial ?? "";
  input.addEventListener("input", () => (state.draft[key] = input.value));
  return input;
}

function form(onSubmit, ...parts) {
  const f = el("form", "row");
  f.append(...parts);
  f.addEventListener("submit", (event) => {
    event.preventDefault();
    onSubmit();
  });
  return f;
}

function submit(label) {
  const btn = el("button", "btn primary", label);
  btn.type = "submit";
  return btn;
}

function emptyState(iconName, title, detail, action) {
  return box("empty", icon(iconName), el("h2", "", title), el("p", "", detail), action);
}

function pageHead(iconName, title, sub, action) {
  const text = box("grow", el("h1", "", title));
  if (sub) text.append(el("p", "sub", sub));
  return box("page-head", icon(iconName, "head-icon"), text, action);
}

/**
 * What the owner is asked to approve comes from the gateway. Control characters
 * and text-direction marks could make it read as something else, so show them.
 */
function plain(value) {
  return String(value).replace(/[\p{Cc}\p{Cf}]/gu, "\uFFFD");
}

/* ---------------------------------------------------------------------- tools */

/** How each built-in tool is shown. One the owner defined falls back to its title. */
const LOOK = {
  "files.read": ["Files", "file-text", "Read files"],
  "files.write": ["Files", "file-pen", "Write files", "Can change any file here"],
  "git.status": ["Git", "git-branch", "Status"],
  "git.diff": ["Git", "git-compare", "Changes"],
  "git.log": ["Git", "history", "History"],
  "claude.run": ["Coding agents", "bot", "Claude Code", "Edits files here on its own"],
  "opencode.run": ["Coding agents", "code-xml", "opencode", "Edits files here on its own"],
  "pytest.path": ["Tests", "flask-conical", "Python tests", "Runs this project's code"],
  "go.test": ["Tests", "flask-conical", "Go tests", "Runs this project's code"],
  "xcode.schemes": ["Xcode", "list-checks", "Schemes"],
  "xcode.build": ["Xcode", "hammer", "Build", "Runs this project's build scripts"],
  "xcode.test": ["Xcode", "flask-conical", "Test", "Runs this project's code"],
  "sys.info": ["This Mac", "cpu", "System info"],
  "simulator.list": ["This Mac", "smartphone", "iOS simulators"],
  "docker.ps": ["This Mac", "container", "Containers"],
  "docker.logs": ["This Mac", "scroll-text", "Container logs"],
  "service.status": ["This Mac", "server", "Services"],
};

const GROUPS = ["Files", "Git", "Coding agents", "Tests", "Xcode", "This Mac", "Your own tools"];

function look(name) {
  const t = state.tools.find((x) => x.name === name);
  const [group, iconName, label, risk] = LOOK[name] || ["Your own tools", "wrench", t?.title || name, ""];
  return { group, iconName, label, risk };
}

const MODES = [
  { id: "off", label: "Off", iconName: "ban", hint: "Sarathy cannot use it" },
  { id: "ask", label: "Ask me", iconName: "hand", hint: "You approve each use" },
  { id: "free", label: "Run freely", iconName: "zap", hint: "Runs without asking you" },
];

const folderNamed = (name) => state.folders.find((f) => f.name === name);

/** A tool that cannot be confined is held back where something is kept out. */
const pausedIn = (t, folder) => t.needs_workspace && !t.keeps_out && folderNamed(folder)?.excluded.length > 0;

function modeOf(t, folder) {
  if (pausedIn(t, folder)) return { mode: "off" };
  return t.modes[folder] || { mode: "off" };
}

const clock = (iso) => new Date(iso).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });

/** Off, ask or free, for one tool in one place. */
function modeSwitch(t, folder, current, disabled) {
  const group = el("div", "modes");
  group.setAttribute("role", "radiogroup");
  group.setAttribute("aria-label", look(t.name).label);
  MODES.forEach((m, i) => {
    const on = current === m.id;
    const btn = el("button", `mode mode-${m.id}${on ? " on" : ""}`);
    btn.type = "button";
    btn.title = `${m.label}: ${m.hint}`;
    btn.dataset.key = `${t.name}:${m.id}`;
    btn.disabled = disabled;
    btn.tabIndex = on ? 0 : -1;
    btn.setAttribute("role", "radio");
    btn.setAttribute("aria-checked", String(on));
    btn.setAttribute("aria-label", m.label);
    btn.append(icon(m.iconName));
    const choose = (id) => change("tools/mode", { name: t.name, workspace: folder, mode: id });
    btn.addEventListener("click", () => on || choose(m.id));
    btn.addEventListener("keydown", (event) => {
      const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[event.key];
      const next = step && MODES[i + step];
      if (!next) return;
      event.preventDefault();
      focusNext = `${t.name}:${next.id}`;
      choose(next.id);
    });
    group.append(btn);
  });
  return group;
}

/** Whose login a coding agent uses. The owner decides; neither is required. */
function signIn(t) {
  const pick = el("select", "select");
  pick.dataset.key = `${t.name}:sign-in`;
  pick.setAttribute("aria-label", `How ${look(t.name).label} signs in`);
  for (const [value, label] of [["login", "My login on this Mac"], ["key", "A separate key"]]) {
    const option = el("option", "", label);
    option.value = value;
    option.selected = t.sign_in === value;
    pick.append(option);
  }
  pick.addEventListener("change", () => change("agents", { name: t.name, sign_in: pick.value }, pick));
  const line = box("tool-extra", icon("key-round"), pick);
  if (t.sign_in === "key" && !t.has_key) {
    // Typed in a terminal, so that the key never passes through this page.
    line.append(el("span", "", "Add it in Terminal:"), el("code", "", `'${state.snapshot?.program || "sc"}' key set ${t.name}`));
  }
  return line;
}

function toolRow(t, folder) {
  const { iconName, label, risk } = look(t.name);
  const { mode, until } = modeOf(t, folder);
  const paused = pausedIn(t, folder);
  let note = "";
  if (t.missing === "needs a key") note = "Needs its separate key";
  else if (until) note = `Until ${clock(until)}, then asks`;
  else if (mode === "free") note = risk;
  else if (t.custom) note = t.description;
  const name = box("grow", el("div", "tool-name", label));
  if (note) name.append(el("div", `tool-note${mode === "free" && !until ? " caution" : ""}`, note));
  const row = box(`tool is-${mode}`, icon(iconName, "tile"), name,
    el("span", "mode-word", paused ? "Paused" : MODES.find((m) => m.id === mode).label),
    modeSwitch(t, folder, mode, paused || (Boolean(t.missing) && mode === "off")));
  row.title = t.description;
  return t.sign_in ? box("tool-with-extra", row, signIn(t)) : row;
}

function toolList(folder) {
  const here = state.tools.filter((t) => t.needs_workspace === Boolean(folder));
  const usable = here.filter((t) => !t.missing || t.missing === "needs a key");
  const list = el("div", "tools");
  if (usable.some((t) => pausedIn(t, folder))) {
    list.append(el("p", "hint", "Paused tools cannot skip what you kept out, so they wait until you share it again."));
  }
  for (const group of GROUPS) {
    const rows = usable.filter((t) => look(t.name).group === group).map((t) => toolRow(t, folder));
    if (!rows.length) continue;
    const section = el("section", "group");
    if (folder || group !== "This Mac") section.append(el("h3", "", group));
    section.append(box("group-body", ...rows));
    list.append(section);
  }
  const absent = here.filter((t) => !usable.includes(t));
  if (absent.length) {
    const line = box("absent", el("span", "", "Not available on this Mac:"));
    for (const t of absent) {
      const chip = box("chip", icon(look(t.name).iconName), el("span", "", look(t.name).label));
      chip.title = t.missing;
      line.append(chip);
    }
    list.append(line);
  }
  for (const message of state.toolErrors) list.append(el("p", "hint", `One of your own tools was left out: ${message}`));
  return list;
}

/* ------------------------------------------------------------------ file tree */

const levelKey = (folder, rel) => `${folder}:${rel}`;

async function loadLevel(folder, rel) {
  const key = levelKey(folder, rel);
  try {
    state.tree[key] = await api(`folders/tree?folder=${encodeURIComponent(folder)}&path=${encodeURIComponent(rel)}`);
  } catch (err) {
    state.tree[key] = { entries: [], more: 0, error: err.message };
  }
}

/** List again everything that is open, since the disk changes without telling us. */
async function loadTree(folder) {
  const levels = Object.keys(state.open).filter((k) => state.open[k] && k.startsWith(`${folder}:`));
  await Promise.all([loadLevel(folder, ""), ...levels.map((k) => loadLevel(folder, k.slice(folder.length + 1)))]);
}

/** Names that usually hold credentials, pointed out so they are not shared by accident. */
const SECRET = /^(\.env(\..*)?|\.npmrc|\.netrc|\.pypirc|id_[a-z0-9]+|.*\.(pem|key|p12|pfx|keystore|mobileprovision)|(credentials?|secrets?)(\..*)?)$/i;

function treeRow(folder, rel, entry, depth) {
  const path = rel ? `${rel}/${entry.name}` : entry.name;
  const key = levelKey(folder, path);
  const open = Boolean(state.open[key]);
  const secret = SECRET.test(entry.name) && !/\.(example|sample|template|pub)$/i.test(entry.name);
  const row = el("div", `node${entry.out ? " out" : ""}${secret && !entry.out ? " secret" : ""}`);
  row.style.paddingLeft = `${6 + depth * 18}px`;
  row.setAttribute("role", "treeitem");
  row.setAttribute("aria-level", String(depth + 1));

  const canOpen = entry.dir && !entry.out;
  let arrow = el("span", "arrow");
  if (canOpen) {
    row.setAttribute("aria-expanded", String(open));
    arrow = iconButton("chevron-right", open ? `Close ${entry.name}` : `Open ${entry.name}`, async () => {
      state.open[key] = !open;
      if (!open) await loadLevel(folder, path);
      renderMain();
    }, `open:${key}`);
    arrow.classList.add("arrow");
    if (open) arrow.classList.add("is-open");
  }

  const tick = el("input");
  tick.type = "checkbox";
  tick.checked = !entry.out;
  tick.indeterminate = entry.part;
  tick.disabled = entry.auto;
  tick.dataset.key = `tick:${key}`;
  // The label names the file only. Whether Sarathy may see it is the tick itself.
  const label = el("label", "node-label");
  label.append(tick, icon(entry.dir ? (open && canOpen ? "folder-open" : "folder") : secret ? "key-round" : "file"), el("span", "node-name", entry.name));
  if (entry.auto) label.title = "Kept out too: it holds copies of what you kept out";
  tick.addEventListener("change", async () => {
    tick.disabled = true;
    // A folder with a part kept out goes out entirely. Ticking it again leaves that
    // part out, so nothing is shared that was not ticked itself.
    await change(entry.out ? "folders/include" : "folders/exclude", { path: entry.path });
    await loadTree(folder);
    renderMain();
  });
  row.append(arrow, label);
  if (secret && !entry.out) row.append(el("span", "flag", "may hold secrets"));
  if (entry.out) row.append(icon("eye-off", "node-out"));
  return row;
}

function treeLevel(folder, rel, depth, into) {
  const level = state.tree[levelKey(folder, rel)];
  if (!level) return;
  const note = (text) => {
    const line = el("div", "node-more", text);
    line.style.paddingLeft = `${30 + depth * 18}px`;
    into.append(line);
  };
  if (level.error) note(level.error);
  else if (!level.entries.length) note("Empty");
  for (const entry of level.entries) {
    into.append(treeRow(folder, rel, entry, depth));
    const path = rel ? `${rel}/${entry.name}` : entry.name;
    if (entry.dir && !entry.out && state.open[levelKey(folder, path)]) treeLevel(folder, path, depth + 1, into);
  }
  if (level.more) note(`${level.more} more not listed`);
}

function filesPanel(f) {
  const panel = el("section", "files");
  panel.append(box("files-head", el("h2", "", "What it can see"),
    el("p", "sub", "Untick anything to keep it out.")));
  if (f.excluded.length) {
    const chips = el("div", "chips");
    for (const x of f.excluded) {
      chips.append(box("chip out", icon("eye-off"), el("span", "", x.name),
        iconButton("x", `Share ${x.name} again`, async (btn) => {
          await change("folders/include", { path: x.path }, btn);
          await loadTree(f.name);
          renderMain();
        }, `include:${x.path}`)));
    }
    panel.append(chips);
  }
  const tree = el("div", "tree");
  tree.dataset.scroll = `tree:${f.name}`;
  tree.setAttribute("role", "tree");
  tree.setAttribute("aria-label", `Files in ${f.name}`);
  treeLevel(f.name, "", 0, tree);
  panel.append(tree);
  return panel;
}

/* --------------------------------------------------------------------- screens */

function renderFolder(root, name) {
  const f = folderNamed(name);
  if (!f) {
    root.append(emptyState("folder", "This folder is not shared", "Choose another one on the left, or add it again."));
    return;
  }
  root.append(pageHead("folder-open", f.name, f.path, askFirst("Stop sharing",
    "Forget what you allowed here? Your files stay.", async (btn) => {
      if (await change("folders/remove", { name: f.name }, btn)) navigate("status");
    }, "x")));
  if (f.missing) {
    root.append(emptyState("circle-alert", "This folder was not found", "It may be on a disk that is not connected. No tool can use it."));
    return;
  }
  const tools = box("tools-side", el("h2", "", "What Sarathy can do here"), toolList(name));
  root.append(box("split", tools, filesPanel(f)));
}

function renderMac(root) {
  root.append(pageHead("laptop", "This Mac", "Tools that do not need a folder"));
  root.append(box("narrow", toolList("")));
}

function renderAdd(root) {
  root.append(pageHead("folder", "Share a folder", "You choose what Sarathy can do there next. Until then, nothing is on."));
  const path = field("path", "Folder", "/Users/you/project");
  path.classList.add("grow");
  root.append(box("narrow", form(() => addFolder(path.value), path, submit("Share"))));
}

async function addFolder(path) {
  const before = state.folders.map((f) => f.name);
  if (!(await change("folders", { path, name: "" }))) return;
  delete state.draft.path;
  const added = state.folders.find((f) => !before.includes(f.name));
  if (added) navigate(`folder/${added.name}`);
}

/** What is on in one place, as the same coloured tiles its own page shows. */
function summary(folder, iconName, title, route) {
  const on = state.tools
    .filter((t) => t.needs_workspace === Boolean(folder))
    .map((t) => ({ t, mode: modeOf(t, folder).mode }))
    .filter((x) => x.mode !== "off");
  const tiles = el("div", "tiles");
  for (const { t, mode } of on) {
    const tile = icon(look(t.name).iconName, `tile is-${mode}`);
    tile.title = `${look(t.name).label}: ${mode === "free" ? "runs freely" : "asks you"}`;
    tiles.append(tile);
  }
  if (!on.length) tiles.append(el("span", "sub", "Nothing is on"));
  const row = el("button", "place");
  row.type = "button";
  row.dataset.key = `place:${route}`;
  row.append(icon(iconName), el("span", "place-name", title), tiles, icon("chevron-right", "go"));
  row.addEventListener("click", () => navigate(route));
  return row;
}

function renderStatus(root) {
  const s = state.snapshot;
  if (!s) {
    root.append(emptyState("circle-alert", "The client is not answering", "Start it again from the menu bar icon, or with 'sc run'."));
    return;
  }
  const linked = s.connected && s.state === "ready";
  const tone = linked ? "good" : "attention";
  const words = linked ? "Connected"
    : !s.paired ? "Not connected to a gateway yet"
      : s.state === "refused" ? "The gateway refused this Mac" : "Trying to reach the gateway";
  const mark = el("span", "end-icon brand-end");
  const face = document.querySelector(".brand-mark").cloneNode(true);
  // Both copies would share one mask id; the first is enough for the page.
  face.querySelector("mask").remove();
  mark.append(face);
  let host = "";
  try {
    host = s.paired ? new URL(s.gateway_url).host : "";
  } catch { /* shown in full under details */ }
  root.append(box(`link ${tone}`,
    box("link-end", icon("laptop", "end-icon"), el("strong", "", s.name || s.node)),
    box("link-line", icon(linked ? "check" : s.paired ? "link-2-off" : "link-2"), el("span", "", words)),
    box("link-end", mark, el("strong", "", host || "Sarathy")),
  ));
  if (s.paired && !linked && s.last_error) root.append(el("p", "say", s.last_error));
  if (!s.paired) root.append(pairing());

  if (state.approvals.length) {
    const go = button(`${state.approvals.length === 1 ? "A request is" : `${state.approvals.length} requests are`} waiting for you`,
      () => navigate("approvals"), { kind: "waiting", iconName: "bell" });
    root.append(go);
  }

  const places = el("section", "places");
  places.append(el("h2", "", "What Sarathy can do"));
  for (const f of state.folders) places.append(summary(f.name, "folder", f.name, `folder/${f.name}`));
  places.append(summary("", "laptop", "This Mac", "mac"));
  if (!state.folders.length) {
    places.append(box("row", button("Share a folder", startAdding, { kind: "primary", iconName: "plus" })));
  }
  root.append(places);

  const more = el("details", "details");
  more.open = Boolean(state.draft.details);
  more.addEventListener("toggle", () => (state.draft.details = more.open));
  more.append(el("summary", "", "Connection details"));
  const facts = el("dl");
  const fact = (label, value) => value && facts.append(el("dt", "", label), el("dd", "", String(value)));
  fact("Gateway", s.gateway_url);
  fact("Name on the gateway", s.node);
  fact("Last message in", s.last_recv && new Date(s.last_recv).toLocaleTimeString());
  fact("Last message out", s.last_send && new Date(s.last_send).toLocaleTimeString());
  fact("Running since", state.since);
  fact("Last problem", s.last_error);
  for (const d of state.services) fact(`Service ${d.name}`, `${d.type}, port ${d.port}`);
  more.append(facts);
  if (state.unusedExclusions.length) {
    more.append(el("p", "sub", "Stays out if its folder is shared again:"));
    const chips = el("div", "chips");
    for (const x of state.unusedExclusions) {
      chips.append(box("chip", icon("eye-off"), el("span", "", x), iconButton("x", `Forget ${x}`, (btn) => change("folders/include", { path: x }, btn))));
    }
    more.append(chips);
  }
  if (s.paired) more.append(askFirst("Unpair", "Forget this gateway and stop what it started?", (btn) => change("unpair", {}, btn), "link-2-off"));
  root.append(more);
}

/** Joining a gateway. The owner compares the code; nothing is trusted before that. */
function pairing() {
  const p = state.pairing;
  const section = el("section", "pair");
  if (p.phase === "waiting" || p.phase === "confirm") {
    if (p.code) section.append(el("div", "code", p.code));
    if (p.phase === "waiting") {
      section.append(el("p", "", p.code
        ? "Open Sarathy's settings and accept this Mac if it shows this same code."
        : `Contacting ${p.gateway}…`));
      if (p.note) section.append(el("p", "sub", p.note));
      section.append(box("row", button("Cancel", (btn) => change("pairing/cancel", {}, btn))));
    } else {
      section.append(el("p", "", "The gateway accepted this Mac. Did it show exactly this code?"));
      const answer = (same) => (btn) => change("pairing/confirm", { code: p.code, same }, btn);
      section.append(box("row",
        button("Yes, the same code", answer(true), { kind: "primary", iconName: "check" }),
        button("No, it was different", answer(false), { kind: "danger" })));
    }
    return section;
  }
  section.append(el("h2", "", "Connect to Sarathy"));
  if (p.note) section.append(el("p", "say", p.note));
  const address = field("gateway", "Gateway address", "Address from Sarathy's settings", p.gateway);
  address.classList.add("grow");
  section.append(form(() => change("pairing", { gateway: address.value }), address, submit("Pair")));
  return section;
}

const EIGHT_HOURS = 8 * 60 * 60;

function renderApprovals(root) {
  root.append(pageHead("bell", "Waiting for you", "Nothing here runs until you decide. Sarathy cannot answer for you."));
  if (!state.approvals.length) {
    root.append(emptyState("check", "Nothing is waiting", "Requests from tools set to \u201cAsk me\u201d appear here."));
    return;
  }
  for (const a of state.approvals) {
    const { iconName, label, group } = look(a.tool);
    const card = el("article", "request");
    card.append(box("request-head", icon(iconName, "tile is-ask"),
      box("grow", el("h2", "", `${group === "This Mac" ? "" : `${group}: `}${label}`),
        el("p", "sub", a.workspace ? `in ${a.workspace}` : "on this Mac")),
      box("expires", icon("clock"), el("span", "", `until ${clock(a.expires_at)}`))));
    const what = (a.command || []).length
      ? a.command.map((part) => JSON.stringify(part)).join(" ")
      : JSON.stringify(a.arguments || {}, null, 2);
    const lines = (text) => plain(text.replace(/\n/g, "\u2028")).replace(/\u2028/g, "\n");
    if (a.stdin) {
      card.append(el("blockquote", "", lines(a.stdin)));
      const exact = el("details", "details");
      exact.append(el("summary", "", "Exact command"), el("pre", "", lines(what)));
      card.append(exact);
    } else {
      card.append(el("pre", "", lines(what)));
    }
    const decide = (body) => (btn) => change("approvals/decide", { id: a.id, ...body }, btn);
    const later = a.workspace ? `any ${label} request in ${a.workspace}` : `any ${label} request`;
    const hours = button("8 hours", decide({ approve: true, for_seconds: EIGHT_HOURS }), { iconName: "clock", key: `${a.id}:8h` });
    hours.title = `Approve, and allow ${later} for 8 hours`;
    const always = button("Always", decide({ approve: true, always: true }), { iconName: "zap", key: `${a.id}:always` });
    always.title = `Approve, and let ${later} run freely from now on`;
    card.append(box("row",
      button("Approve", decide({ approve: true }), { kind: "primary", iconName: "check", key: `${a.id}:once` }),
      button("Deny", decide({ approve: false }), { kind: "danger", iconName: "x", key: `${a.id}:deny` }),
      el("span", "push sub", "Also allow later ones:"), hours, always));
    root.append(card);
  }
}

const JOB_LOOK = {
  completed: ["check", "good", "Done"],
  failed: ["x", "bad", "Failed"],
  canceled: ["ban", "", "Canceled"],
  running: ["zap", "busy", "Running"],
  "input-required": ["hand", "attention", "Waiting for you"],
};

const LOG_LOOK = {
  allow: ["check", "Ran"],
  deny: ["ban", "Refused"],
  needs_approval: ["hand", "Asked you about"],
  "grant.create": ["zap", "You allowed"],
  "grant.revoke": ["hand", "You stopped allowing"],
  "job.event": ["terminal", "Command"],
  connection: ["link-2", "Connection"],
  "pair.request": ["link-2", "Pairing"],
  "pair.result": ["link-2", "Pairing"],
  "folder.change": ["folder", "You changed sharing"],
  "capability.call": ["shield-check", "You set"],
};

function renderActivity(root) {
  const tabs = el("div", "modes tabs");
  for (const [id, label] of [["commands", "Commands"], ["everything", "Everything"]]) {
    const tab = el("button", `mode${state.activity === id ? " on" : ""}`, label);
    tab.type = "button";
    tab.dataset.key = `tab:${id}`;
    tab.setAttribute("aria-pressed", String(state.activity === id));
    tab.addEventListener("click", () => {
      state.activity = id;
      renderMain();
    });
    tabs.append(tab);
  }
  root.append(pageHead("activity", "Activity", "", tabs));
  const list = el("div", "events");
  if (state.activity === "commands") {
    if (!state.jobs.length) {
      root.append(emptyState("terminal", "Nothing has run yet", "Commands Sarathy starts on this Mac appear here with their output."));
      return;
    }
    for (const j of state.jobs) {
      const [iconName, tone, words] = JOB_LOOK[j.state] || ["clock", "", j.state];
      const line = el("details", `event ${tone}`);
      line.open = Boolean(state.draft[`job:${j.id}`]);
      line.addEventListener("toggle", () => (state.draft[`job:${j.id}`] = line.open));
      const head = el("summary");
      head.append(icon(look(j.tool).iconName, "tile"),
        box("grow", el("div", "tool-name", `${look(j.tool).group}: ${look(j.tool).label}`), el("div", "tool-note", j.workspace || "This Mac")),
        box("event-state", icon(iconName), el("span", "", words)),
        el("time", "", clock(j.created_at)));
      line.append(head, el("pre", "", plain((j.output?.log_tail || j.message || "No output").replace(/\n/g, "\u2028")).replace(/\u2028/g, "\n")));
      list.append(line);
    }
  } else {
    if (!state.logs.length) {
      root.append(emptyState("activity", "Nothing recorded yet", "Every decision this client makes is recorded here, refusals included."));
      return;
    }
    for (const entry of [...state.logs].reverse()) {
      const [iconName, words] = LOG_LOOK[entry.action] || ["activity", entry.action];
      const tone = { ok: "", blocked: "attention", error: "bad" }[entry.outcome] ?? "";
      const title = [words, entry.capability && look(entry.capability).label, entry.scope && `in ${entry.scope}`].filter(Boolean).join(" ");
      list.append(box(`event flat ${tone}`, icon(iconName, "tile"),
        box("grow", el("div", "tool-name", title), el("div", "tool-note", plain(entry.detail || ""))),
        el("time", "", entry.ts ? clock(entry.ts) : "")));
    }
  }
  root.append(list);
}

/* --------------------------------------------------------------------- router */

const SCREENS = {
  status: () => renderStatus,
  approvals: () => renderApprovals,
  activity: () => renderActivity,
  mac: () => renderMac,
  add: () => renderAdd,
  folder: (name) => (root) => renderFolder(root, name),
};

function routeFromHash() {
  const [screen, ...rest] = (window.location.hash || "").replace(/^#\/?/, "").split("/");
  return SCREENS[screen] ? { screen, name: decodeURIComponent(rest.join("/")) } : { screen: "status", name: "" };
}

function navigate(path) {
  window.location.hash = `#/${path}`;
}

/* What only the Mac app can do. It catches these addresses and opens the system's
   own picker; the answer comes back as a "picked" event (app/src/main.rs). */
const IN_APP = window.SARATHY_APP === true;

function startAdding() {
  if (IN_APP) window.location.href = "sarathy://pick-folder";
  else navigate("add");
}

window.addEventListener("picked", (event) => addFolder(event.detail.path));

function renderNav() {
  const nav = document.getElementById("nav");
  const item = (route, iconName, label, count = 0) => {
    const active = route === [state.route.screen, state.route.name].filter(Boolean).join("/");
    const btn = el("button", `nav-item${active ? " is-active" : ""}`);
    btn.type = "button";
    btn.dataset.key = `nav:${route}`;
    if (active) btn.setAttribute("aria-current", "page");
    btn.append(icon(iconName), el("span", "grow", label));
    if (count) btn.append(el("span", "badge", String(count)));
    btn.addEventListener("click", () => navigate(route));
    return btn;
  };
  nav.replaceChildren(
    item("status", "link-2", "Overview"),
    item("approvals", "bell", "Waiting for you", state.approvals.length),
    item("activity", "activity", "Activity"),
    box("nav-head", el("span", "grow", "Shared"), iconButton("plus", "Share a folder", startAdding)),
    ...state.folders.map((f) => item(`folder/${f.name}`, "folder", f.name)),
    item("mac", "laptop", "This Mac"),
  );
}

let focusNext = "";

function renderMain() {
  const root = document.getElementById("content");
  const focused = focusNext || document.activeElement?.dataset?.key;
  focusNext = "";
  const scrolled = [...document.querySelectorAll("[data-scroll]")].map((n) => [n.dataset.scroll, n.scrollTop]);
  const top = root.scrollTop;
  const page = document.createDocumentFragment();
  SCREENS[state.route.screen](state.route.name)(page);
  renderNav();
  root.replaceChildren(page);
  root.scrollTop = top;
  for (const [key, at] of scrolled) {
    const node = document.querySelector(`[data-scroll="${CSS.escape(key)}"]`);
    if (node) node.scrollTop = at;
  }
  if (focused) document.querySelector(`[data-key="${CSS.escape(focused)}"]`)?.focus({ preventScroll: true });
  drawn = shown();
}

/** Whether a redraw would take away something the owner is in the middle of. */
function busy() {
  return Boolean(document.activeElement?.matches(".text, .select") || document.querySelector("#content .asking"));
}

/* ------------------------------------------------------------------ data load */

/** What the current screen shows, so an unchanged screen is left alone. */
function shown() {
  const { approvals, tools, toolErrors, jobs, logs, services, snapshot, folders, unusedExclusions, pairing: pair, route, activity } = state;
  const places = [tools, toolErrors, folders, snapshot?.program];
  // The moving parts of the status would otherwise redraw the page on every poll.
  const still = { ...snapshot, uptime_s: 0, checked_at: "", last_send: "", last_recv: "", last_heartbeat: "" };
  const data = {
    status: [still, services, pair, places, unusedExclusions],
    activity: [activity, jobs, logs],
    folder: places,
    mac: places,
  };
  return JSON.stringify([route, approvals, folders, data[route.screen]]);
}

let drawn = "";

async function refresh() {
  const problems = [];
  const load = (path, use) => api(path).then(use).catch((e) => problems.push(e.message));
  await Promise.all([
    load("status", (d) => {
      if (state.snapshot?.boot_id !== d.boot_id) {
        state.since = new Date(Date.now() - d.uptime_s * 1000).toLocaleString();
      }
      state.snapshot = d;
    }),
    load("tools", (d) => {
      state.tools = d.tools || [];
      state.toolErrors = d.errors || [];
    }),
    load("folders", (d) => {
      state.folders = d.folders || [];
      state.unusedExclusions = d.unused_exclusions || [];
    }),
    load("pairing", (d) => (state.pairing = d)),
    load("jobs", (d) => (state.jobs = d.jobs || [])),
    load("logs?limit=200", (d) => (state.logs = d.entries || [])),
    load("services", (d) => (state.services = d.services || [])),
    load("approvals", (d) => (state.approvals = d.approvals || [])),
  ]);
  if (problems.length) {
    offline = true;
    showError("The client is not answering. It may have stopped.");
  } else if (offline) {
    offline = false;
    showError("");
  }
  // Redrawing replaces every button. Doing it on each poll would swallow a click
  // that lands at that moment.
  if (shown() !== drawn && (drawn === "" || !busy())) renderMain();
}

let offline = false;

/* ---------------------------------------------------------------------- start */

async function go() {
  state.route = routeFromHash();
  renderMain();
  document.getElementById("content").scrollTop = 0;
  if (state.route.screen === "folder") {
    await loadTree(state.route.name);
    renderMain();
  }
}

async function boot() {
  window.addEventListener("hashchange", go);
  await refresh();
  await go();
  // The client is local, so a short poll is cheap. Paused while nobody is looking.
  window.setInterval(() => {
    if (document.visibilityState === "visible") refresh();
  }, 4000);
}

boot();
