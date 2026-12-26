# ToDo — Sarathy Client runtime

Work queue for this repo. Read `CLAUDE.md` first, then `docs/DESIGN.md` and
`docs/PROTOCOL.md`. Take tasks in order, except where a task says what it waits for.

Last verified: **2026-12-26** on macOS: `go vet`, `go test ./...` and
`e2e/run_e2e.sh` against the mock gateway. `go vet` also passes for Linux, but
**nothing has been run on Linux yet**; see T7.

---

## What already exists (do not rebuild)

| Area | State | Where |
|---|---|---|
| Protocol v2 | schemas, login vectors, spec | `protos/`, `docs/PROTOCOL.md` |
| Login and pairing | mutual Ed25519 proof, code compared on both sides, key rotation, reconnect | `sc/internal/protocol`, `identity` |
| Tools | fixed commands, typed input, software detection, on/off per tool and workspace, the owner's own YAML tools | `sc/internal/jobs`, `capabilities`, `registry` |
| Policy | off by default, workspaces, grants | `sc/internal/allowlist` |
| Approvals | decided on the node only, checked again when given | `sc/internal/core/approvals.go` |
| Audit | append-only JSONL, denials included | `sc/internal/audit` |
| Local surface | `sc` commands, `scctl`, local page | `sc/internal/ctl`, `control`, `sc/ui` |
| Mock gateway | reference for the real one, used by the e2e tests | `sc/internal/mockgateway`, `sc/cmd/sc-mock-gateway` |

Not in this repo: the real gateway, the dashboard's settings page for clients, and
Sarathy's `nodes`, `node_call` and `node_job` tools. `docs/PROTOCOL.md` section 10 is
the list of what they need to do.

---

## T1 — Fixed-command jobs. Done

Protocol v2 replaced the first version of this. Commands are ordinary tools of kind
`job` now, such as `git.status`.

---

## T2 — Sandbox, then coding agents

**Why.** The most wanted use is "let Claude Code work on this project on my Mac". The
command would be fixed, but its input is a prompt to a model that can run commands
itself. Without a sandbox that is a shell with extra steps. The same sandbox closes the
gap in `docs/DESIGN.md` section 5 for tests and builds.

**Scope.**
- Run a job so that it can write only its workspace and a temporary folder, and cannot
  read `~/.sarathyos` or reach the local page. Choose the mechanism per system and
  write down what it does not cover.
- Refuse to run a tool that needs the sandbox when the sandbox is unavailable.
- Then add `claude.run`, `codex.run` and `opencode.run` as jobs that always ask, using
  each program's own restricted mode as well.

**Done when.**
- Tests show a sandboxed job failing to read the keyring, write outside the workspace,
  and connect to the local page, and the same job succeeding inside its workspace.
- A coding agent finishes a small task in a throwaway repo, started from the mock
  gateway.
- No keyring value appears in any message, log line or audit entry.

---

## T3 — Local services as tools

**Why.** Services such as a local MCP server can be declared in `config.yaml`, but
nothing can use them.

**Scope.**
- Each operation the owner lists becomes a named tool with typed input, like any other.
  No general "send this request to that port" message.
- Loopback only, no redirects, with a time limit, a size limit and an audit entry.

**Done when.** A test server proves a call, the limits, and that an undeclared
operation, another host and a redirect are refused.

---

## T4 — Tauri shell (Phase 2, macOS only)

**Why.** The embedded web shell proves the UI, but the spec's Phase 2 exit is a
macOS app that manages the daemon lifecycle from the tray.

**Scope.**
- Tauri v2 wrapper around `sc/ui` (assets already build-free; `apiBase` in
  `app.js` is the only host-specific value).
- Tray: status dot bound to daemon state, start/stop, open UI, quit.
- App manages the daemon as a child process and surfaces its exit reason.
- Signing and notarisation notes in `docs/`.

**Acceptance.**
- On a Mac: launch, pair, add a workspace folder from the UI, see the grant list,
  stop and start the daemon from the tray.
- Mark the commit `unverified on Linux` and list exactly what was and was not
  exercised.

---

## T5 — OS keychain backend (Phase 6, partial)

**Why.** `internal/keyring` is a file store behind an interface shaped for a real
keychain. The pairing key and job credentials deserve the OS store.

**Scope.**
- `darwin`: Keychain Services; `linux`: libsecret via D-Bus. Behind build tags,
  selected by config, with the file store as the fallback and a startup log line
  naming which backend is live.
- Migration: on first run with a keychain backend, import an existing file store
  and leave the file in place but inert.

**Acceptance.**
- Tests for the interface contract run against all three backends (keychain ones
  behind build tags, skipped when unavailable).
- e2e still passes with the file store.

---

## T6 — Key lifecycle. Done

Creating, pinning, rotating, revoking and replacing keys, for both the node and the
gateway. This took the place of mTLS certificates. See `docs/PROTOCOL.md` section 3.

---

## T7 — Linux run and CI

- Run `go test ./...` and `e2e/run_e2e.sh` on Linux, and try `service.status` and the
  docker tools on a real host.
- CI on every push, on Linux and macOS: `gofmt -l`, `go vet`, `go test ./...`. The e2e
  tests need nothing special.

---

## T8 — iPhone SC via Shortcuts bridge (Phase 6, last)

Design only until T2 and T3 are done. On-demand wake, no always-on claim, capability
surface limited to calendar, reminders, location, photos, HomeKit. Write
`docs/IPHONE_SC.md` and stop there.

---

## T9 — Meet the real gateway

Waits for version 2 in the Sarathy repo.

- Run the real client against it: pair, call, job, approve, revoke, rotate, reinstall.
- Remove or refresh the version 1 leftovers listed in `e2e/README.md`.

---

## Out of scope here

- Gateway code, the dashboard, Telegram delivery: the `sarathy` repo.
- Editing `e2e/gateway/sarathy/*`: vendored.
- Anything that lets the daemon accept an instruction to widen its own policy.
