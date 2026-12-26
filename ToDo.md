# ToDo — Sarathy Client runtime

Work queue for this repo. Read `CLAUDE.md` first, then `docs/SC_SPEC.md`. Take
tasks in order; do not start the next phase while the current phase's exit
criteria are unmet.

Last verified state: **2026-12-26**, `go test ./...` green in all 13 packages,
`e2e/run_e2e.sh` 45 checks / 0 failures against the vendored gateway fixture.
T1 adds 6 checks (51); that run is still owed on Linux, see T1.

---

## What already exists (do not rebuild)

| Area | State | Where |
|---|---|---|
| Protocol | envelope codec, schema validation from `protos/`, reconnect with jittered backoff, 30s heartbeat | `sc/internal/protocol` |
| Pairing | `pair.request` proof, `pair.confirm`, key stored in the node keyring, gateway keeps only sha256 | `sc/internal/core`, `keyring`, `protocol` |
| Capability registry | compiled-in adapters, schema compiled at startup, risk class, lifecycle states | `sc/internal/registry`, `capabilities` |
| Policy | per-capability allowlist with scopes, grants (one/session/task/time/perpetual), `needs_approval` → `approval.request` → resume after grant | `sc/internal/allowlist`, `core.handleToolCall` |
| Capabilities | `files.read` (64KiB cap), `files.write`, `sys.info` | `sc/internal/capabilities` |
| Audit | append-only JSONL, deny and grant events included | `sc/internal/audit` |
| Jobs | manager, A2A state machine, closed type set; `run` executes typed templates, `sdd` has **no runner bound** | `sc/internal/jobs`, `core.handleJobSubmit` |
| Services | descriptor registry, expose/unexpose, `ProxyPlan` builds the route; the round trip is **not** performed | `sc/internal/svcproxy`, `core.handleSvcProxy` |
| Local surface | loopback-only HTTP control API, `scctl` client, embedded web shell | `sc/internal/control`, `sc/ui`, `sc/cmd/scctl` |
| Gateway half | vendored copy for e2e only | `e2e/gateway` |

Not in this repo, do not attempt: the Python gateway module, the dashboard fleet
view, Telegram delivery.

---

## T1 — `run` job templates (Phase 4)

**Status.** Implemented, and checked on macOS against the vendored gateway without a
namespace. Not done until `e2e/run_e2e.sh` passes on Linux with 51 checks.

**Why.** `jobs.RunnerBound` returns false for `run`, and `core.handleJobSubmit`
records the job and says plainly that no runner is bound. This is the smallest
end-to-end job path and it unlocks remote verification without a model.

**Scope.**
- Ship the template registry with the SC (spec open question 2: enforcement
  belongs on the node). A template is `{name, argv, args schema, risk, timeout}`;
  argv is a fixed argument vector, never a shell string. Start with `git.status`,
  `git.diff`, `pytest.path`.
- Validate submitted arguments against the template schema before spawning.
- Spawn with `exec.CommandContext`, cwd inside a declared workspace scope, a
  scrubbed environment (no keyring material), a timeout, and a stdout/stderr cap.
- Stream output as `job.events` frames, advance the job through
  `jobs.Manager.Advance`, and send `job.artifact` with the exit status and the
  captured tail on completion.
- Audit every submission, spawn, and terminal state.

**Acceptance.**
- `job.submit {type:"run", template:"git.status", workspace:"<in scope>"}` yields
  `job.events` then `completed`, and the artifact carries the real exit code.
- Unknown template → `not_found`. Argument outside the schema →
  `invalid_arguments`. Workspace outside every scope → `scope_violation`.
- Timeout kills the child and lands the job in `failed` with the reason.
- A Go test with a fake binary proves spawn, env scrubbing, streaming, cancel and
  timeout, and does not depend on `git` being installed.
- `gofmt`, `go vet`, `go test ./...` and the e2e suite stay green.

---

## T2 — `sdd` job runner (Phase 4, the flagship)

**Why.** The spec's headline use case: "SDD job on node home-mac, workspace
decode". Today the type exists and nothing runs.

**Scope.**
- A runner interface (`Start`, `Stream`, `Cancel`) so the real spawner and a fake
  are interchangeable.
- Real runner: spawn headless `opencode` in the workspace, environment assembled
  from the node keyring (keys never enter a frame or the audit log), stdout and
  stderr streamed as `job.events`, artifacts (diff, summary, exit code) returned
  as `job.artifact`.
- Bind `jobs.TypeSDD` to it; `RunnerBound` must return true.
- Cancel must kill the process group, not just the child.

**Acceptance.**
- With a fake runner: submit → events → completed, and cancel → canceled, proven
  by test.
- With the real binary, a manual run against a throwaway repo is documented in
  `docs/` and its output pasted into the commit message.
- No keyring value appears in any frame, log line, or audit entry (grep the
  captured test output for the fixture secret; assert absence).

---

## T3 — Service proxy round trip (Phase 3 remainder)

**Why.** `ProxyPlan` returns a route and the call stops there. The gateway's
`mcp_bridge` cannot consume a node service until the node actually proxies.

**Scope.**
- For `type: http`, perform the request against `127.0.0.1:<port>` with a method,
  path and body from typed arguments, a timeout, a response size cap, and an
  audit entry per call.
- For `type: mcp`, forward the JSON-RPC POST unchanged and return the response.
- Only exposed services are reachable; only loopback hosts are permitted; the
  destination must equal the declared descriptor (no redirect to another port).
- Refuse anything that is not a declared, exposed service with a typed error.

**Acceptance.**
- A test HTTP server on a `freePort`-allocated port proves the round trip, the
  size cap, the timeout, and the audit entry.
- An unexposed service, a non-loopback host, and a path that escapes the declared
  base return typed errors.
- e2e gains a step (or a Go test if that is cleaner) showing a proxied call and
  the refusal.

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

## T6 — mTLS transport (Phase 6, cross-repo)

**Why.** Pairing keys are the v1 answer; the spec's end state is per-node
certificates.

**Scope.** Certificate issuance on pairing, pinning on both ends, rotation, and a
compatibility path so a pairing-key node keeps working during migration. The
gateway half lives in the private repo; this task needs a coordinated change and
a protos bump.

**Acceptance.** A certificate-authenticated node completes the same e2e steps as
a pairing-key node, and a revoked certificate is refused at the handshake.

---

## T7 — Docs and CI (cheap, do it early)

- `docs/CAPABILITIES.md`: how to add a capability (schema, risk class, scope
  re-check, audit entry, test) with `files.read` as the worked example.
- Refresh `protos/README.md`: it predates the SC message set.
- CI workflow: `gofmt -l`, `go vet`, `go test ./...` on every push. The namespace
  e2e needs user namespaces and `slirp4netns`; if the runner cannot provide them,
  run the suite locally and keep CI to unit tests, and say so in the workflow
  comment.

---

## T8 — iPhone SC via Shortcuts bridge (Phase 6, last)

Design only until T1–T6 are done. On-demand wake, no always-on claim, capability
surface limited to calendar, reminders, location, photos, HomeKit. Write
`docs/IPHONE_SC.md` and stop there.

---

## Out of scope here

- Gateway code, dashboard fleet view, Telegram approvals: private `sarathy` repo.
- Editing `e2e/gateway/sarathy/*`: vendored, refreshed from the gateway repo.
- Anything that lets the daemon accept an instruction to widen its own policy.
