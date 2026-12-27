# Instructions for coding agents

You are working in **sarathyos**, the node side of Sarathy Clients (SC). Read
`docs/DESIGN.md` and `docs/PROTOCOL.md` before your first change and `ToDo.md` for
the current task queue. `docs/SC_SPEC.md` is the original vision; where it differs, the
other two win. `README.md` has the layout and the commands.

## What this repo is

A Go daemon (`sc/`) that dials out to a gateway and executes typed capabilities
inside declared scopes, plus the JSON protocol schemas (`protos/`) both ends
validate against, plus a mock gateway and e2e tests that run the real daemon against
it over a real socket.

## What this repo is not

Not the brain. The daemon has no LLM, no free shell, no dynamic dispatch, and no
way to widen its own policy. If a task seems to require any of those, the task is
wrong, not the architecture.

Not the gateway. `e2e/gateway/sarathy/` is a vendored copy of the Python gateway
module for testing. Never edit it; it is refreshed from the private `sarathy`
repo (see `e2e/gateway/README.md`). It speaks protocol v1 and is not used by the
current tests. Gateway changes are out of scope here; `sc/internal/mockgateway` stands
in for it and must follow `docs/PROTOCOL.md`.

## Non-negotiables

1. Every executable action is a registered capability with a JSON schema and a
   risk class. No `exec`, no eval, no shell-out that is not a typed template.
2. The allowlist and grant store live on the node and are the only policy
   authority. Nothing in the daemon may accept a gateway instruction to widen a
   scope or auto-approve.
3. The daemon binds to `127.0.0.1` only (local control API, shell UI) and dials
   out to the gateway. No inbound listener for the gateway, ever.
4. Credentials stay on the node, in `internal/keyring`. They are never sent in a
   frame, never logged, never put in an audit entry.
5. `protos/` is the contract. Changing a schema means bumping
   `protos/registry.json` and `REGISTRY_VERSION`, and both ends must move
   together. Prefer adding a message type over changing an existing one.
6. Audit entries are append-only and honest: a denial is recorded as a denial.

## Verification bar

Nothing is done until all three pass:

```bash
cd sc && gofmt -l . && go vet ./... && go test ./...
./e2e/run_e2e.sh     # real sc program against the mock gateway
```

For changes under `app/`, on a Mac: `./app/build.sh` and `cd app && cargo test`.

Plus a test for the new behaviour. Tests state what breaks if the code is wrong,
not what the code does. Table tests for validation, in-process fakes for
transports, `sc/e2e` for anything that crosses the wire.

If the e2e suite fails, fix it before moving on. It is the only thing that proves
the node still follows `docs/PROTOCOL.md`. A test that depends on a service being
absent from a fixed port is a bug in the test: use `freePort`-style allocation.

## Style

- Go 1.23, standard library first. A new dependency is a supply-chain decision:
  justify it in the commit message, and prefer writing the 40 lines yourself.
- Comments explain *why* a decision was made and what would break without it.
  Never restate the code.
- Package docs open with the spec section the package implements.
- Errors: wrap with `%w`, name the thing that failed. User-facing messages say
  what happened and what to do.
- No TODOs without an entry in `ToDo.md`.

## Working method

- One task from `ToDo.md` at a time, in order. Do not start Phase N+1 while
  Phase N's exit criteria are unmet.
- Read the surrounding package before editing it. The existing code documents
  its own invariants and will contradict a plausible-looking shortcut.
- Commit per task, message in the repo's existing style
  (`feat(sc): ...`, `fix(sc): ...`, `docs: ...`, `test: ...`).
- Never create a git remote, never push to a repo other than this one, never
  rewrite history.
- macOS-only work (Tauri, keychain) cannot be verified on Linux. Write it, mark
  it unverified in the commit message, and say so in the handoff.
