# Sarathy OS

The node side of Sarathy: a deterministic executor daemon that lets the Sarathy
brain (running in a VM) use your own machines without SSH, without an agent on
the node, and without ever handing the LLM a credential.

An **SC** (Sarathy Client) is a small Go daemon. It dials out to the gateway over
a WebSocket, proves a pairing key, and then executes only typed, pre-registered
capabilities inside scopes you declared. Anything else returns `needs_approval`
and is escalated to Viswa on Telegram. The allowlist and the grant store live on
the node, so the gateway cannot widen them.

Full design: [`docs/SC_SPEC.md`](docs/SC_SPEC.md). Work queue and current state:
[`ToDo.md`](ToDo.md). Agent instructions: [`CLAUDE.md`](CLAUDE.md).

## Layout

```
protos/            JSON schemas: envelope, capabilities, every message payload.
                   Single source of truth for both ends. Versioned.
sc/                The SC runtime (Go 1.23, module sarathyos/sc).
  cmd/sc           daemon: `sc run`, `sc pair`, `sc version`
  cmd/scctl        terminal management over the local control API
  internal/        protocol, registry, allowlist, capabilities, jobs,
                   svcproxy, keyring, audit, control, config, core
  ui/              embedded web shell (plain HTML/CSS/ES modules, no build step)
e2e/               end-to-end proof: real daemon in a Linux network namespace,
                   real gateway listener on the host, 51 assertions
  gateway/         the gateway half of SC, vendored so this repo tests alone
docs/SC_SPEC.md    the architecture spec
```

The **gateway** half (`sarathy/sc/*.py` in the private `sarathy` repo: node
registry, job ledger, approval router, `/api/sc/*` routes, dashboard fleet view)
is not developed here. It is vendored, unmodified, into `e2e/gateway/` so the
end-to-end run has a real counterpart to talk to. See
[`e2e/gateway/README.md`](e2e/gateway/README.md) for the pinned commit and how to
refresh it.

## Quickstart

Build and test the daemon. No Python needed:

```bash
cd sc
go build ./... && go vet ./... && go test ./...
go build -o /tmp/sc ./cmd/sc && /tmp/sc version
```

Run the daemon against your own gateway:

```bash
sc pair --gateway wss://gateway.example/sc --code <pairing-key>
sc run --foreground          # config: ~/.sarathyos/config.yaml
scctl status                 # or: scctl ls, scctl grant ls, scctl logs
```

The shell UI is served by the daemon itself at `http://127.0.0.1:17871/`.

## End-to-end proof

`e2e/run_e2e.sh` starts a real gateway listener on the host, puts the daemon
inside a network namespace (its own network stack, so "dials out" is tested
rather than asserted), and walks ten steps: pairing, heartbeat, an allowed
read, a scope violation, an approval that grants and resumes, a check that the
gateway cannot widen policy, reconnect, `scctl`, a `run` job, and revoke.

```bash
python3 -m venv .venv-e2e
.venv-e2e/bin/pip install -r e2e/gateway/requirements.txt
PYTHON=.venv-e2e/bin/python ./e2e/run_e2e.sh
```

Requirements: Go toolchain, git, `unshare` with user namespaces, `slirp4netns` (or
`sudo` for the veth fallback), Python 3.11+. The run prints 51 checks and cleans
up after itself. `--keep` leaves the scratch directory for inspection;
`--gateway-repo <path>` runs against a real `sarathy` checkout instead of the
vendored copy.

`e2e/capture_*.sh` (screenshots) need the gateway repo and a browser; they are
not part of the pass/fail bar.

## Status

Phase 1 and most of Phase 3 of the spec are built and green: pairing, heartbeat
watchdog, capability registry, allowlist with scopes, grants, approvals,
`files.read`, `files.write`, `sys.info`, service descriptors, append-only audit,
local control API, embedded shell, and `run` job templates (`git.status`,
`git.diff`, `pytest.path`). The `sdd` job runner is not bound yet, service proxying stops at the descriptor, and the Tauri wrapper does not
exist (the web shell stands in for it). `ToDo.md` carries the ordered work with
acceptance criteria.

### Run jobs

`job.submit` with `type: "run"` names a template the node ships; it cannot carry a
command:

```json
{"job_id": "j1", "type": "run", "workspace": "/Users/me/ws/app",
 "spec": {"template": "git.diff", "args": {"staged": true, "path": "src"}}}
```

Each template is a `kind: job` capability (`run.git.status`, ...) under the node's
scopes and is `risk: ask`, so the first use raises an approval. A repository's own
config or tests can execute code, which is why even the git reads are not `auto`.
Exit 0 is `completed`; any other exit, or a timeout, is `failed`. The
`job.artifact` frame carries `{exit_code, reason, tail, ...}` as a `data:` URI in
`content_ref`. Templates are defined in `sc/internal/jobs/templates.go`.

## Legacy

`sarathyos/` (Python, FastAPI) is the March 2026 host service that exposed local
STT/TTS over MCP. It predates SC and is kept for that use; the SC runtime is the
Go code under `sc/`. `pyproject.toml` describes the Python package only.

## License

MIT. See `LICENSE`.
