# Sarathy OS

The node side of Sarathy. A **Sarathy Client** (`sc`) runs on one of your machines,
connects out to the Sarathy gateway, and offers a fixed set of tools you choose. There
is no shell, no SSH and no language model on the node.

- **You choose the tools.** All are off until you turn them on, per folder.
- **You choose the folders**, and can keep parts of them out of reach.
- **You approve on the machine.** The gateway can ask, never answer.
- **Both sides prove who they are** at every connection.

| Document | For |
|---|---|
| [`docs/DESIGN.md`](docs/DESIGN.md) | How it works, and what it does not protect against |
| [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | Building the gateway side |
| [`docs/MAC_APP.md`](docs/MAC_APP.md) | The Mac app: building, how it works, signing |
| [`ToDo.md`](ToDo.md) | What is next |
| [`CLAUDE.md`](CLAUDE.md) | Instructions for coding agents |
| [`docs/SC_SPEC.md`](docs/SC_SPEC.md) | The original vision, partly superseded |

## The Mac app

A window and menu bar icon for everything below. It needs Go 1.23, Rust 1.88 and Node:

```bash
./app/build.sh
```

```bash
open "app/target/release/bundle/macos/Sarathy Client.app"
```

## Try it on one machine

This uses the mock gateway, so you need only Go 1.23. From the repository folder:

```bash
cd sc && go build -o /tmp/sc-try/ ./cmd/...
```

The client needs the schemas in `protos/`. It finds them when run from inside this
repository. Elsewhere, set `SC_PROTOS_DIR`.

1. In one terminal, start the mock gateway:

   ```bash
   /tmp/sc-try/sc-mock-gateway
   ```

2. In a second, pair. It shows a code and waits:

   ```bash
   /tmp/sc-try/sc pair --gateway ws://127.0.0.1:18790/ws/sc
   ```

   Type `nodes` in the first terminal, compare the code, then type `accept <node>`.
   Answer `y` in the second, and start the client:

   ```bash
   /tmp/sc-try/sc run
   ```

3. In a third, share a folder that is a Git repository, and turn on a tool there:

   ```bash
   /tmp/sc-try/sc folders add ~/ws/app
   ```

   ```bash
   /tmp/sc-try/sc tools on git.status --workspace app
   ```

4. In the mock gateway, type `job <node> git.status app`. Then see it waiting, and
   approve it:

   ```bash
   /tmp/sc-try/sc approvals
   ```

   ```bash
   /tmp/sc-try/sc approve <id>
   ```

The same controls are at `http://127.0.0.1:17871/`. `sc help` lists every command.

With a real gateway, use its `wss://` address and accept the node in the dashboard's
settings.

## Layout

```
app/                     the Mac app (Tauri, Rust)
docs/                    design, protocol, Mac app
protos/                  message schemas and login test vectors
sc/                      the client (Go, module sarathyos/sc)
  cmd/sc                 the client and its commands
  cmd/scctl              the management commands alone
  cmd/sc-mock-gateway    a gateway to type into
  internal/              protocol, identity, core, jobs, allowlist, ...
  ui/                    the local page (plain HTML, CSS and JavaScript)
  e2e/                   end-to-end tests
e2e/                     runner, and version 1 leftovers
```

## Test

```bash
cd sc && gofmt -l . && go vet ./... && go test ./...
```

For the Mac app: `cd app && cargo test`, after one `./app/build.sh`.

## Status

The client, protocol version 2 and the mock gateway work, tested on macOS. Not done:

- The real gateway does not speak version 2 yet, so today this works only with the mock.
- The Mac app runs, but is signed only for the Mac that builds it.
- Not yet run on Linux.
- Claude Code and opencode can edit files in a workspace, in a sandbox, on macOS only.
  They have been tested against a fake model, not yet a real one.
- On Linux, tools that need the sandbox (tests and agents) are refused.

## Legacy

`sarathyos/` (Python, FastAPI) is the March 2026 host service that exposed local
STT/TTS over MCP. It predates SC and is kept for that use; the SC runtime is the
Go code under `sc/`. `pyproject.toml` describes the Python package only.

## License

MIT. See `LICENSE`.
