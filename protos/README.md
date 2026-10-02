# SC Protos — single source of truth

Versioned JSON Schemas (draft 2020-12) for the Sarathy Clients wire protocol.
Every message that crosses the SC ⇄ Gateway WebSocket is validated against
these files by **both** ends. There is no ad-hoc validation anywhere in the Go
daemon (`sc/`) or the Python gateway module (`sarathy/sarathy/sc/`).

Derived from `sarathy/design/SARATHY_CLIENTS_SPEC.md` §5.2, §5.3, §5.4, §6, §6.2.

## Layout

| File | Purpose |
|---|---|
| `registry.json` | **Entry point.** `registry_version`, index of every message type → payload schema + direction. |
| `envelope.schema.json` | The versioned envelope (§5.2): `v`, `type`, `id`, `node`, `ts`, `payload`. |
| `messages.schema.json` | **Dispatch table.** Envelope + `allOf`/`if-then` selecting the payload schema by `type`. Unknown types fail validation. |
| `messages/*.payload.schema.json` | One payload schema per message type. |
| `capability.schema.json` | Capability object (§6). |
| `grant.schema.json` | Grant object (§6.2); `mode: time` requires `ttl`. |

## Envelope

```json
{ "v": 1, "type": "tool.call", "id": "msg-uuid", "node": "node-id",
  "ts": "2026-10-02T18:40:00Z", "payload": { } }
```

`additionalProperties` is `false` everywhere: no free-form fields, at any level.

## Message types (20)

Fleet/control: `hello`, `heartbeat`, `capability.update`
Registry: `node.list`, `node.add`, `node.revoke`, `pair.request`, `pair.confirm`
Tools: `tool.call`, `tool.result`, `tool.stream`
Jobs: `job.submit`, `job.status`, `job.events`, `job.cancel`, `job.artifact`
Services: `svc.register`, `svc.proxy`
Approvals: `approval.request`, `approval.response`

## How each end loads it

* **Go** — `sc/internal/protocol/schemas.go`. Resolves the directory via
  `SC_PROTOS_DIR`, then an upward walk from the working directory and the
  executable path. Loads `registry.json`, compiles every referenced schema with
  `santhosh-tekuri/jsonschema/v6`, and validates envelopes through
  `messages.schema.json`.
* **Python** — `sarathy/sc/schemas.py`. Resolves `PROTOS_DIR` (env) or walks up
  from `sarathy/sc/__file__`. Same registry, `jsonschema.Draft202012Validator`
  with a `referencing.Registry` built from the same `$id`s.

Neither side embeds a copy, so the schemas cannot drift.

## Changing the protocol

1. Edit the affected `*.payload.schema.json`.
2. Add the type to `messages.schema.json` (`enum` + `allOf` entry).
3. Add it to `registry.json` `messages` with its direction.
4. Add handlers/tests on both ends. `registry_version` bumps on a breaking change.

Tests in `sc/internal/protocol` and `sarathy/tests/test_sc_*.py` assert that
every type listed in `registry.json` is dispatchable and that the two
registries (Go-side and Python-side) agree.