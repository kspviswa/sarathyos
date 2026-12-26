# Protocol schemas

JSON Schemas (draft 2020-12) for the messages between a node and the gateway, protocol
version 2. Both ends check every message against them.
[`docs/PROTOCOL.md`](../docs/PROTOCOL.md) explains the order, signatures and rules a
schema cannot express.

| File | Purpose |
|---|---|
| `registry.json` | Start here: every message type, its schema and its direction |
| `envelope.schema.json` | The wrapper around every message |
| `messages.schema.json` | Picks the payload schema by `type`; unknown types fail |
| `messages/*.payload.schema.json` | One per message type |
| `capability.schema.json` | One tool a node offers |
| `testdata/auth_vectors.json` | Known-good login signatures, codes and rotations |

Unknown fields are errors everywhere. The exceptions are `arguments`, `data` and
`output`, whose shape is set by each tool's own schema.

The client finds this folder through `SC_PROTOS_DIR`, or by looking upward from where
it runs.

## Changing it

1. Edit or add the payload schema.
2. Add a new type to `messages.schema.json` and, with its direction, `registry.json`.
3. Update `docs/PROTOCOL.md`, and the contract table in
   `sc/internal/protocol/protocol_test.go`.
4. Regenerate the login vectors only if login changed:
   `cd sc && go test ./internal/protocol -run Vectors -update`.
5. Move both ends together. Raise `registry_version` for a breaking change.
