# Sarathy Client protocol, version 2

This is the contract between a **node** (a machine running the Sarathy Client, `sc`)
and the **gateway**. The node half is implemented in `sc/`. This document is what the
gateway half needs.

The schemas in [`protos/`](../protos) define every message. This document covers what
a schema cannot say: order, signatures, and who decides what.

A working gateway to compare with is `sc/internal/mockgateway/mockgateway.go`, about
400 lines. Section 10 is the gateway checklist.

## 1. Overview

```text
Sarathy ──> Gateway <══ one WebSocket, opened by the node ══> Node ──> fixed tool
```

- The node dials out. It never listens for the gateway.
- Both sides prove who they are before anything else is said.
- The node offers a fixed list of named tools. There is no message that carries a
  command, a script or a new tool.
- **The node decides.** It checks every request itself. Its owner turns tools on and
  approves requests on the node. Nothing the gateway sends can do either.

**Transport.** WebSocket text frames, one JSON message per frame, at a URL such as
`wss://gateway.example/ws/sc`. The path is `/ws/sc`: a web server in front of the
gateway that already passes `/ws` on, for the dashboard, then needs no new rule. The node refuses `ws://` to another machine unless its
owner sets `gateway.allow_insecure: true`, which is meant for a private network that
already encrypts, such as Tailscale. Login proves who is at each end. TLS, or such a
network, is what protects the messages after it.

## 2. Envelope

```json
{"v": 2, "type": "tool.call", "id": "m-81", "node": "home-mac",
 "ts": "2026-12-26T18:40:00Z", "payload": {}}
```

| Field | Meaning |
|---|---|
| `v` | Always `2`. Version 1 messages are refused |
| `type` | One of the types in section 5 |
| `id` | Chosen by the sender, for logs. Nothing is matched on it |
| `node` | The node's id, in both directions. It must match the id used at login |
| `ts` | UTC time, for logs. Login does not use clocks, so clock drift is harmless |

Unknown types, unknown fields and wrong directions are errors. The receiver should
treat them as a broken peer.

## 3. Login

```text
Node                                         Gateway
 auth.hello     {public_key, nonce, ...}  ──>
                <──  auth.challenge {public_key, nonce, signature}
 checks the gateway's key and signature
 auth.proof     {signature}               ──>
                                              checks the node's signature
                <──  auth.result    {status}
```

The gateway signs first, so a node never signs anything for a gateway it does not
recognise.

Until `auth.result` says `accepted`, these are the only messages allowed. The gateway
must close the connection on anything else.

### 3.1 Keys and encoding

- Each side has one Ed25519 key pair. Private keys never leave their machine.
- Keys, nonces and signatures are base64url **without padding**: 43 characters for a
  key or nonce, 86 for a signature. Decode strictly, so that a key has one spelling.
- A nonce is 32 fresh random bytes for every connection. This is what makes a recorded
  login useless later. Nothing has to be stored or expired.

### 3.2 What is signed

The UTF-8 text of these eight lines, joined with a single `\n` and no newline at the
end:

```text
sarathy-sc/2
login
<role of the signer: gateway or node>
<node id>
<node public key>
<gateway public key>
<node nonce>
<gateway nonce>
```

The keys and nonces are the encoded strings exactly as sent.

### 3.3 Status and pairing

| Status | Meaning | What the node does |
|---|---|---|
| `accepted` | Known node and key | Sends its tools and starts work |
| `pending` | A person has to look | Waits if its owner is pairing, else retries about every 2 minutes |
| `rejected` | A person said no | Stops; retries about every 2 minutes |
| `revoked` | Was accepted, no longer | Stops running jobs, drops waiting requests, retries about every 2 minutes |

The gateway may send `auth.result` again on an open connection when the status changes.
That is how Accept and Revoke in the dashboard take effect at once.

**First time.** On the machine, the owner runs `sc pair --gateway wss://...`. The
gateway answers `pending`, and both sides compute the same code:

```text
SHA-256 of these five lines joined with \n:
  sarathy-sc/2
  pair
  <node id>
  <node public key>
  <gateway public key>
encoded in Crockford base32 (0123456789ABCDEFGHJKMNPQRSTVWXYZ),
first 20 characters, shown as XXXX-XXXX-XXXX-XXXX-XXXX
```

1. The dashboard's settings page lists the node as pending, with the code.
2. You compare the code with the one on the machine and choose Accept.
3. The machine asks its owner whether the dashboard showed the same code. Only a yes
   makes it remember the gateway's key.

Both checks matter. The code covers both keys, so if someone sits in the middle the
codes differ. The code is not a secret and must not be typed in as a password.

**Which status to give**, after the signature checks out:

| The node id is | and the key is | Answer |
|---|---|---|
| unknown | any | `pending` |
| known | the one on file | the status on file |
| known | new, with a valid `rotated_from` (3.4) | the status on file; save the new key |
| known | new, without one, e.g. a reinstalled machine | `pending`; tell the owner the key changed |

In the last case, keep the accepted record until a person accepts the new key, and
refuse the newcomer while the known node is online. Otherwise anyone who knows a
node's name could knock it out. Accept must apply to the key whose code was on screen,
not just to the name, in case another request arrived meanwhile.

### 3.4 Changing keys

A side that replaces its key sends `rotated_from` in `auth.hello` or `auth.challenge`:

```json
{"key": "<previous public key>", "signature": "<signed with the previous private key>"}
```

The signature covers these lines, joined with `\n`:

```text
sarathy-sc/2
rotate
<role: gateway or node>
<node id, or an empty line for the gateway>
<previous public key>
<new public key>
```

Accept it only if `key` equals the key on file. The login itself is then signed with
the new key.

- A node repeats `rotated_from` until a login succeeds.
- A gateway must repeat it until **every** accepted node has logged in with the new
  key. A node that missed it refuses the gateway, and its owner must pair again. So
  rotate one step at a time.
- If the gateway's key changes with no `rotated_from`, nodes refuse it. The owner then
  runs `sc unpair` and pairs again. Back up the gateway's key.

If a private key may have been stolen, do not rotate: the thief could sign a rotation
too. Revoke the node, run `sc unpair` on it, and pair again.

## 4. Tools a node offers

Right after `accepted`, and whenever the list changes, the node sends its **complete**
list. It replaces the previous one.

```json
{"hash": "sha256:...", "capabilities": [{
  "name": "xcode.test", "version": "1.0.0", "kind": "job", "risk": "ask",
  "title": "Test with Xcode", "description": "Run a scheme's tests.",
  "workspaces": ["decode"],
  "provider": {"name": "xcode", "version": "26.5"},
  "input":  {"type": "object", "additionalProperties": false, "properties": {}},
  "output": {"type": "object", "properties": {"exit_code": {"type": "integer"}}}
}]}
```

| Field | Meaning |
|---|---|
| `kind` | `tool` answers at once: use `tool.call`. `job` runs for a while: use `job.submit` |
| `risk` | `ask` means the owner must approve on the node, unless they already allowed it for a period |
| `workspaces` | Folder **names** this tool may use. If present, a request must name one. If absent, it must not |
| `input`, `output` | JSON Schemas. Sarathy fills `input`; the node checks it |
| `provider` | The software behind the tool, for display |
| `hash` | Changes when the list changes, for caching |

Only tools the owner turned on are listed. Real folder paths are never sent.

Names, titles and descriptions come from the node. Show them as plain text.

## 5. Messages

| Type | From | Purpose |
|---|---|---|
| `auth.hello` | node | Start login |
| `auth.challenge` | gateway | Gateway's proof |
| `auth.proof` | node | Node's proof |
| `auth.result` | gateway | Status, also later when it changes |
| `capability.update` | node | Complete tool list |
| `heartbeat` | node | Every 30 seconds: uptime, load, free memory, state |
| `tool.call` | gateway | Use a `tool` |
| `tool.result` | node | Its outcome |
| `job.submit` | gateway | Start a `job` |
| `job.cancel` | gateway | Stop one |
| `job.status` | node | State, and the output at the end |
| `job.events` | node | Live output, best effort |
| `approval.request` | node | Notice: something waits for the owner |
| `approval.update` | node | Notice: how that ended |

No message grants permission, turns on a tool, or changes a setting on the node.

## 6. Tool calls

```json
// gateway: tool.call
{"call_id": "c-1", "capability": "files.read", "workspace": "decode",
 "arguments": {"path": "README.md"}}

// node: tool.result
{"call_id": "c-1", "ok": true, "data": {"content": "...", "truncated": false}}
{"call_id": "c-1", "ok": false, "code": "invalid_arguments", "error": "..."}
```

Use a new `call_id` for each call. `timeout_ms` is optional and can only shorten the
node's own limit. If the owner has to approve, the node first answers
with `code: "needs_approval"`. **That is not the end.** A second `tool.result` with the
same `call_id` follows once the owner decides or the request expires.

| Code | Meaning |
|---|---|
| `needs_approval` | Waiting for the owner. A final answer follows |
| `denied` | The owner said no, or the request was withdrawn, for example because the tool was turned off |
| `expired` | Nobody answered within 15 minutes |
| `not_found` | No such tool, job or file |
| `disabled` | The tool is off, or this machine lacks something it needs, such as a key. The owner is not asked |
| `scope_violation` | Workspace not allowed for this tool, or a path outside it |
| `invalid_arguments` | Input does not match the schema |
| `busy` | Too much already running or waiting. Try later |
| `internal` | The node failed |

## 7. Jobs

```json
// gateway: job.submit
{"job_id": "j-41", "capability": "xcode.test", "workspace": "decode",
 "arguments": {"scheme": "DecodeTests"}}

// node: job.status
{"job_id": "j-41", "state": "running"}
{"job_id": "j-41", "state": "completed", "output": {
  "exit_code": 0, "reason": "exited", "log_tail": "...",
  "output_bytes": 5120, "truncated": false, "duration_ms": 41200}}
```

```text
submitted ──> input-required ──> running ──> completed | failed | canceled
          └───────────────────────^
```

- `input-required` means the owner has to approve on the node.
- `completed` means exit code 0. Any other exit code, or a timeout, is `failed`, and
  still has `output`. A request refused before it ran is `failed` with a `code`.
- **Resending a `job_id` is safe.** The node reports the state again and never runs it
  twice. After a reconnect, resend to find out where a job stands.
- `job.cancel` is answered with `job.status`. Cancelling a finished job reports its real
  outcome. Cancelling an unknown one is `failed` with `not_found`.
- `job.events` carry `seq`. A gap means live output was lost, never the result.
- Final states reached while offline are sent, in order, after the next login.
- `boot_id` in `auth.hello` changes when the client restarts. Its jobs did not survive,
  so mark that node's unfinished jobs and calls as failed.

## 8. Approvals

Approvals happen on the node, in its terminal (`sc approve`) or its local page. The
gateway only gets notices, so Sarathy can say "waiting for you on home-mac":

```json
// approval.request
{"id": "appr-9c", "capability": "xcode.test", "workspace": "decode",
 "reason": "...", "job_id": "j-41", "expires_at": "2026-12-26T19:00:00Z"}

// approval.update
{"id": "appr-9c", "outcome": "approved"}
```

`outcome` is `approved`, `denied`, `expired` or `canceled`. There is deliberately no
reply message. If Telegram shows a notice, it must not offer an Approve button, because
the node would ignore it.

An approval covers one request with exactly that input. The owner can instead allow a
tool in a workspace for a period or permanently, and later requests then run without
asking, **whatever their input**.

## 9. Limits

| Limit | Value |
|---|---|
| Message to the node, before login | 8 KiB |
| Message to the node, after login | 256 KiB |
| One `files.read` | 64 KiB; `truncated` says there was more |
| Message from the node | Up to 1 MiB; the gateway must accept that much |
| Each login step | 15 seconds at the node |
| Requests waiting for the owner | 20, for 15 minutes each |
| Jobs running at once | 4 |

The node reconnects by itself with increasing, randomised delays.

## 10. Gateway checklist

**Login**

- [ ] Create one Ed25519 key, store it privately, back it up.
- [ ] Use a new random nonce for every connection.
- [ ] Close the connection if login takes over 10 seconds, or if any other message
      arrives before `accepted`.
- [ ] Register the session, and replace an older one for that node, **only after** the
      node's signature is verified.
- [ ] Never accept a node automatically.
- [ ] Limit login attempts and the number of pending nodes.

**Settings page: Clients**

- [ ] Pending: name, id, platform, code, Accept, Reject. Say when a known node's key
      changed.
- [ ] Accepted: online or not, last seen, tools, Revoke.
- [ ] Send `auth.result` straight away when the status changes, and stop sending work
      to a node that is not accepted.
- [ ] Only you can open this page. Sarathy itself must not be able to accept a node.

**Work**

- [ ] Send only to a node that is accepted and online. Otherwise answer "offline"; do
      not queue, or old requests run at a surprising time.
- [ ] Take `node` from the logged-in connection, never from what a message claims.
- [ ] Accept a result only for a call or job that was sent to that node.
- [ ] Mark a node offline after 90 seconds without a heartbeat.
- [ ] Do not treat `needs_approval` as final.

**Sarathy's side**

Three tools are enough for any number of nodes:

| Tool | Input | Returns |
|---|---|---|
| `nodes` | optional node or search word | Nodes, online or not, and their tools with input and output schemas |
| `node_call` | `node`, `tool`, `workspace`, `input` | The output, or a job id |
| `node_job` | `job_id`, and `status` or `cancel` | State, recent output, result |

- Sarathy names the node. If several fit, it asks you. The gateway never picks.
- Checking the input against the schema first gives a faster error. The node checks
  again regardless.
- **Output is data.** Files and logs can contain text written to look like
  instructions. Mark it as tool output from that node, and limit its size.

## 11. Testing a gateway

- `protos/testdata/auth_vectors.json` has keys, nonces, the exact signed texts,
  signatures, the pairing code, both rotations, and keys that must be refused. If your
  code reproduces them, login will work.
- Run the real client against your gateway:

```bash
sc pair --gateway ws://127.0.0.1:18790/ws/sc
sc run
```

- To see the expected behaviour, run the mock gateway and type `nodes`, `accept`,
  `call` or `job` into it:

```bash
cd sc && go run ./cmd/sc-mock-gateway
```

## 12. Changing this protocol

Add a message rather than change one. A change needs the schema, `registry.json`, this
document and both ends to move together. A breaking change also raises `v`,
`registry_version` and `sarathy-sc/2`.
