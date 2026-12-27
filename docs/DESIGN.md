# Sarathy Client design

A Sarathy Client runs on a machine (a **node**) and connects out to the Sarathy
gateway. It exposes a fixed set of tools. There is no shell and no SSH.

```text
You ── chat ──> Sarathy ── node_call ──> Gateway ── tool.call ──> Node ──> fixed tool
                   <────── output ─────────  <───── tool.result ────
```

| Part | Job |
|---|---|
| Sarathy | Picks the node, the tool and the input |
| Gateway | Knows which nodes are online and what they offer; passes messages |
| Node | Checks every request against its own rules, runs the tool, returns the output |

No language model holds policy. A model may ask for anything; what runs is decided by
fixed code on the node and by the node's owner.

The messages between node and gateway are in [`PROTOCOL.md`](PROTOCOL.md).

## 1. Connecting

1. On the machine: `sc pair --gateway wss://<gateway>`. It shows a code.
2. In the gateway's dashboard, under settings, the node appears as pending with a code.
   You accept it if the codes match.
3. The machine asks whether the dashboard showed the same code. Yes completes pairing.

After that, each side proves its key at every connection, and a recorded login is
useless. The node opens no port to the network.

| Event | What happens |
|---|---|
| Revoked in the dashboard | Running jobs stop, waiting requests are dropped |
| `sc rotate-key` | New key, signed for by the old one. No new pairing |
| Machine reinstalled | Shows up as pending again. You accept the new key |
| Gateway's key changed without notice | The node refuses it. `sc unpair`, then pair again |
| `sc unpair` | The node forgets the gateway |

## 2. Tools

A tool is a fixed command with a name, typed input and typed output. It is defined on
the node. The gateway cannot add or change one.

**Built in**

| Tools | Asks you first |
|---|---|
| `files.read`, `sys.info`, `simulator.list`, `docker.ps` | No |
| `files.write` | Yes |
| `git.status`, `git.diff`, `git.log` | Yes |
| `pytest.path`, `go.test` | Yes |
| `claude.run`, `opencode.run` | Yes |
| `xcode.schemes`, `xcode.build`, `xcode.test` | Yes |
| `docker.logs`, `service.status` | Yes |

Even `git.status` asks, because a repository's own settings can make git run a program.

**Your own** go in `~/.sarathyos/tools.d/`, one file each:

```yaml
name: site.deploy
description: Deploy the site to staging
command: [./deploy.sh, --target, "{target}", {when: dry_run, value: --dry-run}]
input:
  target: {enum: [staging, preview]}
  dry_run: {type: boolean, optional: true}
risk: ask            # or auto
workspace: required  # or none
timeout: 10m
```

- **No shell.** The command is a list. Each `{placeholder}` stays inside its one
  argument, so input cannot become a second command or an option.
- **Typed input.** A choice from a list, a number, a yes/no, text matching a pattern, or
  a path that stays inside the workspace.
- The folder and files must belong to you and not be writable by others. A file with a
  mistake is skipped and reported by `sc tools`.

**On and off.** At startup the client looks for installed software. **Every tool is off
until you turn it on**, and only tools that are on are sent to the gateway.

```bash
sc tools
sc tools on git.status --workspace app
sc tools off git.status
```

**Workspaces** are the folders you share. Each has a name, and the gateway sees only
that. Use the Folders screen, the commands below, or `config.yaml`. Changes take effect at
once and are saved to that file.

```bash
sc folders add ~/ws/app
sc folders exclude ~/ws/app/.env
sc folders remove app
```

- A folder you add starts with **no tool on**. Removing one stops its jobs and forgets
  what you allowed there, so sharing it again starts from nothing.
- The client refuses a folder that contains its own files, which rules out your home
  folder.
- **Excluding** a folder or file inside a workspace puts it out of reach of `files.read`,
  `files.write`, and tools in the sandbox (section 5). Links, other spellings, and moving
  or copying the folder above it do not get around that.
- Tools outside the sandbox (`git.*`, `xcode.*` and your own) cannot be held to an
  exclusion. They are therefore **unavailable in any workspace that has one**. The `.git`
  folder above an excluded path is out of reach too, because it holds copies.

**Coding agents.** `claude.run` and `opencode.run` hand a prompt to Claude Code or
opencode, which read and edit files in one workspace. They run in the sandbox (section
5), always ask, and show you the prompt first. They cannot run commands: that would be
a shell with a prompt in front of it. To test what an agent did, use `go.test` or
another test tool.

Each needs its own key, stored on this machine. It does not use your existing login,
because the sandbox hides your home folder:

```bash
sc key set claude.run
sc tools on claude.run --workspace app
```

For Claude Code, `claude setup-token` makes a token for a subscription. For an API key,
add `--as ANTHROPIC_API_KEY`.

Codex is detected but not offered. It reads files only through a shell.

## 3. The owner decides

A request passes these checks, in this order, on the node:

1. The tool exists and is on. If it is off, the request fails and you are not asked.
2. The input matches the tool's schema.
3. The workspace is allowed for this tool, and any path stays inside it.
4. For a tool that asks: you approved this request, or allowed the tool for a period.

```bash
sc approvals
sc approve <id>            # this request only
sc approve <id> --for 8h   # and later ones for this tool and workspace
sc deny <id>
```

The same buttons are on the local page and in the Mac app (section 7).

The gateway learns that a request is waiting and how it ended, so Sarathy or Telegram
can tell you. It cannot answer. An approval is checked again at the moment you give it,
against the rules as they are then.

`--for` and `--always` allow later requests **whatever their input**. For
`files.write`, that means any file in the workspace.

## 4. Choosing node, tool, input and output

Sarathy needs three tools, whatever the number of nodes. They belong to the Sarathy
repo; the behaviour is in [`PROTOCOL.md`](PROTOCOL.md), section 10.

```json
// 1. nodes({"search": "test"})
[{"node": "home-mac", "online": true, "tools": [
  {"name": "xcode.test", "kind": "job", "risk": "ask", "workspaces": ["decode"],
   "input": {"type": "object", "properties": {"scheme": {"type": "string"}}}}]}]

// 2. node_call
{"node": "home-mac", "tool": "xcode.test", "workspace": "decode",
 "input": {"scheme": "DecodeTests"}}

// 3. straight away
{"ok": true, "job_id": "j-41", "state": "input-required"}

// 4. after you approve on the Mac and it finishes
{"ok": true, "job_id": "j-41", "state": "completed",
 "output": {"exit_code": 0, "log_tail": "Test Suite 'DecodeTests' passed"}}
```

If you did not say which machine and several fit, Sarathy asks you. The gateway never
picks.

## 5. The sandbox

Some tools run code or follow instructions nobody has checked: `go.test`,
`pytest.path`, `claude.run` and `opencode.run`. They run confined, and **do not run at
all where the sandbox is unavailable**. The client checks at startup that it really
blocks something.

| A sandboxed job | |
|---|---|
| Can write | Its workspace, and a temporary folder that is deleted afterwards |
| Cannot read | Your home folder, other users' folders, other drives, temporary files, this client's files |
| Cannot reach | The local page; Docker and other programs through their sockets; system services that start programs. Agents reach no local port at all |
| Cannot change | `.git/config`, git hooks, and settings of editors and coding agents in the workspace, which would run something later outside the sandbox |
| Can still reach | The internet and your local network |

It works on macOS. Linux is not written yet, so these four tools are refused there.

## 6. What this does not protect against

- **What an agent writes.** It can edit any code in the workspace. Read the changes
  before you run or commit them.
- **What an agent sends.** It can read the whole workspace and use the internet, so
  something hidden in a file could talk it into sending the contents, or its own key,
  elsewhere. Do not turn it on for a folder that holds secrets. Use a key with a
  spending limit.
- **Tools outside the sandbox.** `xcode.*` run the project's build scripts as you,
  because Xcode does not work inside it. Your own tools are not confined either. Turn
  them on only for projects you trust, above all if `files.write` or an agent is on
  there too.
- **Someone already logged in as you** on the machine. The keys are in a file only you
  can read, not yet in the system keychain (`ToDo.md`, T5).
- **A stolen gateway.** It can call tools that do not ask, and read what they return. It
  cannot turn on tools, approve requests or leave the workspaces.
- **Excluded files that were copied earlier.** An exclusion covers a path, not its
  contents. A build output or log elsewhere in the workspace may repeat them.

## 7. The local page and the Mac app

The page at `http://127.0.0.1:17871/` shows the client's state and has the owner's
controls: pairing, folders, tools, approvals and grants. It is served to this machine
only, and refuses requests made by other websites.

The Mac app shows the same page in a window and adds a menu bar icon, start and stop, and
the system's folder picker. See `MAC_APP.md`.
