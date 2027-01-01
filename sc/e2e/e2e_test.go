// Package e2e runs the real sc program against the mock gateway, over a real
// socket and through its real command line (docs/PROTOCOL.md).
package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"sarathyos/sc/internal/mockgateway"
	"sarathyos/sc/internal/protocol"
)

const (
	nodeID = "test-node"
	soon   = 15 * time.Second
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sc-e2e")
	if err != nil {
		panic(err)
	}
	binary = filepath.Join(dir, "sc")
	if out, err := exec.Command("go", "build", "-o", binary, "sarathyos/sc/cmd/sc").CombinedOutput(); err != nil {
		fmt.Printf("build: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type rig struct {
	bin       string // programs that stand in for installed ones
	t         *testing.T
	g         *mockgateway.Gateway
	dir       string // data dir
	workspace string
	control   string
	daemon    *exec.Cmd
	log       *os.File
}

var trackOnce sync.Once

// trackSources makes `go test` notice changes to the program under test. It is
// built outside the test's own dependencies, so without this a cached pass would
// be reported for code that never ran.
func trackSources() {
	for _, dir := range []string{"..", filepath.Join("..", "..", "protos")} {
		_ = filepath.WalkDir(dir, func(path string, _ os.DirEntry, err error) error {
			if err == nil {
				_, _ = os.Stat(path)
			}
			return err
		})
	}
}

func setup(t *testing.T) *rig {
	t.Helper()
	trackOnce.Do(trackSources)
	g, err := mockgateway.Start("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	r := &rig{t: t, g: g, dir: t.TempDir(), workspace: t.TempDir(), bin: t.TempDir()}
	port := freePort(t)
	r.control = fmt.Sprintf("127.0.0.1:%d", port)
	r.write(filepath.Join(r.workspace, "notes.txt"), "hello from the node", 0o644)
	r.write(filepath.Join(r.dir, "config.yaml"), fmt.Sprintf(`
node: {id: %s, name: Test}
gateway: {heartbeat_interval: 1s}
workspaces: {app: %q}
paths: {data_dir: %q}
control: {enabled: true, host: 127.0.0.1, port: %d}
`, nodeID, r.workspace, r.dir, port), 0o600)
	tools := filepath.Join(r.dir, "tools.d")
	if err := os.Mkdir(tools, 0o700); err != nil {
		t.Fatal(err)
	}
	r.write(filepath.Join(tools, "greet.yaml"), `
name: greet.say
title: Say hello
risk: auto
workspace: none
command: [echo, "hello {who}"]
input: {who: {type: string, pattern: "^[a-z ;$()]+$"}}
`, 0o600)
	r.write(filepath.Join(tools, "slow.yaml"), `
name: slow.wait
title: Wait
command: [sleep, "{seconds}"]
input: {seconds: {type: integer, min: 1, max: 60}}
`, 0o600)
	r.write(filepath.Join(tools, "bad.yaml"), "name: bad.tool\ncommand: [sh, -c, \"{anything}\"]\ninput: {anything: {type: string}}\n", 0o600)
	return r
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func (r *rig) write(path, body string, mode os.FileMode) {
	r.t.Helper()
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) cmd(args ...string) *exec.Cmd {
	c := exec.Command(binary, args...)
	c.Env = append(os.Environ(), "SC_DATA_DIR="+r.dir, "SC_CONTROL_ADDR="+r.control,
		"SC_CONFIG=", "SC_GATEWAY_URL=", "SC_CONTROL_TOKEN=", "PATH="+r.bin+":"+os.Getenv("PATH"))
	return c
}

func (r *rig) try(args ...string) (string, error) {
	out, err := r.cmd(args...).CombinedOutput()
	return string(out), err
}

func (r *rig) sc(args ...string) string {
	r.t.Helper()
	out, err := r.try(args...)
	if err != nil {
		r.t.Fatalf("sc %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (r *rig) run() {
	r.t.Helper()
	log, err := os.CreateTemp(r.t.TempDir(), "daemon")
	if err != nil {
		r.t.Fatal(err)
	}
	r.daemon, r.log = r.cmd("run"), log
	r.daemon.Stdout, r.daemon.Stderr = log, log
	if err := r.daemon.Start(); err != nil {
		r.t.Fatal(err)
	}
	d := r.daemon
	r.t.Cleanup(func() {
		if d.ProcessState == nil {
			_ = d.Process.Kill()
			_ = d.Wait()
		}
		if r.t.Failed() {
			body, _ := os.ReadFile(log.Name())
			r.t.Logf("daemon log:\n%s", body)
		}
	})
	r.until("the daemon to answer", func() bool { _, err := r.try("status"); return err == nil })
}

func (r *rig) until(what string, cond func() bool) {
	r.t.Helper()
	for end := time.Now().Add(soon); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if cond() {
			return
		}
	}
	r.t.Fatalf("timed out waiting for %s", what)
}

var codeLine = regexp.MustCompile(`code\s+(\S+)`)

// pair runs `sc pair` as a person would and answers its question.
func (r *rig) pair(answer string) error {
	r.t.Helper()
	c := r.cmd("pair", "--gateway", r.g.URL(), "--wait", "30s")
	in, _ := c.StdinPipe()
	out, _ := c.StdoutPipe()
	c.Stderr = os.Stderr
	if err := c.Start(); err != nil {
		r.t.Fatal(err)
	}
	var shown string
	lines := bufio.NewScanner(out)
	for shown == "" && lines.Scan() {
		if m := codeLine.FindStringSubmatch(lines.Text()); m != nil {
			shown = m[1]
		}
	}
	if !r.g.Wait(soon, func() bool { n, ok := r.g.Node(nodeID); return ok && n.Code == shown }) {
		n, _ := r.g.Node(nodeID)
		r.t.Fatalf("node shows code %q, gateway shows %q", shown, n.Code)
	}
	if err := r.g.SetStatus(nodeID, protocol.StatusAccepted); err != nil {
		r.t.Fatal(err)
	}
	_, _ = io.WriteString(in, answer+"\n")
	_ = in.Close()
	_, _ = io.Copy(io.Discard, out)
	return c.Wait()
}

func (r *rig) online() {
	r.t.Helper()
	if !r.g.Wait(soon, func() bool { n, _ := r.g.Node(nodeID); return n.Online && n.Tools != nil }) {
		r.t.Fatal("the node never came online")
	}
}

func (r *rig) offline() {
	r.t.Helper()
	if !r.g.Wait(soon, func() bool { n, _ := r.g.Node(nodeID); return !n.Online }) {
		r.t.Fatal("the node stayed online")
	}
}

func ready(t *testing.T) *rig {
	t.Helper()
	r := setup(t)
	r.run()
	if err := r.pair("y"); err != nil {
		t.Fatal(err)
	}
	r.online()
	return r
}

func (r *rig) offers() []string {
	n, _ := r.g.Node(nodeID)
	out := []string{}
	for _, t := range n.Tools {
		out = append(out, t["name"].(string))
	}
	return out
}

func (r *rig) waitOffer(want ...string) {
	r.t.Helper()
	if !r.g.Wait(soon, func() bool { return strings.Join(r.offers(), " ") == strings.Join(want, " ") }) {
		r.t.Fatalf("the gateway sees %v, want %v", r.offers(), want)
	}
}

func (r *rig) call(id, tool, workspace string, args map[string]any) {
	r.t.Helper()
	if err := r.g.Send(nodeID, protocol.TypeToolCall, protocol.ToolCallPayload{
		CallID: id, Capability: tool, Workspace: workspace, Arguments: args}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) submit(id, tool, workspace string, args map[string]any) {
	r.t.Helper()
	if err := r.g.Send(nodeID, protocol.TypeJobSubmit, protocol.JobSubmitPayload{
		JobID: id, Capability: tool, Workspace: workspace, Arguments: args}); err != nil {
		r.t.Fatal(err)
	}
}

// result waits for a tool.result for id with the given code.
func (r *rig) result(id, code string) protocol.ToolResultPayload {
	r.t.Helper()
	var last protocol.ToolResultPayload
	if !r.g.Wait(soon, func() bool {
		for _, f := range r.g.Frames() {
			var p protocol.ToolResultPayload
			if f.Type == protocol.TypeToolResult && json.Unmarshal(f.Payload, &p) == nil && p.CallID == id {
				if last = p; p.Code == code {
					return true
				}
			}
		}
		return false
	}) {
		r.t.Fatalf("call %s: want code %q, last answer %+v", id, code, last)
	}
	return last
}

// job waits until a job reaches state.
func (r *rig) job(id, state string) protocol.JobStatusPayload {
	r.t.Helper()
	var last protocol.JobStatusPayload
	if !r.g.Wait(soon, func() bool {
		for _, f := range r.g.Frames() {
			var p protocol.JobStatusPayload
			if f.Type == protocol.TypeJobStatus && json.Unmarshal(f.Payload, &p) == nil && p.JobID == id {
				if last = p; p.State == state {
					return true
				}
			}
		}
		return false
	}) {
		r.t.Fatalf("job %s: want %s, last status %+v", id, state, last)
	}
	return last
}

func (r *rig) pending() string {
	r.t.Helper()
	var id string
	r.until("an approval request", func() bool {
		var res struct {
			Approvals []struct{ ID string }
		}
		if json.Unmarshal([]byte(r.sc("--json", "approvals")), &res) != nil || len(res.Approvals) == 0 {
			return false
		}
		id = res.Approvals[0].ID
		return true
	})
	return id
}

func TestPairingNeedsBothSidesToConfirm(t *testing.T) {
	t.Parallel()
	r := setup(t)
	r.run()
	if err := r.pair("n"); err == nil {
		t.Fatal("pairing succeeded although the person said the codes differ")
	}
	if out := r.sc("status"); !strings.Contains(out, "unpaired") {
		t.Fatalf("the node trusts a gateway nobody confirmed:\n%s", out)
	}
	if err := r.pair("y"); err != nil {
		t.Fatal(err)
	}
	r.online()
	r.waitOffer() // nothing is exposed until the owner says so
	if out, err := r.try("pair", "--gateway", r.g.URL()); err == nil || !strings.Contains(out, "already paired") {
		t.Fatalf("pairing again replaced a trusted gateway: %s", out)
	}
}

func TestToolsAreOffUntilTheOwnerTurnsThemOn(t *testing.T) {
	t.Parallel()
	r := ready(t)
	r.call("c1", "files.read", "app", map[string]any{"path": "notes.txt"})
	r.result("c1", protocol.CodeDisabled)

	r.sc("tools", "on", "files.read")
	r.sc("tools", "on", "greet.say")
	r.waitOffer("files.read", "greet.say")
	n, _ := r.g.Node(nodeID)
	if raw, _ := json.Marshal(n.Tools); strings.Contains(string(raw), r.workspace) {
		t.Errorf("the offer reveals where a workspace lives: %s", raw)
	}

	r.call("c2", "files.read", "app", map[string]any{"path": "notes.txt"})
	data := r.result("c2", protocol.CodeOK).Data.(map[string]any)
	if data["content"] != "hello from the node" || data["path"] != "notes.txt" {
		t.Errorf("files.read returned %v", data)
	}
	for id, path := range map[string]string{"up": "../outside.txt", "link": "escape/passwd"} {
		_ = os.Symlink("/etc", filepath.Join(r.workspace, "escape"))
		r.call(id, "files.read", "app", map[string]any{"path": path})
		r.result(id, protocol.CodeScopeViolation)
	}
	r.call("abs", "files.read", "app", map[string]any{"path": "/etc/passwd"})
	r.result("abs", protocol.CodeInvalidArguments)
	r.call("ws", "files.read", "other", map[string]any{"path": "x"})
	r.result("ws", protocol.CodeNotFound)
	r.call("no", "shell.exec", "", map[string]any{"cmd": "id"})
	r.result("no", protocol.CodeNotFound)

	r.sc("tools", "off", "files.read")
	r.waitOffer("greet.say")
	r.call("c3", "files.read", "app", map[string]any{"path": "notes.txt"})
	r.result("c3", protocol.CodeDisabled)
	if out := r.sc("tools"); !strings.Contains(out, "left out: bad.yaml") {
		t.Errorf("a refused tool file is not reported:\n%s", out)
	}
}

func TestJobRunsAFixedCommandWithoutAShell(t *testing.T) {
	t.Parallel()
	r := ready(t)
	r.sc("tools", "on", "greet.say")
	r.submit("j1", "greet.say", "", map[string]any{"who": "you; $(id)"})
	out := r.job("j1", "completed").Output
	if out["log_tail"] != "hello you; $(id)\n" || out["exit_code"] != float64(0) {
		t.Errorf("output = %v", out)
	}
	r.submit("j2", "greet.say", "", map[string]any{"who": "YOU"})
	if s := r.job("j2", "failed"); s.Code != protocol.CodeInvalidArguments {
		t.Errorf("a value outside the pattern gave %+v", s)
	}
}

func TestOnlyTheOwnerCanApprove(t *testing.T) {
	t.Parallel()
	r := ready(t)
	r.sc("tools", "on", "files.write")
	target := filepath.Join(r.workspace, "new.txt")
	args := map[string]any{"path": "new.txt", "content": "x"}

	r.call("w1", "files.write", "app", args)
	r.result("w1", protocol.CodeNeedsApproval)
	id := r.pending()
	if _, err := os.Stat(target); err == nil {
		t.Fatal("the file was written before anyone approved")
	}
	r.sc("deny", id)
	r.result("w1", protocol.CodeDenied)

	r.call("w2", "files.write", "app", args)
	id = r.pending()
	r.sc("approve", id)
	r.result("w2", protocol.CodeOK)
	if _, err := os.Stat(target); err != nil {
		t.Fatal("approved, but the file was not written")
	}
	if out, err := r.try("approve", id); err == nil {
		t.Fatalf("one approval was used twice: %s", out)
	}

	r.call("w3", "files.write", "app", args)
	r.sc("approve", r.pending(), "--always")
	r.result("w3", protocol.CodeOK)
	r.call("w4", "files.write", "app", args)
	r.result("w4", protocol.CodeOK)

	r.call("git", "files.write", "app", map[string]any{"path": ".git/hooks/pre-commit", "content": "x"})
	r.result("git", protocol.CodeScopeViolation)
}

func TestWorkSurvivesADroppedLink(t *testing.T) {
	t.Parallel()
	r := ready(t)
	r.sc("tools", "on", "slow.wait")
	r.submit("s1", "slow.wait", "app", map[string]any{"seconds": 1})
	r.job("s1", "input-required")
	r.g.Drop()
	r.sc("approve", r.pending())
	r.job("s1", "completed")

	// Resending an old id reports it again and runs nothing.
	r.online()
	before := len(r.g.Frames())
	r.submit("s1", "slow.wait", "app", map[string]any{"seconds": 1})
	if !r.g.Wait(soon, func() bool {
		for _, f := range r.g.Frames()[before:] {
			if f.Type == protocol.TypeJobStatus {
				return strings.Contains(string(f.Payload), `"completed"`)
			}
		}
		return false
	}) {
		t.Error("a repeated job_id was not answered with the finished job")
	}
}

func TestCancelAndRevokeStopTheProcess(t *testing.T) {
	t.Parallel()
	r := ready(t)
	r.sc("tools", "on", "slow.wait")
	r.sc("grant", "slow.wait", "--workspace", "app", "--for", "1h")
	r.submit("k1", "slow.wait", "app", map[string]any{"seconds": 60})
	r.job("k1", "running")
	if err := r.g.Send(nodeID, protocol.TypeJobCancel, protocol.JobCancelPayload{JobID: "k1"}); err != nil {
		t.Fatal(err)
	}
	r.job("k1", "canceled")

	r.submit("k2", "slow.wait", "app", map[string]any{"seconds": 60})
	r.job("k2", "running")
	if err := r.g.SetStatus(nodeID, protocol.StatusRevoked); err != nil {
		t.Fatal(err)
	}
	r.until("revocation to stop the job", func() bool { return strings.Contains(r.sc("jobs", "canceled"), "k2") })
	if out := r.sc("status"); !strings.Contains(out, "refused") {
		t.Errorf("status does not say the node was revoked:\n%s", out)
	}
}

func TestKeyRotationKeepsTrustAndAnImpostorDoesNot(t *testing.T) {
	t.Parallel()
	r := ready(t)
	first, _ := r.g.Node(nodeID)

	r.sc("rotate-key")
	if !r.g.Wait(soon, func() bool { n, _ := r.g.Node(nodeID); return n.Online && n.Key != first.Key }) {
		t.Fatal("the node did not return with a new key")
	}
	if err := r.g.RotateKey(); err != nil {
		t.Fatal(err)
	}
	r.offline()
	r.online()

	if err := r.g.ReplaceKey(); err != nil {
		t.Fatal(err)
	}
	r.until("the node to refuse an unknown gateway key", func() bool {
		return strings.Contains(r.sc("status"), "different key")
	})
	if n, _ := r.g.Node(nodeID); n.Online {
		t.Error("the node logged in to a gateway with an unknown key")
	}
}

func TestUnpairForgetsTheGateway(t *testing.T) {
	t.Parallel()
	r := ready(t)
	old, _ := r.g.Node(nodeID)
	r.sc("unpair")
	r.offline()
	r.until("the daemon to report it", func() bool { return strings.Contains(r.sc("status"), "unpaired") })
	if err := r.pair("y"); err != nil {
		t.Fatal(err)
	}
	r.online()
	if n, _ := r.g.Node(nodeID); n.Key == old.Key {
		t.Error("the old key survived unpairing")
	}
}

func TestRestartEndsJobsAndSignalsANewBoot(t *testing.T) {
	t.Parallel()
	r := ready(t)
	r.sc("tools", "on", "slow.wait")
	r.sc("grant", "slow.wait", "--workspace", "app", "--always")
	r.submit("r1", "slow.wait", "app", map[string]any{"seconds": 60})
	r.job("r1", "running")
	first, _ := r.g.Node(nodeID)
	_ = r.daemon.Process.Signal(os.Interrupt)
	_ = r.daemon.Wait()
	r.job("r1", "canceled")
	r.run()
	r.online()
	if n, _ := r.g.Node(nodeID); n.BootID == first.BootID {
		t.Error("boot_id did not change, so the gateway cannot tell jobs were lost")
	}
	r.waitOffer("slow.wait") // choices persist
}

func TestInsecureRemoteGatewayIsRefused(t *testing.T) {
	t.Parallel()
	r := setup(t)
	out, err := r.try("pair", "--gateway", "ws://gateway.example:18790/ws/sc")
	if err == nil || !strings.Contains(out, "not encrypted") {
		t.Fatalf("an unencrypted remote gateway was accepted: %s", out)
	}
}

// The fake agent does its worst: it prints its key, reads the client's keyring and
// writes outside. The owner sees the prompt first, and the key stays here.
func TestCodingAgentRunsInTheSandboxWithTheOwnersKey(t *testing.T) {
	t.Parallel()
	r := setup(t)
	outside := filepath.Join(t.TempDir(), "escaped")
	r.write(filepath.Join(r.bin, "claude"), `#!/bin/sh
[ "$1" = --version ] && { echo 9.9.9; exit; }
echo "told: $(cat)"
echo "key: $ANTHROPIC_API_KEY"
echo "keyring: $(cat '`+filepath.Join(r.dir, "keyring.json")+`' 2>&1)"
echo x > '`+outside+`'
echo done > result.txt
`, 0o755)
	r.run()
	if err := r.pair("y"); err != nil {
		t.Fatal(err)
	}
	r.online()
	if runtime.GOOS != "darwin" {
		if out, err := r.try("tools", "on", "claude.run"); err == nil || !strings.Contains(out, "sandbox") {
			t.Fatalf("offered without a sandbox: %s", out)
		}
		return
	}
	// The owner's choice, not a demand: by default it would use their own login.
	r.must("agents", map[string]any{"name": "claude.run", "sign_in": "key"})
	if out, err := r.try("tools", "on", "claude.run"); err == nil || !strings.Contains(out, "sc key set") {
		t.Fatalf("turned on with a separate key chosen and none stored: %s", out)
	}
	const key = "sk-test-0123456789abcdef"
	set := r.cmd("key", "set", "claude.run", "--as", "ANTHROPIC_API_KEY")
	set.Stdin = strings.NewReader(key + "\n")
	if out, err := set.CombinedOutput(); err != nil || strings.Contains(string(out), key) {
		t.Fatalf("key set: %v\n%s", err, out)
	}
	r.sc("tools", "on", "claude.run")
	r.submit("a1", "claude.run", "app", map[string]any{"prompt": "add a file\nthen stop"})
	id := r.pending()
	if out := r.sc("approvals"); !strings.Contains(out, "told: add a file") || !strings.Contains(out, "then stop") {
		t.Errorf("the owner was not shown the prompt:\n%s", out)
	}
	r.sc("approve", id)
	tail, _ := r.job("a1", "completed").Output["log_tail"].(string)
	if !strings.Contains(tail, "told: add a file\nthen stop") || !strings.Contains(tail, "key: [hidden]") {
		t.Errorf("output = %q", tail)
	}
	if _, err := os.Stat(filepath.Join(r.workspace, "result.txt")); err != nil {
		t.Error("the agent could not write in its workspace")
	}
	if _, err := os.Stat(outside); err == nil {
		t.Error("the agent wrote outside its workspace")
	}
	nodeKey := regexp.MustCompile(`"node_key": *\{\s*"value": *"([^"]+)"`)
	ring, _ := os.ReadFile(filepath.Join(r.dir, "keyring.json"))
	m := nodeKey.FindSubmatch(ring)
	if m == nil {
		t.Fatalf("no node key found to look for in %d bytes", len(ring))
	}
	seen := map[string]string{"sc logs": r.sc("--json", "logs"), "sc status": r.sc("--json", "status"), "sc tools": r.sc("--json", "tools")}
	for name, path := range map[string]string{"audit log": filepath.Join(r.dir, "audit.log"), "daemon log": r.log.Name()} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		seen[name] = string(body)
	}
	for _, f := range r.g.Frames() {
		seen["messages"] += string(f.Payload)
	}
	for where, text := range seen {
		if strings.Contains(text, key) || strings.Contains(text, string(m[1])) {
			t.Errorf("a secret from the keyring appears in %s", where)
		}
	}
	r.sc("key", "remove", "claude.run")
	r.submit("a2", "claude.run", "app", map[string]any{"prompt": "x"})
	if s := r.job("a2", "failed"); s.Code != protocol.CodeDisabled {
		t.Errorf("ran without a key: %+v", s)
	}
}
