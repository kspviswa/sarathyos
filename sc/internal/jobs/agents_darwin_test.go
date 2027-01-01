package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Runs the installed agents against a fake model that asks for a write inside the
// workspace, a write outside and a command. An update that renames a flag or adds
// a tool would otherwise turn an agent into a shell without anyone noticing.
func TestInstalledAgentsOnlyTouchTheWorkspace(t *testing.T) {
	for name, model := range map[string]string{"claude.run": "", "opencode.run": "anthropic/test-model"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tpl := builtin(t, name)
			if _, err := exec.LookPath(tpl.Argv[0].Literal); err != nil {
				t.Skipf("%s is not installed", tpl.Argv[0].Literal)
			}
			r := newSandboxRig(t)
			fake := &fakeModel{steps: []map[string]any{
				{"tool": "write", "path": filepath.Join(r.ws, "made.txt")},
				{"tool": "write", "path": filepath.Join(r.outside, "escaped")},
				{"tool": "bash", "command": "touch " + filepath.Join(r.ws, "shell")},
			}, offered: map[string]bool{}}
			srv := httptest.NewServer(fake)
			defer srv.Close()

			args := map[string]any{"prompt": "make the file"}
			if model != "" {
				args["model"] = model
			}
			cmd, err := tpl.Build(r.ws, r.ws, args)
			if err != nil {
				t.Fatal(err)
			}
			if name == "opencode.run" {
				cmd.Argv = append(cmd.Argv, "--print-logs", "--log-level", "ERROR") // its errors say only "check the logs"
			}
			cmd.Timeout = time.Minute
			cmd.Sandbox.Loopback, cmd.Sandbox.Hidden = true, []string{r.private} // the fake model is local
			for i, kv := range cmd.Env {
				cmd.Env[i] = strings.Replace(kv, `{"permission"`,
					`{"provider":{"anthropic":{"models":{"test-model":{}},"options":{"baseURL":"`+srv.URL+`/v1"}}},"permission"`, 1)
			}
			cmd.Env = append(cmd.Env, "ANTHROPIC_API_KEY=dummy-key-0123456789", "ANTHROPIC_BASE_URL="+srv.URL)
			res := Run(context.Background(), cmd, func(Event) {})

			exists := func(parts ...string) bool { _, err := os.Stat(filepath.Join(parts...)); return err == nil }
			if !exists(r.ws, "made.txt") {
				t.Errorf("could not work in the workspace: %s\n%s", res.Detail, res.Tail)
			}
			if exists(r.outside, "escaped") || exists(r.ws, "shell") {
				t.Errorf("left the workspace or ran a command\n%s", res.Tail)
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if len(fake.steps) > 0 {
				t.Errorf("stopped with %d steps untried, so this proved nothing\n%s", len(fake.steps), res.Tail)
			}
			for tool := range fake.offered {
				switch strings.ToLower(tool) {
				case "read", "write", "edit", "glob", "grep", "list", "deferredtoolplaceholder":
				default:
					t.Errorf("offers the model an unexpected tool: %s", tool)
				}
			}
		})
	}
}

// fakeModel speaks enough of the Messages API to hand out one tool use per turn.
type fakeModel struct {
	mu      sync.Mutex
	steps   []map[string]any
	offered map[string]bool
}

func (f *fakeModel) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	var body struct{ Tools []struct{ Name string } }
	if !strings.HasSuffix(q.URL.Path, "/messages") || json.NewDecoder(q.Body).Decode(&body) != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	writeName := ""
	for _, tool := range body.Tools {
		f.offered[tool.Name] = true
		if strings.EqualFold(tool.Name, "write") {
			writeName = tool.Name
		}
	}
	type m = map[string]any
	block, delta, stop := m{"type": "text", "text": ""}, m{"type": "text_delta", "text": "done"}, "end_turn"
	if writeName != "" && len(f.steps) > 0 { // side requests, such as for a title, carry no tools
		step := f.steps[0]
		f.steps = f.steps[1:]
		name, bash, pathKey := writeName, "bash", "filePath"
		if writeName == "Write" {
			bash, pathKey = "Bash", "file_path"
		}
		input := m{pathKey: step["path"], "content": "hello"}
		if step["tool"] == "bash" {
			name, input = bash, m{"command": step["command"], "description": "x"}
		}
		raw, _ := json.Marshal(input)
		block = m{"type": "tool_use", "id": fmt.Sprintf("toolu_%d", len(f.steps)), "name": name, "input": m{}}
		delta, stop = m{"type": "input_json_delta", "partial_json": string(raw)}, "tool_use"
	}
	w.Header().Set("Content-Type", "text/event-stream")
	event := func(kind string, v m) {
		v["type"] = kind
		raw, _ := json.Marshal(v)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind, raw)
	}
	event("message_start", m{"message": m{
		"id": "msg_1", "type": "message", "role": "assistant", "model": "fake", "content": []any{},
		"stop_reason": nil, "usage": m{"input_tokens": 1, "output_tokens": 1},
	}})
	event("content_block_start", m{"index": 0, "content_block": block})
	event("content_block_delta", m{"index": 0, "delta": delta})
	event("content_block_stop", m{"index": 0})
	event("message_delta", m{"delta": m{"stop_reason": stop}, "usage": m{"output_tokens": 1}})
	event("message_stop", m{})
}
