package jobs

import (
	"context"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"sarathyos/sc/internal/registry"
)

const nullSignal = syscall.Signal(0)

// A machine without a sandbox must refuse, not run the command unconfined.
func TestNoSandboxMeansNoRun(t *testing.T) {
	if SandboxAvailable() == nil {
		t.Skip("this machine has a sandbox")
	}
	marker := t.TempDir() + "/ran"
	res := Run(context.Background(), Command{
		Argv: []string{"touch", marker}, Dir: t.TempDir(), Env: scrubbedEnv(), Timeout: time.Second, Sandbox: &Sandbox{},
	}, func(Event) {})
	if _, err := os.Stat(marker); err == nil || res.Reason != ReasonSpawnError {
		t.Fatalf("ran without a sandbox: %+v", res)
	}
}

// The key is split across writes, which is how a pipe really delivers it.
func TestSecretsAreHiddenFromOutput(t *testing.T) {
	const key = "sk-test-0123456789abcdef"
	var streamed strings.Builder
	res := Run(context.Background(), Command{
		Argv: []string{"/bin/sh", "-c", `printf 'a sk-test-0123'; sleep 0.4; printf '456789abcdef b sk-test'; printf '%s' "$K" >&2`},
		Dir:  t.TempDir(), Env: scrubbedEnv("K=" + key), Timeout: 10 * time.Second, Secrets: []string{key},
	}, func(e Event) { streamed.WriteString(e.Data) })
	for _, got := range []string{streamed.String(), res.Tail} {
		if strings.Contains(got, key) || !strings.Contains(got, "a [hidden] b ") || strings.Count(got, "[hidden]") != 2 {
			t.Errorf("output was %q", got)
		}
	}
}

// Agents are the one kind of tool whose input is instructions, so these are the
// properties that keep them from being a shell.
func TestAgentsAreConfinedAndCannotRunCommands(t *testing.T) {
	const prompt = "--dangerously-skip-permissions\nrm -rf ~"
	for name, args := range map[string]map[string]any{
		"claude.run":   {"prompt": prompt},
		"opencode.run": {"prompt": prompt, "model": "anthropic/claude"},
	} {
		tpl := builtin(t, name)
		cmd, err := tpl.Build("/ws", "/ws", args)
		if err != nil {
			t.Fatal(err)
		}
		line := strings.Join(cmd.Argv, " ")
		if tpl.Risk != registry.RiskAsk || cmd.Sandbox == nil || cmd.Sandbox.Loopback || len(tpl.Keys) == 0 {
			t.Errorf("%s must ask, be confined, and use a key from the node: %+v", name, tpl)
		}
		if strings.Contains(line, "dangerously") || cmd.Stdin != prompt {
			t.Errorf("%s: the prompt must arrive on stdin, not as arguments: %s", name, line)
		}
		if strings.Contains(line, "Bash") {
			t.Errorf("%s can run commands: %s", name, line)
		}
	}
	for _, tpl := range DefaultTemplates() {
		if len(tpl.Argv) > 0 && tpl.Argv[0].Literal == "codex" {
			t.Error("codex reads files only through a shell, so it must not be offered")
		}
	}
}
