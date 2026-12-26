package jobs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sarathyos/sc/internal/registry"
)

func toolDir(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "tools.d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const deploy = `
name: app.deploy
description: Deploy
command: [./deploy.sh, "--env={env}", {when: dry_run, value: --dry-run}, "{file}", "{note}"]
input:
  env: {type: string, enum: [staging, prod]}
  dry_run: {type: boolean, optional: true}
  file: {type: path, optional: true}
  note: {type: string, pattern: "^[^/]+$", optional: true}
timeout: 5m
`

func TestOwnerToolBecomesAFixedCommand(t *testing.T) {
	list, errs := LoadCustom(toolDir(t, map[string]string{"deploy.yaml": deploy}))
	if len(errs) > 0 || len(list) != 1 {
		t.Fatalf("tools = %v, errors = %v", list, errs)
	}
	tpl := list[0]
	if tpl.Risk != registry.RiskAsk || !tpl.NeedsWorkspace {
		t.Errorf("defaults must be the careful ones: %+v", tpl)
	}
	ws, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := tpl.Build(ws, ws, map[string]any{"env": "prod", "dry_run": true, "note": "a b; $(id)"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cmd.Argv, "|"); got != ws+"/deploy.sh|--env=prod|--dry-run|a b; $(id)" {
		t.Errorf("argv = %s: each entry must stay one argument", got)
	}
	cmd, _ = tpl.Build(ws, ws, map[string]any{"env": "prod", "dry_run": false})
	if got := strings.Join(cmd.Argv, "|"); got != ws+"/deploy.sh|--env=prod" {
		t.Errorf("absent inputs: argv = %s", got)
	}
	for _, note := range []string{"--force", "a\x1b[2J"} {
		if _, err := tpl.Build(ws, ws, map[string]any{"env": "prod", "note": note}); !errors.Is(err, registry.ErrInvalidArgument) {
			t.Errorf("note %q: err = %v", note, err)
		}
	}
	if err := os.Symlink("/bin/sh", filepath.Join(ws, "deploy.sh")); err != nil {
		t.Fatal(err)
	}
	if _, err := tpl.Build(ws, ws, map[string]any{"env": "prod"}); !errors.Is(err, registry.ErrScopeViolation) {
		t.Errorf("a program linked to outside the workspace: err = %v", err)
	}
}

func TestLooseToolDefinitionsAreRefused(t *testing.T) {
	const ok = "name: a.b\ncommand: [echo, \"{x}\"]\ninput: {x: {type: string, pattern: \"^a$\"}}\n"
	files := map[string]string{
		"free text":          "name: a.b\ncommand: [sh, -c, \"{x}\"]\ninput: {x: {type: string}}\n",
		"unanchored pattern": strings.Replace(ok, "^a$", "a", 1),
		"open integer":       "name: a.b\ncommand: [echo, \"{x}\"]\ninput: {x: {type: integer}}\n",
		"chosen program":     "name: a.b\ncommand: [\"{x}\"]\ninput: {x: {type: string, enum: [a]}}\n",
		"unknown input":      "name: a.b\ncommand: [echo, \"{y}\"]\n",
		"unused input":       "name: a.b\ncommand: [echo]\ninput: {x: {type: boolean}}\n",
		"misspelled key":     ok + "rsik: auto\n",
		"path in a string":   "name: a.b\ncommand: [cat, \"--file={x}\"]\ninput: {x: {type: path}}\n",
		"path, no workspace": "name: a.b\nworkspace: none\ncommand: [cat, \"{x}\"]\ninput: {x: {type: path}}\n",
		"auto local script":  "name: a.b\nrisk: auto\ncommand: [./x.sh]\n",
		"relative program":   "name: a.b\ncommand: [bin/x.sh]\n",
		"bad name":           "name: Deploy App\ncommand: [echo]\n",
		"one-part name":      "name: deploy\ncommand: [echo]\n",
		"deny":               "name: a.b\nrisk: deny\ncommand: [echo]\n",
		"no command":         "name: a.b\n",
	}
	if list, errs := LoadCustom(toolDir(t, map[string]string{"ok.yaml": ok})); len(list) != 1 || len(errs) != 0 {
		t.Fatalf("the valid baseline was refused: %v", errs)
	}
	for what, body := range files {
		if list, errs := LoadCustom(toolDir(t, map[string]string{"x.yaml": body})); len(list) != 0 || len(errs) != 1 {
			t.Errorf("%s: accepted as %+v", what, list)
		}
	}
}

// Whoever can write a definition chooses a command this machine runs.
func TestDefinitionsOthersCouldWriteAreRefused(t *testing.T) {
	dir := toolDir(t, map[string]string{"deploy.yaml": deploy, "other.yaml": "name: a.b\ncommand: [echo]\n"})
	if err := os.Chmod(filepath.Join(dir, "other.yaml"), 0o666); err != nil {
		t.Fatal(err)
	}
	if list, errs := LoadCustom(dir); len(list) != 1 || len(errs) != 1 {
		t.Errorf("writable file: tools = %d, errors = %v", len(list), errs)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if list, errs := LoadCustom(dir); len(list) != 0 || len(errs) != 1 {
		t.Errorf("writable folder: tools = %d, errors = %v", len(list), errs)
	}
}

func TestOwnerToolCannotReplaceABuiltInOne(t *testing.T) {
	reg := registry.New()
	fake := Template{Name: "git.status", Title: "x", Description: "x", Risk: registry.RiskAuto, Timeout: 1,
		Argv: words("echo"), Schema: inputs(nil, map[string]any{}), Custom: true}
	set, errs := RegisterTemplates(reg, []string{"/ws"}, append(DefaultTemplates(), fake), allFound())
	if tpl, _ := set.Get("git.status"); len(errs) != 1 || tpl.Custom {
		t.Fatalf("errors = %v, tool = %+v", errs, tpl)
	}
}
