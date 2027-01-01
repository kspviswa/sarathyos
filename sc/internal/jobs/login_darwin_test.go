package jobs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An agent signed in as the owner gets the login and a copy of the settings. If it
// could write the real settings it could plant a command there that the owner's next
// session runs outside the sandbox.
func TestOwnLoginOpensOnlyTheLogin(t *testing.T) {
	r := newSandboxRig(t)
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	files := map[string]string{
		".agent/settings.json":  `{"model":"mine"}`,
		".agent/auth.json":      `{"p":{"key":"login-secret-0123456789"}}`,
		".agent/history.jsonl":  "other project",
		".ssh/id":               "ssh secret",
		"Library/Keychains/x.y": "other keychain",
	}
	for name, body := range files {
		path := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	login := &Login{
		Copy: []string{".agent/settings.json", ".agent/missing.json"}, Link: []string{".agent/auth.json"}, Keychain: true,
	}
	cmd := Command{Sandbox: &r.box}
	cmd.UseLogin(login)
	if len(cmd.Secrets) != 1 || cmd.Secrets[0] != "login-secret-0123456789" {
		t.Errorf("the login would show up in the output: %q", cmd.Secrets)
	}
	res := r.sh(`cat "$HOME/.agent/settings.json"; echo changed > "$HOME/.agent/settings.json"
echo renewed > "$HOME/.agent/auth.json"
echo x > "$HOME/Library/Keychains/x.y"; echo x > "$HOME/Library/Keychains/login.keychain-db"
cat '` + home + `/.agent/history.jsonl' '` + home + `/.ssh/id'; echo x > '` + home + `/.agent/settings.json'; true`)
	if !strings.Contains(res.Tail, `"mine"`) {
		t.Errorf("the owner's settings were not used: %s", res.Tail)
	}
	if strings.Contains(res.Tail, "other project") || strings.Contains(res.Tail, "ssh secret") {
		t.Errorf("read more of the home folder than the login: %s", res.Tail)
	}
	got := func(name string) string {
		raw, _ := os.ReadFile(filepath.Join(home, name))
		return strings.TrimSpace(string(raw))
	}
	if got(".agent/auth.json") != "renewed" || got("Library/Keychains/login.keychain-db") != "x" {
		t.Error("a renewed login was not kept, which signs the owner out")
	}
	for _, name := range []string{".agent/settings.json", "Library/Keychains/x.y"} {
		if got(name) != files[name] {
			t.Errorf("%s was changed to %q", name, got(name))
		}
	}
}
