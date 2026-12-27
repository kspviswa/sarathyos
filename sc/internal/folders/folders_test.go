package folders

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestInsideCannotBePassedBySpellingOrLinks(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "app", "Secrets")
	if err := os.MkdirAll(secret, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "app", "link")); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		"app/Secrets":          true,
		"app/Secrets/new/file": true,
		"app/secrets/key":      true,
		"app/x/../SECRETS/key": true,
		"app/link/key":         true,
		"app/Secrets-not":      false,
		"app":                  false,
		"app/other":            false,
	} {
		if got := Inside(secret, filepath.Join(root, path)); got != want {
			t.Errorf("Inside(Secrets, %s) = %v, want %v", path, got, want)
		}
	}
	// A rule must hold before the folder exists, too.
	if !Inside(filepath.Join(root, "later"), filepath.Join(root, "Later", "x")) {
		t.Error("a missing folder is not protected")
	}
}

func TestRealIsWhatTheDiskSays(t *testing.T) {
	root := Real(t.TempDir())
	if err := os.MkdirAll(filepath.Join(root, "App", "Keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "app")); err != nil {
		t.Skip("this disk distinguishes case")
	}
	if got, want := Real(filepath.Join(root, "app", "KEYS", "New")), filepath.Join(root, "App", "Keys", "New"); got != want {
		t.Errorf("Real = %s, want %s", got, want)
	}
}

func TestBetweenListsEveryParentThatCouldBeMoved(t *testing.T) {
	root := Real(t.TempDir())
	got := Between(root, filepath.Join(root, "a", "b", "secret"))
	if want := []string{filepath.Join(root, "a", "b"), filepath.Join(root, "a"), root}; !slices.Equal(got, want) {
		t.Errorf("Between = %v, want %v", got, want)
	}
	if got := Between(filepath.Join(root, "other"), filepath.Join(root, "a", "x")); got != nil {
		t.Errorf("unrelated folders gave %v", got)
	}
}
