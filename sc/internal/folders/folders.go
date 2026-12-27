// Package folders compares paths the way the disk does (docs/DESIGN.md section 3).
//
// A Mac's disk usually ignores letter case, so "Secrets/key" and "secrets/key" are
// one file although the strings differ. A rule that keeps something out must not
// be passed by spelling it differently.
package folders

import (
	"os"
	"path/filepath"
	"strings"
)

// Inside reports whether path is root or lies under it, through symlinks and
// whatever the spelling. Where case matters it may say yes too often, so use it
// to refuse things, never to allow them.
func Inside(root, path string) bool {
	root = follow(root)
	rootInfo, rootErr := os.Stat(root)
	for p := follow(path); ; p = filepath.Dir(p) {
		if strings.EqualFold(p, root) {
			return true
		}
		if rootErr == nil {
			if st, err := os.Stat(p); err == nil && os.SameFile(rootInfo, st) {
				return true
			}
		}
		if p == filepath.Dir(p) {
			return false
		}
	}
}

// Overlap reports whether either path contains the other.
func Overlap(a, b string) bool { return Inside(a, b) || Inside(b, a) }

// InAny reports whether path is inside one of the roots.
func InAny(roots []string, path string) bool {
	for _, r := range roots {
		if Inside(r, path) {
			return true
		}
	}
	return false
}

// Real returns path as the disk spells it, symlinks followed. The sandbox compares
// exact spellings, so a rule has to be written with this one.
func Real(path string) string {
	out := "/"
	for _, part := range strings.Split(strings.Trim(follow(path), "/"), "/") {
		if part == "" {
			continue
		}
		out = filepath.Join(out, spelled(out, part))
	}
	return out
}

func spelled(dir, name string) string {
	want, err := os.Lstat(filepath.Join(dir, name))
	if err != nil {
		return name
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return name
	}
	found := name
	for _, e := range entries {
		if e.Name() == name {
			return name
		}
		// Hard links share an identity too, so the name must also be the same word.
		if st, err := e.Info(); err == nil && strings.EqualFold(e.Name(), name) && os.SameFile(st, want) {
			found = e.Name()
		}
	}
	return found
}

// Between lists the folders above path, up to and including root.
func Between(root, path string) []string {
	root, path = Real(root), Real(path)
	var out []string
	for p := filepath.Dir(path); ; p = filepath.Dir(p) {
		if p != root && !strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/") {
			return out
		}
		out = append(out, p)
		if p == root || p == "/" {
			return out
		}
	}
}

// follow resolves symlinks as far as the path exists.
func follow(p string) string {
	rest := ""
	for probe := filepath.Clean(p); ; probe = filepath.Dir(probe) {
		if r, err := filepath.EvalSymlinks(probe); err == nil {
			return filepath.Join(r, rest)
		}
		if probe == filepath.Dir(probe) {
			return filepath.Clean(p)
		}
		rest = filepath.Join(filepath.Base(probe), rest)
	}
}
