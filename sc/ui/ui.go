// Package ui is the client's local page (docs/DESIGN.md section 7).
//
// Design constraints, in order of importance:
//
//  1. **One page for every host.** No bundler, no framework, no CDN: plain HTML, CSS
//     and ES modules, embedded in the binary. A browser and the Mac app show the
//     same files; the app adds only the system's folder picker.
//  2. **Local-only.** Every request goes to the daemon's control surface on
//     127.0.0.1. The page has no code path that could reach the gateway.
//  3. **Honest.** Screens render the daemon's real state, including "not paired",
//     "nothing is on" and "not found". Empty states are first-class, not a loading
//     spinner that never resolves.
package ui

import (
	"embed"
	"io/fs"
)

//go:embed index.html app.js icons.js styles.css
var files embed.FS

// FS returns the shell assets rooted so that "index.html" and its
// neighbours are at the top level.
func FS() fs.FS {
	sub, err := fs.Sub(files, ".")
	if err != nil {
		// Unreachable: fs.Sub only fails on an invalid path and "." is valid.
		panic(err)
	}
	return sub
}

// Names lists the embedded assets, for the control surface's self-check and for
// the shell UI's screenshot harness to assert against.
func Names() []string {
	entries, err := fs.ReadDir(FS(), ".")
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}
