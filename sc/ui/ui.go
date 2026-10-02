// Package ui is the SC shell — the webview frontend that replaces the Tauri
// wrapper on hosts without a Rust toolchain (job spec section F).
//
// Design constraints, in order of importance:
//
//  1. **Tauri-ready.** No bundler, no framework, no CDN. Plain HTML + CSS + ES
//     modules, embedded in the binary. `tauri build` can wrap this directory with
//     zero UI changes; the only host-specific value is apiBase in app.js.
//  2. **Local-only.** Every request goes to the daemon control surface on
//     127.0.0.1 (spec section 8.5). The shell never talks to the gateway — it has
//     no code path that could.
//  3. **Honest.** Screens render the daemon's real state, including "not paired",
//     "no grants", "daemon link down". Empty states are first-class, not a
//     loading spinner that never resolves.
package ui

import (
	"embed"
	"io/fs"
)

//go:embed index.html app.js styles.css
var files embed.FS

// FS returns the shell assets rooted so that "index.html", "app.js" and
// "styles.css" are at the top level.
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
