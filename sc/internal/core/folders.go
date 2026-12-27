package core

import (
	"path/filepath"
	"slices"

	"sarathyos/sc/internal/folders"
	"sarathyos/sc/internal/registry"
)

// This file holds which folders are shared (docs/DESIGN.md section 3). The owner
// changes them while the node runs; no gateway frame can.

// folders returns the current set. The maps are replaced, never edited, so the
// caller may read them without the lock.
func (c *Core) folders() (workspaces map[string]string, excluded []string, rev int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.workspaces, c.excluded, c.folderRev
}

// SetFolders replaces the shared folders. Requests and jobs in a workspace that is
// gone, or that now has more excluded, are stopped: they began under other rules.
func (c *Core) SetFolders(workspaces map[string]string, excluded []string) {
	c.mu.Lock()
	before, hiddenBefore := c.workspaces, c.excluded
	c.workspaces, c.excluded = workspaces, excluded
	c.folderRev++
	c.mu.Unlock()
	c.halt("the owner changed this folder on the node", func(name string) bool {
		path, was := before[name]
		if !was {
			return false // needs no workspace
		}
		if workspaces[name] != path {
			return true
		}
		old := hidden(path, hiddenBefore)
		for _, x := range hidden(path, excluded) {
			if !slices.Contains(old, x) {
				return true
			}
		}
		return false
	})
}

// UsableIn keeps the workspaces where a tool can run. One that cannot be kept out
// of excluded folders is left out of every workspace that has any.
func (c *Core) UsableIn(capability registry.Capability, names []string) []string {
	workspaces, excluded, _ := c.folders()
	out := []string{}
	for _, name := range names {
		if capability.KeepsOut || len(hidden(workspaces[name], excluded)) == 0 {
			out = append(out, name)
		}
	}
	return out
}

// hidden lists what stays out of reach under root. Git keeps a copy of everything
// committed, so the repository's own store goes with it.
func hidden(root string, excluded []string) []string {
	var out []string
	for _, x := range excluded {
		if !folders.Inside(root, x) {
			continue
		}
		out = append(out, x)
		for _, dir := range folders.Between(root, x) {
			if git := filepath.Join(dir, ".git"); !slices.Contains(out, git) {
				out = append(out, git)
			}
		}
	}
	return out
}
