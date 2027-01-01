package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/audit"
	"sarathyos/sc/internal/config"
	"sarathyos/sc/internal/folders"
	"sarathyos/sc/internal/registry"
)

// This file is the owner's control over which folders are shared. It is reached
// only from the local page and commands (docs/DESIGN.md section 3).

// folderConfig returns the current settings. foldMu guards both fields; the maps
// are replaced, never edited.
func (d *daemon) folderConfig() (workspaces map[string]string, excluded []string) {
	d.foldMu.RLock()
	defer d.foldMu.RUnlock()
	return d.cfg.Workspaces, d.cfg.Excluded
}

func (d *daemon) config() config.Config {
	d.foldMu.RLock()
	defer d.foldMu.RUnlock()
	return d.cfg
}

// Folders lists shared folders and what is excluded, for the owner's eyes only:
// it contains real paths.
func (d *daemon) Folders() map[string]any {
	workspaces, excluded := d.folderConfig()
	list := []map[string]any{}
	shown := map[string]bool{}
	for _, name := range d.Workspaces() {
		path := workspaces[name]
		inside := []map[string]any{}
		for _, x := range excluded {
			if folders.Inside(path, x) {
				rel, err := filepath.Rel(folders.Real(path), x)
				if err != nil {
					rel = x
				}
				inside = append(inside, map[string]any{"path": x, "name": rel})
				shown[x] = true
			}
		}
		st, err := os.Stat(path)
		list = append(list, map[string]any{
			"name": name, "path": path, "excluded": inside, "missing": err != nil || !st.IsDir(),
		})
	}
	unused := []string{}
	for _, x := range excluded {
		if !shown[x] {
			unused = append(unused, x)
		}
	}
	return map[string]any{"folders": list, "unused_exclusions": unused}
}

// maxListed bounds one level of the tree; a folder of generated files can hold
// hundreds of thousands.
const maxListed = 1000

// Tree lists one level of a shared folder for the owner to tick, folders first.
func (d *daemon) Tree(workspace, rel string) (map[string]any, error) {
	workspaces, excluded := d.folderConfig()
	root, ok := workspaces[workspace]
	if !ok {
		return nil, fmt.Errorf("no folder named %q is shared", workspace)
	}
	dir := filepath.Join(root, rel)
	if filepath.IsAbs(rel) || !allowlist.Contains(root, dir) {
		return nil, fmt.Errorf("%q is outside the shared folder", rel)
	}
	list, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("%s could not be opened: %w", dir, err)
	}
	// Exclusions are stored as the disk spells them, so this listing can be compared
	// with them as text.
	dir = folders.Real(dir)
	within := func(above, path string) bool { return path == above || strings.HasPrefix(path, above+"/") }
	entries := []map[string]any{}
	for _, e := range list {
		if e.Name() == ".DS_Store" {
			continue
		}
		path := filepath.Join(dir, e.Name())
		out, part, auto := false, false, false
		for _, x := range excluded {
			out = out || within(x, path)
			part = part || (x != path && within(path, x))
			// The repository's store holds copies, so it goes with any exclusion.
			auto = auto || (e.Name() == ".git" && x != path && within(dir, x))
		}
		if e.Type()&os.ModeSymlink != 0 {
			out = out || folders.InAny(excluded, path)
		}
		entries = append(entries, map[string]any{
			"name": e.Name(), "path": path, "dir": e.IsDir(), "link": e.Type()&os.ModeSymlink != 0,
			"out": out || auto, "part": part && !out, "auto": auto && !out,
		})
	}
	slices.SortStableFunc(entries, func(a, b map[string]any) int {
		if a["dir"] != b["dir"] {
			if a["dir"] == true {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a["name"].(string)), strings.ToLower(b["name"].(string)))
	})
	more := max(0, len(entries)-maxListed)
	return map[string]any{"entries": entries[:len(entries)-more], "more": more}, nil
}

// AddFolder shares a folder under a name. No tool is turned on for it.
func (d *daemon) AddFolder(path, name string) error {
	path, err := existing(path)
	if err != nil {
		return err
	}
	if st, err := os.Stat(path); err != nil || !st.IsDir() {
		return fmt.Errorf("%s is not a folder", path)
	}
	d.changeMu.Lock()
	defer d.changeMu.Unlock()
	workspaces, excluded := d.folderConfig()
	for other, p := range workspaces {
		if folders.Inside(p, path) && folders.Inside(path, p) {
			return fmt.Errorf("%s is already shared as %q", path, other)
		}
	}
	if folders.InAny(excluded, path) {
		return fmt.Errorf("%s is inside an excluded folder; include that first", path)
	}
	if name == "" {
		name = suggestName(path, workspaces)
	}
	if _, taken := workspaces[name]; taken {
		return fmt.Errorf("a folder named %q is already shared", name)
	}
	next := maps.Clone(workspaces)
	if next == nil {
		next = map[string]string{}
	}
	next[name] = path
	// Whatever was allowed here the last time it was shared does not come back.
	if err := d.pol.DropScope(path); err != nil {
		return err
	}
	return d.changeFolders(next, excluded, func(file string) error { return config.AddWorkspace(file, name, path) },
		"shared folder "+path+" as "+name, name)
}

// RemoveFolder stops sharing one, with everything that was allowed in it. The
// folder itself is not touched.
func (d *daemon) RemoveFolder(name string) error {
	d.changeMu.Lock()
	defer d.changeMu.Unlock()
	workspaces, excluded := d.folderConfig()
	path, ok := workspaces[name]
	if !ok {
		return fmt.Errorf("no folder named %q is shared", name)
	}
	next := maps.Clone(workspaces)
	delete(next, name)
	if err := d.changeFolders(next, excluded, func(file string) error { return config.RemoveWorkspace(file, name) },
		"stopped sharing "+path, name); err != nil {
		return err
	}
	// Two names may lead to one folder in a file edited by hand.
	for _, p := range next {
		if p == path {
			return nil
		}
	}
	if err := d.pol.DropScope(path); err != nil {
		return err
	}
	return d.announce()
}

// Exclude keeps a folder or file inside a shared folder out of every tool's reach.
func (d *daemon) Exclude(path string) error {
	path, err := existing(path)
	if err != nil {
		return err
	}
	path = folders.Real(path)
	d.changeMu.Lock()
	defer d.changeMu.Unlock()
	workspaces, excluded := d.folderConfig()
	within := ""
	for name, p := range workspaces {
		if folders.Inside(path, p) {
			return fmt.Errorf("that is all of %q; stop sharing the folder instead", name)
		}
		if folders.Inside(p, path) {
			within = name
		}
	}
	if within == "" {
		return fmt.Errorf("%s is not inside a shared folder, so no tool can reach it", path)
	}
	if folders.InAny(excluded, path) {
		return fmt.Errorf("%s is already excluded", path)
	}
	next := append(slices.Clone(excluded), path)
	return d.changeFolders(workspaces, next, func(file string) error { return config.SetExcluded(file, path, true) },
		"excluded "+path, within)
}

// Include lifts an exclusion.
func (d *daemon) Include(path string) error {
	d.changeMu.Lock()
	defer d.changeMu.Unlock()
	workspaces, excluded := d.folderConfig()
	path, err := config.Expand(path)
	if err != nil {
		return err
	}
	path = folders.Real(path)
	i := slices.Index(excluded, path)
	if i < 0 {
		return fmt.Errorf("%s is not excluded", path)
	}
	next := slices.Delete(slices.Clone(excluded), i, i+1)
	return d.changeFolders(workspaces, next, func(file string) error { return config.SetExcluded(file, path, false) },
		"included again "+path, "")
}

// changeFolders checks the new settings with the rules config.yaml is checked
// with, saves them, and only then puts them in force. Caller holds changeMu.
func (d *daemon) changeFolders(
	workspaces map[string]string, excluded []string, save func(file string) error, detail, scope string,
) error {
	next := d.cfg
	next.Workspaces, next.Excluded = workspaces, excluded
	if err := next.Normalize(); err != nil {
		return err
	}
	if err := save(d.cfgPath); err != nil {
		return err
	}
	d.foldMu.Lock()
	d.cfg.Workspaces, d.cfg.Excluded = next.Workspaces, next.Excluded
	d.foldMu.Unlock()
	d.reg.SetScopes(slices.Collect(maps.Values(next.Workspaces)))
	d.core.SetFolders(next.Workspaces, next.Excluded)
	if err := d.aud.Record(audit.Entry{
		Action: audit.ActionFolder, Outcome: audit.OutcomeOK, Actor: "owner", Scope: scope, Detail: detail,
	}); err != nil {
		return fmt.Errorf("the change is in force, but could not be written to the audit log: %w", err)
	}
	return d.announce()
}

// announce tells the gateway what is on offer now. Offline is fine: every login
// sends the full list.
func (d *daemon) announce() error {
	if err := d.core.Announce(context.Background()); err != nil {
		d.log.Debug("tool list not sent", "err", err)
	}
	return nil
}

// blockedIn lists the workspaces a tool is on for but cannot run in, because it
// cannot be kept out of what is excluded there.
func (d *daemon) blockedIn(c registry.Capability, on []string) []string {
	usable := d.core.UsableIn(c, on)
	out := []string{}
	for _, name := range on {
		if !slices.Contains(usable, name) {
			out = append(out, name)
		}
	}
	return out
}

func existing(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("say which folder")
	}
	path, err := config.Expand(path)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%q must be a full path", path)
	}
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("%s was not found on this machine", path)
	}
	return filepath.Clean(path), nil
}

var notInName = regexp.MustCompile(`[^a-z0-9_-]+`)

// suggestName makes the name the gateway sees out of the folder's own.
func suggestName(path string, taken map[string]string) string {
	base := strings.Trim(notInName.ReplaceAllString(strings.ToLower(filepath.Base(path)), "-"), "-_")
	if base == "" {
		base = "folder"
	}
	if len(base) > 50 {
		base = strings.Trim(base[:50], "-_")
	}
	name := base
	for i := 2; ; i++ {
		if _, used := taken[name]; !used {
			return name
		}
		name = fmt.Sprintf("%s-%d", base, i)
	}
}
