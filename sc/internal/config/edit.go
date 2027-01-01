package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"sarathyos/sc/internal/folders"
)

// Edits to the folder settings change only those lines. The file is the owner's:
// writing the whole Config back would drop their comments and freeze every default.

// AddWorkspace records a shared folder.
func AddWorkspace(path, name, folder string) error {
	return edit(path, func(root *yaml.Node) error {
		m, err := child(root, "workspaces", yaml.MappingNode)
		if err != nil {
			return err
		}
		for i := 0; i < len(m.Content); i += 2 {
			if m.Content[i].Value == name {
				return fmt.Errorf("a workspace named %q already exists", name)
			}
		}
		m.Content = append(m.Content, text(name), text(folder))
		return nil
	})
}

// RemoveWorkspace stops sharing one.
func RemoveWorkspace(path, name string) error {
	return edit(path, func(root *yaml.Node) error {
		m, err := child(root, "workspaces", yaml.MappingNode)
		if err != nil {
			return err
		}
		for i := 0; i < len(m.Content); i += 2 {
			if m.Content[i].Value == name {
				m.Content = append(m.Content[:i], m.Content[i+2:]...)
				return nil
			}
		}
		return nil // already gone from the file; the caller drops it from memory
	})
}

// SetExcluded adds or removes an excluded path.
func SetExcluded(path, target string, on bool) error {
	return edit(path, func(root *yaml.Node) error {
		list, err := child(root, "excluded", yaml.SequenceNode)
		if err != nil {
			return err
		}
		kept := make([]*yaml.Node, 0, len(list.Content)+1)
		for _, n := range list.Content {
			// Compared as resolved: the owner may have written ~/ or a symlink.
			if p, err := Expand(n.Value); err != nil || folders.Real(p) != folders.Real(target) {
				kept = append(kept, n)
			}
		}
		if on {
			kept = append(kept, text(target))
		}
		list.Content = kept
		return nil
	})
}

// SetAgent records how a coding agent signs in.
func SetAgent(path, name, how string) error {
	return edit(path, func(root *yaml.Node) error {
		m, err := child(root, "agents", yaml.MappingNode)
		if err != nil {
			return err
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == name {
				m.Content[i+1].SetString(how)
				return nil
			}
		}
		m.Content = append(m.Content, text(name), text(how))
		return nil
	})
}

func text(s string) *yaml.Node {
	n := &yaml.Node{}
	n.SetString(s)
	return n
}

// child finds or creates a top-level setting of the given kind.
func child(root *yaml.Node, key string, kind yaml.Kind) (*yaml.Node, error) {
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != key {
			continue
		}
		v := root.Content[i+1]
		if v.Kind == yaml.ScalarNode && v.Tag == "!!null" {
			*v = yaml.Node{Kind: kind, HeadComment: v.HeadComment, LineComment: v.LineComment, FootComment: v.FootComment}
		}
		if v.Kind != kind {
			return nil, fmt.Errorf("%s: is written in a way this program cannot edit; change it by hand", key)
		}
		// `{}` and `[]` are the usual empty forms and would force one long line.
		v.Style = 0
		return v, nil
	}
	v := &yaml.Node{Kind: kind}
	root.Content = append(root.Content, text(key), v)
	return v, nil
}

// edit applies change to the file and replaces it in one step, so a crash leaves
// either the old settings or the new ones.
func edit(path string, change func(root *yaml.Node) error) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real // keep a link to a dotfiles folder a link
	}
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse config %s: %w", path, err)
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("config %s is not a list of settings", path)
	}
	if err := change(doc.Content[0]); err != nil {
		return err
	}
	var body strings.Builder
	enc := yaml.NewEncoder(&body)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config folder: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".config-*.tmp") // 0600: it can carry a token
	if err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.WriteString(body.String())
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		return fmt.Errorf("write config %s: %w", path, err)
	}
	return nil
}
