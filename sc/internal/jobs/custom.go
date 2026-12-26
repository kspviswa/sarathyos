package jobs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"sarathyos/sc/internal/registry"
)

// This file reads the owner's own tools (docs/DESIGN.md section 2). They become
// ordinary templates, so nothing downstream treats them differently.

// customTool is one file in the tools folder.
type customTool struct {
	Name        string                 `yaml:"name"`
	Title       string                 `yaml:"title"`
	Description string                 `yaml:"description"`
	Risk        string                 `yaml:"risk"`
	Workspace   string                 `yaml:"workspace"`
	Command     []customArg            `yaml:"command"`
	Input       map[string]customInput `yaml:"input"`
	Timeout     string                 `yaml:"timeout"`
}

// customArg is a string, or {when: input, value: text} for a conditional one.
type customArg struct{ When, Value string }

func (a *customArg) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		a.Value = n.Value
		return nil
	}
	var m map[string]string
	if err := n.Decode(&m); err != nil {
		return err
	}
	if len(m) != 2 || m["when"] == "" || m["value"] == "" {
		return errors.New("a command entry is text, or {when: input, value: text}")
	}
	a.When, a.Value = m["when"], m["value"]
	return nil
}

type customInput struct {
	Type        string   `yaml:"type"`
	Description string   `yaml:"description"`
	Enum        []string `yaml:"enum"`
	Pattern     string   `yaml:"pattern"`
	Min         *int     `yaml:"min"`
	Max         *int     `yaml:"max"`
	Optional    bool     `yaml:"optional"`
}

var toolName = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9_]*)+$`)

var placeholder = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)

// LoadCustom reads every *.yaml in dir. A bad file is reported and skipped:
// leaving a tool out is safe, and one typo should not take the node offline.
func LoadCustom(dir string) ([]Template, []error) {
	st, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []error{err}
	}
	if err := ownerOnly(dir, st); err != nil {
		return nil, []error{err}
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	sort.Strings(files)
	var (
		out  []Template
		errs []error
	)
	for _, f := range files {
		t, err := loadCustomFile(f)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", filepath.Base(f), err))
			continue
		}
		out = append(out, t)
	}
	return out, errs
}

// ownerOnly refuses definitions another user could have written: whoever writes
// one chooses a command this daemon will run.
func ownerOnly(path string, st os.FileInfo) error {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(sys.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not owned by you", path)
	}
	if st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must not be a symlink or writable by others", path)
	}
	return nil
}

func loadCustomFile(path string) (Template, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return Template{}, err
	}
	if err := ownerOnly(path, st); err != nil {
		return Template{}, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Template{}, err
	}
	var c customTool
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return Template{}, err
	}
	return c.template()
}

func (c customTool) template() (Template, error) {
	t := Template{Name: c.Name, Title: c.Title, Description: c.Description, Risk: c.Risk, Custom: true}
	if c.Name == "" || len(c.Command) == 0 {
		return t, errors.New("name and command are required")
	}
	// Checked here because the protocol schema demands it: one bad name would make
	// the whole tool list unsendable and keep the node offline.
	if !toolName.MatchString(c.Name) {
		return t, fmt.Errorf("name %q must look like group.action, in lower case", c.Name)
	}
	if t.Risk == "" {
		t.Risk = registry.RiskAsk
	}
	if t.Risk != registry.RiskAsk && t.Risk != registry.RiskAuto {
		return t, fmt.Errorf("risk must be ask or auto, not %q", c.Risk)
	}
	switch c.Workspace {
	case "", "required":
		t.NeedsWorkspace = true
	case "none":
	default:
		return t, fmt.Errorf("workspace must be required or none, not %q", c.Workspace)
	}
	t.Timeout = 10 * time.Minute
	if c.Timeout != "" {
		d, err := time.ParseDuration(c.Timeout)
		if err != nil || d <= 0 || d > 24*time.Hour {
			return t, fmt.Errorf("timeout %q must be a duration up to 24h, like 10m", c.Timeout)
		}
		t.Timeout = d
	}

	props, required := map[string]any{}, []any{}
	for name, in := range c.Input {
		if placeholder.FindString("{"+name+"}") != "{"+name+"}" {
			return t, fmt.Errorf("input name %q must be lower case letters, digits and _", name)
		}
		s, err := in.schema()
		if err != nil {
			return t, fmt.Errorf("input %s: %w", name, err)
		}
		props[name] = s
		if !in.Optional {
			required = append(required, name)
		}
	}
	sort.Slice(required, func(i, j int) bool { return required[i].(string) < required[j].(string) })
	t.Schema = map[string]any{"properties": props}
	if len(required) > 0 {
		t.Schema["required"] = required
	}

	used := map[string]bool{}
	for i, a := range c.Command {
		arg := Arg{Flag: a.When}
		if a.When != "" {
			if _, ok := c.Input[a.When]; !ok {
				return t, fmt.Errorf("command: when names %q, which is not an input", a.When)
			}
			used[a.When] = true
		}
		names := placeholder.FindAllStringSubmatch(a.Value, -1)
		for _, m := range names {
			in, ok := c.Input[m[1]]
			switch {
			case !ok:
				return t, fmt.Errorf("command: {%s} is not an input", m[1])
			case in.Type == "boolean":
				return t, fmt.Errorf("command: {%s} is a boolean; use {when: %s, value: ...}", m[1], m[1])
			case in.Type == "path" && (a.Value != m[0] || a.When != ""):
				return t, fmt.Errorf("command: {%s} is a path and must be an entry of its own", m[1])
			}
			used[m[1]] = true
			if in.Type == "path" {
				if !t.NeedsWorkspace {
					return t, errors.New("a path input needs workspace: required")
				}
				arg = Arg{Path: m[1]}
			}
		}
		if arg.Path == "" {
			if len(names) > 0 {
				arg.Format = a.Value
			} else {
				arg.Literal = a.Value
			}
		}
		if i == 0 && (arg.Literal == "" || arg.Flag != "") {
			return t, errors.New("command: the first entry must be a fixed program")
		}
		t.Argv = append(t.Argv, arg)
	}
	for name := range c.Input {
		if !used[name] {
			return t, fmt.Errorf("input %s is never used in the command", name)
		}
	}

	program := t.Argv[0].Literal
	switch {
	case filepath.IsAbs(program), !strings.Contains(program, "/"):
	case strings.HasPrefix(program, "./"):
		// The gateway may be able to change files in the workspace, so running one
		// of them always needs a person.
		if !t.NeedsWorkspace || t.Risk != registry.RiskAsk {
			return t, errors.New("a program inside the workspace needs workspace: required and risk: ask")
		}
	default:
		return t, fmt.Errorf("program %q must be a name, an absolute path, or start with ./", program)
	}
	return t, nil
}

func (in customInput) schema() (map[string]any, error) {
	s := map[string]any{}
	if in.Description != "" {
		s["description"] = in.Description
	}
	switch in.Type {
	case "", "string":
		s["type"], s["maxLength"] = "string", 1024
		switch {
		case len(in.Enum) > 0:
			vals := make([]any, len(in.Enum))
			for i, v := range in.Enum {
				vals[i] = v
			}
			s["enum"] = vals
		case in.Pattern != "":
			if !strings.HasPrefix(in.Pattern, "^") || !strings.HasSuffix(in.Pattern, "$") {
				return nil, errors.New("pattern must start with ^ and end with $, or it matches anywhere in the value")
			}
			s["pattern"] = in.Pattern
		default:
			return nil, errors.New("a string needs an enum or a pattern")
		}
	case "integer":
		if in.Min == nil || in.Max == nil {
			return nil, errors.New("an integer needs min and max")
		}
		s["type"], s["minimum"], s["maximum"] = "integer", *in.Min, *in.Max
	case "boolean":
		s["type"] = "boolean"
	case "path":
		for k, v := range pathSchema(in.Description) {
			s[k] = v
		}
	default:
		return nil, fmt.Errorf("type %q must be string, integer, boolean or path", in.Type)
	}
	return s, nil
}
