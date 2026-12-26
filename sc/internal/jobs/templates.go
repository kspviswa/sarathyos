package jobs

import (
	"fmt"
	"path/filepath"
	"sort"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/registry"
)

// CapabilityPrefix namespaces run templates in the capability registry. Each
// template *is* a registered capability of kind=job, so schema validation, risk,
// scopes, grants and the fleet view all come from the one policy path that
// already exists rather than a second one written for jobs.
const CapabilityPrefix = "run."

// Arg is one position in a template's argument vector. Every Arg yields at most
// one element, so an argument value can never split into two or reach a shell.
type Arg struct {
	// Literal is emitted as is. With Flag set it is emitted only when that
	// boolean argument is true.
	Literal string
	Flag    string
	// Path names a string argument holding a path relative to the workspace. It
	// is refused if it resolves outside, and omitted when absent.
	Path string
}

// Template is one pre-registered command (spec section 7.1, `run`). Templates
// ship with the SC (spec section 12, question 2): the gateway can name one but
// cannot define one.
type Template struct {
	Name        string
	Title       string
	Description string
	Argv        []Arg
	Env         []string
	Schema      map[string]any
	Risk        string
	Timeout     time.Duration
}

// Capability returns the capability name this template is registered under.
func (t Template) Capability() string { return CapabilityPrefix + t.Name }

// Build resolves validated arguments into a spawnable command. workspace must be
// symlink-resolved and already authorised; scope is the declared root it sits in.
func (t Template) Build(workspace, scope string, args map[string]any) (Command, error) {
	argv := make([]string, 0, len(t.Argv))
	for _, a := range t.Argv {
		switch {
		case a.Path != "":
			rel, ok := args[a.Path].(string)
			if !ok {
				continue
			}
			if filepath.IsAbs(rel) {
				return Command{}, fmt.Errorf("%w: %s must be relative to the workspace",
					registry.ErrInvalidArgument, a.Path)
			}
			if !allowlist.Contains(workspace, filepath.Join(workspace, rel)) {
				return Command{}, fmt.Errorf("%w: %s %q resolves outside the workspace",
					registry.ErrScopeViolation, a.Path, rel)
			}
			// The ./ prefix stops a value from being read as an option or as git
			// pathspec magic, whatever the schema let through.
			argv = append(argv, "."+string(filepath.Separator)+filepath.Clean(rel))
		case a.Flag != "":
			if on, _ := args[a.Flag].(bool); on {
				argv = append(argv, a.Literal)
			}
		default:
			argv = append(argv, a.Literal)
		}
	}
	env := append([]string{
		// Git must not climb out of the declared scope looking for a repository.
		"GIT_CEILING_DIRECTORIES=" + filepath.Dir(scope),
	}, t.Env...)
	return Command{Argv: argv, Dir: workspace, Env: scrubbedEnv(env...), Timeout: t.Timeout}, nil
}

// pathSchema rejects option-looking values and ':' (git pathspec magic, pytest
// node ids) before Build applies the containment check.
func pathSchema(description string) map[string]any {
	return map[string]any{
		"type": "string", "minLength": 1, "maxLength": 1024,
		"pattern": "^[^-:/][^:]*$", "description": description,
	}
}

// gitEnv keeps git non-interactive and stops `status` from rewriting the index
// under whoever is working in the same checkout.
var gitEnv = []string{"GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0"}

// DefaultTemplates is the set shipped with the SC.
//
// All three are risk=ask, including the two git reads. A repository's own
// .git/config can name programs git will execute (clean filters, for one), so a
// caller holding files.write in the same scope could turn an auto-approved
// `git status` into arbitrary execution. The obvious hooks are disabled below,
// but the risk class is what actually holds.
func DefaultTemplates() []Template {
	return []Template{
		{
			Name:        "git.status",
			Title:       "Git status",
			Description: "Show the working tree status of a repository inside a workspace scope.",
			Argv: []Arg{
				{Literal: "git"}, {Literal: "-c"}, {Literal: "core.fsmonitor=false"},
				{Literal: "status"}, {Literal: "--porcelain=v1"}, {Literal: "--branch"},
			},
			Env:     gitEnv,
			Schema:  map[string]any{"properties": map[string]any{}},
			Risk:    registry.RiskAsk,
			Timeout: 30 * time.Second,
		},
		{
			Name:        "git.diff",
			Title:       "Git diff",
			Description: "Show unstaged (or staged) changes of a repository inside a workspace scope.",
			Argv: []Arg{
				{Literal: "git"}, {Literal: "-c"}, {Literal: "core.fsmonitor=false"},
				{Literal: "--no-pager"}, {Literal: "diff"}, {Literal: "--no-color"},
				{Literal: "--no-ext-diff"}, {Literal: "--no-textconv"},
				{Literal: "--cached", Flag: "staged"},
				{Literal: "--"}, {Path: "path"},
			},
			Env: gitEnv,
			Schema: map[string]any{"properties": map[string]any{
				"staged": map[string]any{
					"type": "boolean", "default": false,
					"description": "Diff the index against HEAD instead of the working tree.",
				},
				"path": pathSchema("Limit the diff to this path, relative to the workspace."),
			}},
			Risk:    registry.RiskAsk,
			Timeout: 30 * time.Second,
		},
		{
			Name:        "pytest.path",
			Title:       "Run pytest",
			Description: "Run pytest on one path inside a workspace scope. Executes the repository's own test code.",
			Argv: []Arg{
				{Literal: "pytest"}, {Literal: "-q"}, {Literal: "--color=no"}, {Path: "path"},
			},
			Schema: map[string]any{
				"properties": map[string]any{
					"path": pathSchema("Test file or directory, relative to the workspace."),
				},
				"required": []any{"path"},
			},
			Risk:    registry.RiskAsk,
			Timeout: 10 * time.Minute,
		},
	}
}

// Templates is the node's immutable template set.
type Templates struct{ byName map[string]Template }

// RegisterTemplates registers every template as a kind=job capability under the
// node's scopes and returns the lookup the job path uses.
func RegisterTemplates(reg *registry.Registry, scopes []string, list []Template) (*Templates, error) {
	t := &Templates{byName: make(map[string]Template, len(list))}
	for _, tpl := range list {
		if len(tpl.Argv) == 0 || tpl.Argv[0].Literal == "" || tpl.Argv[0].Flag != "" {
			return nil, fmt.Errorf("jobs: template %q must start with a fixed program name", tpl.Name)
		}
		if tpl.Timeout <= 0 {
			return nil, fmt.Errorf("jobs: template %q needs a timeout", tpl.Name)
		}
		if err := reg.Register(registry.Capability{
			Name: tpl.Capability(), Version: "1.0.0", Kind: registry.KindJob,
			Risk: tpl.Risk, Title: tpl.Title, Description: tpl.Description,
			Scopes: scopes, Schema: tpl.Schema,
		}); err != nil {
			return nil, fmt.Errorf("jobs: register template %s: %w", tpl.Name, err)
		}
		t.byName[tpl.Name] = tpl
	}
	return t, nil
}

// Get looks a template up by its short name. A nil set holds nothing, so a core
// built without templates refuses every run job instead of panicking.
func (t *Templates) Get(name string) (Template, bool) {
	if t == nil {
		return Template{}, false
	}
	tpl, ok := t.byName[name]
	return tpl, ok
}

// Names lists the registered templates, for the not_found message.
func (t *Templates) Names() []string {
	if t == nil {
		return nil
	}
	out := make([]string, 0, len(t.byName))
	for name := range t.byName {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
