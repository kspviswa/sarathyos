package jobs

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"sarathyos/sc/internal/allowlist"
	"sarathyos/sc/internal/registry"
)

// Arg is one position in a template's argument vector. Every Arg yields at most
// one element, so an argument value can never split into two or reach a shell.
type Arg struct {
	// Literal is emitted as is.
	Literal string
	// Format is text with {input} placeholders, still one element. It is omitted
	// when an input it names is absent.
	Format string
	// Path names a string argument holding a path relative to the workspace. It
	// is refused if it resolves outside, and omitted when absent.
	Path string
	// Flag makes a Literal or Format conditional: emitted only when the named
	// input is present and not false.
	Flag string
}

// Template is one fixed command (docs/DESIGN.md section 2). Templates come from
// this file or the owner's tools folder. The gateway can name one but cannot
// define one.
type Template struct {
	Name           string
	Title          string
	Description    string
	Argv           []Arg
	Env            []string
	Schema         map[string]any
	Risk           string
	Timeout        time.Duration
	NeedsWorkspace bool
	// Sandbox confines the command. A tool that sets it never runs without one.
	Sandbox *Sandbox
	// Stdin names the input fed to the program instead of put on its command line.
	Stdin string
	// Keys are the environment variables a separate key may be given in. A tool that
	// has any is an agent, and signs in with the owner's own setup or such a key,
	// whichever the owner chose.
	Keys []string
	// Login is the owner's own setup of that agent.
	Login *Login
	// Custom marks a tool the owner defined.
	Custom bool
}

// OutputSchema is what every job returns in its final job.status.
func OutputSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"exit_code":    map[string]any{"type": "integer", "description": "The command's exit code, or -1 if it did not exit by itself."},
			"reason":       map[string]any{"enum": []any{ReasonExited, ReasonSignaled, ReasonTimeout, ReasonCanceled, ReasonSpawnError}},
			"log_tail":     map[string]any{"type": "string", "description": "The end of the output, stdout and stderr together."},
			"output_bytes": map[string]any{"type": "integer"},
			"truncated":    map[string]any{"type": "boolean", "description": "Whether log_tail is only part of the output."},
			"duration_ms":  map[string]any{"type": "integer"},
		},
		"required": []any{"exit_code", "reason", "log_tail", "output_bytes", "truncated", "duration_ms"},
	}
}

// Build resolves validated arguments into a spawnable command. workspace must be
// symlink-resolved and already authorised; scope is the declared root it sits in.
func (t Template) Build(workspace, scope string, args map[string]any) (Command, error) {
	argv := make([]string, 0, len(t.Argv))
	for i, a := range t.Argv {
		if a.Flag != "" {
			if v, ok := args[a.Flag]; !ok || v == false {
				continue
			}
		}
		switch {
		case i == 0 && strings.HasPrefix(a.Literal, "./"):
			program := filepath.Join(workspace, a.Literal)
			if !allowlist.Contains(workspace, program) {
				return Command{}, fmt.Errorf("%w: %s resolves outside the workspace",
					registry.ErrScopeViolation, a.Literal)
			}
			argv = append(argv, program)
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
		case a.Format != "":
			text, ok, err := fill(a.Format, args)
			if err != nil {
				return Command{}, err
			}
			if ok {
				argv = append(argv, text)
			}
		default:
			argv = append(argv, a.Literal)
		}
	}
	env := append([]string{
		// Git must not climb out of the declared scope looking for a repository.
		"GIT_CEILING_DIRECTORIES=" + filepath.Dir(scope),
	}, t.Env...)
	cmd := Command{Argv: argv, Dir: workspace, Env: scrubbedEnv(env...), Timeout: t.Timeout}
	if t.Sandbox != nil {
		box := *t.Sandbox
		cmd.Sandbox = &box
	}
	if t.Stdin != "" {
		cmd.Stdin, _ = args[t.Stdin].(string)
	}
	return cmd, nil
}

// fill substitutes inputs into one argument. ok is false when one is absent.
func fill(format string, args map[string]any) (text string, ok bool, err error) {
	ok = true
	text = placeholder.ReplaceAllStringFunc(format, func(m string) string {
		v, present := args[m[1:len(m)-1]]
		if !present {
			ok = false
			return ""
		}
		if f, isNum := v.(float64); isNum {
			return strconv.FormatInt(int64(f), 10)
		}
		return fmt.Sprint(v)
	})
	if !ok {
		return "", false, nil
	}
	// A value that opens the argument must not be able to turn it into an option.
	if strings.HasPrefix(text, "-") && !strings.HasPrefix(format, "-") {
		return "", false, fmt.Errorf("%w: a value may not start with '-'", registry.ErrInvalidArgument)
	}
	if strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return "", false, fmt.Errorf("%w: a value may not contain control characters", registry.ErrInvalidArgument)
	}
	return text, true, nil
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

// words turns fixed text into literal arguments.
func words(list ...string) []Arg {
	out := make([]Arg, len(list))
	for i, w := range list {
		out[i] = Arg{Literal: w}
	}
	return out
}

func with(base []Arg, more ...Arg) []Arg { return append(base, more...) }

func text(pattern, description string) map[string]any {
	return map[string]any{"type": "string", "maxLength": 200, "pattern": pattern, "description": description}
}

func inputs(required []any, props map[string]any) map[string]any {
	s := map[string]any{"properties": props}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// DefaultTemplates is the set shipped with the SC.
//
// Anything that runs inside a workspace is risk=ask, including the git reads. A
// repository's own .git/config can name programs git will execute (clean filters,
// for one), so a caller able to write files there could turn an auto-approved
// `git status` into arbitrary execution. The obvious hooks are disabled below,
// but the risk class is what actually holds. Builds and tests run project code
// by design.
func DefaultTemplates() []Template {
	git := func(args ...string) []Arg {
		return words(append([]string{"git", "-c", "core.fsmonitor=false"}, args...)...)
	}
	const ask, auto = registry.RiskAsk, registry.RiskAuto
	xcodeInputs := func(extra map[string]any) map[string]any {
		props := map[string]any{
			"scheme":  text("^[A-Za-z0-9][A-Za-z0-9 ._+()-]*$", "Scheme name; xcode.schemes lists them."),
			"project": pathSchema("The .xcodeproj, relative to the workspace. Needed only if there are several."),
		}
		for k, v := range extra {
			props[k] = v
		}
		return props
	}
	simulator := map[string]any{
		"simulator": text("^[A-Za-z0-9][A-Za-z0-9 ._()-]*$", "Simulator name, such as iPhone 17; simulator.list shows them."),
	}
	xcode := func(action string) []Arg {
		return with(words("xcodebuild", action),
			Arg{Literal: "-project", Flag: "project"}, Arg{Path: "project"},
			Arg{Literal: "-scheme"}, Arg{Format: "{scheme}"},
			Arg{Literal: "-destination"}, Arg{Format: "platform=iOS Simulator,name={simulator}"})
	}
	return []Template{
		{
			Name: "git.status", Title: "Git status", NeedsWorkspace: true, Risk: ask, Timeout: 30 * time.Second,
			Description: "Show the working tree status of the repository in a workspace.",
			Argv:        git("status", "--porcelain=v1", "--branch"), Env: gitEnv, Schema: inputs(nil, map[string]any{}),
		},
		{
			Name: "git.diff", Title: "Git diff", NeedsWorkspace: true, Risk: ask, Timeout: 30 * time.Second,
			Description: "Show unstaged (or staged) changes in a workspace.",
			Argv: with(git("--no-pager", "diff", "--no-color", "--no-ext-diff", "--no-textconv"),
				Arg{Literal: "--cached", Flag: "staged"}, Arg{Literal: "--"}, Arg{Path: "path"}),
			Env: gitEnv,
			Schema: inputs(nil, map[string]any{
				"staged": map[string]any{
					"type": "boolean", "default": false,
					"description": "Diff the index against HEAD instead of the working tree.",
				},
				"path": pathSchema("Limit the diff to this path, relative to the workspace."),
			}),
		},
		{
			Name: "git.log", Title: "Git log", NeedsWorkspace: true, Risk: ask, Timeout: 30 * time.Second,
			Description: "Show recent commits in a workspace, one per line.",
			Argv:        with(git("--no-pager", "log", "--no-color", "--oneline", "--no-ext-diff"), Arg{Format: "--max-count={count}"}),
			Env:         gitEnv,
			Schema: inputs([]any{"count"}, map[string]any{
				"count": map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			}),
		},
		{
			Name: "pytest.path", Title: "Run pytest", NeedsWorkspace: true, Risk: ask, Timeout: 10 * time.Minute,
			Description: "Run pytest on one path in a workspace. Executes the repository's own test code.",
			Sandbox:     &Sandbox{Loopback: true, Reads: []string{".pyenv/versions"}},
			Env:         []string{"PYTHONDONTWRITEBYTECODE=1"},
			Argv:        with(words("pytest", "-q", "--color=no", "-p", "no:cacheprovider"), Arg{Path: "path"}),
			Schema: inputs([]any{"path"}, map[string]any{
				"path": pathSchema("Test file or directory, relative to the workspace."),
			}),
		},
		{
			Name: "go.test", Title: "Run Go tests", NeedsWorkspace: true, Risk: ask, Timeout: 15 * time.Minute,
			Description: "Run every Go test in a workspace. Executes the repository's own code.",
			Sandbox:     &Sandbox{Loopback: true, Reads: []string{"go/pkg/mod"}},
			Env:         goEnv(),
			Argv:        words("go", "test", "./..."), Schema: inputs(nil, map[string]any{}),
		},
		agent("claude.run", "Claude Code",
			// Only file tools: with a shell, a prompt could run any command. Project
			// settings are ignored because they can name programs to start.
			words("claude", "-p", "--tools", "Read,Edit,Write,Glob,Grep", "--permission-mode", "acceptEdits",
				"--setting-sources", "user", "--strict-mcp-config", "--no-session-persistence"),
			[]string{".local/share/claude"}, nil, []string{"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY"},
			&Login{Copy: []string{".claude/settings.json", ".claude/CLAUDE.md"}, Link: []string{".claude/.credentials.json"}, Keychain: true}),
		agent("opencode.run", "opencode",
			with(words("opencode", "run", "--pure"), Arg{Literal: "--model", Flag: "model"}, Arg{Format: "{model}"}),
			[]string{".opencode/bin"}, []string{
				`OPENCODE_CONFIG_CONTENT={"permission":{"*":"deny","read":"allow","edit":"allow","glob":"allow","grep":"allow","list":"allow"},"share":"disabled","autoupdate":false}`,
				"OPENCODE_DISABLE_PROJECT_CONFIG=1",
			}, []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY"},
			&Login{
				Copy: []string{".config/opencode/opencode.json", ".config/opencode/opencode.jsonc", ".config/opencode/config.json"},
				Link: []string{".local/share/opencode/auth.json"}, Loopback: true,
			}),
		{
			Name: "xcode.schemes", Title: "List Xcode schemes", NeedsWorkspace: true, Risk: ask, Timeout: 2 * time.Minute,
			Description: "List the schemes and targets of the Xcode project in a workspace.",
			Argv: with(words("xcodebuild", "-list"),
				Arg{Literal: "-project", Flag: "project"}, Arg{Path: "project"}),
			Schema: inputs(nil, map[string]any{
				"project": pathSchema("The .xcodeproj, relative to the workspace. Needed only if there are several."),
			}),
		},
		{
			Name: "xcode.build", Title: "Build with Xcode", NeedsWorkspace: true, Risk: ask, Timeout: 30 * time.Minute,
			Description: "Build a scheme for an iOS simulator. Executes the project's build scripts.",
			Argv:        xcode("build"), Schema: inputs([]any{"scheme", "simulator"}, xcodeInputs(simulator)),
		},
		{
			Name: "xcode.test", Title: "Test with Xcode", NeedsWorkspace: true, Risk: ask, Timeout: 45 * time.Minute,
			Description: "Run a scheme's tests on an iOS simulator. Executes the project's own code.",
			Argv:        xcode("test"), Schema: inputs([]any{"scheme", "simulator"}, xcodeInputs(simulator)),
		},
		{
			Name: "simulator.list", Title: "List iOS simulators", Risk: auto, Timeout: time.Minute,
			Description: "List the iOS simulators available on this Mac.",
			Argv:        words("xcrun", "simctl", "list", "devices", "available"), Schema: inputs(nil, map[string]any{}),
		},
		{
			Name: "docker.ps", Title: "List containers", Risk: auto, Timeout: 30 * time.Second,
			Description: "List Docker containers, including stopped ones.",
			Argv:        words("docker", "ps", "--all", "--no-trunc"), Schema: inputs(nil, map[string]any{}),
		},
		{
			// Container logs routinely hold credentials and personal data.
			Name: "docker.logs", Title: "Container logs", Risk: ask, Timeout: 30 * time.Second,
			Description: "Show the last lines a container logged.",
			Argv:        with(words("docker", "logs"), Arg{Format: "--tail={lines}"}, Arg{Format: "{container}"}),
			Schema: inputs([]any{"container", "lines"}, map[string]any{
				"container": text("^[A-Za-z0-9][A-Za-z0-9_.-]*$", "Container name or id."),
				"lines":     map[string]any{"type": "integer", "minimum": 1, "maximum": 1000},
			}),
		},
		{
			// status prints recent log lines, hence ask.
			Name: "service.status", Title: "Service status", Risk: ask, Timeout: 30 * time.Second,
			Description: "Show the state of a systemd service and its latest log lines.",
			Argv:        with(words("systemctl", "status", "--no-pager", "--lines=50"), Arg{Format: "{service}"}),
			Schema: inputs([]any{"service"}, map[string]any{
				"service": text("^[A-Za-z0-9][A-Za-z0-9:_.@-]*$", "Unit name, such as nginx.service."),
			}),
		},
	}
}

// agent is a coding agent that may read and edit files in the workspace and
// nothing else. It cannot run commands: tests are a separate tool.
func agent(name, title string, argv []Arg, reads, env, keys []string, login *Login) Template {
	props := map[string]any{"prompt": map[string]any{
		"type": "string", "minLength": 1, "maxLength": 20000,
		"description": "What to do. It can read and edit files in the workspace but cannot run commands.",
	}}
	required := []any{"prompt"}
	if name == "opencode.run" {
		props["model"] = text("^[a-z0-9][a-z0-9_-]*/[A-Za-z0-9][A-Za-z0-9._:/-]*$", "provider/model. Leave it out to use the one the node's owner set up.")
	}
	return Template{
		Name: name, Title: title, NeedsWorkspace: true, Risk: registry.RiskAsk, Timeout: 30 * time.Minute,
		Description: "Have " + title + " read and edit files in a workspace. It cannot run commands.",
		Argv:        argv, Env: env, Stdin: "prompt", Keys: keys, Login: login,
		Sandbox: &Sandbox{Reads: reads}, Schema: inputs(required, props),
	}
}

// goEnv lets Go use modules the owner already downloaded without being able to
// change them: they are read as a proxy and unpacked into the job's own folder.
func goEnv() []string {
	proxy := "https://proxy.golang.org"
	if home, err := os.UserHomeDir(); err == nil {
		proxy = "file://" + filepath.ToSlash(filepath.Join(home, "go/pkg/mod/cache/download")) + "," + proxy
	}
	return []string{"GOPROXY=" + proxy, "GOFLAGS=-modcacherw -buildvcs=false"}
}

// Templates is the node's immutable template set.
type Templates struct{ byName map[string]Template }

// RegisterTemplates registers every template as a kind=job capability and returns
// the lookup the job path uses.
//
// A template whose program is not installed stays registered but not enabled, so
// the owner can see it exists and policy refuses to run it.
func RegisterTemplates(
	reg *registry.Registry, scopes []string, list []Template, found map[string]Found,
) (*Templates, []error) {
	t := &Templates{byName: make(map[string]Template, len(list))}
	var errs []error
	for _, tpl := range list {
		if err := t.register(reg, scopes, tpl, found); err != nil {
			errs = append(errs, fmt.Errorf("tool %s: %w", tpl.Name, err))
		}
	}
	return t, errs
}

func (t *Templates) register(reg *registry.Registry, scopes []string, tpl Template, found map[string]Found) error {
	if _, dup := reg.Get(tpl.Name); dup {
		return errors.New("a tool with this name already exists")
	}
	if len(tpl.Argv) == 0 || tpl.Argv[0].Literal == "" || tpl.Argv[0].Flag != "" {
		return errors.New("must start with a fixed program name")
	}
	if tpl.Timeout <= 0 {
		return errors.New("needs a timeout")
	}
	if tpl.Sandbox != nil && !tpl.NeedsWorkspace {
		return errors.New("a sandboxed tool needs a workspace to be confined to")
	}
	c := registry.Capability{
		Name: tpl.Name, Version: "1.0.0", Kind: registry.KindJob,
		Risk: tpl.Risk, Title: tpl.Title, Description: tpl.Description,
		Schema: tpl.Schema, Output: OutputSchema(), NeedsWorkspace: tpl.NeedsWorkspace,
		KeepsOut: tpl.Sandbox != nil,
	}
	if tpl.NeedsWorkspace {
		c.Scopes = scopes
	}
	program := tpl.Argv[0].Literal
	f, installed := found[program]
	if installed {
		c.Provider, c.ProviderVersion = f.Name, f.Version
	} else if strings.HasPrefix(program, "./") {
		installed = true // looked up in the workspace at run time
	} else if tpl.Custom {
		_, err := exec.LookPath(program)
		installed = err == nil
	}
	if err := reg.Register(c); err != nil {
		return err
	}
	if installed {
		if err := reg.SetState(tpl.Name, registry.StateEnabled); err != nil {
			return err
		}
	}
	t.byName[tpl.Name] = tpl
	return nil
}

// Get looks a template up by name. A nil set holds nothing, so a core
// built without templates refuses every run job instead of panicking.
func (t *Templates) Get(name string) (Template, bool) {
	if t == nil {
		return Template{}, false
	}
	tpl, ok := t.byName[name]
	return tpl, ok
}
