package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// This file confines a job to its workspace (docs/DESIGN.md section 5). It exists
// for commands that run code nobody reviewed: a project's tests, or whatever a
// coding agent was talked into. The rules themselves are per system.

// Sandbox says how a command is confined.
type Sandbox struct {
	// Loopback allows local ports other than the client's own page. Test suites
	// start servers and call them; a coding agent has no such need, and other
	// programs' local ports are a way out.
	Loopback bool
	// Reads are folders under the home directory the command needs, relative to it.
	// The rest of the home directory is hidden.
	Reads []string
	// ControlPort is the client's own local page, always refused.
	ControlPort int
	// Hidden are the client's own files, refused even if something above allows them.
	Hidden []string
	// Excluded are paths inside the workspace the owner keeps out of reach.
	Excluded []string
	// Login lets an agent sign in as the owner already has on this machine.
	Login *Login
}

// Login is the part of the owner's home an agent needs to be signed in and set up
// as usual. Everything else there, such as other projects' transcripts, stays hidden.
type Login struct {
	// Copy are settings, relative to the home folder. The job gets copies, so
	// nothing it is talked into can change what the owner's own sessions run.
	Copy []string
	// Link are login files the agent itself may have to renew. A renewed login that
	// was thrown away with the job would sign the owner out.
	Link []string
	// Keychain opens the login keychain, where Claude Code keeps its login on a Mac.
	Keychain bool
	// Loopback allows local ports, since the owner may have set up a model server on
	// this machine. The client's own page stays refused.
	Loopback bool
}

// place puts the owner's setup into the job's empty home.
func (l *Login) place(owner, home string) error {
	put := func(rel string, how func(from, to string) error) error {
		from, to := filepath.Join(owner, rel), filepath.Join(home, rel)
		if _, err := os.Stat(from); err != nil {
			return nil // not everybody has every file
		}
		if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
			return err
		}
		return how(from, to)
	}
	for _, rel := range l.Copy {
		if err := put(rel, func(from, to string) error {
			raw, err := os.ReadFile(from)
			if err != nil {
				return err
			}
			return os.WriteFile(to, raw, 0o600)
		}); err != nil {
			return err
		}
	}
	links := l.Link
	if l.Keychain {
		links = append([]string{keychains}, links...)
	}
	for _, rel := range links {
		if err := put(rel, os.Symlink); err != nil {
			return err
		}
	}
	return nil
}

const keychains = "Library/Keychains"

// secrets are the values in the login files, to be blanked out of the output.
func (l *Login) secrets(owner string) []string {
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for _, x := range v {
				walk(x)
			}
		case string:
			if len(v) >= 16 { // shorter ones would blank out ordinary words
				out = append(out, v)
			}
		}
	}
	for _, rel := range l.Link {
		var doc any
		if raw, err := os.ReadFile(filepath.Join(owner, rel)); err == nil && json.Unmarshal(raw, &doc) == nil {
			walk(doc)
		}
	}
	return out
}

// UseLogin makes the command sign in as the owner.
func (c *Command) UseLogin(l *Login) {
	if c.Sandbox == nil || l == nil {
		return
	}
	c.Sandbox.Login = l
	c.Sandbox.Loopback = c.Sandbox.Loopback || l.Loopback
	if owner, err := os.UserHomeDir(); err == nil {
		c.Secrets = append(c.Secrets, l.secrets(owner)...)
	}
}

// ErrNoSandbox means this system cannot confine a job. Callers refuse the job:
// running it unconfined would be a silent downgrade.
var ErrNoSandbox = errors.New("this tool runs only in a sandbox, and this machine cannot provide one")

// box is a confined command ready to spawn, and the temporary folder it may use.
type box struct {
	argv []string
	env  []string
	tmp  string
}

func (b box) remove() {
	// Go marks its module cache read-only, which would defeat RemoveAll.
	_ = filepath.WalkDir(b.tmp, func(path string, d os.DirEntry, err error) error {
		if d != nil && d.IsDir() {
			_ = os.Chmod(path, 0o700)
		}
		return nil
	})
	_ = os.RemoveAll(b.tmp)
}

// confine wraps c. The job gets an empty home, so programs neither find the
// owner's settings nor leave any behind for a later run outside the sandbox.
func confine(c Command) (box, error) {
	if err := SandboxAvailable(); err != nil {
		return box{}, err
	}
	program, err := exec.LookPath(c.Argv[0])
	if err != nil {
		return box{}, err
	}
	tmp, err := os.MkdirTemp("", "sc-job-")
	if err != nil {
		return box{}, err
	}
	b := box{tmp: tmp}
	if b.tmp, err = filepath.EvalSymlinks(tmp); err != nil {
		return box{}, err
	}
	home := filepath.Join(b.tmp, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		b.remove()
		return box{}, err
	}
	if c.Sandbox.Login != nil {
		owner, err := os.UserHomeDir()
		if err == nil {
			err = c.Sandbox.Login.place(owner, home)
		}
		if err != nil {
			b.remove()
			return box{}, fmt.Errorf("prepare the agent's login: %w", err)
		}
	}
	for _, kv := range c.Env {
		if !strings.HasPrefix(kv, "HOME=") && !strings.HasPrefix(kv, "TMPDIR=") {
			b.env = append(b.env, kv)
		}
	}
	// Claude Code writes to /tmp whatever TMPDIR says, unless told by its own name.
	b.env = append(b.env, "HOME="+home, "TMPDIR="+b.tmp, "CLAUDE_CODE_TMPDIR="+b.tmp)
	if b.argv, err = sandboxArgv(c, program, b.tmp); err != nil {
		b.remove()
		return box{}, err
	}
	return b, nil
}

// programReads lists what must be readable to start a program: each link on the
// way to it, the file, and the Python environment it belongs to if any.
func programReads(program string) (files, dirs []string) {
	for range 10 {
		files = append(files, program)
		// The rules see real paths, so a folder that is itself a link needs both.
		if dir, err := filepath.EvalSymlinks(filepath.Dir(program)); err == nil && dir != filepath.Dir(program) {
			files = append(files, filepath.Join(dir, filepath.Base(program)))
		}
		next, err := os.Readlink(program)
		if err != nil {
			break
		}
		if !filepath.IsAbs(next) {
			next = filepath.Join(filepath.Dir(program), next)
		}
		program = filepath.Clean(next)
	}
	env := filepath.Dir(filepath.Dir(program))
	if _, err := os.Stat(filepath.Join(env, "pyvenv.cfg")); err == nil {
		dirs = append(dirs, env)
	}
	return files, dirs
}

// checkSandbox proves the mechanism works here rather than assuming it from the
// system's name: an allowed write must succeed and a forbidden one must fail.
func checkSandbox(argv func(c Command, program, tmp string) ([]string, error)) error {
	dir, err := os.MkdirTemp("", "sc-check-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return err
	}
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	for _, d := range []string{in, out} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return err
		}
	}
	touch, err := exec.LookPath("touch")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	try := func(target string) (bool, error) {
		args, err := argv(Command{Argv: []string{touch, target}, Dir: in, Sandbox: &Sandbox{}}, touch, in)
		if err != nil {
			return false, err
		}
		_ = exec.CommandContext(ctx, args[0], args[1:]...).Run()
		_, statErr := os.Stat(target)
		return statErr == nil, nil
	}
	allowed, err := try(filepath.Join(in, "a"))
	if err != nil {
		return err
	}
	escaped, err := try(filepath.Join(out, "a"))
	if err != nil {
		return err
	}
	if !allowed || escaped {
		return fmt.Errorf("%w: the check failed (inside allowed: %t, outside blocked: %t)", ErrNoSandbox, allowed, !escaped)
	}
	return nil
}
