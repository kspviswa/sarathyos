package jobs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// Output bounds. A job's output crosses a socket whose peer drops oversized
// frames, and lands in an append-only ledger, so both the frame and the total
// have a ceiling no template can raise.
const (
	// EventChunkBytes bounds one job.events frame.
	EventChunkBytes = 8 << 10
	// MaxStreamBytes bounds what one job may stream. Past it the child keeps
	// running and its output is drained, but only the tail is kept.
	MaxStreamBytes = 256 << 10
	// TailBytes bounds the captured tail the artifact carries.
	TailBytes = 16 << 10

	// flushInterval coalesces small writes: a child printing one byte at a time
	// must not become one frame per byte.
	flushInterval = 200 * time.Millisecond
	// killGrace bounds the wait for output pipes a stray descendant holds open.
	killGrace = 2 * time.Second
)

// Event kinds, from the job.events schema enum.
const (
	EventStdout = "stdout"
	EventStderr = "stderr"
	EventLog    = "log"
)

// How a run ended.
const (
	ReasonExited     = "exited"
	ReasonSignaled   = "signaled"
	ReasonTimeout    = "timeout"
	ReasonCanceled   = "canceled"
	ReasonSpawnError = "spawn_error"
)

// Command is one fully resolved spawn. It is built by Template.Build from
// validated arguments and never from a string a caller supplied.
type Command struct {
	Argv    []string
	Dir     string
	Env     []string
	Timeout time.Duration
	// Stdin is fed to the program. A coding agent's prompt goes here, where it can
	// not be mistaken for an option or show up in the process list.
	Stdin string
	// Sandbox confines the command. Nil runs it as an ordinary program.
	Sandbox *Sandbox
	// Secrets are values given to the program that must not come back in output.
	Secrets []string
}

// Event is one piece of streamed output.
type Event struct {
	Kind string
	Data string
}

// Result is the evidence a finished run leaves behind.
type Result struct {
	// ExitCode is the child's real status, or -1 when it never exited normally.
	ExitCode    int
	Reason      string
	Detail      string
	Tail        string
	OutputBytes int64
	Truncated   bool
	Duration    time.Duration
}

// envPassthrough is the complete set of variables a child inherits. It is an
// allowlist because the daemon's own environment may hold SC_CONTROL_TOKEN or an
// operator's API keys, and a denylist would leak the next one somebody adds.
var envPassthrough = []string{
	"PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TZ", "LANG", "LC_ALL", "LC_CTYPE",
}

// scrubbedEnv builds the child environment from the passthrough list plus the
// template's own fixed variables.
func scrubbedEnv(extra ...string) []string {
	env := make([]string, 0, len(envPassthrough)+len(extra))
	for _, name := range envPassthrough {
		v, ok := os.LookupEnv(name)
		if !ok {
			continue
		}
		if name == "PATH" {
			v = absolutePath(v)
		}
		env = append(env, name+"="+v)
	}
	return append(env, extra...)
}

// absolutePath drops relative PATH entries: the child runs inside the workspace,
// so "." would let a file in the repository stand in for a system binary.
func absolutePath(path string) string {
	var keep []string
	for _, dir := range filepath.SplitList(path) {
		if filepath.IsAbs(dir) {
			keep = append(keep, dir)
		}
	}
	return strings.Join(keep, string(filepath.ListSeparator))
}

// Run spawns c and blocks until it ends, streaming output through emit. emit is
// never called concurrently, and never after Run returns.
//
// The child leads its own process group and the group is killed as a unit, so a
// timeout or cancel cannot leave a grandchild running in the workspace.
func Run(ctx context.Context, c Command, emit func(Event)) Result {
	start := time.Now()
	if len(c.Argv) == 0 {
		return Result{ExitCode: -1, Reason: ReasonSpawnError, Detail: "empty argument vector"}
	}
	runCtx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	argv, env := c.Argv, c.Env
	if c.Sandbox != nil {
		b, err := confine(c)
		if err != nil {
			return Result{ExitCode: -1, Reason: ReasonSpawnError, Detail: err.Error(), Duration: time.Since(start)}
		}
		defer b.remove()
		argv, env = b.argv, b.env
	}
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.Dir = c.Dir
	cmd.Env = env
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return killGroup(cmd.Process.Pid) }
	cmd.WaitDelay = killGrace

	out := &collector{emit: emit}
	stdout, stderr := &stream{c: out, kind: EventStdout}, &stream{c: out, kind: EventStderr}
	hideOut, hideErr := &redactor{w: stdout, secrets: c.Secrets}, &redactor{w: stderr, secrets: c.Secrets}
	cmd.Stdout, cmd.Stderr = hideOut, hideErr

	if err := cmd.Start(); err != nil {
		res := Result{ExitCode: -1, Reason: ReasonSpawnError, Duration: time.Since(start)}
		switch {
		case ctx.Err() != nil:
			res.Reason, res.Detail = ReasonCanceled, "canceled before it started"
		case errors.Is(err, exec.ErrNotFound):
			res.Detail = fmt.Sprintf("%s is not installed on this node (not found on the daemon's PATH)", c.Argv[0])
		default:
			res.Detail = fmt.Sprintf("spawn %s: %v", c.Argv[0], err)
		}
		return res
	}

	stop := make(chan struct{})
	var ticking sync.WaitGroup
	ticking.Add(1)
	go func() {
		defer ticking.Done()
		t := time.NewTicker(flushInterval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				out.flush(false, stdout, stderr)
			}
		}
	}()

	_ = cmd.Wait() // The outcome is read from the contexts and ProcessState below.
	// Reap anything the child left in the background: the job is over, and
	// nothing may outlive it in the workspace.
	_ = killGroup(cmd.Process.Pid)
	close(stop)
	ticking.Wait()
	hideOut.finish()
	hideErr.finish()
	out.flush(true, stdout, stderr)

	res := Result{
		ExitCode:    cmd.ProcessState.ExitCode(),
		Reason:      ReasonExited,
		Tail:        strings.ToValidUTF8(string(out.tail), "\uFFFD"),
		OutputBytes: out.total,
		Truncated:   out.truncated,
		Duration:    time.Since(start),
	}
	res.Detail = fmt.Sprintf("exited with status %d", res.ExitCode)
	// A child that beat the kill and exited normally did finish; only a child
	// that died by signal is reported as timed out or canceled.
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		switch {
		case ctx.Err() != nil:
			res.Reason, res.Detail = ReasonCanceled, "canceled; process group killed"
		case runCtx.Err() != nil:
			res.Reason = ReasonTimeout
			res.Detail = fmt.Sprintf("timed out after %s; process group killed", c.Timeout)
		default:
			res.Reason = ReasonSignaled
			res.Detail = fmt.Sprintf("killed by signal %s", ws.Signal())
		}
	}
	return res
}

func killGroup(pgid int) error {
	err := syscall.Kill(-pgid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

// redactor replaces secret values in a program's output. It guards against a key
// that turns up in an error message, not against a program hiding one on purpose.
type redactor struct {
	w       io.Writer
	secrets []string
	held    []byte
}

func (r *redactor) Write(p []byte) (int, error) {
	if len(r.secrets) == 0 {
		return r.w.Write(p)
	}
	r.held = append(r.held, p...)
	for _, s := range r.secrets {
		r.held = bytes.ReplaceAll(r.held, []byte(s), []byte("[hidden]"))
	}
	// Keep back anything that could be the start of a secret cut in two.
	keep := 0
	for _, s := range r.secrets {
		for n := min(len(s)-1, len(r.held)); n > keep; n-- {
			if bytes.HasSuffix(r.held, []byte(s[:n])) {
				keep = n
			}
		}
	}
	n := len(r.held) - keep
	_, err := r.w.Write(r.held[:n])
	r.held = append(r.held[:0], r.held[n:]...)
	return len(p), err
}

func (r *redactor) finish() {
	if len(r.held) > 0 {
		_, _ = r.w.Write(r.held)
		r.held = nil
	}
}

// collector merges both output streams into one ordered event sequence, one
// budget and one tail.
type collector struct {
	mu        sync.Mutex
	emit      func(Event)
	tail      []byte
	total     int64
	streamed  int
	truncated bool
}

// stream is the io.Writer for one of the child's descriptors.
type stream struct {
	c    *collector
	kind string
	buf  []byte
}

func (s *stream) Write(p []byte) (int, error) {
	c := s.c
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total += int64(len(p))
	c.tail = append(c.tail, p...)
	if over := len(c.tail) - TailBytes; over > 0 {
		c.tail = append(c.tail[:0], c.tail[over:]...)
	}

	take := p
	if room := MaxStreamBytes - c.streamed; len(take) > room {
		take = take[:room]
	}
	c.streamed += len(take)
	s.buf = append(s.buf, take...)
	for len(s.buf) >= EventChunkBytes {
		s.send(wholeRunes(s.buf[:EventChunkBytes]))
	}
	if len(take) < len(p) && !c.truncated {
		c.truncated = true
		c.emit(Event{Kind: EventLog, Data: fmt.Sprintf(
			"output passed %d bytes; streaming stopped, the artifact keeps the tail", MaxStreamBytes)})
	}
	// Always claim the full write. A short count would break the child's pipe and
	// turn a chatty job into a failed one.
	return len(p), nil
}

// send emits the first n buffered bytes. Caller holds the collector lock.
func (s *stream) send(n int) {
	if n == 0 {
		return
	}
	s.c.emit(Event{Kind: s.kind, Data: strings.ToValidUTF8(string(s.buf[:n]), "\uFFFD")})
	s.buf = append(s.buf[:0], s.buf[n:]...)
}

func (c *collector) flush(final bool, streams ...*stream) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range streams {
		n := len(s.buf)
		if !final {
			n = wholeRunes(s.buf)
		}
		s.send(n)
	}
}

// wholeRunes returns how much of b can be sent without cutting a multi-byte
// character in half; the remainder waits for its next bytes.
func wholeRunes(b []byte) int {
	for i := 1; i < utf8.UTFMax && i <= len(b); i++ {
		if c := b[len(b)-i]; utf8.RuneStart(c) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return len(b) - i
			}
			break
		}
	}
	return len(b)
}
