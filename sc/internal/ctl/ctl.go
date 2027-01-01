// Package ctl is the owner's command line (docs/DESIGN.md section 3). It is a thin
// client of the daemon's control surface on 127.0.0.1, shared by `sc` and
// `scctl`. It never talks to the gateway.
package ctl

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
)

const defaultAddr = "127.0.0.1:17871"

// Commands is the help text for everything Run accepts.
const Commands = `Managing a running client (add --json for machine-readable output):

  status                                   link, health, what is waiting
  tools                                    every tool, on or off
  tools on <tool> [--workspace NAME]...    let the gateway use a tool
  tools ask|free <tool> [--workspace NAME]  ask you each time, or run without asking
  tools off <tool>
  folders                                  shared folders and what is excluded
  folders add <path> [--name NAME]         share a folder; no tool is on for it yet
  folders remove <name>                    stop sharing it
  folders exclude <path>                   keep a folder or file inside one out of reach
  folders include <path>                   undo that
  approvals                                requests waiting for you
  approve <id> [--for 8h | --always]       allow one, or also later ones like it
  deny <id>
  grants                                   tools that run without asking
  grant <tool> [--workspace NAME] (--for 8h | --always)
  revoke <grant id>
  jobs [state]                             commands run on this machine
  logs [N]                                 what was allowed and refused
  services                                 services declared in config.yaml
  rotate-key                               replace this node's key

  The client's address is 127.0.0.1:17871 unless --addr or SC_CONTROL_ADDR says otherwise.
`

type client struct {
	addr  string
	token string
	http  *http.Client
}

func newClient() (*client, error) {
	addr := os.Getenv("SC_CONTROL_ADDR")
	if addr == "" {
		addr = defaultAddr
	}
	if _, _, err := splitHostPort(addr); err != nil {
		return nil, err
	}
	return &client{
		addr:  addr,
		token: os.Getenv("SC_CONTROL_TOKEN"),
		http:  &http.Client{Timeout: 10 * time.Second},
	}, nil
}

func splitHostPort(addr string) (string, string, error) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return "", "", fmt.Errorf("control address %q must be host:port", addr)
	}
	return addr[:i], addr[i+1:], nil
}

// call performs one control-surface request.
func (c *client) call(method, path string, body any) (map[string]any, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "http://"+c.addr+path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf(
			"cannot reach the sc control surface at %s: %w\n"+
				"hint: is the daemon running ('sc run')? override with SC_CONTROL_ADDR",
			c.addr, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("control surface returned non-JSON: %w", err)
		}
	}
	if res.StatusCode != http.StatusOK {
		msg := res.Status
		if e, ok := out["error"].(string); ok && e != "" {
			msg = e
		}
		return nil, fmt.Errorf("%s %s: %s", method, path, msg)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

// Run executes one command. prog is the name used in messages.
func Run(prog string, args []string) error {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, Commands) }
	asJSON := fs.Bool("json", false, "print JSON")
	addr := fs.String("addr", "", "control surface address (default "+defaultAddr+")")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *addr != "" {
		os.Setenv("SC_CONTROL_ADDR", *addr)
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprint(os.Stderr, Commands)
		return errors.New("no command given")
	}
	c, err := newClient()
	if err != nil {
		return err
	}
	cmd, rest := rest[0], rest[1:]
	switch cmd {
	case "status":
		return cmdStatus(c, *asJSON)
	case "tools", "ls":
		return cmdTools(c, rest, *asJSON)
	case "folders":
		return cmdFolders(c, rest, *asJSON)
	case "approvals":
		return cmdApprovals(c, *asJSON)
	case "approve", "deny":
		return cmdDecide(c, cmd == "approve", rest)
	case "grants":
		return cmdGrants(c, *asJSON)
	case "grant":
		return cmdGrant(c, rest)
	case "revoke":
		if len(rest) != 1 {
			return errors.New("usage: revoke <grant id>")
		}
		return change(c, "/api/grants/revoke", map[string]any{"id": rest[0]}, "Revoked "+rest[0]+".")
	case "jobs":
		return cmdJobs(c, rest, *asJSON)
	case "logs", "log":
		return cmdLogs(c, rest, *asJSON)
	case "services":
		return cmdServices(c, *asJSON)
	case "unpair":
		return change(c, "/api/unpair", map[string]any{}, "Unpaired. Remove this node in the gateway's dashboard as well.")
	case "rotate-key":
		return change(c, "/api/rotate-key", map[string]any{}, "New key created. The gateway learns it as the client reconnects.")
	case "help":
		fmt.Print(Commands)
		return nil
	default:
		fmt.Fprint(os.Stderr, Commands)
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func change(c *client, path string, body map[string]any, done string) error {
	if _, err := c.call(http.MethodPost, path, body); err != nil {
		return err
	}
	fmt.Println(done)
	return nil
}

// list fetches path and returns the rows under key, or prints the raw answer.
func list(c *client, path, key string, asJSON bool) (rows []map[string]any, printed bool, err error) {
	res, err := c.call(http.MethodGet, path, nil)
	if err != nil {
		return nil, false, err
	}
	if asJSON {
		return nil, true, printJSON(res)
	}
	raw, _ := res[key].([]any)
	for _, r := range raw {
		if m, ok := r.(map[string]any); ok {
			rows = append(rows, m)
		}
	}
	return rows, false, nil
}

func newTable() *tabwriter.Writer { return tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0) }

func cmdStatus(c *client, asJSON bool) error {
	snap, err := c.call(http.MethodGet, "/api/status", nil)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(snap)
	}
	waiting, _ := snap["pending_approvals"].([]any)
	fmt.Printf("node            %s (%s)\n", orDash(snap["name"]), str(snap["node"]))
	fmt.Printf("version         %v on %v\n", snap["version"], snap["platform"])
	fmt.Printf("state           %v\n", snap["state"])
	fmt.Printf("gateway         %v\n", orDash(snap["gateway_url"]))
	fmt.Printf("tools on        %v\n", snap["tools_on"])
	fmt.Printf("waiting for you %d\n", len(waiting))
	fmt.Printf("running now     %v\n", snap["active_calls"])
	fmt.Printf("last heartbeat  %v\n", orDash(snap["last_heartbeat"]))
	if e := str(snap["last_error"]); e != "" {
		fmt.Printf("last error      %v\n", e)
	}
	fmt.Printf("local page      http://%v/\n", snap["control_addr"])
	return nil
}

func cmdTools(c *client, args []string, asJSON bool) error {
	if len(args) > 0 {
		return cmdSetTool(c, args)
	}
	res, err := c.call(http.MethodGet, "/api/tools", nil)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(res)
	}
	tw := newTable()
	fmt.Fprintln(tw, "TOOL\tSTATE\tASKS YOU\tWORKSPACES\tSOFTWARE\tWHAT IT DOES")
	tools, _ := res["tools"].([]any)
	for _, raw := range tools {
		t, _ := raw.(map[string]any)
		state := "off"
		switch {
		case str(t["missing"]) != "":
			state = str(t["missing"])
		case t["on"] == true:
			state = "on"
		}
		where := "(none needed)"
		if t["needs_workspace"] == true {
			where = orDash(strings.Join(stringsOf(t["workspaces"]), ","))
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", str(t["name"]), state, asks(t), where,
			orDash(strings.TrimSpace(str(t["software"])+" "+str(t["software_version"]))), str(t["title"]))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Printf("\nworkspaces: %s\n", orDash(strings.Join(stringsOf(res["workspaces"]), ", ")))
	for _, e := range stringsOf(res["errors"]) {
		fmt.Printf("left out: %s\n", e)
	}
	return nil
}

// asks sums up the owner's choices over the folders a tool is on in, or says what
// it would start with.
func asks(t map[string]any) string {
	modes, _ := t["modes"].(map[string]any)
	if len(modes) == 0 {
		return yesNo(t["risk"] == "ask")
	}
	free := []string{}
	for name, raw := range modes {
		if m, _ := raw.(map[string]any); m["mode"] == "free" {
			free = append(free, name)
		}
	}
	switch len(free) {
	case 0:
		return "yes"
	case len(modes):
		return "no"
	}
	sort.Strings(free)
	return "not in " + strings.Join(free, ",")
}

func cmdSetTool(c *client, args []string) error {
	usage := errors.New("usage: tools on <tool> [--workspace NAME]... | tools ask|free <tool> [--workspace NAME] | tools off <tool>")
	if len(args) >= 2 && (args[0] == "ask" || args[0] == "free") {
		fs := flag.NewFlagSet("tools "+args[0], flag.ContinueOnError)
		where := fs.String("workspace", "", "the name of a shared folder")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return usage
		}
		return change(c, "/api/tools/mode", map[string]any{"name": args[1], "workspace": *where, "mode": args[0]},
			args[1]+map[string]string{"ask": " now asks you each time.", "free": " now runs without asking."}[args[0]])
	}
	if len(args) < 2 || (args[0] != "on" && args[0] != "off") {
		return usage
	}
	on, name := args[0] == "on", args[1]
	fs := flag.NewFlagSet("tools "+args[0], flag.ContinueOnError)
	var workspaces stringList
	fs.Var(&workspaces, "workspace", "the name of a shared folder; repeat for several (default: all)")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	if fs.NArg() > 0 || (!on && len(workspaces) > 0) {
		return usage
	}
	return change(c, "/api/tools", map[string]any{"name": name, "on": on, "workspaces": []string(workspaces)},
		name+" is now "+args[0]+".")
}

func cmdFolders(c *client, args []string, asJSON bool) error {
	usage := errors.New("usage: folders [add <path> [--name NAME] | remove <name> | exclude <path> | include <path>]")
	if len(args) == 0 {
		return listFolders(c, asJSON)
	}
	if len(args) < 2 {
		return usage
	}
	target := args[1]
	path := target
	if !strings.HasPrefix(path, "~") {
		abs, err := filepath.Abs(path) // the client runs somewhere else
		if err != nil {
			return err
		}
		path = abs
	}
	if args[0] == "add" {
		fs := flag.NewFlagSet("folders add", flag.ContinueOnError)
		name := fs.String("name", "", "what the gateway calls it (default: made from the folder's name)")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return usage
		}
		return change(c, "/api/folders", map[string]any{"path": path, "name": *name},
			"Shared. No tool is on for it yet; see 'sc tools on'.")
	}
	if len(args) > 2 {
		return usage
	}
	switch args[0] {
	case "remove":
		return change(c, "/api/folders/remove", map[string]any{"name": target}, "No longer shared.")
	case "exclude":
		return change(c, "/api/folders/exclude", map[string]any{"path": path}, "Excluded.")
	case "include":
		return change(c, "/api/folders/include", map[string]any{"path": path}, "Included again.")
	}
	return usage
}

func listFolders(c *client, asJSON bool) error {
	rows, printed, err := list(c, "/api/folders", "folders", asJSON)
	if err != nil || printed {
		return err
	}
	if len(rows) == 0 {
		fmt.Println("No folder is shared. Add one with 'sc folders add <path>'.")
	}
	for _, f := range rows {
		note := ""
		if f["missing"] == true {
			note = "  (not found)"
		}
		fmt.Printf("%s  %s%s\n", str(f["name"]), str(f["path"]), note)
		excluded, _ := f["excluded"].([]any)
		for _, raw := range excluded {
			x, _ := raw.(map[string]any)
			fmt.Printf("    excluded: %s\n", str(x["name"]))
		}
	}
	return nil
}

func cmdApprovals(c *client, asJSON bool) error {
	rows, printed, err := list(c, "/api/approvals", "approvals", asJSON)
	if err != nil || printed {
		return err
	}
	if len(rows) == 0 {
		fmt.Println("Nothing is waiting for you.")
	}
	for _, a := range rows {
		fmt.Printf("%s  %s", str(a["id"]), str(a["tool"]))
		if w := str(a["workspace"]); w != "" {
			fmt.Printf("  in %s", w)
		}
		fmt.Printf("  (until %s)\n", str(a["expires_at"]))
		if cmd := stringsOf(a["command"]); len(cmd) > 0 {
			quoted := make([]string, len(cmd))
			for i, part := range cmd {
				quoted[i] = printable(part)
				if part == "" || strings.ContainsAny(part, " '\"") {
					quoted[i] = strconv.Quote(printable(part))
				}
			}
			fmt.Printf("    runs: %s\n", strings.Join(quoted, " "))
			if text, _ := a["stdin"].(string); text != "" {
				for i, line := range strings.Split(text, "\n") {
					label := "    told: "
					if i > 0 {
						label = "          "
					}
					fmt.Println(label + printable(line))
				}
			}
		} else if raw, err := json.Marshal(a["arguments"]); err == nil {
			fmt.Printf("    with: %s\n", printable(string(raw)))
		}
	}
	return nil
}

// lasting reads --for and --always.
func lasting(fs *flag.FlagSet) func(body map[string]any) {
	d := fs.Duration("for", 0, "also allow later requests like this one for this long, such as 8h")
	always := fs.Bool("always", false, "also allow every later request like this one, until revoked")
	return func(body map[string]any) {
		body["for_seconds"], body["always"], body["source"] = int64(*d/time.Second), *always, "cli"
	}
}

func cmdDecide(c *client, approve bool, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: approve <id> [--for 8h | --always], or deny <id>")
	}
	body := map[string]any{"id": args[0], "approve": approve}
	done := "Denied."
	if approve {
		fs := flag.NewFlagSet("approve", flag.ContinueOnError)
		fill := lasting(fs)
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		fill(body)
		done = "Approved."
	}
	return change(c, "/api/approvals/decide", body, done)
}

func cmdGrants(c *client, asJSON bool) error {
	rows, printed, err := list(c, "/api/grants", "grants", asJSON)
	if err != nil || printed {
		return err
	}
	if len(rows) == 0 {
		fmt.Println("No standing permissions. Tools marked 'asks you' ask every time.")
		return nil
	}
	tw := newTable()
	fmt.Fprintln(tw, "ID\tTOOL\tWORKSPACE\tSTATE\tEXPIRES")
	for _, g := range rows {
		expires := str(g["expires"])
		if expires == "" {
			expires = "never"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			str(g["id"]), str(g["tool"]), orDash(g["workspace"]), str(g["state"]), expires)
	}
	return tw.Flush()
}

func cmdGrant(c *client, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: grant <tool> [--workspace NAME] (--for 8h | --always)")
	}
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	workspace := fs.String("workspace", "", "the workspace it applies to")
	fill := lasting(fs)
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	body := map[string]any{"tool": args[0], "workspace": *workspace}
	fill(body)
	return change(c, "/api/grants", body, args[0]+" may now run without asking.")
}

func cmdJobs(c *client, args []string, asJSON bool) error {
	path := "/api/jobs"
	if len(args) == 1 {
		path += "?state=" + url.QueryEscape(args[0])
	}
	rows, printed, err := list(c, path, "jobs", asJSON)
	if err != nil || printed {
		return err
	}
	if len(rows) == 0 {
		fmt.Println("No jobs.")
		return nil
	}
	tw := newTable()
	fmt.Fprintln(tw, "JOB\tTOOL\tWORKSPACE\tSTATE\tMESSAGE")
	for _, j := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			str(j["id"]), str(j["tool"]), orDash(j["workspace"]), str(j["state"]), orDash(j["message"]))
	}
	return tw.Flush()
}

func cmdServices(c *client, asJSON bool) error {
	rows, printed, err := list(c, "/api/services", "services", asJSON)
	if err != nil || printed {
		return err
	}
	if len(rows) == 0 {
		fmt.Println("No services declared.")
	}
	for _, s := range rows {
		fmt.Printf("%s  %v  port %v\n", str(s["name"]), s["type"], s["port"])
	}
	return nil
}

func cmdLogs(c *client, args []string, asJSON bool) error {
	limit := 40
	if len(args) == 1 {
		n, err := strconv.Atoi(args[0])
		if err != nil || n <= 0 {
			return fmt.Errorf("log count %q must be a positive integer", args[0])
		}
		limit = n
	}
	res, err := c.call(http.MethodGet, fmt.Sprintf("/api/logs?limit=%d", limit), nil)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(res)
	}
	rows, _ := res["entries"].([]any)
	if len(rows) == 0 {
		fmt.Println("audit log is empty")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TS\tACTION\tOUTCOME\tSUBJECT\tDETAIL")
	for _, raw := range rows {
		e, _ := raw.(map[string]any)
		subject := firstNonEmpty(
			str(e["capability"]), str(e["job_id"]), str(e["node"]))
		fmt.Fprintf(tw, "%v\t%v\t%v\t%v\t%v\n",
			e["ts"], e["action"], e["outcome"], subject, orDash(e["detail"]))
	}
	return tw.Flush()
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func stringsOf(v any) []string {
	raw, _ := v.([]any)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func str(v any) string {
	s, _ := v.(string)
	return printable(s)
}

// printable neutralises terminal escapes and text-direction tricks. What the
// owner is asked to approve comes from the gateway, and it must not be able to
// redraw the question.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '\uFFFD'
	}, s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return "-"
}

func orDash(v any) string {
	if s := str(v); s != "" {
		return s
	}
	return "-"
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
