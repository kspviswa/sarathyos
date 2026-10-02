// Command scctl is the SC's terminal management surface (spec section 8.4).
//
// It is a thin client over the same local control surface the shell UI uses, and
// it goes through the same allowlist/grant engine the gateway's tool calls do —
// it is a management UI, not a backdoor. It never talks to the gateway and it
// never holds a gateway credential.
//
//	scctl status                      daemon health, link state, last heartbeat
//	scctl ls                          capabilities + state + risk class
//	scctl allowlist [add|rm] ...      per-node allowlist with scopes
//	scctl grant ls|add|revoke         capability-bound elevation
//	scctl jobs                        local job table
//	scctl svc ls|register|unregister  node-local services
//	scctl logs                        tail the local audit log
//	scctl pair                        begin pairing with the gateway
//	scctl unpair                      drop the stored pairing credential
//	scctl version
//
// Global flag: --json for machine-readable output.
package main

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
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

const defaultAddr = "127.0.0.1:17871"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "scctl: %v\n", err)
		os.Exit(1)
	}
}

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

func run(args []string) error {
	fs := flag.NewFlagSet("scctl", flag.ContinueOnError)
	fs.Usage = func() { usage(os.Stderr) }
	asJSON := fs.Bool("json", false, "emit JSON instead of a table")
	addr := fs.String("addr", "", "control surface address (default "+defaultAddr+")")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *addr != "" {
		os.Setenv("SC_CONTROL_ADDR", *addr)
	}
	rest := fs.Args()
	if len(rest) == 0 {
		usage(os.Stderr)
		return errors.New("no command given")
	}

	c, err := newClient()
	if err != nil {
		return err
	}

	switch rest[0] {
	case "status":
		return cmdStatus(c, *asJSON)
	case "ls", "capabilities":
		return cmdLs(c, *asJSON)
	case "allowlist":
		return cmdAllowlist(c, rest[1:], *asJSON)
	case "grant", "grants":
		return cmdGrant(c, rest[1:], *asJSON)
	case "jobs":
		return cmdJobs(c, rest[1:], *asJSON)
	case "svc", "services":
		return cmdSvc(c, rest[1:], *asJSON)
	case "logs", "log":
		return cmdLogs(c, rest[1:], *asJSON)
	case "pair":
		return cmdPair(c)
	case "unpair":
		return cmdUnpair(c)
	case "version":
		return cmdVersion(c, *asJSON)
	case "help", "-h", "--help":
		usage(os.Stdout)
		return nil
	default:
		usage(os.Stderr)
		return fmt.Errorf("unknown command %q", rest[0])
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `scctl — manage the local Sarathy Client daemon

usage: scctl [--json] [--addr host:port] <command>

commands:
  status                          daemon health, gateway link, last heartbeat
  ls                              capabilities + state + risk class
  allowlist                       show the allowlist and its scopes
  allowlist add <cap> --scope P   allowlist a capability (narrowing only)
  allowlist rm <cap>              remove an allowlist row
  grant ls                        list grants
  grant add <cap> --mode M [--scope P] [--ttl N]
  grant revoke <id>               revoke a grant
  jobs [state]                    local job table
  svc ls                          node-local services
  svc register <name>             expose a declared service to the gateway
  svc unregister <name>           stop exposing it
  logs [N]                        tail the local audit log
  pair                            begin pairing with the gateway
  unpair                          drop the stored pairing credential
  version                         build and schema versions

grant modes: one | session | task | time (needs --ttl) | perpetual

scctl talks only to the daemon on 127.0.0.1 and never to the gateway.
`)
}

// ----------------------------------------------------------------- subcommands

func cmdVersion(c *client, asJSON bool) error {
	health, err := c.call(http.MethodGet, "/api/health", nil)
	if err != nil {
		return err
	}
	snap, err := c.call(http.MethodGet, "/api/status", nil)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(map[string]any{
			"daemon":           health,
			"node":             snap["node"],
			"sc_version":       snap["version"],
			"protocol":         snap["protocol_version"],
			"registry_version": snap["registry_version"],
		})
	}
	fmt.Printf("sc daemon  %v\n", health["version"])
	fmt.Printf("sc build   %v\n", snap["version"])
	fmt.Printf("envelope   v%v\n", snap["protocol_version"])
	return nil
}

func cmdStatus(c *client, asJSON bool) error {
	snap, err := c.call(http.MethodGet, "/api/status", nil)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(snap)
	}
	fmt.Printf("node            %v  (%v)\n", snap["name"], snap["node"])
	fmt.Printf("build           %v on %v\n", snap["version"], snap["platform"])
	fmt.Printf("state           %v\n", snap["state"])
	fmt.Printf("gateway         %v  (%v)\n", snap["gateway_url"], linkWord(snap))
	fmt.Printf("paired          %v at %v\n", yesNo(snap["paired"]), orDash(snap["paired_at"]))
	interval := "?"
	if v, ok := snap["heartbeat_interval_s"]; ok {
		interval = fmt.Sprintf("%vs", v)
	}
	fmt.Printf("heartbeat       %v (every %s)\n", orDash(snap["last_heartbeat"]), interval)
	fmt.Printf("last frame in   %v\n", orDash(snap["last_recv"]))
	fmt.Printf("last frame out  %v\n", orDash(snap["last_send"]))
	fmt.Printf("uptime          %vs\n", snap["uptime_s"])
	fmt.Printf("active calls    %v\n", snap["active_calls"])
	fmt.Printf("caps hash       %v\n", snap["capabilities_hash"])
	if e, ok := snap["last_error"].(string); ok && e != "" {
		fmt.Printf("last error      %v\n", e)
	}
	if pol, ok := snap["policy"].(map[string]any); ok {
		fmt.Printf("policy          %v allowlisted · %v/%v grants active\n",
			pol["allowlist"], pol["grants_active"], pol["grants"])
	}
	if ctl, ok := snap["control_addr"].(string); ok {
		fmt.Printf("shell ui        http://%v/\n", ctl)
	}
	return nil
}

func linkWord(snap map[string]any) string {
	if b, _ := snap["connected"].(bool); b {
		return "connected"
	}
	return "link down"
}

func cmdLs(c *client, asJSON bool) error {
	res, err := c.call(http.MethodGet, "/api/capabilities", nil)
	if err != nil {
		return err
	}
	caps, _ := res["capabilities"].([]any)
	if asJSON {
		return printJSON(res)
	}
	if len(caps) == 0 {
		fmt.Println("no capabilities registered")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CAPABILITY\tVERSION\tKIND\tRISK\tSTATE\tSCOPES")
	for _, raw := range caps {
		cap, _ := raw.(map[string]any)
		scopes := strings.Join(stringsOf(cap["scopes"]), ", ")
		if scopes == "" {
			scopes = "-"
		}
		fmt.Fprintf(tw, "%v\t%v\t%v\t%v\t%v\t%s\n",
			cap["name"], cap["version"], cap["kind"], cap["risk"], cap["state"], scopes)
	}
	return tw.Flush()
}

func cmdAllowlist(c *client, args []string, asJSON bool) error {
	if len(args) == 0 {
		res, err := c.call(http.MethodGet, "/api/allowlist", nil)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(res)
		}
		rows, _ := res["allowlist"].([]any)
		if len(rows) == 0 {
			fmt.Println("allowlist is empty — nothing is allowed on this node yet")
			fmt.Println("hint: scctl allowlist add files.read --scope ~/ws")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "CAPABILITY\tSCOPES\tSTATE\tSOURCE\tADDED")
		for _, raw := range rows {
			row, _ := raw.(map[string]any)
			scopes := strings.Join(stringsOf(row["scopes"]), ", ")
			if scopes == "" {
				scopes = "(any)"
			}
			fmt.Fprintf(tw, "%v\t%s\t%v\t%v\t%v\n",
				row["capability"], scopes, row["enabled"], row["source"], orDash(row["added_at"]))
		}
		return tw.Flush()
	}

	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("allowlist add", flag.ContinueOnError)
		var scopes stringList
		fs.Var(&scopes, "scope", "scope path (repeatable)")
		note := fs.String("note", "", "free-text note recorded in the audit log")
		disable := fs.Bool("disable", false, "add the row but leave it disabled")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: scctl allowlist add <capability> [--scope P]...")
		}
		body := map[string]any{
			"capability": fs.Arg(0),
			"scopes":     []string(scopes),
			"enabled":    !*disable,
			"note":       *note,
		}
		if _, err := c.call(http.MethodPost, "/api/allowlist", body); err != nil {
			return err
		}
		fmt.Printf("allowlisted %v (scopes: %s)\n", fs.Arg(0), orAny(scopes))
		return nil
	case "rm", "remove":
		if len(args) != 2 {
			return errors.New("usage: scctl allowlist rm <capability>")
		}
		if _, err := c.call(http.MethodPost, "/api/allowlist/remove",
			map[string]any{"capability": args[1]}); err != nil {
			return err
		}
		fmt.Printf("removed %v from the allowlist\n", args[1])
		return nil
	default:
		return fmt.Errorf("unknown allowlist subcommand %q (want add, rm)", args[0])
	}
}

func cmdGrant(c *client, args []string, asJSON bool) error {
	if len(args) == 0 {
		args = []string{"ls"}
	}
	switch args[0] {
	case "ls", "list":
		res, err := c.call(http.MethodGet, "/api/grants", nil)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(res)
		}
		grants, _ := res["grants"].([]any)
		if len(grants) == 0 {
			fmt.Println("no grants — un-granted 'ask' capabilities will raise an approval request")
			return nil
		}
		now := time.Now()
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tCAPABILITY\tMODE\tSCOPE\tSTATE\tSOURCE")
		for _, raw := range grants {
			g, _ := raw.(map[string]any)
			scope := "(any)"
			if s, ok := g["scope"].(string); ok && s != "" {
				scope = s
			}
			fmt.Fprintf(tw, "%v\t%v\t%v\t%v\t%v\t%v\n",
				g["id"], g["capability"], g["mode"], scope,
				grantState(g, now), g["source"])
		}
		return tw.Flush()

	case "add":
		fs := flag.NewFlagSet("grant add", flag.ContinueOnError)
		scope := fs.String("scope", "", "narrow the grant to this scope")
		mode := fs.String("mode", "perpetual", "one|session|task|time|perpetual")
		ttl := fs.Int("ttl", 0, "seconds, required for --mode time")
		note := fs.String("note", "", "free-text note recorded in the audit log")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: scctl grant add <capability> [--mode M] [--scope P] [--ttl N]")
		}
		body := map[string]any{"capability": fs.Arg(0), "mode": *mode, "source": "cli", "note": *note}
		if *scope != "" {
			body["scope"] = *scope
		}
		if *ttl > 0 {
			body["ttl"] = *ttl
		}
		res, err := c.call(http.MethodPost, "/api/grants", body)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(res)
		}
		g, _ := res["grant"].(map[string]any)
		fmt.Printf("created grant %v for %v (mode=%v)\n", g["id"], g["capability"], g["mode"])
		return nil

	case "revoke":
		if len(args) != 2 {
			return errors.New("usage: scctl grant revoke <id>")
		}
		if _, err := c.call(http.MethodPost, "/api/grants/revoke",
			map[string]any{"id": args[1]}); err != nil {
			return err
		}
		fmt.Printf("revoked grant %v\n", args[1])
		return nil

	default:
		return fmt.Errorf("unknown grant subcommand %q (want ls, add, revoke)", args[0])
	}
}

func grantState(g map[string]any, now time.Time) string {
	if b, _ := g["revoked"].(bool); b {
		return "revoked"
	}
	if s, ok := g["expires"].(string); ok && s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil && !t.After(now) {
			return "expired"
		}
	}
	return "active"
}

func cmdJobs(c *client, args []string, asJSON bool) error {
	path := "/api/jobs"
	if len(args) == 1 {
		path += "?state=" + url.QueryEscape(args[0])
	}
	res, err := c.call(http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(res)
	}
	rows, _ := res["jobs"].([]any)
	if types, ok := res["types"].(map[string]any); ok && len(rows) == 0 {
		names := make([]string, 0, len(types))
		for k := range types {
			names = append(names, k)
		}
		fmt.Printf("no local jobs. registered job types: %s\n", strings.Join(names, ", "))
		return nil
	}
	if len(rows) == 0 {
		fmt.Println("no local jobs")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "JOB\tTYPE\tSTATE\t%\tWORKSPACE\tMESSAGE")
	for _, raw := range rows {
		j, _ := raw.(map[string]any)
		fmt.Fprintf(tw, "%v\t%v\t%v\t%v\t%v\t%v\n",
			j["id"], j["type"], j["state"], j["progress"],
			orDash(j["workspace"]), orDash(j["message"]))
	}
	return tw.Flush()
}

func cmdSvc(c *client, args []string, asJSON bool) error {
	if len(args) == 0 {
		args = []string{"ls"}
	}
	switch args[0] {
	case "ls", "list":
		res, err := c.call(http.MethodGet, "/api/services", nil)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(res)
		}
		rows, _ := res["services"].([]any)
		if len(rows) == 0 {
			fmt.Println("no node-local services declared (add services: to config.yaml)")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tTYPE\tPORT\tEXPOSED\tLISTENING")
		for _, raw := range rows {
			s, _ := raw.(map[string]any)
			fmt.Fprintf(tw, "%v\t%v\t%v\t%v\t%v\n",
				s["name"], s["type"], s["port"],
				yesNo(s["registered"]), yesNo(s["running"]))
		}
		return tw.Flush()
	case "register", "expose":
		if len(args) != 2 {
			return errors.New("usage: scctl svc register <name>")
		}
		res, err := c.call(http.MethodPost, "/api/scope", map[string]any{
			"capability": "svc.register", "arguments": map[string]any{"name": args[1]},
		})
		_ = res
		if err != nil {
			return err
		}
		fmt.Printf("exposed %v to the gateway\n", args[1])
		return nil
	case "unregister":
		if len(args) != 2 {
			return errors.New("usage: scctl svc unregister <name>")
		}
		fmt.Printf("note: svc.unregister arrives from the gateway in a later phase\n")
		fmt.Printf("hint: remove the service from config.yaml and restart, or POST svc.register with a null schema\n")
		return nil
	default:
		return fmt.Errorf("unknown svc subcommand %q (want ls, register, unregister)", args[0])
	}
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

func cmdPair(c *client) error {
	if _, err := c.call(http.MethodPost, "/api/pair", map[string]any{}); err != nil {
		return err
	}
	fmt.Println("pair.request raised — watch the gateway for pair.confirm")
	return nil
}

func cmdUnpair(c *client) error {
	if _, err := c.call(http.MethodPost, "/api/unpair", map[string]any{}); err != nil {
		return err
	}
	fmt.Println("pairing credential removed from the local keyring")
	return nil
}

// ------------------------------------------------------------------- helpers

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
	return s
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
	s, ok := v.(string)
	if !ok || s == "" {
		return "-"
	}
	return s
}

func orAny(scopes []string) string {
	if len(scopes) == 0 {
		return "(any)"
	}
	return strings.Join(scopes, ", ")
}

func yesNo(v any) string {
	if b, _ := v.(bool); b {
		return "yes"
	}
	return "no"
}
