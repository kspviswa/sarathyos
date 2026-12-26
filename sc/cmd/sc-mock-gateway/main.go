// Command sc-mock-gateway is a stand-in gateway for trying the client by hand
// (docs/PROTOCOL.md). It listens on this machine only and forgets everything
// when it stops.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"sarathyos/sc/internal/mockgateway"
	"sarathyos/sc/internal/protocol"
)

const help = `commands:
  nodes                                      who has connected, with pairing codes
  accept|reject|revoke <node>                what the dashboard's settings page will do
  tools <node>                               what a node offers, with full schemas
  call <node> <tool> <workspace|-> [json]    tool.call, for tools of kind "tool"
  job  <node> <tool> <workspace|-> [json]    job.submit, for tools of kind "job"
  cancel <node> <job id>
  rotate                                     replace the gateway key
  quit
`

func main() {
	port := flag.Int("port", 18790, "port on 127.0.0.1")
	flag.Parse()
	g, err := mockgateway.Start(fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		fmt.Fprintln(os.Stderr, "sc-mock-gateway:", err)
		os.Exit(1)
	}
	defer g.Close()
	fmt.Printf("listening on %s\n%s", g.URL(), help)
	go follow(g)

	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Fields(in.Text())
		if len(f) == 0 {
			continue
		}
		if f[0] == "quit" {
			return
		}
		if err := run(g, f, in.Text()); err != nil {
			fmt.Println("error:", err)
		}
	}
}

// follow prints what nodes send, leaving out heartbeats.
func follow(g *mockgateway.Gateway) {
	seen := 0
	for {
		g.Wait(time.Hour, func() bool { return len(g.Frames()) > seen })
		for _, f := range g.Frames()[seen:] {
			seen++
			if f.Type != protocol.TypeHeartbeat && f.Type != protocol.TypeCapabilityUpd {
				fmt.Printf("%s %s %s\n", f.Node, f.Type, f.Payload)
			}
		}
	}
}

func run(g *mockgateway.Gateway, f []string, line string) error {
	switch {
	case f[0] == "nodes":
		for _, n := range g.Nodes() {
			fmt.Printf("%s  %s  online=%v  code %s  %d tools\n", n.ID, n.Status, n.Online, n.Code, len(n.Tools))
		}
		return nil
	case f[0] == "rotate":
		return g.RotateKey()
	case len(f) == 2 && f[0] == "accept":
		return g.SetStatus(f[1], protocol.StatusAccepted)
	case len(f) == 2 && f[0] == "reject":
		return g.SetStatus(f[1], protocol.StatusRejected)
	case len(f) == 2 && f[0] == "revoke":
		return g.SetStatus(f[1], protocol.StatusRevoked)
	case len(f) == 2 && f[0] == "tools":
		n, _ := g.Node(f[1])
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(n.Tools)
	case len(f) == 3 && f[0] == "cancel":
		return g.Send(f[1], protocol.TypeJobCancel, protocol.JobCancelPayload{JobID: f[2]})
	case len(f) >= 4 && (f[0] == "call" || f[0] == "job"):
		args := map[string]any{}
		if i := strings.Index(line, "{"); i >= 0 {
			if err := json.Unmarshal([]byte(line[i:]), &args); err != nil {
				return err
			}
		}
		workspace := f[3]
		if workspace == "-" {
			workspace = ""
		}
		id := "manual-" + protocol.RandomToken(4)
		if f[0] == "call" {
			return g.Send(f[1], protocol.TypeToolCall, protocol.ToolCallPayload{
				CallID: id, Capability: f[2], Workspace: workspace, Arguments: args})
		}
		fmt.Println("job", id)
		return g.Send(f[1], protocol.TypeJobSubmit, protocol.JobSubmitPayload{
			JobID: id, Capability: f[2], Workspace: workspace, Arguments: args})
	}
	fmt.Print(help)
	return nil
}
