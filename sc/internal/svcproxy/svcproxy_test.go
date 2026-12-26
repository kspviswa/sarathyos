package svcproxy

import (
	"fmt"
	"net"
	"testing"
)

func TestDeclareValidates(t *testing.T) {
	r := New()
	cases := map[string]Descriptor{
		"no name":      {Port: 1, Type: TypeHTTP},
		"bad port":     {Name: "x", Port: 70000, Type: TypeHTTP},
		"bad type":     {Name: "x", Port: 1, Type: "carrier-pigeon"},
		"name w/ path": {Name: "a/b", Port: 1, Type: TypeHTTP},
	}
	for label, d := range cases {
		if err := r.Declare(d); err == nil {
			t.Errorf("%s: expected rejection", label)
		}
	}
}

func TestExposeRequiresDeclaration(t *testing.T) {
	r := New()
	if _, err := r.Expose("searxng"); err == nil {
		t.Fatal("the gateway must not be able to invent a node-local service")
	}
	if err := r.Declare(Descriptor{Name: "searxng", Port: 8888, Type: TypeHTTP}); err != nil {
		t.Fatal(err)
	}
	d, err := r.Expose("searxng")
	if err != nil {
		t.Fatal(err)
	}
	if !d.Registered {
		t.Fatal("an exposed service must be marked registered")
	}
	if len(r.Exposed()) != 1 {
		t.Fatalf("exposed = %v", r.Exposed())
	}
	if len(r.Known()) != 1 {
		t.Fatalf("known = %v", r.Known())
	}
}

func TestUnexpose(t *testing.T) {
	r := New()
	_ = r.Declare(Descriptor{Name: "s", Port: 1, Type: TypeHTTP})
	if _, err := r.Expose("s"); err != nil {
		t.Fatal(err)
	}
	if err := r.Unexpose("s"); err != nil {
		t.Fatal(err)
	}
	if len(r.Exposed()) != 0 {
		t.Fatal("service should no longer be exposed")
	}
	if len(r.Known()) != 1 {
		t.Fatal("unexposing must not forget the declaration")
	}
	if err := r.Unexpose("s"); err == nil {
		t.Fatal("unexposing twice must report an error")
	}
}

// freePort returns a loopback port that nothing is listening on: bind :0, read
// the port the kernel chose, close it. Hard-coding a port (8888 was the original
// value) made this test fail on any host that happened to run a service there —
// searxng on 8888 is the normal case on a Sarathy node.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return port
}

func TestProxyPlanOnlyForExposedServices(t *testing.T) {
	port := freePort(t)
	r := New()
	_ = r.Declare(Descriptor{Name: "s", Port: port, Type: TypeHTTP})
	if _, err := r.ProxyPlan("s", "/search"); err == nil {
		t.Fatal("an unexposed service must not be proxied")
	}
	if _, err := r.Expose("s"); err != nil {
		t.Fatal(err)
	}
	plan, err := r.ProxyPlan("s", "/search")
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("http://127.0.0.1:%d/search", port)
	if plan["endpoint"] != want {
		t.Fatalf("plan = %v, want endpoint %q", plan, want)
	}
	// Nothing is listening on the port we just released, so readiness must be
	// reported false.
	if plan["ready"] != false {
		t.Fatalf("ready = %v", plan["ready"])
	}
}

func TestDescriptorDefaultsToLoopback(t *testing.T) {
	r := New()
	_ = r.Declare(Descriptor{Name: "s", Port: 1, Type: TypeMCP})
	d, _ := r.Get("s")
	if d.Host != "127.0.0.1" {
		t.Fatalf("host = %q, want loopback", d.Host)
	}
	if d.Address() != "127.0.0.1:1" {
		t.Fatalf("address = %q", d.Address())
	}
}

func TestKnownAndExposedAreSorted(t *testing.T) {
	r := New()
	for _, n := range []string{"zeta", "alpha", "mu"} {
		_ = r.Declare(Descriptor{Name: n, Port: 1, Type: TypeHTTP})
		_, _ = r.Expose(n)
	}
	list := r.Exposed()
	if len(list) != 3 || list[0].Name != "alpha" || list[2].Name != "zeta" {
		t.Fatalf("exposed order = %v", list)
	}
}
