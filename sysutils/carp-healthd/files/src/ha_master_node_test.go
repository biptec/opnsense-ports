package main

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestVerifiedWriterIdentity(t *testing.T) {
	h, p := haFixture(t, nil)
	h.hostname = func() (string, error) { return "Etna.host.example.", nil }
	const instance = "vlan2821-104"
	query := func(want int) string {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/ha-master?carp="+instance, nil)
		r.Host = "other.host.example"
		r.Header.Set("X-Carp-Node", "spoofed.host.example")
		h.ServeHTTP(w, r)
		node, term := w.Header().Get("X-Carp-Node"), w.Header().Get("X-Carp-Term")
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Carp-Health") != "go-v2" {
			t.Fatalf("status %d headers %v", w.Code, w.Header())
		}
		if want == 200 {
			if node != "etna.host.example" || len(term) != 64 || w.Body.String() != "master\n" {
				t.Fatalf("identity %q, term %q, body %q", node, term, w.Body.String())
			}
		} else if node != "" || term != "" || (p.current == "BACKUP") != (w.Header().Get("X-Carp-Owner") == "no") {
			t.Fatalf("unexpected failure headers %v", w.Header())
		}
		return term
	}
	query(503)
	haReady(t, h, instance)
	term := query(200)
	if err := os.WriteFile(h.epoch, []byte("syncChanged"), 0600); err != nil {
		t.Fatal(err)
	}
	haReady(t, h, instance)
	if query(200) != term {
		t.Fatal("ordinary writer lease changes must not change listener term")
	}
	p.current = "BACKUP"
	query(503)
	p.current = "MASTER"
	query(503)
	haReady(t, h, instance)
	if query(200) == term {
		t.Fatal("lost ownership must rotate the listener term")
	}
}

func TestInvalidNodeDoesNotBreakHAProxy(t *testing.T) {
	h, _ := haFixture(t, nil)
	haReady(t, h, "vlan2821-104")
	for _, name := range []string{"", "router", "-node.example", "a..example", "node.example\r\nX-Test: yes", "127.0.0.1", strings.Repeat("x", 64) + ".example"} {
		h.hostname = func() (string, error) { return name, nil }
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/ha-master?carp=vlan2821-104", nil))
		if w.Code != 200 || w.Header().Get("X-Carp-Node") != "" || w.Header().Get("X-Carp-Term") != "" {
			t.Fatalf("invalid node %q: %v", name, w.Header())
		}
	}
}
