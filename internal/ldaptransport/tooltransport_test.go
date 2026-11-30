package ldaptransport

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
)

// A listener that accepts and immediately closes is what a DC without an LDAPS
// certificate looks like on 636.
func TestProbeLDAPSAgainstRealListeners(t *testing.T) {
	ResetLDAPSProbes()
	t.Cleanup(ResetLDAPSProbes)

	reset, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer reset.Close()
	go func() {
		for {
			conn, err := reset.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	_, resetPort, _ := net.SplitHostPort(reset.Addr().String())
	status := ProbeLDAPS(context.Background(), "127.0.0.1", Options{Ports: map[Transport]string{LDAPS: resetPort}})
	if status.Served || status.Detail == "" || status.Endpoint != "127.0.0.1:"+resetPort {
		t.Fatalf("reset listener reported as %#v", status)
	}

	server := httptest.NewUnstartedServer(nil)
	server.TLS = &tls.Config{}
	server.StartTLS()
	defer server.Close()
	_, tlsPort, _ := net.SplitHostPort(server.Listener.Addr().String())
	if status := ProbeLDAPS(context.Background(), "127.0.0.1", Options{Ports: map[Transport]string{LDAPS: tlsPort}}); !status.Served {
		t.Fatalf("TLS listener reported as %#v", status)
	}
}

func TestProbeLDAPSCachesPerEndpointButNotCancellation(t *testing.T) {
	calls := 0
	restore := SetLDAPSProbeForTest(func(context.Context, string) error {
		calls++
		return errors.New("read tcp: connection reset by peer")
	})
	defer restore()
	if _, ok := CachedLDAPS("192.0.2.10", Options{}); ok {
		t.Fatal("cache not empty")
	}
	first := ProbeLDAPS(context.Background(), "192.0.2.10", Options{})
	second := ProbeLDAPS(context.Background(), "192.0.2.10", Options{})
	if first.Served || second.Served || calls != 1 {
		t.Fatalf("probe not cached: calls=%d %#v %#v", calls, first, second)
	}
	if !strings.Contains(first.Detail, "no certificate") {
		t.Fatalf("detail = %q", first.Detail)
	}
	if cached, ok := CachedLDAPS("192.0.2.10", Options{}); !ok || cached.Served {
		t.Fatalf("cached = %#v %v", cached, ok)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if status := ProbeLDAPS(ctx, "192.0.2.11", Options{}); !status.Served {
		t.Fatalf("a cancelled probe must not report LDAPS as missing: %#v", status)
	}
	if _, ok := CachedLDAPS("192.0.2.11", Options{}); ok {
		t.Fatal("a cancelled probe was cached")
	}
	note := first.Note("ToolX", "fallback Y")
	if !strings.Contains(note, "192.0.2.10:636") || !strings.Contains(note, "ToolX uses fallback Y") {
		t.Fatalf("note = %q", note)
	}
}
