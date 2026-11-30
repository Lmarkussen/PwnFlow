package rusthound

import (
	"context"
	"os"
	"testing"

	"github.com/pwnflow/pwnflow/internal/ldaptransport"
)

// TestMain answers the LDAPS probe without the network: the domain controller
// "serves LDAPS" unless a test installs its own probe. A real handshake to a
// documentation address would only time out.
func TestMain(m *testing.M) {
	restore := ldaptransport.SetLDAPSProbeForTest(func(context.Context, string) error { return nil })
	code := m.Run()
	restore()
	os.Exit(code)
}
