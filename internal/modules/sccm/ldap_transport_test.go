package sccm

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/ldaptransport"
)

func withoutLDAPS(t *testing.T) {
	t.Helper()
	t.Cleanup(ldaptransport.SetLDAPSProbeForTest(func(context.Context, string) error {
		return errors.New("read tcp: connection reset by peer")
	}))
}

// A DC without an LDAPS certificate: find runs over LDAP on 389 with NTLM and
// LDAP signing instead of -ldaps.
func TestSCCMHunterUsesSignedLDAPWhenLDAPSIsNotServed(t *testing.T) {
	withoutLDAPS(t)
	body := `case "$1" in
--help) echo "Commands: find show"; exit 0 ;;
find) if [ "$2" = "--help" ]; then echo "-u -p -d -dc-ip -ldaps -signing"; exit 0; fi; echo "[-] System Management Container not found."; exit 0 ;;
show) echo "Management Points Table"; echo "+----------+"; echo "| Hostname |"; echo "+----------+"; exit 0 ;;
esac
exit 1`
	_, recordPath := toolLayout(t, "sccmhunter", "sccmhunter.py", body)
	dependencyCacheTTL = 0
	var output strings.Builder
	if err := (SCCMHunter{Resolver: fakeResolver{}}).Run(context.Background(), testRuntime(t, &fakeStore{}), &output); err != nil {
		t.Fatalf("discovery failed: %v", err)
	}
	invocations := moduleInvocations(readInvocations(t, recordPath))
	if len(invocations) == 0 || !strings.HasPrefix(invocations[0], "sccmhunter.py find ") {
		t.Fatalf("no find invocation: %#v", invocations)
	}
	find := invocations[0]
	if strings.Contains(find, "-ldaps") || !strings.HasSuffix(find, " -signing") {
		t.Fatalf("find did not use signed LDAP: %s", find)
	}
	if !strings.Contains(output.String(), "LDAPS is not served") {
		t.Fatalf("fallback not explained: %q", output.String())
	}
}

// SCCMhunter reports a failed LDAP connection and exits 0. The empty database
// must not read as "no SCCM infrastructure": the run fails and records nothing.
func TestSCCMHunterConnectionErrorWithExitZeroIsFailed(t *testing.T) {
	body := `case "$1" in
--help) echo "Commands: find show"; echo "-u -p -d -dc-ip -ldaps"; exit 0 ;;
find) echo "[10:26:12] INFO     Error connecting to LDAP server"; echo "[10:26:12] INFO     socket ssl wrapping error: [Errno 104] Connection reset by peer"; exit 0 ;;
show) echo "Management Points Table"; exit 0 ;;
esac
exit 1`
	toolLayout(t, "sccmhunter", "sccmhunter.py", body)
	dependencyCacheTTL = 0
	store := &fakeStore{}
	err := (SCCMHunter{Resolver: fakeResolver{}}).Run(context.Background(), testRuntime(t, store), &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "Error connecting to LDAP server") {
		t.Fatalf("Run = %v; want the connection failure", err)
	}
	if store.writes != 0 {
		t.Fatal("a failed discovery recorded endpoints")
	}
}
