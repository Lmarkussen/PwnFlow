package certipy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/ldaptransport"
	"github.com/pwnflow/pwnflow/internal/runner"
)

// A DC without an LDAPS certificate resets the handshake. Certipy then runs over
// LDAP on 389 with its default NTLM login and LDAP signing, and is never told to
// skip signing or use a simple bind.
func TestRunUsesSignedLDAPWhenLDAPSIsNotServed(t *testing.T) {
	t.Cleanup(ldaptransport.SetLDAPSProbeForTest(func(context.Context, string) error {
		return errors.New("read tcp: connection reset by peer")
	}))
	installedExecutable(t)
	module := moduleFor(t, "certipy-adcs-enabled-templates")
	runtime := testRuntime(t)
	sink := &strings.Builder{}
	if err := module.Run(context.Background(), runtime, sink); err != nil {
		t.Fatalf("run failed: %v", err)
	}
	entries, err := os.ReadDir(module.ArtifactDirectory(runtime))
	if err != nil || len(entries) != 1 {
		t.Fatalf("run directory: %v %v", entries, err)
	}
	recorded, err := os.ReadFile(filepath.Join(module.ArtifactDirectory(runtime), entries[0].Name(), "certipy-args.txt"))
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(recorded)), "\n")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-ldap-scheme ldap -ldap-port 389") {
		t.Fatalf("signed LDAP fallback not used: %q", joined)
	}
	for _, forbidden := range []string{"ldaps", "636", "-no-ldap-signing", "-ldap-simple-auth"} {
		if contains(args, forbidden) {
			t.Fatalf("fallback passes %s: %q", forbidden, joined)
		}
	}
	if !strings.Contains(sink.String(), "LDAPS is not served") {
		t.Fatalf("fallback not explained: %q", sink.String())
	}
	if preview := module.CommandPreview(runtime); !strings.Contains(preview, "-ldap-scheme ldap -ldap-port 389") {
		t.Fatalf("preview does not show the fallback: %s", preview)
	}
}

// Certipy prints "[-] Got error" from its top-level handler and exits 0. The
// run collected nothing and must be recorded as failed, not completed.
func TestRunReportingGotErrorIsFailed(t *testing.T) {
	bin := t.TempDir()
	body := `case "$1" in
--version) echo 'Certipy v5.1.0 - by Oliver Lyak (ly4k)' ;;
--help) printf '%s\n' "` + certipyTopLevelHelp + `" ;;
find)
  if [ "$2" = "--help" ]; then printf '%s\n' "` + certipyFindHelp + `"; exit 0; fi
  echo 'Certipy v5.1.0 - by Oliver Lyak (ly4k)'
  echo '[-] Got error: socket ssl wrapping error: [Errno 104] Connection reset by peer'
  echo '[-] Use -debug to print a stacktrace'
  exit 0
  ;;
esac`
	if err := os.WriteFile(filepath.Join(bin, "certipy-ad"), []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	module := moduleFor(t, "certipy-adcs-vulnerable-templates")
	runtime := testRuntime(t)
	result := runner.Runner{Secrets: []string{runtime.Password}, BufferLimit: 4096}.Execute(context.Background(), module, runtime, runtime.ResultsRoot)
	if result.Status != "failed" {
		t.Fatalf("status = %s (err %v); want failed", result.Status, result.Err)
	}
	if result.Err == nil || !strings.Contains(result.Err.Error(), "Got error") {
		t.Fatalf("failure does not quote Certipy: %v", result.Err)
	}
}
