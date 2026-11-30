package rusthound

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pwnflow/pwnflow/internal/ldaptransport"
)

const adwsHelpLine = "  -t, --transport <TRANSPORT>  Directory transport: ldap (default) or adws|soap (ADWS over TCP 9389) [default: ldap]"

// withoutLDAPS makes the DC reset the LDAPS handshake and answers the ADWS
// reachability check with adws.
func withoutLDAPS(t *testing.T, adws bool) {
	t.Helper()
	t.Cleanup(ldaptransport.SetLDAPSProbeForTest(func(context.Context, string) error {
		return errors.New("read tcp: connection reset by peer")
	}))
	previous := ldaptransport.TCPReachable
	ldaptransport.TCPReachable = func(_ context.Context, _, port string, _ time.Duration) bool { return adws && port == adwsPort }
	t.Cleanup(func() {
		ldaptransport.TCPReachable = previous
		lastTransport.Lock()
		lastTransport.byTarget = make(map[string]transport)
		lastTransport.Unlock()
	})
}

// runRecording runs the module against a stand-in that records its arguments.
func runRecording(t *testing.T, help string) ([]string, string, error) {
	t.Helper()
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	writeFakeRustHound(t, dir, help, "printf '%s\\n' \"$@\" > '"+argsFile+"'\nexit 0")
	t.Setenv("PATH", dir)
	runtime := authorizedRuntime()
	runtime.ResultsRoot = t.TempDir()
	var output bytes.Buffer
	err := (Module{}).Run(context.Background(), runtime, &output)
	data, _ := os.ReadFile(argsFile)
	if len(data) == 0 {
		return nil, output.String(), err
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n"), output.String(), err
}

func TestRustHoundUsesADWSWhenLDAPSIsNotServed(t *testing.T) {
	withoutLDAPS(t, true)
	args, output, err := runRecording(t, installedHelp+"\n"+adwsHelpLine)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-t adws") || strings.Contains(joined, "--ldaps") || !containsPair(args, "-p", "Sup3rSecret") {
		t.Fatalf("ADWS not selected: %q", joined)
	}
	if !strings.Contains(output, "LDAPS is not served") || !strings.Contains(output, "ADWS") {
		t.Fatalf("fallback not explained: %q", output)
	}
	if preview := (Module{}).CommandPreview(authorizedRuntime()); !strings.Contains(preview, "-t adws") {
		t.Fatalf("preview does not show the transport the run used: %s", preview)
	}
}

// Without ADWS the password must never go to a plain-LDAP simple bind; NTLM is
// reached through -H with the NT hash.
func TestRustHoundUsesNTLMHashWhenADWSIsUnavailable(t *testing.T) {
	withoutLDAPS(t, false)
	args, output, err := runRecording(t, installedHelp+"\n"+adwsHelpLine)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "--ldaps") || strings.Contains(joined, "adws") {
		t.Fatalf("unexpected transport: %q", joined)
	}
	if containsString(args, "-p") || strings.Contains(joined, "Sup3rSecret") {
		t.Fatalf("plain password passed for a 389 bind: %q", joined)
	}
	if !containsPair(args, "-H", ntHash("Sup3rSecret")) {
		t.Fatalf("NT hash not passed: %q", joined)
	}
	if strings.Contains(output, ntHash("Sup3rSecret")) {
		t.Fatalf("NT hash reached the output: %q", output)
	}
	if preview := (Module{}).CommandPreview(authorizedRuntime()); strings.Contains(preview, ntHash("Sup3rSecret")) || !strings.Contains(preview, "-H [REDACTED]") {
		t.Fatalf("preview exposes or hides the NTLM credential wrongly: %s", preview)
	}
}

func TestRustHoundRefusesSimpleBind(t *testing.T) {
	withoutLDAPS(t, false)
	help := strings.ReplaceAll(installedHelp, "-H, --hashes", "")
	args, _, err := runRecording(t, help)
	if err == nil || !strings.Contains(err.Error(), "clear text") {
		t.Fatalf("Run = %v; want a refusal", err)
	}
	if args != nil {
		t.Fatalf("collector ran: %#v", args)
	}
}

func TestNTHashMatchesKnownVector(t *testing.T) {
	if got := ntHash("password"); got != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatalf("ntHash = %s", got)
	}
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
