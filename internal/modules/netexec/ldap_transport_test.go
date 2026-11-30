package netexec

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/ldaptransport"
)

// fakeNetExec installs an explicit NetExec stand-in that records its arguments
// and prints output, then exits 0 like NetExec does after a failed connection.
func fakeNetExec(t *testing.T, output string) (argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	outputFile := filepath.Join(dir, "output")
	if err := os.WriteFile(outputFile, []byte(output), 0600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + argsFile + "'\ncat '" + outputFile + "'\nexit 0\n"
	nxc := filepath.Join(dir, "nxc")
	if err := os.WriteFile(nxc, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PWNFLOW_NETEXEC", nxc)
	ResetCapabilities()
	t.Cleanup(ResetCapabilities)
	return argsFile
}

func noLDAPS(t *testing.T) {
	t.Helper()
	t.Cleanup(ldaptransport.SetLDAPSProbeForTest(func(context.Context, string) error {
		return errors.New("read tcp: connection reset by peer")
	}))
}

func readArgs(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

const ldapLoginLine = "LDAP  192.0.2.10  389  DC01  [+] corp.example\\audituser:Sup3rSecret\n"

// A DC without an LDAPS certificate resets the handshake on 636. The LDAP
// registrations then drop `--port 636` so NetExec uses LDAP on 389 with NTLM,
// and the operator is told why.
func TestLDAPRegistrationFallsBackToPort389WhenLDAPSIsNotServed(t *testing.T) {
	noLDAPS(t)
	argsFile := fakeNetExec(t, ldapLoginLine)
	var sink bytes.Buffer
	if err := findModule(t, "domain-users").Run(context.Background(), testRuntime(), &sink); err != nil {
		t.Fatalf("Run: %v", err)
	}
	args := readArgs(t, argsFile)
	for _, argument := range args {
		if argument == "636" || argument == "--port" {
			t.Fatalf("LDAPS port passed although the DC serves no LDAPS: %#v", args)
		}
	}
	if args[0] != "ldap" || !containsString(args, "--users") {
		t.Fatalf("unexpected command: %#v", args)
	}
	if !strings.Contains(sink.String(), "LDAPS is not served") || !strings.Contains(sink.String(), "port 389") {
		t.Fatalf("fallback is not explained: %q", sink.String())
	}
	// The preview now matches the next run.
	if preview := findModule(t, "domain-users").CommandPreview(testRuntime()); strings.Contains(preview, "--port 636") {
		t.Fatalf("preview still shows LDAPS: %s", preview)
	}
}

func TestLDAPRegistrationKeepsLDAPSWhenServed(t *testing.T) {
	argsFile := fakeNetExec(t, ldapLoginLine)
	var sink bytes.Buffer
	if err := findModule(t, "domain-users").Run(context.Background(), testRuntime(), &sink); err != nil {
		t.Fatalf("Run: %v", err)
	}
	args := readArgs(t, argsFile)
	if len(args) < 2 || args[len(args)-2] != "--port" || args[len(args)-1] != "636" {
		t.Fatalf("LDAPS not selected: %#v", args)
	}
	if strings.Contains(sink.String(), "LDAPS is not served") {
		t.Fatalf("fallback note without a fallback: %q", sink.String())
	}
}

// SMB registrations never consult the LDAPS probe.
func TestSMBRegistrationIgnoresLDAPSProbe(t *testing.T) {
	noLDAPS(t)
	argsFile := fakeNetExec(t, "SMB  192.0.2.10  445  DC01  [+] corp.example\\audituser:Sup3rSecret\n")
	var sink bytes.Buffer
	if err := findModule(t, "smb-shares").Run(context.Background(), testRuntime(), &sink); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.Contains(sink.String(), "LDAPS") || readArgs(t, argsFile)[0] != "smb" {
		t.Fatalf("SMB run touched the LDAP transport: %q", sink.String())
	}
}

// NetExec exits 0 after a failed LDAPS connection and after an outdated
// workspace database stopped it; both runs collected nothing and must fail.
func TestNetExecRunFailsOnFatalOutputDespiteExitZero(t *testing.T) {
	for name, output := range map[string]string{
		"ldaps reset": "LDAP  192.0.2.10  636  192.0.2.10  [-] LDAPs connection to ldaps://192.0.2.10 failed - (104, 'ECONNRESET')\n" +
			"LDAP  192.0.2.10  636  192.0.2.10  [-] Even if the port is open, LDAPS may not be configured\n",
		"schema mismatch": "[-] Schema mismatch detected for table 'shares' in protocol 'SMB'\n" +
			"[-] This is probably because a newer version of nxc is being run on an old DB schema.\n",
	} {
		t.Run(name, func(t *testing.T) {
			fakeNetExec(t, output)
			var sink bytes.Buffer
			err := findModule(t, "domain-users").Run(context.Background(), testRuntime(), &sink)
			if err == nil || !strings.Contains(err.Error(), "exited 0 but reported a failure") {
				t.Fatalf("Run = %v; want a failure", err)
			}
			if strings.Contains(err.Error(), "Sup3rSecret") {
				t.Fatalf("error leaks the password: %v", err)
			}
		})
	}
}

// One unreachable host in a multi-host run is partial, not a failed run.
func TestNetExecRunWithAnySuccessfulLoginIsNotFailed(t *testing.T) {
	fakeNetExec(t, "LDAP  192.0.2.11  636  192.0.2.11  [-] LDAPs connection to ldaps://192.0.2.11 failed - (104, 'ECONNRESET')\n"+
		"LDAP  192.0.2.10  636  DC01  [+] corp.example\\audituser:Sup3rSecret\n")
	var sink bytes.Buffer
	if err := findModule(t, "domain-users").Run(context.Background(), testRuntime(), &sink); err != nil {
		t.Fatalf("Run = %v; want success", err)
	}
}

// `nxc <protocol> -L` prints the schema warning and exits 0. That must be
// reported as the workspace problem it is, not as a missing module.
func TestCapabilityReasonNamesWorkspaceSchemaMismatch(t *testing.T) {
	t.Setenv("NXC_PATH", "/tmp/pwnflow-netexec-home")
	installFakeNXC(t, `#!/bin/sh
case "$2" in
--help) echo "usage: nxc smb [-M MODULE] [-o OPTIONS] [-L]"; exit 0 ;;
-L) echo "[-] Schema mismatch detected for table 'shares' in protocol 'SMB'"; exit 0 ;;
esac
exit 0
`)
	module := findModule(t, "smb-gpp-password")
	module.RefreshDetails(context.Background(), testRuntime())
	reason := module.StatusReason(testRuntime())
	if !strings.Contains(reason, "older schema") || !strings.Contains(reason, "/tmp/pwnflow-netexec-home") {
		t.Fatalf("reason = %q", reason)
	}
	if strings.Contains(reason, "not advertised") {
		t.Fatalf("schema mismatch reported as a missing module: %q", reason)
	}
}

// The DC is named as the KDC, so Kerberos-based LDAP modules work from a host
// that does not use the domain's DNS. Anonymous and non-LDAP registrations do not
// get it.
func TestLDAPRegistrationsNameTheDomainControllerAsKDC(t *testing.T) {
	ResetCapabilities()
	args := findModule(t, "kerberoasting").CommandArgs(testRuntime())
	if !containsPair(args, "--kdcHost", testTarget) {
		t.Fatalf("kerberoasting lacks --kdcHost: %#v", args)
	}
	if args[len(args)-2] != "--port" || args[len(args)-1] != "636" {
		t.Fatalf("transport no longer last: %#v", args)
	}
	if containsString(findModule(t, "smb-shares").CommandArgs(testRuntime()), "--kdcHost") {
		t.Fatal("SMB registration got --kdcHost")
	}
	for _, module := range RegisteredModules() {
		entry := module.(Module)
		if entry.definition.AnonymousValue && containsString(entry.CommandArgs(testRuntime()), "--kdcHost") {
			t.Fatalf("anonymous %s got --kdcHost", entry.ID())
		}
	}
}

func TestKDCHostIsOmittedWhenTheBuildDoesNotDocumentIt(t *testing.T) {
	installFakeNXC(t, `#!/bin/sh
case "$1 $2" in
  "ldap --help") echo "--port PORT --users --kerberoasting KERBEROASTING"; exit 0 ;;
esac
exit 0
`)
	_, _ = Capabilities().lookup(context.Background(), findModule(t, "kerberoasting").Protocol())
	if args := findModule(t, "kerberoasting").CommandArgs(testRuntime()); containsString(args, "--kdcHost") {
		t.Fatalf("--kdcHost passed to a build that does not document it: %#v", args)
	}
}

// NetExec logs in over LDAP, cannot get the account's own ticket, and exits 0
// with no roasting done. The login line must not hide that.
func TestRoastingWithoutATicketIsFailedDespiteLogin(t *testing.T) {
	fakeNetExec(t, ldapLoginLine+
		"LDAP  192.0.2.10  389  DC01  [-] Some other OSError occurred: [Errno Connection error (CORP.EXAMPLE:88)] [Errno -2] Name or service not known\n"+
		"LDAP  192.0.2.10  389  DC01  [-] Error retrieving TGT for corp.example\\audituser from None\n")
	var sink bytes.Buffer
	err := findModule(t, "kerberoasting").Run(context.Background(), testRuntime(), &sink)
	if err == nil || !strings.Contains(err.Error(), "Error retrieving TGT") {
		t.Fatalf("Run = %v; want a failure", err)
	}
}

func containsPair(args []string, flag, value string) bool {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == flag && args[index+1] == value {
			return true
		}
	}
	return false
}
