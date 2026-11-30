package rusthound

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/pwnflow/pwnflow/internal/ldaptransport"
	"github.com/pwnflow/pwnflow/internal/modules"
	"golang.org/x/crypto/md4" //nolint:staticcheck // NTLM's NT hash is MD4 by definition.
)

// transport is how one RustHound-CE run reaches the directory.
//
// LDAPS is preferred. A domain controller without an LDAPS certificate resets
// the TLS handshake, and RustHound-CE would collect nothing, so the run falls
// back - in this order - to ADWS (TCP 9389, NTLM over the Net.TCP binding) and
// to LDAP on 389 authenticated with NTLM. RustHound-CE's plain-LDAP password
// login is a simple bind that puts the password on the wire in clear text; it
// is never used. NTLM is reached through -H with the NT hash derived from the
// password, which is the only NTLM entry point the CLI offers.
type transport int

const (
	transportLDAPS transport = iota
	transportADWS
	transportNTLM
	transportKerberos
)

const adwsPort = "9389"

// transportFallbackNote completes the Transport line in Module Information.
const transportFallbackNote = "; when the DC serves no LDAPS: ADWS (TCP 9389), else NTLM on 389 - never a clear-text simple bind"

func (t transport) String() string {
	switch t {
	case transportADWS:
		return "ADWS (TCP " + adwsPort + ", NTLM)"
	case transportNTLM:
		return "LDAP on port 389 with NTLM (NT hash derived from the password; no simple bind)"
	case transportKerberos:
		return "LDAP on port 389 with Kerberos (ticket cache)"
	}
	return "LDAPS"
}

// lastTransport remembers the transport the latest run used per target, so the
// preview shows the command the next run is expected to execute.
var lastTransport = struct {
	sync.Mutex
	byTarget map[string]transport
}{byTarget: make(map[string]transport)}

func previewTransport(runtime *modules.Runtime) transport {
	if status, ok := ldaptransport.CachedLDAPS(runtime.Target, runtime.LDAPOptions); !ok || status.Served {
		return transportLDAPS
	}
	lastTransport.Lock()
	defer lastTransport.Unlock()
	return lastTransport.byTarget[strings.TrimSpace(runtime.Target)]
}

// helpProbe runs the installed CLI's --help; tests replace it.
var helpProbe = func(ctx context.Context, path string) ([]byte, error) {
	return exec.CommandContext(ctx, path, "--help").CombinedOutput()
}

// chooseTransport decides the transport for one run and tells the operator when
// it is not LDAPS.
func chooseTransport(ctx context.Context, runtime *modules.Runtime, path string, sink modules.OutputSink) (transport, error) {
	if runtime == nil {
		return transportLDAPS, nil
	}
	if runtime.CredentialKind() == modules.CredentialKerberos {
		fmt.Fprintln(sink, "[i] RustHound-CE: Kerberos login from the ticket cache, LDAP with GSSAPI")
		return transportKerberos, nil
	}
	if runtime.CredentialKind() == modules.CredentialNTHash {
		// RustHound-CE logs in with -H over NTLM on 389 whatever the transport
		// flag says; there is no LDAPS or ADWS variant of a hash login.
		fmt.Fprintln(sink, "[i] RustHound-CE: NT hash login, so LDAP on port 389 with NTLM")
		lastTransport.Lock()
		lastTransport.byTarget[strings.TrimSpace(runtime.Target)] = transportNTLM
		lastTransport.Unlock()
		return transportNTLM, nil
	}
	status := ldaptransport.ProbeLDAPS(ctx, runtime.Target, runtime.LDAPOptions)
	choice := transportLDAPS
	if !status.Served {
		help, err := helpProbe(ctx, path)
		if err != nil {
			return 0, fmt.Errorf("RustHound-CE capability probe failed: %w", err)
		}
		switch {
		case advertisesADWS(help) && ldaptransport.TCPReachable(ctx, runtime.Target, adwsPort, 3*time.Second):
			choice = transportADWS
		case bytes.Contains(help, []byte("--hashes")) && runtime.Password != "":
			choice = transportNTLM
		default:
			return 0, fmt.Errorf("the domain controller serves no LDAPS (%s), ADWS on TCP %s is unavailable, and the installed RustHound-CE offers no NTLM login; a plain-LDAP simple bind would send the password in clear text and is not used", status.Detail, adwsPort)
		}
		fmt.Fprintln(sink, status.Note("RustHound-CE", choice.String()))
	}
	lastTransport.Lock()
	lastTransport.byTarget[strings.TrimSpace(runtime.Target)] = choice
	lastTransport.Unlock()
	return choice, nil
}

func advertisesADWS(help []byte) bool {
	return bytes.Contains(help, []byte("--transport")) && bytes.Contains(bytes.ToLower(help), []byte("adws"))
}

// ntHash is the NT hash of the password: MD4 over its UTF-16LE encoding.
func ntHash(password string) string {
	units := utf16.Encode([]rune(password))
	encoded := make([]byte, 0, 2*len(units))
	for _, unit := range units {
		encoded = append(encoded, byte(unit), byte(unit>>8))
	}
	digest := md4.New()
	digest.Write(encoded)
	return hex.EncodeToString(digest.Sum(nil))
}
