package ldaptransport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// External tools (NetExec, RustHound-CE, Certipy, SCCMhunter) prefer LDAPS. A
// domain controller without a certificate for LDAPS accepts the TCP connection
// on 636 and then resets the TLS handshake, and every one of those tools then
// collects nothing. ProbeLDAPS answers the one question the tools need answered
// before they start - does this DC speak TLS on the LDAPS port at all - so each
// tool can pick its own protected alternative instead of failing.
//
// The probe only completes a TLS handshake; it never binds and never sends a
// credential. Certificate verification is deliberately not part of the question:
// the tools apply their own verification policy, and a certificate this process
// cannot verify still means LDAPS is served.

// LDAPSStatus is the probe result for one DC endpoint.
type LDAPSStatus struct {
	// Served is true when the endpoint completed a TLS handshake.
	Served bool
	// Endpoint is the host:port that was probed.
	Endpoint string
	// Detail explains a failed probe in operator terms.
	Detail string
}

// Note is the operator log line a tool writes when it falls back.
func (s LDAPSStatus) Note(tool, fallback string) string {
	return fmt.Sprintf("[i] LDAPS is not served at %s (%s); %s uses %s instead", s.Endpoint, s.Detail, tool, fallback)
}

// ldapsProbeTTL bounds how long a probe result is reused. A batch runs every LDAP
// module within a few minutes, so one handshake answers them all, while a DC that
// receives a certificate later is noticed without restarting PwnFlow.
var ldapsProbeTTL = 5 * time.Minute

// ldapsProbeTimeout bounds one probe.
var ldapsProbeTimeout = 5 * time.Second

// handshake performs the TLS handshake; tests replace it.
var handshake = func(ctx context.Context, endpoint string, timeout time.Duration) error {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		// Only reachability of a TLS service is being established here; see the
		// package comment above. No credential is ever sent on this connection.
		Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, //nolint:gosec
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dialer.DialContext(probeCtx, "tcp", endpoint)
	if err != nil {
		return err
	}
	return conn.Close()
}

type ldapsProbeEntry struct {
	status LDAPSStatus
	at     time.Time
}

var ldapsProbes = struct {
	sync.Mutex
	entries map[string]ldapsProbeEntry
}{entries: make(map[string]ldapsProbeEntry)}

// LDAPSEndpoint is the host:port an external tool would use for LDAPS.
func LDAPSEndpoint(target string, options Options) string {
	return net.JoinHostPort(strings.TrimSpace(target), LDAPS.PortFor(options))
}

// ProbeLDAPS reports whether the target serves LDAPS, reusing a recent answer.
// A cancelled context is never cached, so an interrupted batch does not leave a
// false "not served" behind.
func ProbeLDAPS(ctx context.Context, target string, options Options) LDAPSStatus {
	endpoint := LDAPSEndpoint(target, options)
	if status, ok := CachedLDAPS(target, options); ok {
		return status
	}
	status := LDAPSStatus{Served: true, Endpoint: endpoint}
	if err := handshake(ctx, endpoint, ldapsProbeTimeout); err != nil {
		if ctx.Err() != nil {
			return LDAPSStatus{Served: true, Endpoint: endpoint, Detail: "probe cancelled"}
		}
		status = LDAPSStatus{Served: false, Endpoint: endpoint, Detail: describeLDAPSFailure(err)}
	}
	ldapsProbes.Lock()
	ldapsProbes.entries[endpoint] = ldapsProbeEntry{status: status, at: time.Now()}
	ldapsProbes.Unlock()
	return status
}

// CachedLDAPS returns a recent probe result without any network I/O. Previews
// use it so the command they show matches what the next run executes.
func CachedLDAPS(target string, options Options) (LDAPSStatus, bool) {
	endpoint := LDAPSEndpoint(target, options)
	ldapsProbes.Lock()
	defer ldapsProbes.Unlock()
	entry, ok := ldapsProbes.entries[endpoint]
	if !ok || time.Since(entry.at) >= ldapsProbeTTL {
		return LDAPSStatus{}, false
	}
	return entry.status, true
}

// ResetLDAPSProbes drops every cached result. Tests use it.
func ResetLDAPSProbes() {
	ldapsProbes.Lock()
	defer ldapsProbes.Unlock()
	ldapsProbes.entries = make(map[string]ldapsProbeEntry)
}

// SetLDAPSProbeForTest replaces the handshake and returns a restore function.
func SetLDAPSProbeForTest(probe func(ctx context.Context, endpoint string) error) func() {
	previous := handshake
	handshake = func(ctx context.Context, endpoint string, _ time.Duration) error { return probe(ctx, endpoint) }
	ResetLDAPSProbes()
	return func() {
		handshake = previous
		ResetLDAPSProbes()
	}
}

func describeLDAPSFailure(err error) string {
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "connection reset"), strings.Contains(text, "eof"):
		return "the TLS handshake was reset; the DC likely has no certificate for LDAPS"
	case strings.Contains(text, "connection refused"):
		return "port refused"
	case strings.Contains(text, "timeout"), strings.Contains(text, "deadline exceeded"):
		return "no answer within " + ldapsProbeTimeout.String()
	}
	return err.Error()
}

// TCPReachable reports whether a TCP connection to host:port opens within the
// timeout. It sends nothing. Tools use it to choose between protected
// alternatives (for example ADWS on 9389) before starting. Tests replace it.
var TCPReachable = func(ctx context.Context, host, port string, timeout time.Duration) bool {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(strings.TrimSpace(host), port))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
