package modules

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func TestFatalOutputWatcher(t *testing.T) {
	rules := FatalOutput{
		Tool:    "Tool",
		Fatal:   []*regexp.Regexp{regexp.MustCompile(`connection to \S+ failed`)},
		Success: []*regexp.Regexp{regexp.MustCompile(`\[\+\]`)},
		Secret:  "Hunter2!",
	}
	var sink bytes.Buffer
	watcher := WatchFatalOutput(&sink, rules)
	// Split across writes and without a final newline.
	for _, chunk := range []string{"banner\n\x1b[31m[-] connec", "tion to host-a failed as user:Hunter2!\n", "trailing"} {
		if _, err := watcher.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	err := watcher.Err()
	if err == nil || !strings.Contains(err.Error(), "connection to host-a failed") {
		t.Fatalf("Err = %v", err)
	}
	if strings.Contains(err.Error(), "Hunter2!") {
		t.Fatalf("secret in error: %v", err)
	}
	if !strings.Contains(sink.String(), "trailing") || !strings.Contains(sink.String(), "Hunter2!") {
		t.Fatalf("output not passed through unchanged: %q", sink.String())
	}

	partial := WatchFatalOutput(&bytes.Buffer{}, rules)
	partial.Write([]byte("[-] connection to host-a failed\n[+] logged in on host-b\n"))
	if err := partial.Err(); err != nil {
		t.Fatalf("a run with a success line failed: %v", err)
	}

	clean := WatchFatalOutput(&bytes.Buffer{}, rules)
	clean.Write([]byte("nothing to see\n"))
	if err := clean.Err(); err != nil {
		t.Fatalf("clean run failed: %v", err)
	}
}

func TestFatalOutputExplanations(t *testing.T) {
	crash := regexp.MustCompile(`Exception while calling proto_flow\(\)`)
	rules := FatalOutput{
		Tool:        "NetExec",
		Success:     []*regexp.Regexp{regexp.MustCompile(`\[\+\]`)},
		AlwaysFatal: []*regexp.Regexp{crash},
		Explain:     KerberosExplanations,
	}
	// NetExec's rich traceback wraps the error over several lines.
	skew := WatchFatalOutput(&bytes.Buffer{}, rules)
	skew.Write([]byte("[+] CORP\\user:pw\n[13:58:48] ERROR    Exception while calling proto_flow() on    connection.py:161\n" +
		"                    target 192.0.2.10: Kerberos SessionError:\n                    KRB_AP_ERR_SKEW(Clock skew too great)\n"))
	if err := skew.Err(); err == nil || !strings.Contains(err.Error(), "clock") || !strings.Contains(err.Error(), "KRB_AP_ERR_SKEW") {
		t.Fatalf("skew: %v", err)
	}

	refused := WatchFatalOutput(&bytes.Buffer{}, rules)
	refused.Write([]byte("[+] login\nERROR Exception while calling proto_flow() on target x:\nKerberos SessionError: KDC_ERR_ETYPE_NOSUPP(KDC has no support for encryption type)\n"))
	if err := refused.Err(); err == nil || !strings.Contains(err.Error(), "refused a Kerberos request with KDC_ERR_ETYPE_NOSUPP") {
		t.Fatalf("refused: %v", err)
	}

	// A Kerberos code alone, without a crash, does not fail a run: per-account
	// refusals are partial.
	partial := WatchFatalOutput(&bytes.Buffer{}, rules)
	partial.Write([]byte("[+] login\n[-] Principal: CORP\\svc - KDC_ERR_S_PRINCIPAL_UNKNOWN\n"))
	if err := partial.Err(); err != nil {
		t.Fatalf("partial: %v", err)
	}

	// Skew alone fails even without the crash line.
	alone := WatchFatalOutput(&bytes.Buffer{}, rules)
	alone.Write([]byte("[+] login\n[-] Got error: KRB_AP_ERR_SKEW(Clock skew too great)\n"))
	if err := alone.Err(); err == nil || strings.Contains(err.Error(), "()") {
		t.Fatalf("alone: %v", err)
	}
}
