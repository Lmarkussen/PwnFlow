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
