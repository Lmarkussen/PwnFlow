package modules

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/pwnflow/pwnflow/internal/security"
)

// FatalOutput describes the lines that show a tool failed even though it exited
// 0. NetExec, Certipy and SCCMhunter all report a failed connection - an LDAPS
// handshake reset, an outdated NetExec workspace database - on their output and
// still exit 0; without this check such a run is recorded as completed and its
// empty artifact reads as "nothing found".
type FatalOutput struct {
	// Tool names the tool in the error.
	Tool string
	// Fatal lines mean the run failed.
	Fatal []*regexp.Regexp
	// Success lines mean at least part of the run worked. When one is seen, a
	// fatal line is treated as partial (for example one unreachable host in a
	// multi-host run) and the run is not failed. An empty list means any fatal
	// line fails the run.
	Success []*regexp.Regexp
	// AlwaysFatal lines fail the run even when a success line was seen: the
	// tool logged in, but the work the module exists for could not happen.
	AlwaysFatal []*regexp.Regexp
	// Explain names the cause of a failure in words the operator can act on.
	// The first line an explanation matches is remembered; when the run fails,
	// the error carries its message. A Fatal explanation fails the run by
	// itself, even after a success line.
	Explain []Explanation
	// Secret is removed from the reported line.
	Secret string
}

// Explanation turns a cryptic tool line into the cause of a failure. Message
// may refer to the pattern's groups as $1, $2, ...
type Explanation struct {
	Pattern *regexp.Regexp
	Message string
	Fatal   bool
}

// KerberosExplanations name Kerberos refusals. Hardened domains refuse ticket
// requests (RC4 disabled, Protected Users, KDC port filtered) and impacket-based
// tools then crash with only the KDC's error code, wrapped over several lines of
// a traceback; clock skew stops every Kerberos request outright.
var KerberosExplanations = []Explanation{
	{
		Pattern: regexp.MustCompile(`KRB_AP_ERR_SKEW`),
		Message: "Kerberos refused the request because this host's clock differs from the domain controller's by more than the domain allows (KRB_AP_ERR_SKEW). Set the clock from the DC (for example `sudo ntpdate <DC>` or `sudo rdate -n <DC>`) and run again",
		Fatal:   true,
	},
	{
		Pattern: regexp.MustCompile(`\b(KDC_ERR_[A-Z_]+|KRB_AP_ERR_[A-Z_]+|KRB_ERR_[A-Z_]+)\b`),
		Message: "the KDC refused a Kerberos request with $1",
	},
}

// FatalOutputWatcher passes output through unchanged and remembers the first
// fatal line and whether any success line appeared.
type FatalOutputWatcher struct {
	mu         sync.Mutex
	sink       OutputSink
	rules      FatalOutput
	pending    []byte
	firstFatal string
	succeeded  bool
	always     string
	explained  string
	explFatal  bool
}

// WatchFatalOutput wraps sink with the watcher for rules.
func WatchFatalOutput(sink OutputSink, rules FatalOutput) *FatalOutputWatcher {
	return &FatalOutputWatcher{sink: sink, rules: rules}
}

func (w *FatalOutputWatcher) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.pending = append(w.pending, p...)
	for {
		end := bytes.IndexByte(w.pending, '\n')
		if end < 0 {
			break
		}
		w.inspect(string(w.pending[:end]))
		w.pending = w.pending[end+1:]
	}
	w.mu.Unlock()
	return w.sink.Write(p)
}

func (w *FatalOutputWatcher) inspect(line string) {
	line = strings.TrimSpace(security.StripANSI(strings.TrimRight(line, "\r")))
	if line == "" {
		return
	}
	if w.explained == "" {
		for _, explanation := range w.rules.Explain {
			if match := explanation.Pattern.FindStringSubmatchIndex(line); match != nil {
				w.explained = string(explanation.Pattern.ExpandString(nil, explanation.Message, line, match))
				w.explFatal = explanation.Fatal
				break
			}
		}
	}
	if w.always == "" {
		for _, pattern := range w.rules.AlwaysFatal {
			if pattern.MatchString(line) {
				w.always = line
				return
			}
		}
	}
	for _, pattern := range w.rules.Success {
		if pattern.MatchString(line) {
			w.succeeded = true
			return
		}
	}
	if w.firstFatal != "" {
		return
	}
	for _, pattern := range w.rules.Fatal {
		if pattern.MatchString(line) {
			w.firstFatal = line
			return
		}
	}
}

// Err reports the failure the output showed, or nil. Call it after the tool
// exited successfully; it also inspects a final line without a newline.
func (w *FatalOutputWatcher) Err() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.pending) > 0 {
		w.inspect(string(w.pending))
		w.pending = nil
	}
	line := w.always
	if line == "" && !(w.firstFatal == "" || w.succeeded) {
		line = w.firstFatal
	}
	if line == "" && !w.explFatal {
		return nil
	}
	if w.rules.Secret != "" {
		line = security.RedactString(line, w.rules.Secret)
	}
	if len(line) > 240 {
		line = line[:240] + "..."
	}
	if w.explained != "" {
		if line == "" {
			return fmt.Errorf("%s: %s", w.rules.Tool, w.explained)
		}
		return fmt.Errorf("%s: %s (%s)", w.rules.Tool, w.explained, line)
	}
	return fmt.Errorf("%s exited 0 but reported a failure: %s", w.rules.Tool, line)
}
