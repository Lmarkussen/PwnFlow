// Package trusteddomains carries the trusted domains the operator put in scope
// from the RustHound-CE trusted-domain collection to the modules that query the
// same domains afterwards (Certipy, NetExec LDAP). The collection is the only
// writer: a domain reaches the other modules only after it was named in
// TRUSTED_DOMAINS, found as an inbound or bidirectional trust, and collected.
package trusteddomains

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pwnflow/pwnflow/internal/modules"
)

const (
	// CollectorID is the RustHound-CE trusted-domain collection module.
	CollectorID = "rusthound-ce-trusts"
	// Option names the in-scope trusted domains (a list, or "all").
	Option = "TRUSTED_DOMAINS"
	// RunSuffix marks a trusted-domain RustHound-CE run directory.
	RunSuffix = "-trusts"
	// FileName is the list written into that run directory. It holds JSON but
	// must not end in .json: the RustHound-CE analyzers read every .json file
	// of a run directory as a collector export.
	FileName = "trusted-domains.list"

	collectorArtifacts = "Enumeration/RustHoundCE/artifacts"
)

// Domain is one collected trusted domain and the DC it was collected from.
type Domain struct {
	Name      string `json:"name"`
	DCHost    string `json:"dc_host"`
	DCAddress string `json:"dc_address"`
}

// InScope reports whether the operator named any trusted domain. "none" and an
// empty value mean no.
func InScope(runtime *modules.Runtime) bool {
	value, ok := runtime.ModuleOption(CollectorID, Option)
	return ok && !strings.EqualFold(strings.TrimSpace(value), "none")
}

// Write records the collected domains in the collection's run directory.
func Write(runDirectory string, domains []Domain) error {
	data, err := json.MarshalIndent(domains, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(runDirectory, FileName), data, 0o600)
}

// Load returns the trusted domains collected in this batch, or else by the
// newest trusted-domain collection of this assessment. It returns no domains,
// and no error, when none was collected.
func Load(runtime *modules.Runtime) ([]Domain, error) {
	if runtime == nil {
		return nil, nil
	}
	if runtime.BatchArtifacts != nil {
		if dir := runtime.BatchArtifacts[CollectorID]; dir != "" {
			return read(filepath.Join(dir, FileName))
		}
	}
	if runtime.ResultsRoot == "" {
		return nil, nil
	}
	base := filepath.Join(runtime.ResultsRoot, collectorArtifacts)
	entries, err := os.ReadDir(base)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() > entries[j].Name() })
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasSuffix(entry.Name(), RunSuffix) {
			continue
		}
		path := filepath.Join(base, entry.Name(), FileName)
		if _, err := os.Stat(path); err == nil {
			return read(path)
		}
	}
	return nil, nil
}

func read(path string) ([]Domain, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var domains []Domain
	if err := json.Unmarshal(data, &domains); err != nil {
		return nil, fmt.Errorf("read %s: %w", filepath.Base(path), err)
	}
	valid := domains[:0]
	for _, domain := range domains {
		if strings.TrimSpace(domain.Name) != "" && strings.TrimSpace(domain.DCAddress) != "" {
			valid = append(valid, domain)
		}
	}
	return valid, nil
}

// NotCollected is the skip for a module that queries trusted domains when the
// collection produced none.
func NotCollected() error {
	return modules.SkipError{Reason: "SKIPPED — no trusted domain was collected; name the in-scope domains with --module-options " + CollectorID + "." + Option + "=<domain>[,...] (or all)"}
}

// PlanReason is why a trusted-domain module is left out of Default
// Enumeration when no trusted domain is in scope.
const PlanReason = "no trusted domain in scope; set " + CollectorID + "." + Option + " to include it"
