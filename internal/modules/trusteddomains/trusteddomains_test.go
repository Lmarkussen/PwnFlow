package trusteddomains

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pwnflow/pwnflow/internal/modules"
)

func TestInScopeNeedsANamedDomain(t *testing.T) {
	for value, want := range map[string]bool{"": false, "none": false, " NONE ": false, "all": true, "partner.example": true} {
		runtime := &modules.Runtime{ModuleOptions: map[string]map[string]string{CollectorID: {Option: value}}}
		if got := InScope(runtime); got != want {
			t.Fatalf("InScope(%q) = %v", value, got)
		}
	}
	if InScope(&modules.Runtime{}) {
		t.Fatal("an unset option put trusted domains in scope")
	}
}

func TestLoadPrefersTheBatchAndFallsBackToTheNewestTrustedRun(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, collectorArtifacts)
	write := func(name string, domains []Domain) string {
		dir := filepath.Join(base, name)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := Write(dir, domains); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	write("20261130-100000-trusts", []Domain{{Name: "OLD.EXAMPLE", DCAddress: "203.0.113.1"}})
	write("20261130-110000-trusts", []Domain{{Name: "NEW.EXAMPLE", DCAddress: "203.0.113.2"}, {Name: "NOADDRESS.EXAMPLE"}})
	// A primary collection directory is never read, even when newer.
	write("20261130-120000", []Domain{{Name: "PRIMARY.EXAMPLE", DCAddress: "203.0.113.3"}})
	runtime := &modules.Runtime{ResultsRoot: root}
	domains, err := Load(runtime)
	if err != nil || len(domains) != 1 || domains[0].Name != "NEW.EXAMPLE" {
		t.Fatalf("fallback load = %+v, %v", domains, err)
	}
	batch := write("batch", []Domain{{Name: "BATCH.EXAMPLE", DCAddress: "203.0.113.4"}})
	runtime.BatchArtifacts = map[string]string{CollectorID: batch}
	if domains, _ := Load(runtime); len(domains) != 1 || domains[0].Name != "BATCH.EXAMPLE" {
		t.Fatalf("batch load = %+v", domains)
	}
	if domains, err := Load(&modules.Runtime{ResultsRoot: t.TempDir()}); err != nil || len(domains) != 0 {
		t.Fatalf("empty assessment = %+v, %v", domains, err)
	}
}
