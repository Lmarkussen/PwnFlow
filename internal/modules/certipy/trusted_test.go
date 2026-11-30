package certipy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/modules"
	"github.com/pwnflow/pwnflow/internal/modules/trusteddomains"
)

func TestTrustedDiscoveryIsPlannedOnlyWithTrustedDomainsInScope(t *testing.T) {
	module := TrustedDiscoveryModule()
	if include, _ := module.IncludeInGlobalPlanForRuntime(&modules.Runtime{}); include {
		t.Fatal("planned without TRUSTED_DOMAINS")
	}
	runtime := &modules.Runtime{ModuleOptions: map[string]map[string]string{trusteddomains.CollectorID: {trusteddomains.Option: "all"}}}
	if include, _ := module.IncludeInGlobalPlanForRuntime(runtime); !include {
		t.Fatal("not planned with TRUSTED_DOMAINS=all")
	}
	if got := module.BatchPrerequisites(); len(got) != 1 || got[0] != trusteddomains.CollectorID {
		t.Fatalf("prerequisites %v", got)
	}
}

func TestTrustedDiscoverySkipsWithoutCollectedDomains(t *testing.T) {
	installedExecutable(t)
	var skip modules.SkipError
	if err := TrustedDiscoveryModule().Run(context.Background(), testRuntime(t), &strings.Builder{}); !errors.As(err, &skip) {
		t.Fatalf("expected a skip, got %v", err)
	}
}

func TestTrustedDiscoveryQueriesEachTrustedDCAsTheAssessedAccount(t *testing.T) {
	installedExecutable(t)
	runtime := testRuntime(t)
	source := t.TempDir()
	if err := trusteddomains.Write(source, []trusteddomains.Domain{{Name: "PARTNER.EXAMPLE", DCHost: "dc1.partner.example", DCAddress: "203.0.113.7"}}); err != nil {
		t.Fatal(err)
	}
	runtime.BatchArtifacts = map[string]string{trusteddomains.CollectorID: source}
	module := TrustedDiscoveryModule()
	if err := module.Run(context.Background(), runtime, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	runs, _ := os.ReadDir(module.ArtifactDirectory(runtime))
	if len(runs) != 1 {
		t.Fatalf("run directories %v", runs)
	}
	recorded, err := os.ReadFile(filepath.Join(module.ArtifactDirectory(runtime), runs[0].Name(), "partner.example", "certipy-args.txt"))
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Fields(string(recorded))
	for _, pair := range [][2]string{{"-dc-ip", "203.0.113.7"}, {"-target", "dc1.partner.example"}, {"-u", "audituser@corp.example"}} {
		found := false
		for index := 0; index+1 < len(args); index++ {
			if args[index] == pair[0] && args[index+1] == pair[1] {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing %s %s in %v", pair[0], pair[1], args)
		}
	}
	if contains(args, "198.51.100.10") {
		t.Fatalf("the assessed DC was queried: %v", args)
	}
}
