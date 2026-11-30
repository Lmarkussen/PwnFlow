package netexec

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/modules"
	"github.com/pwnflow/pwnflow/internal/modules/trusteddomains"
)

func trustedModule(t *testing.T, id string) Module {
	t.Helper()
	for _, module := range TrustedDomainLDAPModules() {
		if module.ID() == id {
			return module.(Module)
		}
	}
	t.Fatalf("%s not registered", id)
	return Module{}
}

func TestTrustedDomainLDAPModulesMirrorTheirBase(t *testing.T) {
	modulesByID := TrustedDomainLDAPModules()
	if len(modulesByID) != len(trustedLDAPChecks) {
		t.Fatalf("got %d registrations for %d checks", len(modulesByID), len(trustedLDAPChecks))
	}
	for _, module := range modulesByID {
		if strings.Contains(module.ID(), "roast") {
			t.Fatalf("roasting registered for trusted domains: %s", module.ID())
		}
		if !strings.Contains(module.OutputFile(), "TrustedDomains") {
			t.Fatalf("%s writes outside TrustedDomains: %s", module.ID(), module.OutputFile())
		}
	}
	desc := trustedModule(t, "get-desc-users-trusts")
	if !strings.HasSuffix(desc.OutputFile(), "LDAP_get_users_description.txt") || desc.ModuleName() != findModule(t, "get-desc-users").ModuleName() {
		t.Fatalf("trusted variant differs from its base: %s %s", desc.OutputFile(), desc.ModuleName())
	}
}

func TestTrustedDomainLDAPTargetsTheCollectedDCsWithoutKDCHost(t *testing.T) {
	ResetCapabilities()
	runtime := testRuntime()
	source := t.TempDir()
	if err := trusteddomains.Write(source, []trusteddomains.Domain{{Name: "A.EXAMPLE", DCAddress: "203.0.113.7"}, {Name: "B.EXAMPLE", DCAddress: "203.0.113.8"}}); err != nil {
		t.Fatal(err)
	}
	runtime.BatchArtifacts = map[string]string{trusteddomains.CollectorID: source}
	args := trustedModule(t, "get-desc-users-trusts").CommandArgs(runtime)
	if args[0] != "ldap" || args[1] != "203.0.113.7" || args[2] != "203.0.113.8" || slices.Contains(args, testTarget) {
		t.Fatalf("targets %v", args)
	}
	if slices.Contains(args, "--kdcHost") {
		t.Fatalf("--kdcHost on a trusted-domain query: %v", args)
	}
	if !containsPair(args, "-d", runtime.Domain) {
		t.Fatalf("the account no longer authenticates in its own domain: %v", args)
	}
}

func TestTrustedDomainLDAPPlanAndSkip(t *testing.T) {
	module := trustedModule(t, "obsolete-trusts")
	if include, _ := module.IncludeInGlobalPlanForRuntime(testRuntime()); include {
		t.Fatal("planned without TRUSTED_DOMAINS")
	}
	if include, _ := findModule(t, "obsolete").IncludeInGlobalPlanForRuntime(testRuntime()); !include {
		t.Fatal("the base registration was excluded")
	}
	if got := module.BatchPrerequisites(); len(got) != 1 || got[0] != trusteddomains.CollectorID {
		t.Fatalf("prerequisites %v", got)
	}
	runtime := testRuntime()
	runtime.ResultsRoot = t.TempDir()
	var skip modules.SkipError
	if err := module.Run(context.Background(), runtime, &strings.Builder{}); !errors.As(err, &skip) {
		t.Fatalf("expected a skip without collected domains, got %v", err)
	}
}
