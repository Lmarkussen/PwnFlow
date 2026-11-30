package rusthound

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/modules"
	"github.com/pwnflow/pwnflow/internal/modules/trusteddomains"
)

// writeDomainsExport writes a RustHound-CE domains.json: the collected domain
// with its trusts, and the placeholder RustHound adds for each trusted domain.
func writeDomainsExport(t *testing.T, dir string) {
	t.Helper()
	data := `{"data":[
 {"Properties":{"name":"EXAMPLE.TEST","collected":true},"Trusts":[
   {"TargetDomainName":"PARTNER.TEST","TrustDirection":"Bidirectional","TrustType":"Forest"},
   {"TargetDomainName":"LEGACY.TEST","TrustDirection":1,"TrustType":"External"},
   {"TargetDomainName":"OUTSIDE.TEST","TrustDirection":"Outbound","TrustType":"External"}]},
 {"Properties":{"name":"PARTNER.TEST","collected":false},"Trusts":[]}
],"meta":{"type":"domains","count":2}}`
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "20260101_example-test_domains.json"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCollectableTrustsAreInboundOrBidirectional(t *testing.T) {
	dir := t.TempDir()
	writeDomainsExport(t, dir)
	trusts, found, err := collectableTrusts(dir, testDomain)
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if len(trusts) != 2 || trusts[0].Domain != "LEGACY.TEST" || trusts[0].Direction != "Inbound" || trusts[1].Domain != "PARTNER.TEST" {
		t.Fatalf("got %+v", trusts)
	}
	// The placeholder of a trusted domain is not a collection of it.
	if _, found, _ := collectableTrusts(dir, "partner.test"); found {
		t.Fatal("an uncollected placeholder was taken as the source collection")
	}
}

func TestSelectTrustsHonoursTheOperatorScope(t *testing.T) {
	available := []trust{{Domain: "LEGACY.TEST"}, {Domain: "PARTNER.TEST"}}
	if selected, _ := selectTrusts(available, "ALL"); len(selected) != 2 {
		t.Fatalf("all selected %+v", selected)
	}
	selected, unknown := selectTrusts(available, " partner.test ,outside.test,partner.test")
	if len(selected) != 1 || selected[0].Domain != "PARTNER.TEST" || len(unknown) != 1 || unknown[0] != "OUTSIDE.TEST" {
		t.Fatalf("selected %+v unknown %+v", selected, unknown)
	}
}

func trustedRuntimeFixture(t *testing.T) *modules.Runtime {
	runtime := authorizedRuntime()
	runtime.ResultsRoot = t.TempDir()
	source := filepath.Join(t.TempDir(), "source")
	writeDomainsExport(t, source)
	runtime.BatchArtifacts = map[string]string{moduleID: source}
	return runtime
}

func TestTrustedDomainsNoneTurnsCollectionOff(t *testing.T) {
	runtime := trustedRuntimeFixture(t)
	runtime.ModuleOptions = map[string]map[string]string{trustedModuleID: {TrustedDomainsOption: "none"}}
	var output bytes.Buffer
	err := (TrustedDomains{}).Run(context.Background(), runtime, &output)
	var skip modules.SkipError
	if !errors.As(err, &skip) || !strings.Contains(skip.Reason, "TRUSTED_DOMAINS=") {
		t.Fatalf("expected a skip naming the option, got %v", err)
	}
	if !strings.Contains(output.String(), "PARTNER.TEST (Bidirectional, Forest)") || strings.Contains(output.String(), "OUTSIDE.TEST") {
		t.Fatalf("collectable trusts not listed correctly:\n%s", output.String())
	}
}

func TestTrustedDomainsSkipsUntilScopeIsNamed(t *testing.T) {
	runtime := trustedRuntimeFixture(t)
	original := locateDC
	t.Cleanup(func() { locateDC = original })
	locateDC = func(context.Context, string, string) (string, string, error) {
		t.Fatal("a trusted DC was contacted without TRUSTED_DOMAINS")
		return "", "", nil
	}
	var output bytes.Buffer
	err := (TrustedDomains{}).Run(context.Background(), runtime, &output)
	var skip modules.SkipError
	if !errors.As(err, &skip) || !strings.Contains(skip.Reason, "rusthound-ce-trusts.TRUSTED_DOMAINS=LEGACY.TEST") {
		t.Fatalf("expected a skip naming the option, got %v", err)
	}
	if !strings.Contains(output.String(), "PARTNER.TEST (Bidirectional, Forest)") {
		t.Fatalf("collectable trusts not listed:\n%s", output.String())
	}
}

func TestTrustedDomainsSkipsWithoutSourceCollection(t *testing.T) {
	runtime := authorizedRuntime()
	runtime.ResultsRoot = t.TempDir()
	runtime.ModuleOptions = map[string]map[string]string{trustedModuleID: {TrustedDomainsOption: "all"}}
	var skip modules.SkipError
	if err := (TrustedDomains{}).Run(context.Background(), runtime, &bytes.Buffer{}); !errors.As(err, &skip) {
		t.Fatalf("expected a skip, got %v", err)
	}
}

func TestTrustedDomainsCollectsOnlyTheNamedDomainWithNTLM(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	writeFakeRustHound(t, dir, installedHelp, `echo "$@" >> `+argsFile+"\nexit 0")
	t.Setenv("PATH", dir)
	original := locateDC
	t.Cleanup(func() { locateDC = original })
	var asked []string
	locateDC = func(_ context.Context, dnsServer, domain string) (string, string, error) {
		asked = append(asked, dnsServer+"|"+domain)
		return "dc1." + strings.ToLower(domain), "203.0.113.7", nil
	}
	runtime := trustedRuntimeFixture(t)
	runtime.ModuleOptions = map[string]map[string]string{trustedModuleID: {TrustedDomainsOption: "partner.test, outside.test"}}
	var output bytes.Buffer
	if err := (TrustedDomains{}).Run(context.Background(), runtime, &output); err != nil {
		t.Fatalf("run failed: %v\n%s", err, output.String())
	}
	if len(asked) != 1 || asked[0] != testTarget+"|PARTNER.TEST" {
		t.Fatalf("DC lookups %v", asked)
	}
	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Fields(string(data))
	for _, pair := range [][2]string{{"-d", "PARTNER.TEST"}, {"-i", "203.0.113.7"}, {"-u", "audituser@" + testDomain}, {"-H", ntHash("Sup3rSecret")}, {"-c", collectionMethod}} {
		if !containsPair(args, pair[0], pair[1]) {
			t.Fatalf("missing %s %s in %v", pair[0], pair[1], args)
		}
	}
	if strings.Contains(string(data), "Sup3rSecret") || strings.Contains(string(data), secureTransport) {
		t.Fatalf("cleartext password or LDAPS flag in %v", args)
	}
	if !strings.Contains(output.String(), "OUTSIDE.TEST is not an inbound or bidirectional trust") {
		t.Fatalf("out-of-scope name not reported:\n%s", output.String())
	}
	artifact := runtime.BatchArtifacts[trustedModuleID]
	if artifact == "" || filepath.Dir(artifact) != (Module{}).ArtifactDirectory(runtime) {
		t.Fatalf("artifact %q is not a run directory beside the primary collection", artifact)
	}
	domains, err := trusteddomains.Load(runtime)
	if err != nil || len(domains) != 1 || domains[0].Name != "PARTNER.TEST" || domains[0].DCAddress != "203.0.113.7" || domains[0].DCHost != "dc1.partner.test" {
		t.Fatalf("collected domains not recorded for the other modules: %+v, %v", domains, err)
	}
}

func TestTrustedDomainsFailsWhenNothingWasCollected(t *testing.T) {
	dir := t.TempDir()
	writeFakeRustHound(t, dir, installedHelp, "exit 0")
	t.Setenv("PATH", dir)
	original := locateDC
	t.Cleanup(func() { locateDC = original })
	locateDC = func(context.Context, string, string) (string, string, error) {
		return "", "", errors.New("no SRV record")
	}
	runtime := trustedRuntimeFixture(t)
	runtime.ModuleOptions = map[string]map[string]string{trustedModuleID: {TrustedDomainsOption: "all"}}
	var output bytes.Buffer
	err := (TrustedDomains{}).Run(context.Background(), runtime, &output)
	var skip modules.SkipError
	if err == nil || errors.As(err, &skip) || !strings.Contains(output.String(), "no SRV record") {
		t.Fatalf("expected a failure, got %v\n%s", err, output.String())
	}
}

func TestTrustedDomainsPreviewRedactsTheHash(t *testing.T) {
	runtime := authorizedRuntime()
	runtime.ModuleOptions = map[string]map[string]string{trustedModuleID: {TrustedDomainsOption: "partner.test"}}
	preview := (TrustedDomains{}).CommandPreview(runtime)
	if strings.Contains(preview, ntHash("Sup3rSecret")) || !strings.Contains(preview, "-H "+redactedValue) || !strings.Contains(preview, "-d partner.test") {
		t.Fatalf("preview %q", preview)
	}
}

func TestTrustedDomainListIsNotARustHoundExport(t *testing.T) {
	if strings.HasSuffix(strings.ToLower(trusteddomains.FileName), ".json") {
		t.Fatalf("%s would be read as a RustHound-CE export", trusteddomains.FileName)
	}
}

func TestRustHoundHashLoginUsesNTLMWithTheGivenHash(t *testing.T) {
	runtime := authorizedRuntime()
	runtime.Password, runtime.NTHash = "", "31d6cfe0d16ae931b73c59d7e0c089c0"
	var output bytes.Buffer
	choice, err := chooseTransport(context.Background(), runtime, "unused", &output)
	if err != nil || choice != transportNTLM {
		t.Fatalf("choice=%v err=%v", choice, err)
	}
	args := commandArgsFor(runtime, "out", choice)
	if !containsPair(args, "-H", "31d6cfe0d16ae931b73c59d7e0c089c0") || strings.Contains(strings.Join(args, " "), "-p ") {
		t.Fatalf("args %v", args)
	}
	trusted := trustedRuntime(runtime, "PARTNER.TEST", "203.0.113.7")
	if trusted.NTHash != "31d6cfe0d16ae931b73c59d7e0c089c0" || !containsPair(commandArgsFor(trusted, "out", transportNTLM), "-H", "31d6cfe0d16ae931b73c59d7e0c089c0") {
		t.Fatalf("trusted collection lost the hash: %+v", trusted)
	}
}

func TestRustHoundKerberosLogin(t *testing.T) {
	runtime := authorizedRuntime()
	runtime.Password, runtime.CCache, runtime.DCHost = "", "/tmp/user.ccache", "dc01.example.test"
	choice, err := chooseTransport(context.Background(), runtime, "unused", &bytes.Buffer{})
	if err != nil || choice != transportKerberos {
		t.Fatalf("choice=%v err=%v", choice, err)
	}
	args := commandArgsFor(runtime, "out", choice)
	if !containsPair(args, "-f", "dc01.example.test") || !containsPair(args, "-i", testTarget) || !strings.Contains(strings.Join(args, " "), " -k ") || strings.Contains(strings.Join(args, " "), "-H") || strings.Contains(strings.Join(args, " "), "-p ") {
		t.Fatalf("args %v", args)
	}
	if ok, _ := modules.SupportsCredential(TrustedDomains{}, runtime); ok {
		t.Fatal("trusted-domain collection accepts Kerberos")
	}
}
