package findings

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTrustedCertipyRunScopesFindingsPerDomain(t *testing.T) {
	root := t.TempDir()
	output := filepath.Join(root, "Certipy", certipyTrustedSlug+".log")
	run := filepath.Join(root, "Certipy", "artifacts", "20261130-150000")
	report := `{"Certificate Templates":{"0":{"Template Name":"User","Enabled":true,"[!] Vulnerabilities":{"ESC1":"Enrollee supplies subject"}}}}`
	for _, domain := range []string{"a.example", "b.example"} {
		dir := filepath.Join(run, domain)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "20261130-150000_"+certipyTrustedSlug+"_Certipy.json"), []byte(report), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(output, []byte("done"), 0o600); err != nil {
		t.Fatal(err)
	}
	artifact := DiscoverArtifact("Certipy", output)
	if artifact != run {
		t.Fatalf("artifact %q, want the run directory %q", artifact, run)
	}
	inputs, err := analyzeCertipyArtifact(context.Background(), artifact, 1, 2, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) != 2 || inputs[0].FindingKey == inputs[1].FindingKey {
		t.Fatalf("findings not kept apart per domain: %+v", inputs)
	}
	for _, input := range inputs {
		if !strings.Contains(input.AffectedObject, ".EXAMPLE)") || !strings.Contains(input.EvidenceJSON, `"trusted_domain":true`) {
			t.Fatalf("finding not labelled with its domain: %+v", input)
		}
	}
	// The assessed domain's own report keeps its unscoped key.
	plain, err := analyzeCertipyArtifact(context.Background(), filepath.Join(run, "a.example", "20261130-150000_"+certipyTrustedSlug+"_Certipy.json"), 1, 2, time.Now())
	if err != nil || len(plain) != 1 || plain[0].FindingKey == inputs[0].FindingKey || plain[0].FindingKey == inputs[1].FindingKey {
		t.Fatalf("plain report %+v, %v", plain, err)
	}
}

func TestTrustedNetExecCredentialsAreScopedByBannerDomain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Enumeration", "NetExec", "TrustedDomains")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "LDAP_get_users_description.txt")
	content := "LDAP                     203.0.113.7     389    DC1              [*] Windows Server 2019 (name:DC1) (domain:partner.example)\n" +
		"GET-DESC...              203.0.113.7     389    DC1              User: svc_backup description: password is Winter2026\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if !isTrustedDomainNetExecArtifact(path) {
		t.Fatal("trusted artifact not recognised")
	}
	inputs, err := AnalyzeNetExecCredentials(context.Background(), path, 1, 2, time.Now())
	if err != nil || len(inputs) == 0 {
		t.Fatalf("parser found nothing: %v", err)
	}
	plainKey := inputs[0].FindingKey
	scoped, err := scopeNetExecLinesToDomain(path, inputs)
	if err != nil {
		t.Fatal(err)
	}
	if scoped[0].FindingKey == plainKey || !strings.Contains(scoped[0].AffectedObject, "(PARTNER.EXAMPLE)") {
		t.Fatalf("not scoped: %+v", scoped[0])
	}
}
