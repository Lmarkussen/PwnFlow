package tui

import (
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/storage"
)

func TestCompareAccounts(t *testing.T) {
	finding := func(id int64, severity, title string) storage.Finding {
		return storage.Finding{ID: id, FindingInput: storage.FindingInput{Severity: severity, Title: title, AffectedObject: "SRV01"}}
	}
	rows := []storage.Finding{finding(1, "informational", "Password policy"), finding(2, "high", "Local admin on SRV01"), finding(3, "medium", "SQL login"), finding(4, "low", "Retired")}
	observe := func(id int64, account string, current bool) storage.Observation {
		return storage.Observation{FindingID: id, Account: account, Current: current}
	}
	observations := []storage.Observation{
		observe(1, "alice@corp.example", true), observe(1, "bob@corp.example", true),
		observe(2, "bob@corp.example", true),
		observe(3, "alice@corp.example", true),
		observe(4, "alice@corp.example", false),
		observe(1, "", true), // written before accounts were recorded
	}
	comparison, ok := compareAccounts(rows, observations)
	if !ok || len(comparison.Accounts) != 2 || comparison.Shared != 1 {
		t.Fatalf("comparison %+v", comparison)
	}
	if only := comparison.Only["bob@corp.example"]; len(only) != 1 || only[0].ID != 2 {
		t.Fatalf("bob only %+v", only)
	}
	if only := comparison.Only["alice@corp.example"]; len(only) != 1 || only[0].ID != 3 {
		t.Fatalf("alice only (a retired sighting must not count) %+v", only)
	}
	text := renderAccountComparison(comparison)
	if !strings.Contains(text, "### Only bob@corp.example (1)") || !strings.Contains(text, "[HIGH] Local admin on SRV01") || !strings.Contains(text, "[MEDIUM] SQL login") {
		t.Fatalf("section:\n%s", text)
	}
	// Per-execution overview rows of the same condition are one condition.
	overview := func(id int64) storage.Finding {
		return storage.Finding{ID: id, FindingInput: storage.FindingInput{FindingType: "ad_acl_evidence_inventory", Severity: "informational", Title: "ACL inventory", AffectedObjectID: "corp.example"}}
	}
	rows = append(rows, overview(10), overview(11))
	merged, _ := compareAccounts(rows, append(observations, observe(10, "alice@corp.example", true), observe(11, "bob@corp.example", true)))
	if merged.Shared != 2 {
		t.Fatalf("per-execution overview rows were not matched as one condition: %+v", merged)
	}
	if _, ok := compareAccounts(rows, observations[:1]); ok {
		t.Fatal("one account compared with itself")
	}
}

func TestAccountComparisonSummarisesInformationalFindings(t *testing.T) {
	only := []storage.Finding{{FindingInput: storage.FindingInput{Severity: "high", Title: "Admin on SRV01"}}}
	for index := 0; index < 500; index++ {
		only = append(only, storage.Finding{FindingInput: storage.FindingInput{Severity: "informational", FindingType: "bloodyad_writable_permissions", Title: "writable"}})
	}
	text := renderAccountComparison(accountComparison{Accounts: []string{"admin@corp.example", "user@corp.example"}, Only: map[string][]storage.Finding{"admin@corp.example": only}})
	if strings.Count(text, "\n- ") > 4 || !strings.Contains(text, "Informational: bloodyad_writable_permissions 500") || !strings.Contains(text, "[HIGH] Admin on SRV01") {
		t.Fatalf("section:\n%s", text)
	}
}
