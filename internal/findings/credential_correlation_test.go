package findings

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pwnflow/pwnflow/internal/credentials"
	"github.com/pwnflow/pwnflow/internal/storage"
)

func correlationArtifact(t *testing.T, collection string, records ...credentials.Record) string {
	t.Helper()
	store, err := credentials.Open(credentials.StorePath(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	store.Add(records)
	artifact := credentials.CorrelationArtifact{SchemaVersion: 1, Assessment: "corp.example", AssessmentAccount: "operator@corp.example", RustHoundCollection: collection}
	for _, record := range store.Records {
		artifact.Records = append(artifact.Records, store.Public(record))
	}
	path := filepath.Join(t.TempDir(), "credential-correlation.json")
	if err := credentials.WriteJSON(path, artifact); err != nil {
		t.Fatal(err)
	}
	return path
}

func at(days int) time.Time { return time.Unix(daysBefore(days), 0).UTC() }

func analyzeCorrelation(t *testing.T, path string) []storage.FindingInput {
	t.Helper()
	inputs, err := AnalyzeCredentialCorrelation(context.Background(), path, 1, 2, hygieneReference)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range inputs {
		if strings.Contains(input.EvidenceJSON+input.Title+input.Description, "Secret#") {
			t.Fatalf("Finding %s carries a secret value", input.FindingType)
		}
	}
	return inputs
}

func TestCredentialCorrelationMatchesAccountsAndJudgesPrivilegeAndFreshness(t *testing.T) {
	users := []map[string]any{
		hygieneUser("1101", "alice", map[string]any{"pwdlastset": daysBefore(100)}),
		hygieneUser("1102", "bob", map[string]any{"pwdlastset": daysBefore(5)}),
		hygieneUser("1103", "carol", map[string]any{"enabled": false}),
		hygieneUser("1104", "operator", nil),
	}
	groups := []map[string]any{infraGroup(hygieneDomainSID+"-512", "Domain Admins", hygieneDomainSID+"-1101")}
	collection := writeHygieneCollection(t, users, nil, groups, nil)
	path := correlationArtifact(t, collection,
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\alice`, Secret: "Secret#A", Sources: []credentials.Source{{Tool: "Snablr", Location: `\\fs01\IT\a.ps1`, Modified: at(50)}}},
		credentials.Record{Kind: credentials.KindPassword, User: "bob@corp.example", Secret: "Secret#B", Sources: []credentials.Source{{Tool: "Snablr", Location: `\\fs01\IT\b.txt`, Modified: at(30)}}},
		credentials.Record{Kind: credentials.KindNTHash, User: `CORP\carol`, Secret: credentials.NTHash("Secret#A"), Sources: []credentials.Source{{Tool: "secretsdump", Location: "dc.ntds"}}},
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\operator`, Secret: "Secret#O", Sources: []credentials.Source{{Tool: "manual", Location: "list"}}},
		credentials.Record{Kind: credentials.KindPassword, User: "sa", Secret: "Secret#S", Sources: []credentials.Source{{Tool: "Snablr", Location: `\\db01\c$\app.config`}}},
		credentials.Record{Kind: credentials.KindNTHash, User: "Administrator", Host: "WS01", Scope: credentials.ScopeLocal, Secret: credentials.NTHash("Secret#L"), Sources: []credentials.Source{{Tool: "NetExec dump", Location: "ws01"}}},
		credentials.Record{Kind: credentials.KindNTHash, User: "Administrator", Host: "WS02", Scope: credentials.ScopeLocal, Secret: credentials.NTHash("Secret#L"), Sources: []credentials.Source{{Tool: "NetExec dump", Location: "ws02"}}},
		credentials.Record{Kind: credentials.KindNTHash, User: "Administrator", Scope: credentials.ScopeLocal, Secret: credentials.NTHash("Secret#L"), Sources: []credentials.Source{{Tool: "secretsdump", Location: "console.txt"}}},
		credentials.Record{Kind: credentials.KindNTHash, User: "svc_local", Scope: credentials.ScopeLocal, Secret: credentials.NTHash("Secret#One"), Sources: []credentials.Source{{Tool: "secretsdump", Location: "console.txt"}}},
		credentials.Record{Kind: credentials.KindNTHash, User: "svc_local", Host: "WS03", Scope: credentials.ScopeLocal, Secret: credentials.NTHash("Secret#One"), Sources: []credentials.Source{{Tool: "secretsdump", Location: "ws03.sam"}}},
		credentials.Record{Kind: credentials.KindPassword, User: "app_reader", Secret: "Secret#App", Sources: []credentials.Source{{Tool: "Snablr", Location: `\\db01\c$\a.config`}}},
		credentials.Record{Kind: credentials.KindPassword, User: "app_writer", Secret: "Secret#App", Sources: []credentials.Source{{Tool: "Snablr", Location: `\\db01\c$\b.config`}}},
	)
	inputs := analyzeCorrelation(t, path)

	exposed := map[string]storage.FindingInput{}
	for _, input := range findingsOfType(inputs, "credential_exposed_account") {
		exposed[input.AffectedObject] = input
	}
	if len(exposed) != 3 {
		t.Fatalf("exposed accounts = %v", exposed)
	}
	if alice := exposed["ALICE@CORP.EXAMPLE"]; alice.Severity != "high" || !strings.Contains(alice.Title, "privileged") {
		t.Fatalf("alice = %+v", alice)
	}
	if bob := exposed["BOB@CORP.EXAMPLE"]; bob.Severity != "low" || !strings.Contains(bob.Description, "probably stale") {
		t.Fatalf("bob (password changed after the file) = %+v", bob)
	}
	if carol := exposed["CAROL@CORP.EXAMPLE"]; carol.Severity != "low" || !strings.Contains(carol.Description, "disabled") {
		t.Fatalf("carol = %+v", carol)
	}
	if _, ok := exposed["OPERATOR@CORP.EXAMPLE"]; ok {
		t.Fatal("the assessment account's own credential is reported")
	}

	reuse := findingsOfType(inputs, "credential_secret_reuse")
	if len(reuse) != 3 {
		t.Fatalf("reuse findings = %+v", reuse)
	}
	for _, finding := range reuse {
		evidence := evidenceOf(t, finding)
		accounts := strings.ToLower(strings.Join(cpStringSlice(evidence["accounts"]), ","))
		switch {
		case strings.Contains(accounts, "alice"):
			if !strings.Contains(accounts, "carol") || finding.Severity != "high" {
				t.Fatalf("password/NT hash reuse = %+v", finding)
			}
		case strings.Contains(accounts, `ws01\administrator`):
			if !strings.Contains(accounts, `ws02\administrator`) || strings.Contains(accounts, `.\administrator`) || finding.Severity != "medium" {
				t.Fatalf("local admin hash reuse = %+v", finding)
			}
		case strings.Contains(accounts, "app_reader"):
			if finding.Severity != "low" {
				t.Fatalf("application-only reuse = %+v", finding)
			}
		default:
			t.Fatalf("unexpected reuse %v", accounts)
		}
	}

	unmatched := findingsOfType(inputs, "credential_unmatched_identities")
	if len(unmatched) != 1 || !strings.Contains(unmatched[0].Title, "8 recovered") {
		t.Fatalf("unmatched = %+v", unmatched)
	}
}

func TestCredentialCorrelationWithoutCollectionListsEverythingUnmatched(t *testing.T) {
	path := correlationArtifact(t, "", credentials.Record{Kind: credentials.KindPassword, User: `CORP\alice`, Secret: "Secret#A"})
	inputs := analyzeCorrelation(t, path)
	if len(inputs) != 1 || inputs[0].FindingType != "credential_unmatched_identities" || !strings.Contains(inputs[0].Description, "Run RustHound-CE") {
		t.Fatalf("inputs = %+v", inputs)
	}
}

func TestCredentialValidationFindings(t *testing.T) {
	artifact := credentials.ValidationArtifact{SchemaVersion: 1, Assessment: "corp.example", PDC: "dc01.corp.example", Method: "kerberos-preauth", Results: []credentials.ValidationResult{
		{Account: `CORP\alice`, Kind: credentials.KindPassword, Outcome: credentials.OutcomeValid, Attempted: true, Privileged: []string{"adminCount=1", "Domain Admins"}, Sources: []credentials.Source{{Tool: "Snablr", Location: `\\fs01\IT\a.ps1`}}},
		{Account: `CORP\bob`, Kind: credentials.KindPassword, Outcome: credentials.OutcomeInvalid, Attempted: true},
		{Account: `CORP\carol`, Kind: credentials.KindPassword, Outcome: credentials.OutcomeValidExpired, Attempted: true},
		{Account: `CORP\dave`, Kind: credentials.KindNTHash, Outcome: credentials.OutcomeSkipped, Reason: "badPwdCount is 2 of 3"},
	}}
	path := filepath.Join(t.TempDir(), "credential-validation.json")
	if err := credentials.WriteJSON(path, artifact); err != nil {
		t.Fatal(err)
	}
	inputs, err := AnalyzeCredentialValidation(context.Background(), path, 1, 2, hygieneReference)
	if err != nil {
		t.Fatal(err)
	}
	valid := findingsOfType(inputs, "credential_validated")
	if len(valid) != 1 || valid[0].AffectedObject != "ALICE@CORP.EXAMPLE" || valid[0].Severity != "high" {
		t.Fatalf("validated = %+v", valid)
	}
	if expired := findingsOfType(inputs, "credential_valid_password_expired"); len(expired) != 1 || expired[0].AffectedObject != "CAROL@CORP.EXAMPLE" {
		t.Fatalf("expired = %+v", expired)
	}
	summary := findingsOfType(inputs, "credential_validation_summary")
	if len(summary) != 1 || !strings.Contains(summary[0].Title, "1 valid,") || !strings.Contains(summary[0].Title, "1 skipped") || summary[0].Severity != "informational" {
		t.Fatalf("summary = %+v", summary)
	}
}

func TestValidatedPrivilegedCredentialBecomesAnAttackPath(t *testing.T) {
	rows := []storage.Finding{
		{ID: 1, FindingInput: storage.FindingInput{AssessmentID: 1, FindingType: "ad_account_privileged_not_protected", Title: "Privileged accounts", EvidenceJSON: `{"affected_objects":["ALICE@CORP.EXAMPLE"]}`}},
		{ID: 2, FindingInput: storage.FindingInput{AssessmentID: 1, FindingType: "credential_exposed_account", Title: "Recovered credential for ALICE@CORP.EXAMPLE", AffectedObject: "ALICE@CORP.EXAMPLE", EvidenceJSON: `{"account":"ALICE@CORP.EXAMPLE"}`}},
		{ID: 3, FindingInput: storage.FindingInput{AssessmentID: 1, FindingType: "credential_validated", Title: "Recovered credential works for ALICE@CORP.EXAMPLE", AffectedObject: "ALICE@CORP.EXAMPLE", EvidenceJSON: `{"account":"ALICE@CORP.EXAMPLE"}`}},
	}
	var found []CriticalPath
	for _, path := range attackChainPaths(rows) {
		if path.Capability == "credential-privileged" {
			found = append(found, path)
		}
	}
	if len(found) != 1 || len(found[0].UnverifiedPrereqs) != 0 || !strings.Contains(found[0].ConfirmedPrereqs[0], "KDC accepted") {
		t.Fatalf("paths = %+v", found)
	}
	// Without validation the exposure alone still makes a path, with the
	// open question named.
	found = nil
	for _, path := range attackChainPaths(rows[:2]) {
		if path.Capability == "credential-privileged" {
			found = append(found, path)
		}
	}
	if len(found) != 1 || len(found[0].UnverifiedPrereqs) != 1 {
		t.Fatalf("exposure-only paths = %+v", found)
	}
}
