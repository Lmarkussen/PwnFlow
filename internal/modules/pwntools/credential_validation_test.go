package pwntools

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/pwnflow/pwnflow/internal/credentials"
	"github.com/pwnflow/pwnflow/internal/modules"
)

// fakeDirectory answers the LDAP reads validation makes.
type fakeDirectory struct {
	threshold string
	psos      []string
	accounts  map[string]map[string]string // sam -> attributes
	pdcReads  map[string]int
	targets   []string
}

func (d *fakeDirectory) Search(_ context.Context, target, _ string, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	d.targets = append(d.targets, target)
	entry := func(dn string, attrs map[string]string) *ldap.Entry {
		e := &ldap.Entry{DN: dn}
		for key, value := range attrs {
			e.Attributes = append(e.Attributes, &ldap.EntryAttribute{Name: key, Values: []string{value}})
		}
		return e
	}
	switch {
	case request.BaseDN == "DC=corp,DC=example" && request.Scope == ldap.ScopeBaseObject:
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry(request.BaseDN, map[string]string{"lockoutThreshold": d.threshold, "lockOutObservationWindow": "-18000000000", "lockoutDuration": "-18000000000", "fSMORoleOwner": "CN=NTDS Settings,CN=DC01,CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=corp,DC=example"})}}, nil
	case strings.HasPrefix(request.BaseDN, "CN=DC01,CN=Servers"):
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry(request.BaseDN, map[string]string{"dNSHostName": "dc01.corp.example"})}}, nil
	case strings.HasPrefix(request.BaseDN, "CN=Password Settings Container"):
		var entries []*ldap.Entry
		for _, value := range d.psos {
			entries = append(entries, entry("CN=pso", map[string]string{"msDS-LockoutThreshold": value}))
		}
		return &ldap.SearchResult{Entries: entries}, nil
	case strings.Contains(request.Filter, "sAMAccountName="):
		start := strings.Index(request.Filter, "sAMAccountName=") + len("sAMAccountName=")
		sam := request.Filter[start : strings.Index(request.Filter[start:], ")")+start]
		if d.pdcReads == nil {
			d.pdcReads = map[string]int{}
		}
		d.pdcReads[sam]++
		attrs, ok := d.accounts[sam]
		if !ok {
			return &ldap.SearchResult{}, nil
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{entry("CN="+sam+",DC=corp,DC=example", attrs)}}, nil
	}
	return &ldap.SearchResult{}, nil
}

func account(badPwd int, extra map[string]string) map[string]string {
	attrs := map[string]string{"badPwdCount": strconv.Itoa(badPwd), "userAccountControl": "512", "lockoutTime": "0", "pwdLastSet": "0"}
	for key, value := range extra {
		attrs[key] = value
	}
	return attrs
}

func validationRuntime(t *testing.T, options map[string]string, records ...credentials.Record) *modules.Runtime {
	t.Helper()
	root := t.TempDir()
	store, err := credentials.Open(credentials.StorePath(root))
	if err != nil {
		t.Fatal(err)
	}
	store.Add(records)
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}
	if options == nil {
		options = map[string]string{}
	}
	if _, ok := options[optionConfirm]; !ok {
		options[optionConfirm] = "yes"
	}
	return &modules.Runtime{Target: "192.0.2.10", Domain: "corp.example", Username: "operator", Password: "x", DCHost: "dc01.corp.example", ResultsRoot: root,
		ModuleOptions: map[string]map[string]string{credentialValidationID: options}}
}

type attemptLog struct{ users []string }

func (l *attemptLog) checker(outcomes map[string]string) kerberosChecker {
	return func(_ context.Context, address, realm string, record credentials.Record) credentials.KerberosCheck {
		l.users = append(l.users, record.User+"/"+string(record.Kind))
		outcome := outcomes[record.User+"/"+string(record.Kind)]
		if outcome == "" {
			outcome = credentials.OutcomeInvalid
		}
		return credentials.KerberosCheck{Outcome: outcome, Sent: true}
	}
}

func noSleep(context.Context, time.Duration) error { return nil }

func runValidation(t *testing.T, runtime *modules.Runtime, dir *fakeDirectory, log *attemptLog, outcomes map[string]string) credentials.ValidationArtifact {
	t.Helper()
	runtime.ExecutionOutputPath = runtime.ResultsRoot + "/out.json"
	var sink bytes.Buffer
	if err := (CredentialValidation{}).run(context.Background(), runtime, &sink, dir, log.checker(outcomes), noSleep); err != nil {
		t.Fatalf("run: %v\n%s", err, sink.String())
	}
	if strings.Contains(sink.String(), "Secret#") {
		t.Fatalf("console output carries a secret:\n%s", sink.String())
	}
	artifact, err := credentials.ReadValidation(runtime.ExecutionOutputPath)
	if err != nil {
		t.Fatal(err)
	}
	return artifact
}

func outcomesByAccount(artifact credentials.ValidationArtifact) map[string]string {
	result := map[string]string{}
	for _, r := range artifact.Results {
		user, _ := credentials.SplitIdentity(r.Account)
		result[user+"/"+string(r.Kind)] = r.Outcome + ": " + r.Reason
	}
	return result
}

func TestValidationNeverAttemptsAnAccountNearLockout(t *testing.T) {
	runtime := validationRuntime(t, nil,
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\fresh`, Secret: "Secret#1"},
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\close`, Secret: "Secret#2"},
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\gone`, Secret: "Secret#3"},
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\off`, Secret: "Secret#4"},
	)
	dir := &fakeDirectory{threshold: "5", psos: []string{"10"}, accounts: map[string]map[string]string{
		"fresh": account(0, nil),
		"close": account(3, nil), // 3+1 > 5-2: one more would leave fewer than two
		"off":   account(0, map[string]string{"userAccountControl": "514"}),
	}}
	log := &attemptLog{}
	artifact := runValidation(t, runtime, dir, log, nil)
	if strings.Join(log.users, ",") != "fresh/password" {
		t.Fatalf("attempted %v", log.users)
	}
	got := outcomesByAccount(artifact)
	if !strings.HasPrefix(got["close/password"], "skipped") || !strings.HasPrefix(got["gone/password"], "skipped") || !strings.HasPrefix(got["off/password"], "skipped") {
		t.Fatalf("outcomes %v", got)
	}
	if artifact.Lockout.DomainThreshold != 5 || artifact.PDCAddress != "192.0.2.10" {
		t.Fatalf("artifact %+v", artifact)
	}
	// Account state is read from the PDC emulator, not another DC.
	for _, target := range dir.targets {
		if target != "192.0.2.10" {
			t.Fatalf("read from %s", target)
		}
	}
}

func TestValidationAssumesAStrictPolicyWhenFineGrainedPoliciesAreHidden(t *testing.T) {
	runtime := validationRuntime(t, nil,
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\one`, Secret: "Secret#1"},
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\zero`, Secret: "Secret#2"},
	)
	// No domain lockout, PSOs unreadable: assume 3, so only a clean account
	// (badPwdCount 0) may be tried with the default margin of 2.
	dir := &fakeDirectory{threshold: "0", accounts: map[string]map[string]string{"one": account(1, nil), "zero": account(0, nil)}}
	log := &attemptLog{}
	artifact := runValidation(t, runtime, dir, log, nil)
	if strings.Join(log.users, ",") != "zero/password" {
		t.Fatalf("attempted %v; lockout %+v", log.users, artifact.Lockout)
	}
	if artifact.Lockout.AssumedPSO != 3 {
		t.Fatalf("lockout %+v", artifact.Lockout)
	}
}

func TestValidationStopsAnAccountAtTheFirstWorkingSecretAndRereadsTheCountEachTime(t *testing.T) {
	runtime := validationRuntime(t, map[string]string{optionAssumedPSO: "none"},
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\alice`, Secret: "Secret#old"},
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\alice`, Secret: "Secret#new"},
		credentials.Record{Kind: credentials.KindNTHash, User: `CORP\alice`, Secret: credentials.NTHash("Secret#third")},
		// The NT hash of a queued password is the same secret: never tried twice.
		credentials.Record{Kind: credentials.KindNTHash, User: `CORP\alice`, Secret: credentials.NTHash("Secret#old")},
	)
	dir := &fakeDirectory{threshold: "0", accounts: map[string]map[string]string{"alice": account(0, nil)}}
	log := &attemptLog{}
	calls := 0
	checker := func(_ context.Context, _, _ string, record credentials.Record) credentials.KerberosCheck {
		calls++
		log.users = append(log.users, record.Secret)
		if calls == 2 {
			return credentials.KerberosCheck{Outcome: credentials.OutcomeValid, Sent: true}
		}
		return credentials.KerberosCheck{Outcome: credentials.OutcomeInvalid, Sent: true}
	}
	runtime.ExecutionOutputPath = runtime.ResultsRoot + "/out.json"
	var sink bytes.Buffer
	if err := (CredentialValidation{}).run(context.Background(), runtime, &sink, dir, checker, noSleep); err != nil {
		t.Fatal(err)
	}
	if len(log.users) != 2 {
		t.Fatalf("attempts %d (%v); the account must not be tried after a secret worked", len(log.users), log.users)
	}
	if dir.pdcReads["alice"] != 2 {
		t.Fatalf("badPwdCount read %d times, want once per attempt", dir.pdcReads["alice"])
	}
}

func TestValidationSkipsStaleCredentialsUnlessAsked(t *testing.T) {
	changed := strconv.FormatInt(time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).Unix()*10000000+116444736000000000, 10)
	record := credentials.Record{Kind: credentials.KindPassword, User: `CORP\alice`, Secret: "Secret#1", Sources: []credentials.Source{{Tool: "Snablr", Location: "x", Modified: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}}}
	dir := &fakeDirectory{threshold: "0", accounts: map[string]map[string]string{"alice": account(0, map[string]string{"pwdLastSet": changed})}}
	log := &attemptLog{}
	runValidation(t, validationRuntime(t, map[string]string{optionAssumedPSO: "none"}, record), dir, log, nil)
	if len(log.users) != 0 {
		t.Fatalf("stale credential tried: %v", log.users)
	}
	runValidation(t, validationRuntime(t, map[string]string{optionAssumedPSO: "none", optionIncludeStale: "yes"}, record), dir, log, nil)
	if len(log.users) != 1 {
		t.Fatalf("INCLUDE_STALE=yes did not try: %v", log.users)
	}
}

func TestValidationCandidatesLeaveOutOtherDomainsLocalAccountsAndTheOperator(t *testing.T) {
	runtime := validationRuntime(t, map[string]string{optionAccounts: "alice,carol"},
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\alice`, Secret: "a"},
		credentials.Record{Kind: credentials.KindPassword, User: `OTHER\alice2`, Secret: "b"},
		credentials.Record{Kind: credentials.KindPassword, User: `corp.example\operator`, Secret: "c"},
		credentials.Record{Kind: credentials.KindNTHash, User: "carol", Scope: credentials.ScopeLocal, Host: "WS01", Secret: credentials.NTHash("d")},
		credentials.Record{Kind: credentials.KindPassword, User: `corp\krbtgt`, Secret: "e"},
		credentials.Record{Kind: credentials.KindPassword, User: `CORP\bob`, Secret: "f"},
	)
	candidates, err := validationCandidates(runtime)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 || candidates[0].user != "alice" {
		t.Fatalf("candidates %+v", candidates)
	}
}

func TestValidationIsOutOfTheAutomaticPlanAndAlwaysAsks(t *testing.T) {
	module := CredentialValidation{}
	if include, _ := module.IncludeInGlobalPlan(); include {
		t.Fatal("credential validation joins Ctrl+A")
	}
	if include, _ := (CredentialCorrelation{}).IncludeInGlobalPlan(); include {
		t.Fatal("credential correlation joins Ctrl+A")
	}
	runtime := validationRuntime(t, nil, credentials.Record{Kind: credentials.KindPassword, User: `CORP\alice`, Secret: "a"})
	required, reason := module.PlanApproval(runtime)
	if !required || !strings.Contains(reason, "1 account ") || !strings.Contains(reason, "lockout") {
		t.Fatalf("approval %v %q", required, reason)
	}
}

func TestParseDelay(t *testing.T) {
	low, high, err := parseDelay("2s-6s")
	if err != nil || low != 2*time.Second || high != 6*time.Second {
		t.Fatalf("%v %v %v", low, high, err)
	}
	if _, _, err := parseDelay("6s-2s"); err == nil {
		t.Fatal("reversed range accepted")
	}
}

func TestValidationNeedsAnExplicitYes(t *testing.T) {
	module := CredentialValidation{}
	runtime := validationRuntime(t, map[string]string{optionConfirm: ""}, credentials.Record{Kind: credentials.KindPassword, User: `CORP\alice`, Secret: "a"})
	fields := module.MissingInputs(runtime)
	if len(fields) != 1 || fields[0].Key != optionConfirm || !strings.Contains(fields[0].Prompt, "1 account ") {
		t.Fatalf("fields %+v", fields)
	}
	if err := module.ValidateInput(optionConfirm, "y"); err == nil {
		t.Fatal("a bare y confirmed the run")
	}
	if err := module.ValidateInput(optionConfirm, "YES"); err != nil {
		t.Fatal(err)
	}
	var skip modules.SkipError
	if err := module.Check(context.Background(), runtime); !errors.As(err, &skip) {
		t.Fatalf("unconfirmed check = %v", err)
	}
	runtime.ModuleOptions[credentialValidationID][optionConfirm] = "yes"
	if fields := module.MissingInputs(runtime); len(fields) != 0 {
		t.Fatalf("confirmed run still asks: %+v", fields)
	}
}

func TestCorrelationSourcesAcceptFoldersAndGlobs(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.secrets", "b.sam", ".hidden"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := expandSources(dir + "," + filepath.Join(dir, "*.sam"))
	if err != nil || len(files) != 2 {
		t.Fatalf("files %v, err %v", files, err)
	}
	if _, err := expandSources(filepath.Join(dir, "*.ntds")); err == nil {
		t.Fatal("a glob without matches was accepted")
	}
	if err := (CredentialCorrelation{}).ValidateInput(credentialSourcesOption, filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing file was accepted")
	}
}
