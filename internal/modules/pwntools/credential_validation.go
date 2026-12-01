package pwntools

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"

	"github.com/pwnflow/pwnflow/internal/config"
	"github.com/pwnflow/pwnflow/internal/credentials"
	"github.com/pwnflow/pwnflow/internal/ldaptransport"
	"github.com/pwnflow/pwnflow/internal/modules"
	"github.com/pwnflow/pwnflow/internal/storage"
)

const (
	credentialValidationID  = "credential-validation"
	credentialValidationDir = "Credentials/Validation"

	optionAccounts     = "ACCOUNTS"
	optionDelay        = "DELAY"
	optionMargin       = "MARGIN"
	optionAssumedPSO   = "ASSUMED_PSO_THRESHOLD"
	optionIncludeStale = "INCLUDE_STALE"
	optionPDC          = "PDC"
	optionConfirm      = "CONFIRM"

	defaultDelay      = "2s-6s"
	defaultMargin     = 2
	defaultAssumedPSO = 3
)

// CredentialValidation checks whether imported credentials still work, with
// one Kerberos pre-authentication per credential sent to the PDC emulator.
//
// It is the one PwnFlow module that sends recovered secrets to the domain,
// so it never joins the automatic plan, always asks for approval, and
// protects accounts from lockout: before each attempt it reads the account's
// failed-logon count from the PDC emulator (the only DC whose count is
// authoritative) and skips the account unless at least MARGIN attempts would
// remain below the lockout threshold afterwards. Each secret is tried only
// for the account it was found with - never sprayed across accounts - and an
// account is not tried again once a secret worked.
type CredentialValidation struct{}

func (CredentialValidation) ID() string                     { return credentialValidationID }
func (CredentialValidation) Name() string                   { return "Credential Validation" }
func (CredentialValidation) ToolFamily() modules.ToolFamily { return modules.ToolFamilyPwnTools }
func (CredentialValidation) Category() modules.Category     { return modules.CategoryCredentialAuditing }
func (CredentialValidation) Tool() string                   { return credentials.ValidationTool }
func (CredentialValidation) Protocol() modules.Protocol     { return modules.ProtocolNA }
func (CredentialValidation) Description() string {
	return "Tests imported credentials against the domain: one Kerberos pre-authentication per credential, sent to the PDC emulator, only for the account the credential was found with. Before each attempt the account's badPwdCount is read live from the PDC emulator and the account is skipped unless MARGIN attempts would remain below the lockout threshold. Failed attempts count toward lockout and are logged by the DC."
}
func (CredentialValidation) Prerequisites() []string {
	return []string{"credentials imported with Credential Correlation"}
}
func (CredentialValidation) RequiredPrivileges() []string { return nil }
func (CredentialValidation) OutputFile() string {
	return filepath.Join(credentialValidationDir, "credential-validation.json")
}
func (CredentialValidation) Sensitivity() modules.Sensitivity { return modules.SensitivitySensitive }

// ReadOnly is false: nothing is written to the directory, but every failed
// attempt raises the account's failed-logon count.
func (CredentialValidation) ReadOnly() bool { return false }
func (CredentialValidation) SecondaryConnections() []string {
	return []string{"LDAP reads of the lockout policy and of each account on the PDC emulator", "Kerberos (TCP 88) to the PDC emulator, one pre-authentication per credential"}
}
func (CredentialValidation) OptionKeys() []string {
	return []string{optionAccounts, optionDelay, optionMargin, optionAssumedPSO, optionIncludeStale, optionPDC, optionConfirm}
}

// MissingInputs asks the operator to confirm the plan before anything is
// sent: a deliberate "yes", whichever way the module was started.
func (m CredentialValidation) MissingInputs(runtime *modules.Runtime) []modules.InputField {
	if confirmed(runtime) {
		return nil
	}
	_, plan := m.PlanApproval(runtime)
	return []modules.InputField{{Key: optionConfirm, Prompt: "Credential Validation " + plan + ". Type yes to send them"}}
}

func (CredentialValidation) ValidateInput(key, value string) error {
	if key == optionConfirm && !strings.EqualFold(strings.TrimSpace(value), "yes") {
		return errors.New("type yes to send the attempts, or Esc to skip Credential Validation")
	}
	return nil
}

func confirmed(runtime *modules.Runtime) bool {
	value, ok := runtime.ModuleOption(credentialValidationID, optionConfirm)
	return ok && strings.EqualFold(strings.TrimSpace(value), "yes")
}
func (CredentialValidation) CredentialKinds() []modules.CredentialKind { return modules.AnyCredential }

func (CredentialValidation) IncludeInGlobalPlan() (bool, string) {
	return false, "credential validation sends recovered secrets to the domain and runs only when the operator starts it"
}

// PlanApproval always asks: the operator decides each time.
func (m CredentialValidation) PlanApproval(runtime *modules.Runtime) (bool, string) {
	candidates, err := validationCandidates(runtime)
	if err != nil || len(candidates) == 0 {
		return true, "sends recovered credentials to the domain (none are imported yet; the run will skip)"
	}
	credentialsCount := 0
	for _, account := range candidates {
		credentialsCount += len(account.records)
	}
	return true, fmt.Sprintf("sends up to %s for %s to the PDC emulator (one per credential, only for its own account); accounts within %d attempts of lockout are skipped after a live badPwdCount read; failed attempts count toward lockout and are logged by the DC", plural(credentialsCount, "Kerberos pre-authentication"), plural(len(candidates), "account"), optionInt(runtime, optionMargin, defaultMargin))
}

func (m CredentialValidation) DetailLines(runtime *modules.Runtime) []string {
	return []string{
		"Method: Kerberos pre-authentication (AS-REQ) to the PDC emulator; at most one encrypted attempt per credential",
		fmt.Sprintf("Lockout safety: live badPwdCount from the PDC emulator; skip unless %d attempts remain (MARGIN)", optionInt(runtime, optionMargin, defaultMargin)),
		fmt.Sprintf("Fine-grained policies that cannot be read are assumed to lock out after %s attempts (ASSUMED_PSO_THRESHOLD)", optionText(runtime, optionAssumedPSO, strconv.Itoa(defaultAssumedPSO))),
		"Never sprays: a secret is tried only for the account it was found with",
		"Pacing: " + optionText(runtime, optionDelay, defaultDelay) + " between attempts (DELAY)",
		"Not in Ctrl+A; asks for confirmation (CONFIRM=yes) before sending anything",
	}
}

func (CredentialValidation) CommandPreview(runtime *modules.Runtime) string {
	return "PwnFlow credential validation (Kerberos pre-authentication to the PDC emulator, lockout-aware)"
}

func (CredentialValidation) Check(ctx context.Context, runtime *modules.Runtime) error {
	if runtime == nil || strings.TrimSpace(runtime.ResultsRoot) == "" {
		return errors.New("runtime configuration is required")
	}
	if _, _, err := parseDelay(optionText(runtime, optionDelay, defaultDelay)); err != nil {
		return err
	}
	if !confirmed(runtime) {
		return modules.SkipError{Reason: "SKIPPED — Credential Validation was not confirmed (CONFIRM=yes)"}
	}
	candidates, err := validationCandidates(runtime)
	if err != nil {
		return err
	}
	if len(candidates) == 0 {
		return modules.SkipError{Reason: "SKIPPED — no imported credentials for accounts of " + runtime.Domain + "; import them with Credential Correlation first"}
	}
	return nil
}

func (CredentialValidation) ExecutionArtifactPath(resultsRoot string, started time.Time) string {
	name := started.UTC().Format("20060102-150405.000000000") + "-" + uuid.NewString()
	return filepath.Join(resultsRoot, credentialValidationDir, "executions", name, "credential-validation.json")
}

// candidateAccount is one account and the credentials to try for it, in
// the order they are tried.
type candidateAccount struct {
	user    string
	records []credentials.Record
}

// validationCandidates selects the store's credentials for accounts of the
// assessed domain. The assessment account and krbtgt are left out, as is
// any secret already queued for the account in another form (a password and
// its NT hash are one secret).
func validationCandidates(runtime *modules.Runtime) ([]candidateAccount, error) {
	store, err := credentials.Open(credentials.StorePath(runtime.ResultsRoot))
	if err != nil {
		return nil, err
	}
	filter := map[string]bool{}
	if value, ok := runtime.ModuleOption(credentialValidationID, optionAccounts); ok {
		for _, name := range strings.Split(value, ",") {
			user, _ := credentials.SplitIdentity(strings.TrimSpace(name))
			if user != "" {
				filter[strings.ToLower(user)] = true
			}
		}
	}
	self, _ := credentials.SplitIdentity(storage.AccountName(runtime.Username, runtime.Domain))
	if at := strings.IndexByte(self, '@'); at > 0 {
		self = self[:at]
	}
	byUser := map[string]*candidateAccount{}
	seen := map[string]bool{}
	records := append([]credentials.Record(nil), store.Records...)
	sort.SliceStable(records, func(i, j int) bool { return kindOrder(records[i].Kind) < kindOrder(records[j].Kind) })
	for _, record := range records {
		user := strings.ToLower(record.User)
		if record.Scope != credentials.ScopeDomain || !sameDomain(record.Domain, runtime.Domain) || user == "krbtgt" || user == strings.ToLower(self) {
			continue
		}
		if len(filter) > 0 && !filter[user] {
			continue
		}
		key := user + "\x00" + store.SecretGroup(record)
		if seen[key] {
			continue
		}
		seen[key] = true
		entry := byUser[user]
		if entry == nil {
			entry = &candidateAccount{user: record.User}
			byUser[user] = entry
		}
		entry.records = append(entry.records, record)
	}
	users := make([]string, 0, len(byUser))
	for user := range byUser {
		users = append(users, user)
	}
	sort.Strings(users)
	result := make([]candidateAccount, 0, len(users))
	for _, user := range users {
		result = append(result, *byUser[user])
	}
	return result, nil
}

func kindOrder(kind credentials.Kind) int {
	switch kind {
	case credentials.KindPassword:
		return 0
	case credentials.KindAES256:
		return 1
	case credentials.KindAES128:
		return 2
	}
	return 3
}

// sameDomain accepts no domain, the assessed domain, and its NetBIOS-style
// first label.
func sameDomain(domain, assessed string) bool {
	domain, assessed = strings.ToLower(strings.TrimSpace(domain)), strings.ToLower(strings.TrimSpace(assessed))
	if domain == "" || domain == assessed {
		return true
	}
	return !strings.Contains(domain, ".") && domain == strings.SplitN(assessed, ".", 2)[0]
}

// validationDirectory is the LDAP access validation needs; tests replace it.
type validationDirectory interface {
	Search(ctx context.Context, target, dcHost string, request *ldap.SearchRequest) (*ldap.SearchResult, error)
}

type ldapValidationDirectory struct{ runtime *modules.Runtime }

func (d ldapValidationDirectory) Search(ctx context.Context, target, dcHost string, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	r := d.runtime
	options := r.LDAPOptions
	cfg := config.Config{Target: target, Domain: r.Domain, Username: r.Username, Password: r.Password, NTHash: r.NTHash, CCache: r.CCache, DCHost: r.DCHost}
	if target != r.Target {
		cfg.DCHost = dcHost
		options.TLSServerName = dcHost
	}
	result, _, err := ldaptransport.Search(ctx, cfg, options, request)
	return result, err
}

// kerberosChecker sends the attempt; tests replace it.
type kerberosChecker func(ctx context.Context, address, realm string, record credentials.Record) credentials.KerberosCheck

func (m CredentialValidation) Run(ctx context.Context, runtime *modules.Runtime, sink modules.OutputSink) error {
	if err := m.Check(ctx, runtime); err != nil {
		return err
	}
	checker := func(ctx context.Context, address, realm string, record credentials.Record) credentials.KerberosCheck {
		return credentials.CheckKerberos(ctx, address, realm, record, 10*time.Second)
	}
	return m.run(ctx, runtime, sink, ldapValidationDirectory{runtime: runtime}, checker, sleepContext)
}

type sleeper func(ctx context.Context, d time.Duration) error

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// accountState is what the PDC emulator reports for an account right
// before an attempt.
type accountState struct {
	found       bool
	dn          string
	badPwdCount int
	lockedAt    time.Time
	disabled    bool
	pwdLastSet  time.Time
	adminCount  bool
	memberOf    []string
}

func (m CredentialValidation) run(ctx context.Context, runtime *modules.Runtime, sink modules.OutputSink, dir validationDirectory, check kerberosChecker, sleep sleeper) error {
	candidates, err := validationCandidates(runtime)
	if err != nil {
		return err
	}
	minDelay, maxDelay, err := parseDelay(optionText(runtime, optionDelay, defaultDelay))
	if err != nil {
		return err
	}
	margin := optionInt(runtime, optionMargin, defaultMargin)
	includeStale := strings.EqualFold(optionText(runtime, optionIncludeStale, "no"), "yes")
	started := time.Now().UTC()
	base := domainBaseDN(runtime.Domain)

	policy, lockoutDuration, pdcHost, err := readLockoutPolicy(ctx, dir, runtime, base)
	if err != nil {
		return err
	}
	policy.Margin = margin
	pdcAddress, err := resolvePDC(ctx, dir, runtime, base, pdcHost)
	if err != nil {
		return err
	}
	threshold := effectiveThreshold(policy)
	fmt.Fprintf(sink, "[*] PDC emulator: %s (%s)\n", fallbackValue(pdcHost, "unknown"), pdcAddress)
	fmt.Fprintf(sink, "[*] Lockout: domain threshold %d, fine-grained policies: %s; applying threshold %d with margin %d\n", policy.DomainThreshold, policy.PSOs, threshold, margin)

	artifact := credentials.ValidationArtifact{SchemaVersion: 1, Assessment: strings.ToLower(runtime.Domain), PDC: pdcHost, PDCAddress: pdcAddress, Method: "kerberos-preauth", Lockout: policy, StartedAt: started}
	attempts := 0
	for _, account := range candidates {
		if err := ctx.Err(); err != nil {
			break
		}
		for _, record := range account.records {
			result := credentials.ValidationResult{RecordID: record.ID, Account: record.Identity(), Kind: record.Kind, Sources: record.Sources, Threshold: threshold, At: time.Now().UTC()}
			state, err := readAccountState(ctx, dir, pdcAddress, pdcHost, base, record.User)
			if err != nil {
				result.Outcome, result.Reason = credentials.OutcomeSkipped, "could not read the account's failed-logon count from the PDC emulator: "+err.Error()
				artifact.Results = append(artifact.Results, result)
				fmt.Fprintf(sink, "[-] %s (%s): skipped — %s\n", result.Account, record.Kind.Label(), result.Reason)
				break
			}
			result.BadPwdCount = state.badPwdCount
			result.Privileged = privilegeHints(state)
			if reason := skipReason(state, record, threshold, margin, lockoutDuration, includeStale, time.Now().UTC()); reason != "" {
				result.Outcome, result.Reason = credentials.OutcomeSkipped, reason
				artifact.Results = append(artifact.Results, result)
				fmt.Fprintf(sink, "[-] %s (%s): skipped — %s\n", result.Account, record.Kind.Label(), reason)
				continue
			}
			if attempts > 0 {
				if err := sleep(ctx, jitter(minDelay, maxDelay)); err != nil {
					break
				}
			}
			outcome := check(ctx, pdcAddress, runtime.Domain, record)
			attempts++
			result.Outcome, result.Reason, result.Attempted, result.At = outcome.Outcome, outcome.Reason, outcome.Sent, time.Now().UTC()
			artifact.Results = append(artifact.Results, result)
			marker := "[-]"
			if outcome.Outcome == credentials.OutcomeValid || outcome.Outcome == credentials.OutcomeValidExpired {
				marker = "[+]"
			}
			fmt.Fprintf(sink, "%s %s (%s): %s — %s\n", marker, result.Account, record.Kind.Label(), outcome.Outcome, outcome.Reason)
			if outcome.Outcome == credentials.OutcomeValid || outcome.Outcome == credentials.OutcomeValidExpired || outcome.Outcome == credentials.OutcomeLocked || outcome.Outcome == credentials.OutcomeUnknownPrincipal {
				break
			}
			if outcome.Outcome == credentials.OutcomeError && strings.Contains(outcome.Reason, "clock skew") {
				return fmt.Errorf("stopped: %s", outcome.Reason)
			}
		}
	}
	artifact.FinishedAt = time.Now().UTC()
	valid := 0
	for _, result := range artifact.Results {
		if result.Outcome == credentials.OutcomeValid || result.Outcome == credentials.OutcomeValidExpired {
			valid++
		}
	}
	fmt.Fprintf(sink, "[*] %d attempts, %d credentials work, %d results\n", attempts, valid, len(artifact.Results))
	output := runtime.ExecutionOutputPath
	if output == "" {
		output = m.ExecutionArtifactPath(runtime.ResultsRoot, started)
	}
	if err := credentials.WriteJSON(output, artifact); err != nil {
		return err
	}
	return ctx.Err()
}

// skipReason decides whether an attempt is safe and worthwhile.
func skipReason(state accountState, record credentials.Record, threshold, margin int, lockoutDuration time.Duration, includeStale bool, now time.Time) string {
	switch {
	case !state.found:
		return "the PDC emulator has no account with this name"
	case state.disabled:
		return "the account is disabled"
	case !state.lockedAt.IsZero() && (lockoutDuration <= 0 || now.Before(state.lockedAt.Add(lockoutDuration))):
		return "the account is locked out"
	case threshold > 0 && state.badPwdCount+1 > threshold-margin:
		return fmt.Sprintf("badPwdCount is %d of %d; an attempt would leave fewer than %d before lockout", state.badPwdCount, threshold, margin)
	}
	if !includeStale && !state.pwdLastSet.IsZero() && allSourcesBefore(record.Sources, state.pwdLastSet) {
		return "the password was changed after every source was written (set INCLUDE_STALE=yes to try anyway)"
	}
	return ""
}

func allSourcesBefore(sources []credentials.Source, moment time.Time) bool {
	if len(sources) == 0 {
		return false
	}
	for _, source := range sources {
		if source.Modified.IsZero() || !source.Modified.Before(moment) {
			return false
		}
	}
	return true
}

// effectiveThreshold is the lowest lockout threshold that may apply: the
// domain's, every readable fine-grained policy's, and an assumed one when
// fine-grained policies cannot be read.
func effectiveThreshold(policy credentials.LockoutPolicy) int {
	threshold := 0
	lower := func(value int) {
		if value > 0 && (threshold == 0 || value < threshold) {
			threshold = value
		}
	}
	lower(policy.DomainThreshold)
	lower(policy.AssumedPSO)
	return threshold
}

func readLockoutPolicy(ctx context.Context, dir validationDirectory, runtime *modules.Runtime, base string) (credentials.LockoutPolicy, time.Duration, string, error) {
	var policy credentials.LockoutPolicy
	result, err := dir.Search(ctx, runtime.Target, runtime.DCHost, ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"lockoutThreshold", "lockOutObservationWindow", "lockoutDuration", "fSMORoleOwner"}, nil))
	if err != nil {
		return policy, 0, "", fmt.Errorf("read the domain lockout policy: %w", err)
	}
	if len(result.Entries) == 0 {
		return policy, 0, "", errors.New("the domain object returned no attributes; the lockout policy is unknown, so nothing is tried")
	}
	entry := result.Entries[0]
	threshold, err := strconv.Atoi(entry.GetAttributeValue("lockoutThreshold"))
	if err != nil {
		return policy, 0, "", errors.New("the domain lockout threshold is not readable; nothing is tried")
	}
	policy.DomainThreshold = threshold
	policy.ObservationMins = int(intervalDuration(entry.GetAttributeValue("lockOutObservationWindow")).Minutes())
	duration := intervalDuration(entry.GetAttributeValue("lockoutDuration"))
	pdcHost := ""
	if owner := entry.GetAttributeValue("fSMORoleOwner"); owner != "" {
		// The role owner is the DC's "CN=NTDS Settings" object; its parent is
		// the server object holding the host name.
		if _, server, ok := strings.Cut(owner, ","); ok && strings.HasPrefix(strings.ToUpper(owner), "CN=NTDS SETTINGS,") {
			if found, err := dir.Search(ctx, runtime.Target, runtime.DCHost, ldap.NewSearchRequest(server, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"dNSHostName"}, nil)); err == nil && len(found.Entries) > 0 {
				pdcHost = strings.ToLower(found.Entries[0].GetAttributeValue("dNSHostName"))
			}
		}
	}
	assumed := defaultAssumedPSO
	if value, ok := runtime.ModuleOption(credentialValidationID, optionAssumedPSO); ok {
		if strings.EqualFold(value, "none") {
			assumed = 0
		} else if parsed, err := strconv.Atoi(value); err == nil && parsed >= 0 {
			assumed = parsed
		}
	}
	psos, err := dir.Search(ctx, runtime.Target, runtime.DCHost, ldap.NewSearchRequest("CN=Password Settings Container,CN=System,"+base, ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=msDS-PasswordSettings)", []string{"msDS-LockoutThreshold"}, nil))
	switch {
	case err == nil && len(psos.Entries) > 0:
		lowest := 0
		for _, pso := range psos.Entries {
			if value, err := strconv.Atoi(pso.GetAttributeValue("msDS-LockoutThreshold")); err == nil && value > 0 && (lowest == 0 || value < lowest) {
				lowest = value
			}
		}
		policy.PSOs = fmt.Sprintf("%d readable, lowest threshold %d", len(psos.Entries), lowest)
		policy.AssumedPSO = lowest
	default:
		policy.PSOs = "none visible (there may be none, or this account cannot read them)"
		if assumed > 0 {
			policy.PSOs += fmt.Sprintf("; assuming one locks out after %d", assumed)
		}
		policy.AssumedPSO = assumed
	}
	return policy, duration, pdcHost, nil
}

// resolvePDC finds the PDC emulator's address: the PDC option, the
// assessment DC when it holds the role, the system resolver, or the
// assessment DC when it is the domain's only DC.
func resolvePDC(ctx context.Context, dir validationDirectory, runtime *modules.Runtime, base, pdcHost string) (string, error) {
	if value, ok := runtime.ModuleOption(credentialValidationID, optionPDC); ok {
		return value, nil
	}
	if pdcHost == "" {
		return "", errors.New("the PDC emulator is not readable from the domain object; set PDC=<address>")
	}
	if strings.EqualFold(pdcHost, runtime.DCHost) {
		return runtime.Target, nil
	}
	if addresses, err := net.DefaultResolver.LookupHost(ctx, pdcHost); err == nil && len(addresses) > 0 {
		for _, address := range addresses {
			if address == runtime.Target {
				return runtime.Target, nil
			}
		}
		return addresses[0], nil
	}
	result, err := dir.Search(ctx, runtime.Target, runtime.DCHost, ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))", []string{"dNSHostName"}, nil))
	if err == nil && len(result.Entries) == 1 && strings.EqualFold(result.Entries[0].GetAttributeValue("dNSHostName"), pdcHost) {
		return runtime.Target, nil
	}
	return "", fmt.Errorf("the PDC emulator %s does not resolve; add it to /etc/hosts or set PDC=<address>", pdcHost)
}

func readAccountState(ctx context.Context, dir validationDirectory, pdcAddress, pdcHost, base, user string) (accountState, error) {
	filter := "(&(|(objectCategory=person)(objectCategory=computer))(sAMAccountName=" + ldap.EscapeFilter(user) + "))"
	result, err := dir.Search(ctx, pdcAddress, pdcHost, ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 0, false, filter, []string{"badPwdCount", "lockoutTime", "userAccountControl", "pwdLastSet", "adminCount", "memberOf"}, nil))
	if err != nil {
		return accountState{}, err
	}
	if len(result.Entries) != 1 {
		return accountState{}, nil
	}
	entry := result.Entries[0]
	state := accountState{found: true, dn: entry.DN}
	count := entry.GetAttributeValue("badPwdCount")
	if count == "" {
		// Without the count no lockout decision is possible.
		return accountState{}, errors.New("badPwdCount is not readable")
	}
	state.badPwdCount, _ = strconv.Atoi(count)
	state.lockedAt = fileTime(entry.GetAttributeValue("lockoutTime"))
	if uac, err := strconv.ParseInt(entry.GetAttributeValue("userAccountControl"), 10, 64); err == nil {
		state.disabled = uac&2 != 0
	}
	state.pwdLastSet = fileTime(entry.GetAttributeValue("pwdLastSet"))
	state.adminCount = entry.GetAttributeValue("adminCount") == "1"
	for _, group := range entry.GetAttributeValues("memberOf") {
		if parsed, err := ldap.ParseDN(group); err == nil && len(parsed.RDNs) > 0 && len(parsed.RDNs[0].Attributes) > 0 {
			state.memberOf = append(state.memberOf, parsed.RDNs[0].Attributes[0].Value)
		}
	}
	return state, nil
}

func privilegeHints(state accountState) []string {
	var hints []string
	if state.adminCount {
		hints = append(hints, "adminCount=1")
	}
	return append(hints, state.memberOf...)
}

// fileTime converts a Windows FILETIME (100 ns since 1601) to a time; zero
// and "never" are the zero time.
func fileTime(value string) time.Time {
	ticks, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || ticks <= 0 || ticks == 1<<63-1 {
		return time.Time{}
	}
	return time.Unix((ticks-116444736000000000)/10000000, 0).UTC()
}

// intervalDuration converts a negative 100 ns interval (lockoutDuration,
// lockOutObservationWindow) to a duration.
func intervalDuration(value string) time.Duration {
	ticks, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return 0
	}
	if ticks < 0 {
		ticks = -ticks
	}
	return time.Duration(ticks) * 100
}

func domainBaseDN(domain string) string {
	var parts []string
	for _, label := range strings.Split(strings.Trim(domain, "."), ".") {
		if label = strings.TrimSpace(label); label != "" {
			parts = append(parts, "DC="+label)
		}
	}
	return strings.Join(parts, ",")
}

func parseDelay(value string) (time.Duration, time.Duration, error) {
	value = strings.TrimSpace(value)
	low, high := value, value
	if before, after, ok := strings.Cut(value, "-"); ok {
		low, high = before, after
	}
	minDelay, err := time.ParseDuration(strings.TrimSpace(low))
	if err != nil {
		return 0, 0, fmt.Errorf("DELAY %q: use a duration or a range such as 2s-6s", value)
	}
	maxDelay, err := time.ParseDuration(strings.TrimSpace(high))
	if err != nil || maxDelay < minDelay || minDelay < 0 {
		return 0, 0, fmt.Errorf("DELAY %q: use a duration or a range such as 2s-6s", value)
	}
	return minDelay, maxDelay, nil
}

func jitter(low, high time.Duration) time.Duration {
	if high <= low {
		return low
	}
	return low + time.Duration(rand.Int63n(int64(high-low)))
}

func optionText(runtime *modules.Runtime, key, fallback string) string {
	if value, ok := runtime.ModuleOption(credentialValidationID, key); ok {
		return value
	}
	return fallback
}

func optionInt(runtime *modules.Runtime, key string, fallback int) int {
	if value, ok := runtime.ModuleOption(credentialValidationID, key); ok {
		if parsed, err := strconv.Atoi(value); err == nil && parsed >= 0 {
			return parsed
		}
	}
	return fallback
}

func plural(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(count) + " " + noun + "s"
}
