package findings

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/pwnflow/pwnflow/internal/credentials"
	"github.com/pwnflow/pwnflow/internal/storage"
)

// CredentialCorrelationTool is the source tool of credential correlation
// Findings.
const CredentialCorrelationTool = credentials.CorrelationTool

// CredentialValidationTool is the source tool of credential validation
// Findings.
const CredentialValidationTool = credentials.ValidationTool

const credentialParserVersion = "credentials-v1"

// directoryAccount is a user or computer from a RustHound collection.
type directoryAccount struct {
	object       collectedObject
	sam          string
	domain       string
	enabled      bool
	enabledKnown bool
	pwdLastSet   time.Time
	privileged   []string
	protected    bool
	hasSPN       bool
}

// loadDirectoryAccounts indexes a collection's users and computers by lower
// case sAMAccountName.
func loadDirectoryAccounts(ctx context.Context, path string) (map[string][]directoryAccount, error) {
	exports, err := readRustHoundExports(ctx, path)
	if err != nil {
		return nil, err
	}
	objects := map[string]collectedObject{}
	for _, item := range exports {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var export rustHoundExport
		if err := json.Unmarshal(item.data, &export); err != nil {
			return nil, fmt.Errorf("parse RustHound artifact %s: %w", item.path, err)
		}
		if export.Meta.Type == "" || export.Data == nil {
			continue
		}
		for position, raw := range export.Data {
			object, _, err := decodeObject(raw, export.Meta.Type)
			if err != nil || object.ID == "" {
				continue
			}
			object.Artifact = item.path
			object.RefPrefix = fmt.Sprintf("/data/%d/Properties", position)
			if existing, ok := objects[object.ID]; ok {
				object = mergeDuplicateObject(existing, object)
			}
			objects[object.ID] = object
		}
	}
	privileged := privilegedMembership(objects)
	protected := map[string]bool{}
	for _, object := range objects {
		if strings.EqualFold(object.Type, "groups") && strings.HasSuffix(object.ID, "-525") {
			for _, member := range groupMemberIDs(object) {
				protected[member] = true
			}
		}
	}
	index := map[string][]directoryAccount{}
	for _, object := range objects {
		kind := strings.ToLower(object.Type)
		if kind != "users" && kind != "computers" {
			continue
		}
		props := object.Properties
		sam := firstString(props, "samaccountname")
		if sam == "" {
			sam, _ = splitAccount(object.Name)
			if kind == "computers" {
				sam += "$"
			}
		}
		if sam == "" {
			continue
		}
		account := directoryAccount{object: object, sam: sam, domain: strings.ToLower(firstString(props, "domain")), privileged: privileged[object.ID], protected: protected[object.ID]}
		account.enabled, account.enabledKnown = rawBoolValue(props, "enabled")
		if set, known := rawIntValue(props, "pwdlastset"); known && set > 0 {
			account.pwdLastSet = time.Unix(set, 0).UTC()
		}
		account.hasSPN, _ = rawBoolValue(props, "hasspn")
		key := strings.ToLower(sam)
		index[key] = append(index[key], account)
	}
	return index, nil
}

// matchAccount finds the directory account a credential names. A local
// account never matches; without a domain the assessed domain decides
// between namesakes.
func matchAccount(record credentials.PublicRecord, index map[string][]directoryAccount, assessment string) (directoryAccount, bool) {
	if record.Scope == credentials.ScopeLocal {
		return directoryAccount{}, false
	}
	domain := strings.ToLower(record.Domain)
	var matches []directoryAccount
	for _, account := range index[strings.ToLower(record.User)] {
		if domainsAgree(domain, account.domain) {
			matches = append(matches, account)
		}
	}
	if len(matches) == 1 {
		return matches[0], true
	}
	for _, account := range matches {
		if strings.EqualFold(account.domain, assessment) {
			return account, true
		}
	}
	return directoryAccount{}, false
}

// credentialFreshness compares when a source was written with when the
// account's password was last set.
func credentialFreshness(source credentials.Source, pwdLastSet time.Time) string {
	switch {
	case pwdLastSet.IsZero() || source.Modified.IsZero():
		return "unknown"
	case source.Modified.Before(pwdLastSet):
		return "password_changed_since"
	}
	return "current_when_found"
}

func accountLabel(account directoryAccount) string {
	if account.object.Name != "" {
		return account.object.Name
	}
	return account.sam
}

// AnalyzeCredentialCorrelation turns a correlation artifact into Findings:
// one per directory account a recovered credential belongs to, one per
// secret several accounts share, and one listing identities that match no
// directory account.
func AnalyzeCredentialCorrelation(ctx context.Context, artifactPath string, assessmentID, executionID int64, now time.Time) ([]storage.FindingInput, error) {
	artifact, err := credentials.ReadCorrelation(artifactPath)
	if err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var index map[string][]directoryAccount
	directoryNote := ""
	if artifact.RustHoundCollection == "" {
		directoryNote = "no RustHound-CE collection of the domain was available"
	} else if index, err = loadDirectoryAccounts(ctx, artifact.RustHoundCollection); err != nil {
		directoryNote = "the RustHound-CE collection could not be read: " + err.Error()
		index = nil
	}
	assessmentUser, _ := credentials.SplitIdentity(artifact.AssessmentAccount)
	if at := strings.IndexByte(artifact.AssessmentAccount, '@'); at > 0 {
		assessmentUser = artifact.AssessmentAccount[:at]
	}

	type matched struct {
		account directoryAccount
		records []credentials.PublicRecord
	}
	byAccount := map[string]*matched{}
	var unmatched []map[string]any
	groupAccounts := map[string]map[string]bool{}
	groupPrivileged := map[string][]string{}
	// groupSystem counts the directory and local accounts of a group: a
	// secret shared only by application logins matters less.
	groupSystem := map[string]map[string]bool{}
	groupKinds := map[string]map[credentials.Kind]bool{}
	for _, record := range artifact.Records {
		identity := record.Identity()
		account, ok := directoryAccount{}, false
		if index != nil {
			account, ok = matchAccount(record, index, artifact.Assessment)
		}
		if ok {
			identity = accountLabel(account)
		}
		if groupAccounts[record.SecretGroup] == nil {
			groupAccounts[record.SecretGroup] = map[string]bool{}
			groupKinds[record.SecretGroup] = map[credentials.Kind]bool{}
		}
		groupAccounts[record.SecretGroup][strings.ToLower(identity)] = true
		groupKinds[record.SecretGroup][record.Kind] = true
		if ok || record.Scope == credentials.ScopeLocal {
			if groupSystem[record.SecretGroup] == nil {
				groupSystem[record.SecretGroup] = map[string]bool{}
			}
			groupSystem[record.SecretGroup][strings.ToLower(identity)] = true
		}
		if !ok {
			reason := "no directory account with this name"
			switch {
			case record.Scope == credentials.ScopeLocal:
				reason = "local account of a host"
			case index == nil:
				reason = directoryNote
			}
			unmatched = append(unmatched, map[string]any{"identity": record.Identity(), "kind": record.Kind.Label(), "reason": reason, "sources": sourceLocations(record.Sources)})
			continue
		}
		if len(account.privileged) > 0 {
			groupPrivileged[record.SecretGroup] = appendUniqueString(groupPrivileged[record.SecretGroup], identity)
		}
		if strings.EqualFold(account.sam, assessmentUser) && strings.EqualFold(account.domain, artifact.Assessment) {
			continue
		}
		entry := byAccount[account.object.ID]
		if entry == nil {
			entry = &matched{account: account}
			byAccount[account.object.ID] = entry
		}
		entry.records = append(entry.records, record)
	}

	var result []storage.FindingInput
	ids := make([]string, 0, len(byAccount))
	for id := range byAccount {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		result = append(result, exposedAccountFinding(byAccount[id].account, byAccount[id].records, artifactPath, assessmentID, executionID, now))
	}

	// A local account from output that names no host (".\\user") is the
	// same account as one named with its host in another dump of it.
	for _, accounts := range groupAccounts {
		for account := range accounts {
			if !strings.HasPrefix(account, `.\`) {
				continue
			}
			for other := range accounts {
				if other != account && strings.HasSuffix(other, `\`+account[2:]) {
					delete(accounts, account)
					break
				}
			}
		}
	}
	groups := make([]string, 0, len(groupAccounts))
	for group, accounts := range groupAccounts {
		if len(accounts) > 1 {
			groups = append(groups, group)
		}
	}
	sort.Strings(groups)
	for _, group := range groups {
		accounts := make([]string, 0, len(groupAccounts[group]))
		for account := range groupAccounts[group] {
			accounts = append(accounts, account)
		}
		sort.Strings(accounts)
		var kinds []string
		for kind := range groupKinds[group] {
			kinds = append(kinds, kind.Label())
		}
		sort.Strings(kinds)
		severity := "low"
		switch {
		case len(groupPrivileged[group]) > 0:
			severity = "high"
		case len(groupSystem[group]) > 0:
			severity = "medium"
		}
		evidence, _ := json.Marshal(map[string]any{"secret_group": group, "accounts": accounts, "directory_or_local_accounts": len(groupSystem[group]), "privileged_accounts": groupPrivileged[group], "kinds": kinds, "secret": "not shown; the value is in the 0600 credential store"})
		result = append(result, storage.FindingInput{
			FindingKey: stableSourceKey(assessmentID, "credential-correlation-reuse", group, nil), AssessmentID: assessmentID,
			SourceTool: CredentialCorrelationTool, SourceExecution: executionID, FindingType: "credential_secret_reuse",
			Title:       fmt.Sprintf("Same secret used by %d accounts", len(accounts)),
			Description: "Credentials recovered for different accounts hold the same secret (" + strings.Join(kinds, ", ") + "). Whoever holds one holds all of them. Local accounts with the same NT hash on several hosts allow pass-the-hash between those hosts. Whether the secret is still current was not verified.",
			Severity:    severity, Confidence: "observed-source",
			AffectedObject: accounts[0], RelatedObject: strings.Join(accounts[1:], ", "),
			EvidenceJSON: string(evidence), ArtifactPath: artifactPath, ArtifactRef: "/records",
			ObservedAt: now, Status: "open", ParserVersion: credentialParserVersion,
		})
	}

	if len(unmatched) > 0 {
		sort.SliceStable(unmatched, func(i, j int) bool {
			return strings.ToLower(fmt.Sprint(unmatched[i]["identity"])) < strings.ToLower(fmt.Sprint(unmatched[j]["identity"]))
		})
		total := len(unmatched)
		if len(unmatched) > 200 {
			unmatched = unmatched[:200]
		}
		evidence, _ := json.Marshal(map[string]any{"identities": unmatched, "total": total, "directory": fallbackString(directoryNote, artifact.RustHoundCollection)})
		description := "These recovered credentials belong to no account in the RustHound-CE collection: local accounts of hosts, application or database logins, or accounts of other domains. They are listed so none is overlooked; they may still open the systems they came from."
		if directoryNote != "" {
			description = "Recovered credentials could not be matched to directory accounts because " + directoryNote + ". Run RustHound-CE, then Credential Correlation again."
		}
		result = append(result, storage.FindingInput{
			FindingKey: stableSourceKey(assessmentID, "credential-correlation-unmatched", artifact.Assessment, nil), AssessmentID: assessmentID,
			SourceTool: CredentialCorrelationTool, SourceExecution: executionID, FindingType: "credential_unmatched_identities",
			Title:       fmt.Sprintf("%d recovered credentials match no directory account", total),
			Description: description, Severity: "informational", Confidence: "observed-source",
			AffectedObject: artifact.Assessment, EvidenceJSON: string(evidence), ArtifactPath: artifactPath, ArtifactRef: "/records",
			ObservedAt: now, Status: "open", ParserVersion: credentialParserVersion,
		})
	}
	return result, nil
}

func exposedAccountFinding(account directoryAccount, records []credentials.PublicRecord, artifactPath string, assessmentID, executionID int64, now time.Time) storage.FindingInput {
	label := accountLabel(account)
	var details []map[string]any
	var tools []string
	allStale := true
	for _, record := range records {
		var sources []map[string]any
		for _, source := range record.Sources {
			freshness := credentialFreshness(source, account.pwdLastSet)
			if freshness != "password_changed_since" {
				allStale = false
			}
			entry := map[string]any{"tool": source.Tool, "location": source.Location, "freshness": freshness}
			if !source.Modified.IsZero() {
				entry["modified"] = source.Modified.UTC().Format(time.RFC3339)
			}
			if source.Verification != "" {
				entry["finder_verification"] = source.Verification
			}
			sources = append(sources, entry)
			tools = appendUniqueString(tools, source.Tool)
		}
		details = append(details, map[string]any{"record_id": record.ID, "kind": record.Kind.Label(), "sources": sources})
	}
	sort.Strings(tools)
	severity := "medium"
	switch {
	case account.enabledKnown && !account.enabled:
		severity = "low"
	case allStale:
		severity = "low"
	case len(account.privileged) > 0:
		severity = "high"
	}
	title := "Recovered credential for " + label
	if len(account.privileged) > 0 {
		title += " (privileged)"
	}
	description := "A credential for this directory account was recovered by " + strings.Join(tools, ", ") + "."
	if len(account.privileged) > 0 {
		description += " The account is a member of " + strings.Join(account.privileged, ", ") + "."
	}
	switch {
	case account.enabledKnown && !account.enabled:
		description += " The account is disabled."
	case allStale:
		description += " The password was changed after every source was written, so the credential is probably stale."
	}
	var locations []string
	for _, record := range records {
		for _, source := range record.Sources {
			locations = appendUniqueString(locations, source.Location)
		}
	}
	sort.Strings(locations)
	if len(locations) > 5 {
		locations = append(locations[:5], fmt.Sprintf("and %d more", len(locations)-5))
	}
	description += " Found in: " + strings.Join(locations, ", ") + "."
	description += " Whether the credential still works was not tested; Credential Validation can check it with one lockout-aware attempt."
	evidence := map[string]any{
		"account": label, "account_id": account.object.ID, "sam_account_name": account.sam, "domain": account.domain,
		"privileged_groups": account.privileged, "protected_users": account.protected, "kerberoastable": account.hasSPN,
		"credentials": details, "validation": "not tested",
	}
	if account.enabledKnown {
		evidence["enabled"] = account.enabled
	}
	if !account.pwdLastSet.IsZero() {
		evidence["pwd_last_set"] = account.pwdLastSet.Format(time.RFC3339)
	}
	data, _ := json.Marshal(evidence)
	return storage.FindingInput{
		FindingKey: stableSourceKey(assessmentID, "credential-correlation-account", strings.ToLower(account.object.ID), nil), AssessmentID: assessmentID,
		SourceTool: CredentialCorrelationTool, SourceExecution: executionID, FindingType: "credential_exposed_account",
		Title: title, Description: description, Severity: severity, Confidence: "observed-source",
		AffectedObjectID: account.object.ID, AffectedObject: label,
		EvidenceJSON: string(data), ArtifactPath: artifactPath, ArtifactRef: "/records",
		ObservedAt: now, Status: "open", ParserVersion: credentialParserVersion,
	}
}

func sourceLocations(sources []credentials.Source) []string {
	var locations []string
	for _, source := range sources {
		locations = appendUniqueString(locations, source.Tool+": "+source.Location)
	}
	return locations
}
