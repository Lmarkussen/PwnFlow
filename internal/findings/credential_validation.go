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

// AnalyzeCredentialValidation turns a validation artifact into Findings: one
// per account a recovered credential was proven to work for, and one summary
// of every attempt and skip.
func AnalyzeCredentialValidation(ctx context.Context, artifactPath string, assessmentID, executionID int64, now time.Time) ([]storage.FindingInput, error) {
	artifact, err := credentials.ReadValidation(artifactPath)
	if err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	type proven struct {
		label   string
		results []credentials.ValidationResult
		expired bool
	}
	byAccount := map[string]*proven{}
	counts := map[string]int{}
	var rows []map[string]any
	for _, result := range artifact.Results {
		counts[result.Outcome]++
		user, _ := credentials.SplitIdentity(result.Account)
		label := strings.ToUpper(user + "@" + artifact.Assessment)
		rows = append(rows, map[string]any{"account": label, "kind": result.Kind.Label(), "outcome": result.Outcome, "reason": result.Reason, "attempted": result.Attempted, "bad_pwd_count_before": result.BadPwdCount, "threshold": result.Threshold, "at": result.At.UTC().Format(time.RFC3339)})
		if result.Outcome != credentials.OutcomeValid && result.Outcome != credentials.OutcomeValidExpired {
			continue
		}
		key := strings.ToLower(user)
		entry := byAccount[key]
		if entry == nil {
			entry = &proven{label: label}
			byAccount[key] = entry
		}
		entry.results = append(entry.results, result)
		if result.Outcome == credentials.OutcomeValidExpired {
			entry.expired = true
		}
	}
	var findings []storage.FindingInput
	keys := make([]string, 0, len(byAccount))
	for key := range byAccount {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		entry := byAccount[key]
		var kinds, sources, privileged []string
		for _, result := range entry.results {
			kinds = appendUniqueString(kinds, result.Kind.Label())
			for _, source := range result.Sources {
				sources = appendUniqueString(sources, source.Tool+": "+source.Location)
			}
			for _, hint := range result.Privileged {
				privileged = appendUniqueString(privileged, hint)
			}
		}
		severity := "medium"
		if isPrivilegedHint(privileged) {
			severity = "high"
		}
		var locations []string
		for _, result := range entry.results {
			for _, source := range result.Sources {
				locations = appendUniqueString(locations, source.Location)
			}
		}
		sort.Strings(locations)
		if len(locations) > 5 {
			locations = append(locations[:5], fmt.Sprintf("and %d more", len(locations)-5))
		}
		foundIn := ""
		if len(locations) > 0 {
			foundIn = " Found in: " + strings.Join(locations, ", ") + "."
		}
		findingType, title := "credential_validated", "Recovered credential works for "+entry.label
		description := "The KDC accepted a recovered " + strings.Join(kinds, " / ") + " for this account: the credential is current and can be used to log in as it."
		if entry.expired && len(entry.results) == 1 {
			findingType, title = "credential_valid_password_expired", "Recovered password is correct but expired for "+entry.label
			description = "The KDC confirmed the recovered password but reports it expired. Setting a new password over kpasswd with the old one takes over the account."
		}
		description += foundIn
		evidence, _ := json.Marshal(map[string]any{
			"account": entry.label, "kinds": kinds, "sources": sources, "groups": privileged,
			"method": artifact.Method, "pdc": artifact.PDC, "validated_at": entry.results[0].At.UTC().Format(time.RFC3339),
			"secret": "not shown; the value is in the 0600 credential store",
		})
		findings = append(findings, storage.FindingInput{
			FindingKey: stableSourceKey(assessmentID, "credential-validation-valid", key+"@"+artifact.Assessment, nil), AssessmentID: assessmentID,
			SourceTool: CredentialValidationTool, SourceExecution: executionID, FindingType: findingType,
			Title: title, Description: description, Severity: severity, Confidence: "confirmed-authentication",
			AffectedObject: entry.label, EvidenceJSON: string(evidence), ArtifactPath: artifactPath, ArtifactRef: "/results",
			ObservedAt: now, Status: "open", ParserVersion: credentialParserVersion,
		})
	}
	if len(rows) > 0 {
		var parts []string
		for _, outcome := range []string{credentials.OutcomeValid, credentials.OutcomeValidExpired, credentials.OutcomeInvalid, credentials.OutcomeLocked, credentials.OutcomeUnknownPrincipal, credentials.OutcomeUnsupported, credentials.OutcomeSkipped, credentials.OutcomeError} {
			if counts[outcome] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", counts[outcome], strings.ReplaceAll(outcome, "_", " ")))
			}
		}
		evidence, _ := json.Marshal(map[string]any{"results": rows, "counts": counts, "lockout": artifact.Lockout, "pdc": artifact.PDC, "pdc_address": artifact.PDCAddress, "method": artifact.Method})
		findings = append(findings, storage.FindingInput{
			FindingKey: stableSourceKey(assessmentID, "credential-validation-summary", artifact.Assessment, nil), AssessmentID: assessmentID,
			SourceTool: CredentialValidationTool, SourceExecution: executionID, FindingType: "credential_validation_summary",
			Title:       "Credential validation: " + strings.Join(parts, ", "),
			Description: "Every credential Credential Validation considered, with its outcome, the account's failed-logon count before the attempt and the lockout threshold applied. Skipped credentials were not sent.",
			Severity:    "informational", Confidence: "confirmed-authentication",
			AffectedObject: artifact.Assessment, EvidenceJSON: string(evidence), ArtifactPath: artifactPath, ArtifactRef: "/results",
			ObservedAt: now, Status: "open", ParserVersion: credentialParserVersion,
		})
	}
	return findings, nil
}

// isPrivilegedHint reports whether the groups an account is in suggest
// administrative rights: adminCount=1 or an administrative group name.
func isPrivilegedHint(groups []string) bool {
	for _, group := range groups {
		lower := strings.ToLower(group)
		if lower == "admincount=1" || strings.Contains(lower, "admin") || strings.Contains(lower, "operators") {
			return true
		}
	}
	return false
}
