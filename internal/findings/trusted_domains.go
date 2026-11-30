package findings

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pwnflow/pwnflow/internal/storage"
)

// certipyTrustedSlug is the trusted-domain AD CS discovery's log and report
// name (certipy.TrustedDiscoverySlug). Its run directory holds one
// subdirectory per trusted domain.
const certipyTrustedSlug = "adcs-discovery-trusts"

// certipyTrustedRunForOutput picks the trusted-domain run directory whose
// reports were written closest to the execution's log.
func certipyTrustedRunForOutput(outputPath string) string {
	artifactRoot := filepath.Join(filepath.Dir(outputPath), "artifacts")
	entries, err := os.ReadDir(artifactRoot)
	if err != nil {
		return ""
	}
	var outputTime time.Time
	if info, err := os.Stat(outputPath); err == nil {
		outputTime = info.ModTime()
	}
	best, bestDistance := "", time.Duration(0)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(artifactRoot, entry.Name())
		reports := certipyTrustedReports(dir)
		if len(reports) == 0 {
			continue
		}
		info, err := os.Stat(reports[len(reports)-1])
		if err != nil {
			continue
		}
		distance := outputTime.Sub(info.ModTime())
		if distance < 0 {
			distance = -distance
		}
		if best == "" || distance < bestDistance {
			best, bestDistance = dir, distance
		}
	}
	return best
}

// certipyTrustedReports lists one report per trusted-domain subdirectory of a
// run directory, preferring the JSON report over the text one.
func certipyTrustedReports(runDirectory string) []string {
	domains, err := os.ReadDir(runDirectory)
	if err != nil {
		return nil
	}
	var reports []string
	for _, domain := range domains {
		if !domain.IsDir() {
			continue
		}
		for _, extension := range []string{".json", ".txt"} {
			if path := newestMatching(filepath.Join(runDirectory, domain.Name()), "_"+certipyTrustedSlug+"_certipy"+extension); path != "" {
				reports = append(reports, path)
				break
			}
		}
	}
	sort.Strings(reports)
	return reports
}

// analyzeCertipyArtifact analyzes one Certipy report, or - for a trusted-domain
// run directory - each domain's report, with every Finding scoped to its
// domain: template names such as User or Machine repeat across domains.
func analyzeCertipyArtifact(ctx context.Context, artifactPath string, assessmentID, executionID int64, now time.Time) ([]storage.FindingInput, error) {
	info, err := os.Stat(artifactPath)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return AnalyzeCertipy(ctx, artifactPath, assessmentID, executionID, now)
	}
	var result []storage.FindingInput
	for _, report := range certipyTrustedReports(artifactPath) {
		inputs, err := AnalyzeCertipy(ctx, report, assessmentID, executionID, now)
		if err != nil {
			return nil, err
		}
		domain := strings.ToUpper(filepath.Base(filepath.Dir(report)))
		for _, input := range inputs {
			result = append(result, scopeToDomain(input, domain))
		}
	}
	return result, nil
}

// scopeToDomain qualifies a Finding from a trusted domain so it never shares a
// key - or a label - with the same-named object of the assessed domain.
func scopeToDomain(input storage.FindingInput, domain string) storage.FindingInput {
	input.FindingKey = stableSourceKey(input.AssessmentID, "trusted-domain", domain, input.FindingKey)
	input.AffectedObjectID = domain + "/" + input.AffectedObjectID
	input.AffectedObject += " (" + domain + ")"
	input.Title += " (" + domain + ")"
	var evidence map[string]any
	if json.Unmarshal([]byte(input.EvidenceJSON), &evidence) == nil && evidence != nil {
		evidence["domain"] = domain
		evidence["trusted_domain"] = true
		if encoded, err := json.Marshal(evidence); err == nil {
			input.EvidenceJSON = string(encoded)
		}
	}
	return input
}

// isTrustedDomainNetExecArtifact reports an output of a NetExec trusted-domain
// registration (NetExec/TrustedDomains/...).
func isTrustedDomainNetExecArtifact(path string) bool {
	return strings.Contains(strings.ToLower(filepath.ToSlash(path)), "/netexec/trusteddomains/")
}

// scopeNetExecLinesToDomain scopes Findings whose ArtifactRef is "line:N" to
// the domain of the host that printed line N, as the host's LDAP banner names
// it ("(domain:...)"). A Finding whose host has no banner keeps its key.
func scopeNetExecLinesToDomain(path string, inputs []storage.FindingInput) ([]storage.FindingInput, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(data), "\n")
	hostDomain := map[string]string{}
	lineHost := make([]string, len(lines))
	for index, raw := range lines {
		columns := netExecLogLine.FindStringSubmatch(netExecANSI.ReplaceAllString(raw, ""))
		if len(columns) != 6 {
			continue
		}
		lineHost[index] = columns[2]
		if match := netExecBannerDomain.FindStringSubmatch(columns[5]); match != nil {
			hostDomain[columns[2]] = strings.ToUpper(strings.TrimSpace(match[1]))
		}
	}
	for index, input := range inputs {
		var number int
		if _, err := fmt.Sscanf(input.ArtifactRef, "line:%d", &number); err != nil || number < 1 || number > len(lines) {
			continue
		}
		if domain := hostDomain[lineHost[number-1]]; domain != "" {
			inputs[index] = scopeToDomain(input, domain)
		}
	}
	return inputs, nil
}

var netExecBannerDomain = regexp.MustCompile(`\(domain:([^)]+)\)`)
