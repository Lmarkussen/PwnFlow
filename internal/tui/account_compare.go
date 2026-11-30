package tui

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pwnflow/pwnflow/internal/storage"
)

// accountComparison is what each assessment account currently sees that the
// others do not. Directory facts are seen by every account and fall out on
// their own; what remains is account-specific reach - administrative access,
// sessions, SQL logins, collected roast material, readable attributes.
type accountComparison struct {
	Accounts []string
	Only     map[string][]storage.Finding
	Shared   int
}

// compareAccounts needs at least two accounts with current sightings.
// Conditions are matched as the run diff matches them (type, object, title),
// because some overview Findings are keyed per execution and every run
// creates its own row for the same condition.
func compareAccounts(rows []storage.Finding, observations []storage.Observation) (accountComparison, bool) {
	byID := make(map[int64]storage.Finding, len(rows))
	for _, row := range rows {
		byID[row.ID] = row
	}
	observers := map[string]map[string]bool{}
	representative := map[string]storage.Finding{}
	accounts := map[string]bool{}
	for _, observation := range observations {
		row, ok := byID[observation.FindingID]
		if observation.Account == "" || !observation.Current || !ok {
			continue
		}
		identity := diffIdentity(row)
		if observers[identity] == nil {
			observers[identity] = map[string]bool{}
			representative[identity] = row
		}
		observers[identity][observation.Account] = true
		accounts[observation.Account] = true
	}
	if len(accounts) < 2 {
		return accountComparison{}, false
	}
	result := accountComparison{Only: map[string][]storage.Finding{}}
	for account := range accounts {
		result.Accounts = append(result.Accounts, account)
	}
	sort.Strings(result.Accounts)
	for identity, seen := range observers {
		switch len(seen) {
		case len(accounts):
			result.Shared++
		case 1:
			for account := range seen {
				result.Only[account] = append(result.Only[account], representative[identity])
			}
		}
	}
	for _, list := range result.Only {
		sort.Slice(list, func(i, j int) bool {
			if a, b := severityOrder(list[i].Severity), severityOrder(list[j].Severity); a != b {
				return a < b
			}
			return list[i].Title < list[j].Title
		})
	}
	return result, true
}

func severityOrder(severity string) int {
	for index, candidate := range reportSeverityOrder {
		if strings.EqualFold(candidate, severity) {
			return index
		}
	}
	return len(reportSeverityOrder)
}

// renderAccountComparison is the report section.
func renderAccountComparison(comparison accountComparison) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n## Account comparison\n\n")
	fmt.Fprintf(&b, "This assessment ran as %d accounts: %s. %d Finding(s) are seen by every account. ", len(comparison.Accounts), reportText(strings.Join(comparison.Accounts, ", ")), comparison.Shared)
	b.WriteString("Below are the Findings only one account currently sees - what that account reaches and the others do not. A Finding is current for an account until a later run as that account no longer reports it; a run as another account never retires it.\n\n")
	for _, account := range comparison.Accounts {
		only := comparison.Only[account]
		fmt.Fprintf(&b, "### Only %s (%d)\n\n", reportText(account), len(only))
		if len(only) == 0 {
			b.WriteString("Nothing that the other accounts do not also see.\n\n")
			continue
		}
		// Findings with a severity are listed one by one (up to a bound);
		// informational ones - often hundreds of per-object observations for
		// a privileged account - are counted by type.
		informational := map[string]int{}
		listed := 0
		for _, finding := range only {
			if strings.EqualFold(fallbackText(finding.Severity, "informational"), "informational") {
				informational[finding.FindingType]++
				continue
			}
			if listed == maxComparisonListed {
				continue
			}
			listed++
			fmt.Fprintf(&b, "- **[%s] %s**", strings.ToUpper(finding.Severity), reportText(finding.Title))
			if finding.AffectedObject != "" {
				fmt.Fprintf(&b, " - %s", reportText(finding.AffectedObject))
			}
			b.WriteString("\n")
		}
		if omitted := len(only) - listed - sumCounts(informational); omitted > 0 {
			fmt.Fprintf(&b, "- … and %d more with a severity (see the Findings view)\n", omitted)
		}
		if len(informational) > 0 {
			types := make([]string, 0, len(informational))
			for typ := range informational {
				types = append(types, typ)
			}
			sort.Slice(types, func(i, j int) bool {
				if informational[types[i]] != informational[types[j]] {
					return informational[types[i]] > informational[types[j]]
				}
				return types[i] < types[j]
			})
			parts := make([]string, 0, len(types))
			for _, typ := range types {
				parts = append(parts, fmt.Sprintf("%s %d", typ, informational[typ]))
			}
			fmt.Fprintf(&b, "- Informational: %s\n", reportText(strings.Join(parts, ", ")))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// maxComparisonListed bounds the Findings listed one by one per account.
const maxComparisonListed = 100

func sumCounts(counts map[string]int) int {
	total := 0
	for _, count := range counts {
		total += count
	}
	return total
}
