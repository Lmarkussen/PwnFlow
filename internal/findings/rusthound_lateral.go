package findings

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/pwnflow/pwnflow/internal/storage"
)

// lateralControlTargets are the object types whose control is an account
// takeover: reset or shadow a user's credentials, add members to a group, or
// configure delegation on a computer.
var lateralControlTargets = map[string]string{"users": "user", "groups": "group", "computers": "computer"}

// lateralControlFindings reports principals outside the privileged groups that
// hold a control right over a user, group or computer that is not Tier 0.
// These are the steps an attack path is built from: each lets the holder act
// as, or add itself to, the object it controls. Tier 0 targets are reported by
// shadowAdminFindings and GPOs by gpoControlFindings, so neither is repeated
// here. The same principal filter applies: a principal must be resolved in the
// collection (or be a well-known broad group) to be shown as non-privileged.
func lateralControlFindings(objects map[string]collectedObject, aces []collectedACE, privileged map[string][]string, assessmentID, executionID int64, now time.Time) []storage.FindingInput {
	type grant struct {
		principal, principalID, right, target, targetClass, inheritance string
		broad                                                           bool
	}
	perDomain := map[string][]grant{}
	firstObject := map[string]collectedObject{}
	seen := map[string]bool{}
	for _, ace := range aces {
		right := normalize(aceString(ace.ACE, "RightName"))
		if !tier0ControlRights[right] || right == "getchangesall" || strings.EqualFold(aceDecision(ace.ACE), "deny") {
			continue
		}
		targetClass, ok := lateralControlTargets[strings.ToLower(ace.Object.Type)]
		if !ok || tier0ObjectReason(ace.Object, privileged) != "" {
			continue
		}
		principalID := aceString(ace.ACE, "PrincipalSID")
		if principalID == "" || principalID == ace.Object.ID || classifyReader(principalID) == readerPrivileged || len(privileged[principalID]) > 0 || builtinNonPrincipal(principalID) {
			continue
		}
		principal, resolved := objects[principalID]
		broad := classifyReader(principalID) == readerBroad
		if !resolved && !broad {
			continue
		}
		if isDC, _ := rawBoolValue(principal.Properties, "isdc"); isDC {
			continue
		}
		key := principalID + "\x00" + ace.Object.ID + "\x00" + right
		if seen[key] {
			continue
		}
		seen[key] = true
		domain := strings.ToUpper(fallbackString(firstString(ace.Object.Properties, "domain"), firstString(principal.Properties, "domain")))
		if _, ok := firstObject[domain]; !ok {
			firstObject[domain] = ace.Object
		}
		perDomain[domain] = append(perDomain[domain], grant{
			principal: fallbackString(principal.Name, wellKnownReaderName(principalID)), principalID: principalID,
			right: aceString(ace.ACE, "RightName"), target: objectLabel(ace.Object), targetClass: targetClass,
			inheritance: aceInheritance(ace.ACE), broad: broad,
		})
	}
	domains := make([]string, 0, len(perDomain))
	for domain := range perDomain {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	var result []storage.FindingInput
	for _, domain := range domains {
		grants := perDomain[domain]
		// Broad principals first: they are the grants any account can use.
		sort.Slice(grants, func(i, j int) bool {
			if grants[i].broad != grants[j].broad {
				return grants[i].broad
			}
			if grants[i].principal != grants[j].principal {
				return grants[i].principal < grants[j].principal
			}
			return grants[i].target+grants[i].right < grants[j].target+grants[j].right
		})
		principals := map[string]bool{}
		broadPrincipals := map[string]bool{}
		targets := map[string]bool{}
		var affected []string
		var records []map[string]any
		for _, g := range grants {
			principals[g.principalID] = true
			targets[g.target] = true
			if g.broad {
				broadPrincipals[g.principal] = true
			}
			if len(affected) < maxHygieneObjects {
				affected = append(affected, fmt.Sprintf("%s → %s on %s (%s)", g.principal, g.right, g.target, g.targetClass))
				records = append(records, map[string]any{"principal": g.principal, "principal_id": g.principalID, "right": g.right, "target": g.target, "target_class": g.targetClass, "inheritance": g.inheritance})
			}
		}
		severity := "medium"
		description := fmt.Sprintf("%d principal(s) outside the privileged groups hold %d control right(s) over %d user, group or computer object(s) that are not Tier 0. Each grant lets the holder take the object over - reset or add credentials to an account, add members to a group, configure resource-based delegation on a computer - and inherit whatever that object can reach; chained, they form the attack paths BloodHound draws. Effective rights were not verified.", len(principals), len(grants), len(targets))
		if len(broadPrincipals) > 0 {
			severity = "high"
			names := make([]string, 0, len(broadPrincipals))
			for name := range broadPrincipals {
				names = append(names, name)
			}
			sort.Strings(names)
			description = fmt.Sprintf("%s hold(s) a control right, so practically any account in the domain can take over the objects concerned. ", strings.Join(names, ", ")) + description
		}
		encoded, _ := json.Marshal(map[string]any{"domain": domain, "account": fmt.Sprintf("%d principal(s)", len(principals)), "flag": "control right over non-Tier 0 objects", "affected_objects": affected, "grants": records, "grant_count": len(grants), "grants_omitted": max(0, len(grants)-maxHygieneObjects)})
		object := firstObject[domain]
		result = append(result, storage.FindingInput{
			FindingKey: stableSourceKey(assessmentID, "rusthound-lateral-control", domain, "non-tier0"), AssessmentID: assessmentID,
			SourceTool: "RustHound-CE", SourceExecution: executionID, FindingType: "ad_acl_lateral_control",
			Title:       fmt.Sprintf("Non-privileged principals with control over other accounts (%s)", domain),
			Description: description, Severity: severity, Confidence: "observed-directory-acl", AffectedObjectID: domain, AffectedObject: domain,
			EvidenceJSON: string(encoded), ArtifactPath: object.Artifact, ArtifactRef: object.RefPrefix, ObservedAt: now, Status: "open", ParserVersion: hygieneParserVersion,
		})
	}
	return result
}
