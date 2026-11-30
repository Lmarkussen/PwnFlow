package findings

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pwnflow/pwnflow/internal/storage"
)

// entraConnectServer is the sync server the installer writes into the MSOL_
// account's description ("... running on computer SERVER configured to
// synchronize to tenant ...").
var entraConnectServer = regexp.MustCompile(`(?i)running on computer\s+([^\s,]+)`)

// infrastructureAccountFindings reports accounts that belong to identity
// infrastructure and carry domain-level reach by design: the Entra Connect
// (Azure AD Connect) sync account, the Seamless SSO computer account, and the
// members of DnsAdmins. Only directory properties are read.
func infrastructureAccountFindings(objects map[string]collectedObject, privileged map[string][]string, assessmentID, executionID int64, now time.Time) []storage.FindingInput {
	var result []storage.FindingInput
	ids := make([]string, 0, len(objects))
	for id := range objects {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		object := objects[id]
		props := object.Properties
		sam := strings.ToLower(firstString(props, "samaccountname"))
		domain := strings.ToUpper(firstString(props, "domain"))
		description := firstString(props, "description")
		enabled, enabledKnown := rawBoolValue(props, "enabled")
		if enabledKnown && !enabled {
			continue
		}
		switch {
		case strings.EqualFold(object.Type, "users") && isEntraConnectAccount(sam, description):
			server := ""
			if match := entraConnectServer.FindStringSubmatch(description); match != nil {
				server = strings.TrimSuffix(match[1], ".")
			}
			text := "The account was created by Entra Connect (Azure AD Connect) to synchronise the directory to Entra ID. With password hash synchronisation it holds Replicating Directory Changes (All) on the domain, and its password is stored, recoverable by a local administrator, on the sync server"
			if server != "" {
				text += " (" + server + ")"
			}
			text += ": administrative access to that server leads to replicating every password hash of the domain. Its replication rights and the server's administrators were not verified here."
			evidence, _ := json.Marshal(map[string]any{"account": objectLabel(object), "sync_server": server, "description": description, "privileged_groups": privileged[object.ID]})
			result = append(result, storage.FindingInput{
				FindingKey: stableSourceKey(assessmentID, "rusthound-entra-connect", object.ID, "sync-account"), AssessmentID: assessmentID,
				SourceTool: "RustHound-CE", SourceExecution: executionID, FindingType: "ad_entra_connect_sync_account",
				Title: "Entra Connect sync account: " + objectLabel(object), Description: text,
				Severity: "high", Confidence: "observed-directory-properties", AffectedObjectID: object.ID, AffectedObject: objectLabel(object),
				RelatedObject: server, EvidenceJSON: string(evidence), ArtifactPath: object.Artifact, ArtifactRef: object.RefPrefix,
				ObservedAt: now, Status: "open", ParserVersion: hygieneParserVersion,
			})
		case strings.EqualFold(object.Type, "computers") && sam == "azureadssoacc$":
			detail := map[string]any{"account": objectLabel(object)}
			text := "Seamless SSO is enabled: Entra ID accepts Kerberos service tickets for this computer account as proof of an on-premises user's identity. Anyone who obtains the account's Kerberos key - from the domain's secrets - can forge such a ticket for any synchronised user and sign in to Entra ID as them. Microsoft recommends rolling the key at least every 30 days."
			if set, known := rawIntValue(props, "pwdlastset"); known && set > 0 {
				age := int(now.Sub(time.Unix(set, 0).UTC()).Hours() / 24)
				detail["password_last_set"] = time.Unix(set, 0).UTC().Format("2006-01-02")
				detail["password_age_days"] = age
				text += fmt.Sprintf(" The key was last set %d day(s) before collection.", age)
			}
			evidence, _ := json.Marshal(detail)
			result = append(result, storage.FindingInput{
				FindingKey: stableSourceKey(assessmentID, "rusthound-seamless-sso", object.ID, "azureadssoacc"), AssessmentID: assessmentID,
				SourceTool: "RustHound-CE", SourceExecution: executionID, FindingType: "ad_entra_seamless_sso_account",
				Title: "Entra Seamless SSO computer account (" + domain + ")", Description: text,
				Severity: "medium", Confidence: "observed-directory-properties", AffectedObjectID: object.ID, AffectedObject: objectLabel(object),
				EvidenceJSON: string(evidence), ArtifactPath: object.Artifact, ArtifactRef: object.RefPrefix,
				ObservedAt: now, Status: "open", ParserVersion: hygieneParserVersion,
			})
		case strings.EqualFold(object.Type, "groups") && tier0NamedGroup(object.ID, firstString(props, "samaccountname"), object.Name) == "DnsAdmins":
			if finding, ok := dnsAdminsFinding(object, objects, privileged, assessmentID, executionID, now); ok {
				result = append(result, finding)
			}
		}
	}
	return result
}

// isEntraConnectAccount recognises the sync account by its generated name
// (MSOL_<hex>) or, for a custom account, the installer's description.
func isEntraConnectAccount(sam, description string) bool {
	if strings.HasPrefix(sam, "msol_") {
		return true
	}
	lower := strings.ToLower(description)
	return strings.Contains(lower, "azure active directory connect") || strings.Contains(lower, "microsoft azure ad connect") || strings.Contains(lower, "entra connect")
}

// dnsAdminsFinding lists DnsAdmins' members, directly or through nested
// groups. A member outside the other Tier 0 groups gains their reach through
// this group alone, which makes the Finding high.
func dnsAdminsFinding(group collectedObject, objects map[string]collectedObject, privileged map[string][]string, assessmentID, executionID int64, now time.Time) (storage.FindingInput, bool) {
	label := objectLabel(group)
	var members, gainOnlyHere []string
	visited := map[string]bool{group.ID: true}
	queue := groupMemberIDs(group)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if visited[id] {
			continue
		}
		visited[id] = true
		member, known := objects[id]
		if known && strings.EqualFold(member.Type, "groups") {
			queue = append(queue, groupMemberIDs(member)...)
			continue
		}
		name := id
		if known {
			name = objectLabel(member)
		}
		members = append(members, name)
		otherTier0 := false
		for _, held := range privileged[id] {
			if !strings.EqualFold(held, label) {
				otherTier0 = true
			}
		}
		if !otherTier0 {
			gainOnlyHere = append(gainOnlyHere, name)
		}
	}
	if len(members) == 0 {
		return storage.FindingInput{}, false
	}
	sort.Strings(members)
	sort.Strings(gainOnlyHere)
	severity := "medium"
	text := fmt.Sprintf("DnsAdmins has %d member account(s). A member can set the DNS server's ServerLevelPluginDll so the DNS service on a domain controller loads a DLL of its choice as SYSTEM at its next start, which makes the group effectively Tier 0.", len(members))
	if len(gainOnlyHere) > 0 {
		severity = "high"
		text += fmt.Sprintf(" %d of them hold no other Tier 0 membership, so this group alone gives them that reach.", len(gainOnlyHere))
	}
	text += " Whether the DNS service runs on the domain controllers, and whether it can be restarted, was not verified."
	evidence, _ := json.Marshal(map[string]any{"group": label, "affected_objects": members, "members_without_other_tier0": gainOnlyHere})
	return storage.FindingInput{
		FindingKey: stableSourceKey(assessmentID, "rusthound-dnsadmins", group.ID, "members"), AssessmentID: assessmentID,
		SourceTool: "RustHound-CE", SourceExecution: executionID, FindingType: "ad_dnsadmins_members",
		Title: "DnsAdmins members: " + label, Description: text,
		Severity: severity, Confidence: "observed-membership", AffectedObjectID: group.ID, AffectedObject: label,
		EvidenceJSON: string(evidence), ArtifactPath: group.Artifact, ArtifactRef: group.RefPrefix,
		ObservedAt: now, Status: "open", ParserVersion: hygieneParserVersion,
	}, true
}
