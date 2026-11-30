package findings

import (
	"strings"
	"testing"
)

func infraGroup(id, name string, members ...string) map[string]any {
	list := make([]any, 0, len(members))
	for _, member := range members {
		list = append(list, map[string]any{"ObjectIdentifier": member, "ObjectType": "User"})
	}
	return map[string]any{
		"ObjectIdentifier": id,
		"Properties":       map[string]any{"name": strings.ToUpper(name) + "@CORP.EXAMPLE", "domain": "CORP.EXAMPLE", "samaccountname": name},
		"Members":          list, "Aces": []any{},
	}
}

func TestEntraConnectAndSeamlessSSOAccounts(t *testing.T) {
	users := []map[string]any{
		hygieneUser("1101", "MSOL_0a1b2c3d4e5f", map[string]any{"description": "Account created by Microsoft Azure Active Directory Connect with installation identifier 0a1b running on computer SYNC01 configured to synchronize to tenant corp.onmicrosoft.com."}),
		hygieneUser("1102", "MSOL_disabled", map[string]any{"enabled": false}),
		hygieneUser("1103", "svc_web", nil),
	}
	computers := []map[string]any{hygieneComputer("1104", "AZUREADSSOACC", map[string]any{"samaccountname": "AZUREADSSOACC$", "pwdlastset": daysBefore(400)})}
	inputs := analyzeHygiene(t, writeHygieneCollection(t, users, computers, nil, nil))
	sync := findingsOfType(inputs, "ad_entra_connect_sync_account")
	if len(sync) != 1 || sync[0].RelatedObject != "SYNC01" || sync[0].Severity != "high" {
		t.Fatalf("sync account findings %+v", sync)
	}
	sso := findingsOfType(inputs, "ad_entra_seamless_sso_account")
	if len(sso) != 1 || !strings.Contains(sso[0].Description, "402 day(s)") {
		t.Fatalf("seamless SSO findings %+v", sso)
	}
}

func TestDnsAdminsMembersAreReportedAndPrivileged(t *testing.T) {
	admin := hygieneUser("1201", "alice", nil)
	helpdesk := hygieneUser("1202", "bob", map[string]any{"hasspn": true})
	groups := []map[string]any{
		infraGroup(hygieneDomainSID+"-512", "Domain Admins", hygieneDomainSID+"-1201"),
		infraGroup(hygieneDomainSID+"-1300", "DnsAdmins", hygieneDomainSID+"-1201", hygieneDomainSID+"-1301"),
		infraGroup(hygieneDomainSID+"-1301", "DNS Operators", hygieneDomainSID+"-1202"),
	}
	inputs := analyzeHygiene(t, writeHygieneCollection(t, []map[string]any{admin, helpdesk}, nil, groups, nil))
	found := findingsOfType(inputs, "ad_dnsadmins_members")
	if len(found) != 1 || found[0].Severity != "high" {
		t.Fatalf("DnsAdmins findings %+v", found)
	}
	evidence := evidenceOf(t, found[0])
	if only, _ := evidence["members_without_other_tier0"].([]any); len(only) != 1 || !strings.Contains(only[0].(string), "BOB") {
		t.Fatalf("members without other Tier 0 %v", evidence["members_without_other_tier0"])
	}
	// Membership through DnsAdmins now counts as privileged.
	if kerberoastable := findingsOfType(inputs, "ad_account_privileged_kerberoastable"); len(kerberoastable) != 1 {
		t.Fatalf("nested DnsAdmins member with an SPN not treated as privileged: %+v", kerberoastable)
	}
}

func TestTier0NamedGroupNeedsADomainRID(t *testing.T) {
	if tier0NamedGroup("S-1-5-32-550", "DnsAdmins", "") != "" || tier0NamedGroup(hygieneDomainSID+"-512", "DnsAdmins", "") != "" {
		t.Fatal("a well-known SID was matched by name")
	}
	if tier0NamedGroup(hygieneDomainSID+"-1105", "", "EXCHANGE WINDOWS PERMISSIONS@CORP.EXAMPLE") != "Exchange Windows Permissions" {
		t.Fatal("Exchange Windows Permissions not recognised from its name")
	}
}

func TestPrecreatedComputers(t *testing.T) {
	computers := []map[string]any{
		hygieneComputer("1401", "PRESTAGED", map[string]any{"lastlogontimestamp": -1, "lastlogon": 0, "whencreated": daysBefore(300), "pwdlastset": daysBefore(300) + 5}),
		hygieneComputer("1402", "NEVERSET", map[string]any{"lastlogontimestamp": 0, "lastlogon": 0, "whencreated": daysBefore(30), "pwdlastset": 0}),
		hygieneComputer("1403", "JOINED", map[string]any{"lastlogontimestamp": -1, "lastlogon": 0, "whencreated": daysBefore(300), "pwdlastset": daysBefore(200)}),
		hygieneComputer("1404", "ACTIVE", map[string]any{"lastlogon": daysBefore(1), "whencreated": daysBefore(300), "pwdlastset": daysBefore(300)}),
		hygieneComputer("1405", "DC02", map[string]any{"isdc": true, "lastlogontimestamp": 0, "lastlogon": 0, "whencreated": daysBefore(3), "pwdlastset": 0}),
	}
	found := findingsOfType(analyzeHygiene(t, writeHygieneCollection(t, nil, computers, nil, nil)), "ad_account_precreated_computers")
	if len(found) != 1 {
		t.Fatalf("pre-created findings %+v", found)
	}
	objects := evidenceOf(t, found[0])["affected_objects"].([]any)
	if len(objects) != 2 || !strings.Contains(objects[0].(string)+objects[1].(string), "PRESTAGED") || !strings.Contains(objects[0].(string)+objects[1].(string), "NEVERSET") {
		t.Fatalf("affected objects %v", objects)
	}
}
