package findings

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLateralControlOverNonTier0Objects(t *testing.T) {
	ace := func(principal, right string, extra ...string) map[string]any {
		entry := map[string]any{"PrincipalSID": principal, "RightName": right, "IsInherited": false}
		if len(extra) > 0 {
			entry["Decision"] = extra[0]
		}
		return entry
	}
	helpdesk := hygieneDomainSID + "-2001"
	alice := hygieneDomainSID + "-2004"
	daMember := hygieneDomainSID + "-2002"
	groups := []map[string]any{
		{"ObjectIdentifier": hygieneDomainSID + "-512", "Properties": map[string]any{"name": "DOMAIN ADMINS@CORP.EXAMPLE", "domain": "CORP.EXAMPLE"}, "Members": []any{map[string]any{"ObjectIdentifier": daMember}}},
		{"ObjectIdentifier": helpdesk, "Properties": map[string]any{"name": "HELPDESK@CORP.EXAMPLE", "domain": "CORP.EXAMPLE"}},
		// A non-privileged group whose membership HELPDESK controls.
		withACEs(map[string]any{"ObjectIdentifier": hygieneDomainSID + "-2020", "Properties": map[string]any{"name": "SQL-USERS@CORP.EXAMPLE", "domain": "CORP.EXAMPLE"}},
			ace(helpdesk, "AddMember"), ace(hygieneDomainSID+"-526", "GenericAll")),
	}
	users := []map[string]any{
		hygieneUser("2002", "da-user", nil),
		withACEs(hygieneUser("2004", "alice", nil)),
		// alice can reset bob; the denied right, an unresolved principal, a
		// privileged principal and the account's own SELF ACE are not grants.
		withACEs(hygieneUser("2005", "bob", nil),
			ace(alice, "ForceChangePassword"), ace(alice, "WriteDacl", "Deny"), ace(hygieneDomainSID+"-9999", "GenericAll"),
			ace(daMember, "GenericAll"), ace("CORP.EXAMPLE-S-1-5-10", "WriteSPN"), ace(hygieneDomainSID+"-2005", "GenericWrite")),
		// Control over a Domain Admin is a shadow-admin grant, not repeated here.
		withACEs(hygieneUser("2006", "carol", nil)),
	}
	users[0] = withACEs(users[0], ace(alice, "GenericAll"))
	computers := []map[string]any{withACEs(hygieneComputer("1100", "WS01", nil), ace("CORP.EXAMPLE-S-1-5-11", "GenericWrite"))}
	found := findingsOfType(analyzeHygiene(t, writeHygieneCollection(t, users, computers, groups, nil)), "ad_acl_lateral_control")
	if len(found) != 1 {
		t.Fatalf("got %+v", found)
	}
	if found[0].Severity != "high" || !strings.Contains(found[0].Description, "Authenticated Users") {
		t.Fatalf("broad principal grant not rated high: %s %s", found[0].Severity, found[0].Description)
	}
	affected, _ := json.Marshal(evidenceOf(t, found[0])["affected_objects"])
	text := string(affected)
	for _, want := range []string{"ALICE@CORP.EXAMPLE → ForceChangePassword on BOB@CORP.EXAMPLE (user)", "HELPDESK@CORP.EXAMPLE → AddMember on SQL-USERS@CORP.EXAMPLE (group)", "Authenticated Users → GenericWrite on WS01"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing grant %q in %s", want, text)
		}
	}
	for _, unwanted := range []string{"WriteDacl", "9999", "DA-USER", "S-1-5-10", "-526", "BOB@CORP.EXAMPLE → GenericWrite"} {
		if strings.Contains(text, unwanted) {
			t.Fatalf("excluded grant %s reported: %s", unwanted, text)
		}
	}
	if !strings.HasPrefix(text, `["Authenticated Users`) {
		t.Fatalf("broad grants are not listed first: %s", text)
	}
}

func TestLateralControlWithoutBroadPrincipalsIsMedium(t *testing.T) {
	alice := hygieneDomainSID + "-2004"
	users := []map[string]any{
		hygieneUser("2004", "alice", nil),
		withACEs(hygieneUser("2005", "bob", nil), map[string]any{"PrincipalSID": alice, "RightName": "AddKeyCredentialLink", "IsInherited": true}),
	}
	found := findingsOfType(analyzeHygiene(t, writeHygieneCollection(t, users, nil, nil, nil)), "ad_acl_lateral_control")
	if len(found) != 1 || found[0].Severity != "medium" {
		t.Fatalf("got %+v", found)
	}
}
