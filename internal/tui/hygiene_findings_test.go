package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/pwnflow/pwnflow/internal/storage"
)

func TestHygieneFindingRouting(t *testing.T) {
	for _, tc := range []struct {
		typ, title, category, subcategory string
	}{
		// Titles carry names that would trip the substring rules.
		{"ad_account_des_only", "DES-only Kerberos encryption: SVC_LDAP@CORP.EXAMPLE", "active_directory", "account_security"},
		{"ad_account_sid_history_present", "sIDHistory present: SMB_SVC@CORP.EXAMPLE", "active_directory", "account_security"},
		{"ad_account_laps_not_observed", "Computers without observed LAPS (CORP.EXAMPLE)", "active_directory", "account_security"},
		{"ad_domain_config_anonymous_ldap_operations", "Anonymous LDAP operations enabled (CORP.EXAMPLE)", "active_directory", "domain_configuration"},
		{"ad_trust_sid_filtering_relaxed", "SID filtering relaxed on trust CORP.EXAMPLE → SPN.EXAMPLE", "active_directory", "trusts"},
		// NetExec LDAP observations.
		{"ad_account_obsolete_operating_system", "Enabled computers with unsupported operating systems (corp.example)", "active_directory", "account_security"},
		{"ad_account_password_attribute_readable", "userPassword readable: svc-ldap", "active_directory", "account_security"},
		{"ad_domain_config_dns_nonsecure_updates", "DNS zone accepts nonsecure dynamic updates: smb.corp.example", "active_directory", "domain_configuration"},
		{"ldap_signing_not_enforced", "LDAP signing not enforced: DC01", "network", "ldap"},
		{"ldap_channel_binding_not_enforced", "LDAPS channel binding not required: DC01", "network", "ldap"},
		// RustHound password readers.
		{"ad_account_laps_password_readers", "Principals that can read LAPS passwords (CORP.EXAMPLE)", "active_directory", "account_security"},
		{"ad_account_gmsa_password_readers", "gMSA password readable by SMB-SERVERS@CORP.EXAMPLE: SVC$@CORP.EXAMPLE", "active_directory", "account_security"},
		// P4 checks.
		{"ad_domain_config_pre2000_compatible_access", "Pre-Windows 2000 Compatible Access members (CORP.EXAMPLE)", "active_directory", "domain_configuration"},
		{"ad_account_kerberos_rc4_only", "Accounts limited to RC4 Kerberos encryption (CORP.EXAMPLE)", "active_directory", "account_security"},
		{"ad_domain_config_dns_record_creation", "Any authenticated user can add DNS records (CORP.EXAMPLE)", "active_directory", "domain_configuration"},
		{"ad_domain_config_anonymous_ldap_read", "Unauthenticated LDAP search answered (CORP.EXAMPLE)", "active_directory", "domain_configuration"},
		{"smb_null_session_enumeration", "Anonymous SMB enumeration: DC01", "network", "smb"},
		{"smb_v1_enabled", "SMBv1 enabled: DC01", "network", "smb"},
		// Group Policy security options.
		{"ldap_signing_policy_not_required", "LDAP signing not required by policy (Domain Controllers)", "network", "ldap"},
		{"smb_signing_policy_not_required", "SMB server signing explicitly not required by policy (domain root)", "network", "smb"},
		{"ntlm_policy_wdigest_enabled", "WDigest credential caching enabled by policy (domain root)", "network", "ntlm_policy"},
		// SCCMhunter and NetworkHound.
		{"sccm_site_inventory", "SCCM infrastructure in Active Directory (SCCM site P01)", "credentials", "sccm"},
		{"sccm_site_system_smb_signing_not_required", "SCCM site system without required SMB signing: mecm.corp.example", "credentials", "sccm"},
		{"networkhound_open_ports", "Open services on 4 in-scope host(s)", "network", "port_discovery"},
		{"networkhound_topology_unresolved_computers", "AD computers without a resolvable address (2 of 9)", "other", "other"},
		// Existing routing is unchanged.
		{"ad_account_passwd_notreqd", "Password Not Required Account", "active_directory", "account_security"},
		{"ad_domain_policy_password_policy_snapshot", "Domain Password Policy Snapshot", "active_directory", "domain_security_policy"},
	} {
		finding := storage.Finding{FindingInput: storage.FindingInput{FindingType: tc.typ, Title: tc.title, SourceTool: "RustHound-CE"}}
		if got := findingCategoryKey(finding); got != tc.category {
			t.Errorf("%s: category %q, want %q", tc.typ, got, tc.category)
		}
		if got := findingSubcategoryKey(finding); got != tc.subcategory {
			t.Errorf("%s: subcategory %q, want %q", tc.typ, got, tc.subcategory)
		}
		if !findingBelongsToSubcategory(tc.category, tc.subcategory, finding) {
			t.Errorf("%s: not listed under %s/%s", tc.typ, tc.category, tc.subcategory)
		}
	}
	for _, key := range []string{"domain_configuration", "trusts"} {
		found := false
		for _, definition := range findingSubcategoryOrder["active_directory"] {
			found = found || definition.Key == key
		}
		if !found {
			t.Errorf("subcategory %q is not offered under Active Directory", key)
		}
	}
}

func TestGroupedAccountFindingListsAffectedObjects(t *testing.T) {
	finding := storage.Finding{FindingInput: storage.FindingInput{
		FindingType: "ad_account_laps_not_observed", Title: "Computers without observed LAPS (CORP.EXAMPLE)",
		EvidenceJSON: `{"account":"2 enabled non-DC computer(s)","flag":"no LAPS expiration attribute observed","enabled":true,"user_account_control":"2 enabled non-DC computer(s)","affected_objects":["WS01.CORP.EXAMPLE","WS02.CORP.EXAMPLE"],"objects_omitted":3}`,
	}}
	rendered := ansi.Strip(findingAttributes(finding, 120))
	for _, want := range []string{"Affected", "WS01.CORP.EXAMPLE", "WS02.CORP.EXAMPLE", "and 3 more"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("rendered attributes missing %q:\n%s", want, rendered)
		}
	}
}

func TestCriticalFamiliesForDirectoryHygiene(t *testing.T) {
	for family, group := range map[string]string{
		"sid_history": "AD Privileged", "trust": "AD Privileged",
		"credential_exposure": "Credentials / Secrets", "ntlm_relay": "NTLM Relay / Infrastructure",
	} {
		if got := pathGroupName(family); got != group {
			t.Errorf("%s grouped under %q, want %q", family, got, group)
		}
	}
}

func TestAttackPathsGroupFirst(t *testing.T) {
	if pathGroupName("attack_chain") != "Attack Paths" || criticalDisplayGroupOrder[0] != "Attack Paths" {
		t.Fatalf("attack chains are not grouped first: %q %v", pathGroupName("attack_chain"), criticalDisplayGroupOrder)
	}
}

func TestRoastAttackPathLinksKerberoasting(t *testing.T) {
	finding := storage.Finding{FindingInput: storage.FindingInput{FindingType: "critical_projection_attack_chain", EvidenceJSON: `{"capability":"roast-lateral-control"}`}}
	links := findingTechniqueReference(finding)
	if !strings.Contains(links, "kerberoast") || !strings.Contains(links, "dacl") || strings.Contains(links, "ntlmrelayx") {
		t.Fatalf("links %q", links)
	}
}

func TestHostJoinAttackPathLinks(t *testing.T) {
	for capability, want := range map[string]string{"entra-connect-admin": "azuread-connect", "laps-session-credentials": "readlapspassword", "mssql-sysadmin-session-credentials": "abusing-ad-mssql"} {
		finding := storage.Finding{FindingInput: storage.FindingInput{FindingType: "critical_projection_attack_chain", EvidenceJSON: `{"capability":"` + capability + `"}`}}
		if links := findingTechniqueReference(finding); !strings.Contains(links, want) {
			t.Fatalf("%s links %q", capability, links)
		}
	}
}
