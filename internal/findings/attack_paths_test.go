package findings

import (
	"strings"
	"testing"

	"github.com/pwnflow/pwnflow/internal/storage"
)

func TestAttackChainTemplates(t *testing.T) {
	id := int64(0)
	row := func(typ, object, severity, evidence string) storage.Finding {
		id++
		return storage.Finding{ID: id, FindingInput: storage.FindingInput{AssessmentID: 5, FindingType: typ, Title: typ + ": " + object, AffectedObject: object, Severity: severity, EvidenceJSON: evidence, ArtifactPath: "a", ArtifactRef: "r"}}
	}
	stale := row("smb_webclient_service_running", "OLD01", "medium", "{}")
	stale.NotReobserved = true
	rows := []storage.Finding{
		row("smb_spooler_service_running", "DC01", "medium", "{}"),
		row("adcs_esc_esc8", "CORP-CA", "high", `{"esc":"ESC8"}`),
		row("unconstrained_delegation_configured", "SRV01$", "medium", "{}"),
		row("unconstrained_delegation_configured", "DC01$", "informational", "{}"),
		row("netexec_gpp_password_exposure", "corp\\svc-admin", "high", `{"account":"CORP\\svc-admin"}`),
		row("ad_account_privileged_not_protected", "CORP.EXAMPLE", "low", `{"affected_objects":["SVC-ADMIN@CORP.EXAMPLE","ADMINISTRATOR@CORP.EXAMPLE"]}`),
		stale,
	}
	paths := attackChainPaths(rows)
	byCapability := map[string]CriticalPath{}
	for _, path := range paths {
		byCapability[path.Capability] = path
		if path.State != CriticalPotential || path.Family != attackChainFamily || len(path.UnverifiedPrereqs) == 0 {
			t.Fatalf("chain %s is not a qualified potential path: %+v", path.Capability, path)
		}
	}
	if len(paths) != 3 {
		t.Fatalf("want three chains (ESC8 relay, unconstrained, privileged credential), got %v", byCapability)
	}
	esc8 := byCapability["coerce-relay-esc8"]
	if esc8.Target != "CORP-CA" || len(esc8.ConfirmedPrereqs) != 3 || !strings.Contains(esc8.ConfirmedPrereqs[0], "Coerce DC01") || !strings.Contains(esc8.Finding.Title, "Attack path: Coerce the domain controller and relay to AD CS web enrollment (ESC8)") {
		t.Fatalf("ESC8 chain %+v", esc8)
	}
	if byCapability["coerce-unconstrained"].Target != "SRV01$" {
		t.Fatalf("unconstrained chain targets %q (the DC's own default must not start one)", byCapability["coerce-unconstrained"].Target)
	}
	if byCapability["credential-privileged"].Target != "CORP\\svc-admin" || len(byCapability["credential-privileged"].SupportingFindingIDs) != 2 {
		t.Fatalf("credential chain %+v", byCapability["credential-privileged"])
	}

	// WebClient plus LDAP signing (and MAQ) gives the HTTP relay to LDAP chain.
	relay := attackChainPaths([]storage.Finding{
		row("smb_webclient_service_running", "WS01", "medium", "{}"),
		row("ldap_signing_policy_not_required", "OU=DOMAIN CONTROLLERS", "medium", "{}"),
		row("ad_domain_policy_machine_account_creation_quota", "CORP.EXAMPLE", "informational", "{}"),
	})
	if len(relay) != 1 || relay[0].Capability != "webclient-relay-ldap" || len(relay[0].ConfirmedPrereqs) != 4 || !strings.Contains(relay[0].ConfirmedPrereqs[2], "MachineAccountQuota") {
		t.Fatalf("relay chain %+v", relay)
	}

	// ADIDNS record creation plus a relay target gives the spoof-and-relay
	// chain, which prefers AD CS web enrollment, then LDAP, then SMB.
	dns := row("ad_domain_config_dns_record_creation", "CORP.EXAMPLE", "medium", "{}")
	smbOnly := attackChainPaths([]storage.Finding{dns,
		row("smb_signing_not_required", "SRV01", "medium", "{}"),
		row("smb_signing_not_required", "SRV02", "medium", "{}"),
	})
	if len(smbOnly) != 1 || smbOnly[0].Capability != "adidns-spoof-relay" || smbOnly[0].Target != "CORP.EXAMPLE" || len(smbOnly[0].ConfirmedPrereqs) != 3 || !strings.Contains(smbOnly[0].ConfirmedPrereqs[2], "SMB on SRV01 (and 1 other host(s))") {
		t.Fatalf("ADIDNS SMB chain %+v", smbOnly)
	}
	withCA := attackChainPaths([]storage.Finding{dns,
		row("smb_signing_not_required", "SRV01", "medium", "{}"),
		row("adcs_esc_esc8", "CORP-CA", "high", "{}"),
	})
	if len(withCA) != 1 || !strings.Contains(withCA[0].ConfirmedPrereqs[2], "web enrollment endpoint of CORP-CA") {
		t.Fatalf("ADIDNS chain should prefer ESC8: %+v", withCA)
	}
	if got := attackChainPaths([]storage.Finding{dns}); len(got) != 0 {
		t.Fatalf("ADIDNS without a relay target is not a path: %+v", got)
	}

	// Local admin on a host where a privileged account is signed in; an
	// unprivileged session or a host without admin access adds nothing.
	admin := row("netexec_privileged_access", "192.0.2.12", "high", `{"protocol":"SMB","target":"192.0.2.12","privileged":true}`)
	privilegedAccount := row("ad_account_privileged_not_protected", "CORP.EXAMPLE", "low", `{"affected_objects":["OPSADMIN@CORP.EXAMPLE"]}`)
	session := row("smb_signed_in_accounts", "WS01", "informational", `{"target":"192.0.2.12","accounts":["CORP\\jdoe","CORP\\opsadmin"]}`)
	elsewhere := row("smb_signed_in_accounts", "WS02", "informational", `{"target":"192.0.2.13","accounts":["CORP\\opsadmin"]}`)
	theft := attackChainPaths([]storage.Finding{admin, privilegedAccount, session, elsewhere})
	if len(theft) != 1 || theft[0].Capability != "admin-session-credentials" || theft[0].Target != "WS01" || len(theft[0].ConfirmedPrereqs) != 4 || !strings.Contains(theft[0].ConfirmedPrereqs[1], `CORP\opsadmin signed in on WS01`) || strings.Contains(theft[0].ConfirmedPrereqs[1], "jdoe") {
		t.Fatalf("session chain %+v", theft)
	}

	// Poisoning plus a relay target, and DHCPv6 spoofing plus HTTP WSUS.
	poison := attackChainPaths([]storage.Finding{
		row("network_poisoning_name_resolution", "CORP.EXAMPLE", "medium", "{}"),
		row("network_poisoning_ipv6_dhcpv6", "CORP.EXAMPLE", "medium", "{}"),
		row("network_poisoning_wsus_http", "CORP.EXAMPLE", "high", "{}"),
		row("smb_signing_not_required", "SRV01", "medium", "{}"),
	})
	capabilities := map[string]bool{}
	for _, path := range poison {
		capabilities[path.Capability] = true
	}
	if len(poison) != 3 || !capabilities["llmnr-relay"] || !capabilities["mitm6-relay"] || !capabilities["mitm6-wsus"] {
		t.Fatalf("poisoning chains %v", capabilities)
	}
	if got := attackChainPaths([]storage.Finding{row("network_poisoning_name_resolution", "CORP.EXAMPLE", "medium", "{}")}); len(got) != 0 {
		t.Fatalf("poisoning without a relay target is not a path: %+v", got)
	}

	projection := ProjectCritical(rows)
	found := false
	for _, path := range projection.Potential {
		found = found || path.Family == attackChainFamily
	}
	if !found {
		t.Fatal("chains are not part of the Critical projection")
	}
}

func TestAttackChainRoastedAccounts(t *testing.T) {
	id := int64(0)
	row := func(typ, object, evidence string) storage.Finding {
		id++
		return storage.Finding{ID: id, FindingInput: storage.FindingInput{AssessmentID: 5, FindingType: typ, Title: typ + ": " + object, AffectedObject: object, Severity: "medium", EvidenceJSON: evidence}}
	}
	paths := attackChainPaths([]storage.Finding{
		row("kerberos_ticket_material_collected", `corp.example\svc-sql`, `{}`),
		row("kerberos_ticket_material_collected", `corp.example\gmsa-web$`, `{}`),
		row("asrep_material_collected", `corp.example\svc-admin`, `{}`),
		row("kerberos_ticket_material_collected", `corp.example\svc-none`, `{}`),
		// Same name in another domain: must not match.
		row("kerberos_ticket_material_collected", `partner.example\helpdesk`, `{}`),
		row("ad_account_privileged_not_protected", "CORP.EXAMPLE", `{"affected_objects":["SVC-ADMIN@CORP.EXAMPLE"]}`),
		row("ad_acl_lateral_control", "CORP.EXAMPLE", `{"grants":[
			{"principal":"SVC-SQL@CORP.EXAMPLE","right":"WriteOwner","target":"IT@CORP.EXAMPLE"},
			{"principal":"SVC-SQL@CORP.EXAMPLE","right":"ForceChangePassword","target":"ALICE@CORP.EXAMPLE"},
			{"principal":"HELPDESK@CORP.EXAMPLE","right":"GenericAll","target":"BOB@CORP.EXAMPLE"}]}`),
		row("ad_shadow_admin_rights", "CORP.EXAMPLE", `{"grants":[{"principal":"GMSA-WEB$@CORP.EXAMPLE","right":"GenericWrite","target":"DC01$@CORP.EXAMPLE"}]}`),
	})
	byKey := map[string]CriticalPath{}
	for _, path := range paths {
		byKey[path.Capability+"|"+path.Target] = path
	}
	if len(paths) != 3 {
		t.Fatalf("want three roast chains, got %v", byKey)
	}
	lateral, ok := byKey[`roast-lateral-control|corp.example\svc-sql`]
	if !ok || len(lateral.ConfirmedPrereqs) != 3 || !strings.Contains(lateral.ConfirmedPrereqs[1], "WriteOwner on IT@CORP.EXAMPLE (and 1 more)") {
		t.Fatalf("lateral chain %+v", lateral)
	}
	if _, ok := byKey[`roast-tier0-control|corp.example\gmsa-web$`]; !ok {
		t.Fatalf("gMSA ticket not joined to its Tier 0 grant: %v", byKey)
	}
	if privileged, ok := byKey[`roast-privileged|corp.example\svc-admin`]; !ok || !strings.Contains(privileged.ConfirmedPrereqs[0], "AS-REP") {
		t.Fatalf("privileged AS-REP chain %+v", privileged)
	}
}

func TestDomainsAgree(t *testing.T) {
	for _, c := range []struct {
		left, right string
		want        bool
	}{{"", "corp.example", true}, {"corp", "corp.example", true}, {"corp.example", "corp.example", true}, {"partner.example", "corp.example", false}, {"partner", "corp.example", false}} {
		if got := domainsAgree(c.left, c.right); got != c.want {
			t.Fatalf("domainsAgree(%q, %q) = %v", c.left, c.right, got)
		}
	}
}

func TestAttackChainHostJoins(t *testing.T) {
	id := int64(0)
	row := func(typ, object, severity, evidence string) storage.Finding {
		id++
		return storage.Finding{ID: id, FindingInput: storage.FindingInput{AssessmentID: 5, FindingType: typ, Title: typ + ": " + object, AffectedObject: object, Severity: severity, EvidenceJSON: evidence}}
	}
	sync := row("ad_entra_connect_sync_account", "MSOL_1A2B@CORP.EXAMPLE", "high", `{}`)
	sync.RelatedObject = "SYNC01"
	paths := attackChainPaths([]storage.Finding{
		sync,
		row("netexec_privileged_access", "192.0.2.20", "high", `{"protocol":"SMB","target":"192.0.2.20","host":"SYNC01"}`),
		row("netexec_privileged_access", "192.0.2.21", "high", `{"protocol":"SMB","target":"192.0.2.21","host":"APP01"}`),
		row("smb_spooler_service_running", "DC01", "medium", `{}`),
		row("unconstrained_delegation_configured", "APP01$", "medium", `{}`),
		row("ad_account_privileged_not_protected", "CORP.EXAMPLE", "low", `{"affected_objects":["ADMIN-T0@CORP.EXAMPLE"]}`),
		row("smb_signed_in_accounts", "WS07", "informational", `{"host":"WS07","target":"192.0.2.37","accounts":["CORP\\admin-t0"]}`),
		row("smb_signed_in_accounts", "SQL01", "informational", `{"host":"SQL01","target":"192.0.2.33","accounts":["CORP\\admin-t0","CORP\\svc"]}`),
		row("ad_account_laps_password_readers", "CORP.EXAMPLE", "high", `{"readers":[{"principal_name":"DOMAIN USERS@CORP.EXAMPLE","reader_class":"broad","computers":["WS07.CORP.EXAMPLE","WS08.CORP.EXAMPLE"]},{"principal_name":"HELPDESK@CORP.EXAMPLE","reader_class":"delegated","computers":["SQL01.CORP.EXAMPLE"]}]}`),
		row("mssql_impersonation_grant", "SQL01", "high", `{"host":"SQL01","grantee":"CORP\\svc_app","impersonates":"sa"}`),
		row("mssql_impersonation_grant", "SQL01", "medium", `{"host":"SQL01","grantee":"reporting","impersonates":"etl"}`),
	})
	byKey := map[string]CriticalPath{}
	for _, path := range paths {
		byKey[path.Capability+"|"+path.Target] = path
	}
	if _, ok := byKey["entra-connect-admin|SYNC01"]; !ok {
		t.Fatalf("no Entra Connect path: %v", byKey)
	}
	unconstrained := byKey["coerce-unconstrained|APP01$"]
	if !strings.Contains(unconstrained.ConfirmedPrereqs[0], "local administrator access PwnFlow's credentials have on APP01$") || len(unconstrained.UnverifiedPrereqs) != 2 {
		t.Fatalf("unconstrained path does not use the admin access: %+v", unconstrained)
	}
	if laps, ok := byKey["laps-session-credentials|WS07"]; !ok || len(laps.ConfirmedPrereqs) != 5 {
		t.Fatalf("LAPS path: %+v", byKey)
	}
	if _, ok := byKey["laps-session-credentials|SQL01"]; ok {
		t.Fatal("a delegated LAPS reader started a path any account could take")
	}
	if sql, ok := byKey["mssql-sysadmin-session-credentials|SQL01"]; !ok || !strings.Contains(sql.ConfirmedPrereqs[0], "Impersonate sa") {
		t.Fatalf("SQL path: %+v", byKey)
	}
	count := 0
	for key := range byKey {
		if strings.HasPrefix(key, "mssql-sysadmin-session-credentials|") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("a non-sysadmin impersonation started a path (%d)", count)
	}
}
