package findings

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/pwnflow/pwnflow/internal/storage"
)

// attackChainFamily is the Critical projection family of stitched paths.
const attackChainFamily = "attack_chain"

// attackChainStep is one link of a stitched path: what it does and the
// Finding that shows the condition it relies on.
type attackChainStep struct {
	Action  string
	Finding storage.Finding
}

// attackChainPaths joins current Findings into concrete multi-step paths. A
// chain only uses conditions that were each observed; it never infers one.
// Chains are potential Critical paths: the observed conditions are listed
// step by step and what was not verified is listed as such.
func attackChainPaths(rows []storage.Finding) []CriticalPath {
	byType := map[string][]storage.Finding{}
	for _, row := range rows {
		if row.NotReobserved {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(row.FindingType))
		byType[typ] = append(byType[typ], row)
	}
	for _, list := range byType {
		sort.SliceStable(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	}
	first := func(types ...string) (storage.Finding, bool) {
		for _, typ := range types {
			if list := byType[typ]; len(list) > 0 {
				return list[0], true
			}
		}
		return storage.Finding{}, false
	}
	var paths []CriticalPath
	hosts := indexHosts(byType)

	coercion, coercionOK := first("smb_webclient_service_running", "smb_spooler_service_running")
	coercionMethod := "the Print Spooler (MS-RPRN)"
	if coercionOK && strings.EqualFold(coercion.FindingType, "smb_webclient_service_running") {
		coercionMethod = "WebClient (HTTP)"
	}

	// Coerce the domain controller and relay to AD CS web enrollment (ESC8).
	if coercionOK {
		for _, esc8 := range byType["adcs_esc_esc8"] {
			paths = append(paths, attackChain("coerce-relay-esc8", "Coerce the domain controller and relay to AD CS web enrollment (ESC8)", esc8.AffectedObject,
				[]attackChainStep{
					{"Coerce " + coercion.AffectedObject + " to authenticate through " + coercionMethod, coercion},
					{"Relay the authentication to the HTTP web enrollment endpoint of " + esc8.AffectedObject, esc8},
					{"Enroll a certificate as the domain controller's machine account and use it (PKINIT) to replicate secrets (DCSync)", esc8},
				},
				[]string{"the web enrollment endpoint accepts NTLM without Extended Protection for Authentication", "the coerced machine account may enroll in a template that allows client authentication", "coercion and relay succeed from the operator's position"},
				"Every condition for a coerce-and-relay path to AD CS was observed: a coercion-capable service on the domain controller and HTTP web enrollment on the CA. Together they are a common route to domain compromise."))
		}
	}

	// Coerce the domain controller to a host with unconstrained delegation.
	if coercionOK {
		for _, unconstrained := range byType["unconstrained_delegation_configured"] {
			if strings.EqualFold(unconstrained.Severity, "informational") {
				continue // a domain controller's own default
			}
			control := attackChainStep{"Take control of " + unconstrained.AffectedObject + ", which has unconstrained delegation", unconstrained}
			unverified := []string{"control of the unconstrained-delegation principal (its credentials or host)", "a name and SPN that route the coerced authentication to that principal", "coercion succeeds from the operator's position"}
			if access, ok := hosts.admin[hostKey(unconstrained.AffectedObject)]; ok {
				// PwnFlow's credentials already administer the host.
				control = attackChainStep{"Use the local administrator access PwnFlow's credentials have on " + unconstrained.AffectedObject + ", which has unconstrained delegation", access}
				unverified = unverified[1:]
			}
			paths = append(paths, attackChain("coerce-unconstrained", "Coerce the domain controller to an unconstrained-delegation principal", unconstrained.AffectedObject,
				[]attackChainStep{
					control,
					{"Coerce " + coercion.AffectedObject + " to authenticate to it through " + coercionMethod, coercion},
					{"Extract the domain controller's forwarded TGT and use it to replicate secrets (DCSync)", unconstrained},
				},
				unverified,
				"An unconstrained-delegation principal and a coercion-capable domain controller were both observed; together they let the principal's controller capture the domain controller's TGT."))
		}
	}

	// Coerce over HTTP and relay to LDAP.
	if webclient, ok := first("smb_webclient_service_running"); ok {
		if ldap, ldapOK := first("ldap_signing_policy_not_required", "ldap_signing_not_enforced", "ldap_channel_binding_policy_not_required", "ldap_channel_binding_not_enforced"); ldapOK {
			steps := []attackChainStep{
				{"Coerce " + webclient.AffectedObject + " to authenticate over HTTP through WebClient", webclient},
				{"Relay the authentication to LDAP on a domain controller that does not require signing or channel binding", ldap},
			}
			if maq, maqOK := first("ad_domain_policy_machine_account_creation_quota"); maqOK {
				steps = append(steps, attackChainStep{"Create a computer account (MachineAccountQuota) and write resource-based delegation or shadow credentials on " + webclient.AffectedObject, maq})
			} else {
				steps = append(steps, attackChainStep{"Write resource-based delegation or shadow credentials on " + webclient.AffectedObject + "'s computer object", ldap})
			}
			steps = append(steps, attackChainStep{"Obtain a ticket as an administrator to " + webclient.AffectedObject, webclient})
			paths = append(paths, attackChain("webclient-relay-ldap", "Coerce over HTTP and relay to LDAP", webclient.AffectedObject, steps,
				[]string{"the relay target is a domain controller other than the coerced host (NTLM reflection is blocked)", "the coerced host resolves an attacker-controlled name in the intranet zone", "relay succeeds from the operator's position"},
				"WebClient on a host and LDAP that does not require signing or channel binding were both observed; HTTP authentication relayed to LDAP can rewrite the host's own computer object."))
		}
	}

	// Register a name through ADIDNS and relay the authentication it attracts.
	if dns, ok := first("ad_domain_config_dns_record_creation", "ad_domain_config_dns_zone_broad_write", "ad_domain_config_dns_nonsecure_updates"); ok {
		if relayStep, relayOK := adidnsRelayStep(byType); relayOK {
			paths = append(paths, attackChain("adidns-spoof-relay", "Spoof a name through ADIDNS and relay the authentication it attracts", dns.AffectedObject,
				[]attackChainStep{
					{"Register a DNS record in " + dns.AffectedObject + " (a wildcard, or a stale host name clients still look up) that points to the operator's host", dns},
					{"Receive the NTLM authentication of clients that resolve the name and connect over SMB or HTTP", dns},
					relayStep,
				},
				[]string{"clients actually look up the registered name (WPAD and ISATAP are on the DNS server's global query block list by default)", "the relayed account has rights worth using on the relay target", "relay succeeds from the operator's position"},
				"Any domain account could add DNS records and a relay target that accepts NTLM was observed; spoofed names make clients authenticate to the operator, whose relay reaches that target."))
		}
	}

	// Poison name resolution or DHCPv6 and relay the captured authentication.
	for _, poisoning := range []struct{ typ, template, title, action, reason string }{
		{"network_poisoning_name_resolution", "llmnr-relay", "Poison LLMNR/NBT-NS and relay the captured authentication",
			"Answer the LLMNR, NBT-NS or mDNS queries of clients on the segment (including WPAD lookups) so they authenticate to the operator",
			"Multicast name resolution is not disabled by Group Policy and a relay target that accepts NTLM was observed."},
		{"network_poisoning_ipv6_dhcpv6", "mitm6-relay", "Take over DNS through DHCPv6 and relay the captured authentication",
			"Answer DHCPv6 requests to become the clients' IPv6 DNS server and point WPAD at the operator, so their HTTP clients authenticate to it",
			"IPv6 is not disabled by Group Policy and a relay target that accepts NTLM was observed; mitm6 with a relay is a common route from the network to the directory."},
	} {
		finding, ok := first(poisoning.typ)
		if !ok {
			continue
		}
		relayStep, relayOK := adidnsRelayStep(byType)
		if !relayOK {
			continue
		}
		paths = append(paths, attackChain(poisoning.template, poisoning.title, finding.AffectedObject,
			[]attackChainStep{{poisoning.action, finding}, relayStep},
			[]string{"the operator's host is on a segment with clients that send the queries or DHCPv6 requests", "no switch or host control (RA Guard, DHCPv6 Guard, firewall) blocks the spoofed answers", "the relayed account has rights worth using on the relay target"},
			poisoning.reason))
	}

	// Take over DNS through DHCPv6 and serve a malicious update from HTTP WSUS.
	if wsus, ok := first("network_poisoning_wsus_http"); ok {
		if ipv6, ipv6OK := first("network_poisoning_ipv6_dhcpv6"); ipv6OK {
			paths = append(paths, attackChain("mitm6-wsus", "Serve a malicious update from WSUS over HTTP", wsus.AffectedObject,
				[]attackChainStep{
					{"Become the clients' IPv6 DNS server through DHCPv6 spoofing", ipv6},
					{"Resolve the WSUS host name to the operator and answer the clients' update scan over HTTP", wsus},
					{"Offer a Microsoft-signed binary (for example PsExec) as an update that runs a command as SYSTEM on each client", wsus},
				},
				[]string{"clients resolve the WSUS name through the spoofed DNS server", "the operator's host is on the clients' segment", "endpoint protection allows the offered binary and command"},
				"Clients fetch updates from WSUS over plain HTTP and IPv6 is not disabled, so a DHCPv6 spoofer controls where they look up the WSUS server."))
		}
	}

	// Recovered or readable credentials of a privileged account.
	privileged := privilegedAccountNames(byType)
	// Local administrator on a host where a privileged account is signed in.
	adminOn := map[string]storage.Finding{}
	for _, access := range byType["netexec_privileged_access"] {
		var evidence map[string]any
		_ = json.Unmarshal([]byte(access.EvidenceJSON), &evidence)
		if strings.EqualFold(cpFirstString(evidence, "protocol"), "SMB") || cpFirstString(evidence, "protocol") == "" {
			if _, exists := adminOn[strings.ToLower(access.AffectedObject)]; !exists {
				adminOn[strings.ToLower(access.AffectedObject)] = access
			}
		}
	}
	sessionPaths := map[string]bool{}
	for _, session := range byType["smb_signed_in_accounts"] {
		var evidence map[string]any
		_ = json.Unmarshal([]byte(session.EvidenceJSON), &evidence)
		target := strings.ToLower(cpFirstString(evidence, "target"))
		access, ok := adminOn[target]
		if !ok || sessionPaths[target] {
			continue
		}
		var exposed []string
		var source storage.Finding
		for _, account := range cpStringSlice(evidence["accounts"]) {
			if row, isPrivileged := privileged[normalizeAccountName(account)]; isPrivileged {
				exposed = append(exposed, account)
				source = row
			}
		}
		if len(exposed) == 0 {
			continue
		}
		sessionPaths[target] = true
		accounts := strings.Join(exposed, ", ")
		paths = append(paths, attackChain("admin-session-credentials", "Take a privileged account's credentials from a host you administer", session.AffectedObject,
			[]attackChainStep{
				{"Use the local administrator access PwnFlow's credentials have on " + session.AffectedObject, access},
				{accounts + " signed in on " + session.AffectedObject, session},
				{accounts + " is privileged", source},
				{"Extract the signed-in account's credentials or Kerberos tickets from LSASS on " + session.AffectedObject + " and use them", session},
			},
			[]string{"the session is interactive and still leaves reusable material in memory (network logons do not)", "Credential Guard or LSA protection does not block the extraction", "endpoint protection allows it"},
			"PwnFlow's credentials are local administrator on a host where a privileged account was signed in; its credentials can usually be taken from memory there."))
	}

	validated, emitted := map[string]bool{}, map[string]bool{}
	for _, row := range byType["credential_validated"] {
		validated[normalizeAccountName(row.AffectedObject)] = true
	}
	for _, typ := range []string{"credential_validated", "netexec_gpp_password_exposure", "ad_account_password_attribute_readable", "sccm_task_sequence_credentials_exposed", "credential_exposed_account"} {
		for _, exposure := range byType[typ] {
			account := exposedAccount(exposure)
			key := normalizeAccountName(account)
			source, ok := privileged[key]
			if account == "" || !ok {
				continue
			}
			// A validated credential already proves the step the exposure
			// Finding leaves open; one path per account is enough.
			if (typ == "credential_exposed_account" && validated[key]) || emitted[key] {
				continue
			}
			emitted[key] = true
			unverified := []string{"the recovered value is the account's current password"}
			action := "Recover the credential of " + account
			if typ == "credential_validated" {
				unverified, action = nil, "Log in as "+account+" with the recovered credential the KDC accepted"
			}
			paths = append(paths, attackChain("credential-privileged", "Exposed credential of a privileged account", account,
				[]attackChainStep{
					{action, exposure},
					{account + " is privileged", source},
				},
				unverified,
				"A credential PwnFlow recovered or could read belongs to a privileged account."))
		}
	}
	paths = append(paths, roastedAccountPaths(byType, privileged)...)
	paths = append(paths, hostAccessPaths(byType, privileged, hosts)...)
	return paths
}

// hostIndex joins Findings about the same host: PwnFlow's administrative
// access and the accounts signed in, keyed by host name (first DNS label, no
// trailing $) and by address.
type hostIndex struct {
	admin    map[string]storage.Finding
	sessions map[string]storage.Finding
}

func hostKey(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if at := strings.IndexByte(name, '@'); at >= 0 {
		name = name[:at]
	}
	if dot := strings.IndexByte(name, '.'); dot >= 0 && net.ParseIP(name) == nil {
		name = name[:dot]
	}
	return strings.TrimSuffix(name, "$")
}

func indexHosts(byType map[string][]storage.Finding) hostIndex {
	index := hostIndex{admin: map[string]storage.Finding{}, sessions: map[string]storage.Finding{}}
	add := func(into map[string]storage.Finding, finding storage.Finding, names ...string) {
		for _, name := range names {
			if key := hostKey(name); key != "" {
				if _, exists := into[key]; !exists {
					into[key] = finding
				}
			}
		}
	}
	for _, access := range byType["netexec_privileged_access"] {
		var evidence map[string]any
		_ = json.Unmarshal([]byte(access.EvidenceJSON), &evidence)
		if protocol := cpFirstString(evidence, "protocol"); protocol == "" || strings.EqualFold(protocol, "SMB") {
			add(index.admin, access, access.AffectedObject, cpFirstString(evidence, "host"), cpFirstString(evidence, "target"))
		}
	}
	for _, session := range byType["smb_signed_in_accounts"] {
		var evidence map[string]any
		_ = json.Unmarshal([]byte(session.EvidenceJSON), &evidence)
		add(index.sessions, session, session.AffectedObject, cpFirstString(evidence, "host"), cpFirstString(evidence, "target"))
	}
	return index
}

// privilegedSession returns the privileged accounts signed in on a host.
func (index hostIndex) privilegedSession(host string, privileged map[string]storage.Finding) (storage.Finding, []string, storage.Finding, bool) {
	session, ok := index.sessions[hostKey(host)]
	if !ok {
		return storage.Finding{}, nil, storage.Finding{}, false
	}
	var evidence map[string]any
	_ = json.Unmarshal([]byte(session.EvidenceJSON), &evidence)
	var accounts []string
	var source storage.Finding
	for _, account := range cpStringSlice(evidence["accounts"]) {
		if row, ok := privileged[normalizeAccountName(account)]; ok {
			accounts = append(accounts, account)
			source = row
		}
	}
	return session, accounts, source, len(accounts) > 0
}

// hostAccessPaths joins what PwnFlow can do on a host with what that host
// holds: the Entra Connect sync credentials, or a privileged account's
// session reached through a LAPS password any account can read or through
// SQL Server impersonation of a sysadmin login.
func hostAccessPaths(byType map[string][]storage.Finding, privileged map[string]storage.Finding, hosts hostIndex) []CriticalPath {
	var paths []CriticalPath
	for _, sync := range byType["ad_entra_connect_sync_account"] {
		server := sync.RelatedObject
		access, ok := hosts.admin[hostKey(server)]
		if server == "" || !ok {
			continue
		}
		paths = append(paths, attackChain("entra-connect-admin", "Take the Entra Connect sync credentials from a server you administer", server,
			[]attackChainStep{
				{"Use the local administrator access PwnFlow's credentials have on " + server + ", the Entra Connect server", access},
				{"Recover the sync account " + sync.AffectedObject + "'s password from the Entra Connect configuration on " + server, sync},
				{"Replicate the domain's password hashes (DCSync) as the sync account", sync},
			},
			[]string{"password hash synchronisation is enabled, so the sync account holds the replication rights", "the configuration database can be decrypted on the host", "endpoint protection allows it"},
			"PwnFlow's credentials administer the server Entra Connect runs on; the sync account's password is stored there, and the account replicates the domain's secrets."))
	}
	sessionChain := func(template, title, host string, first []attackChainStep, unverified []string, reason string) {
		session, accounts, source, ok := hosts.privilegedSession(host, privileged)
		if !ok {
			return
		}
		names := strings.Join(accounts, ", ")
		steps := append(first,
			attackChainStep{names + " signed in on " + session.AffectedObject, session},
			attackChainStep{names + " is privileged", source},
			attackChainStep{"Extract the signed-in account's credentials or Kerberos tickets from LSASS on " + session.AffectedObject + " and use them", session},
		)
		paths = append(paths, attackChain(template, title, session.AffectedObject, steps, append(unverified, "the session is interactive and leaves reusable material in memory", "Credential Guard, LSA protection and endpoint protection do not block the extraction"), reason))
	}
	for _, laps := range byType["ad_account_laps_password_readers"] {
		var evidence struct {
			Readers []struct {
				Name      string   `json:"principal_name"`
				Class     string   `json:"reader_class"`
				Computers []string `json:"computers"`
			} `json:"readers"`
		}
		if json.Unmarshal([]byte(laps.EvidenceJSON), &evidence) != nil {
			continue
		}
		done := map[string]bool{}
		for _, reader := range evidence.Readers {
			if reader.Class != readerBroad {
				continue
			}
			for _, computer := range reader.Computers {
				key := hostKey(computer)
				if done[key] {
					continue
				}
				done[key] = true
				sessionChain("laps-session-credentials", "Read a LAPS password any account can read and take a privileged session", computer,
					[]attackChainStep{
						{"Read the LAPS local administrator password of " + computer + " - " + reader.Name + " may read it", laps},
						{"Log in to " + computer + " as its local administrator", laps},
					},
					[]string{"the LAPS password is current and the local administrator account is enabled for network logon"},
					"A broad group may read the LAPS password of a host where a privileged account is signed in; any domain account becomes that host's administrator.")
			}
		}
	}
	for _, grant := range byType["mssql_impersonation_grant"] {
		if !strings.EqualFold(grant.Severity, "high") {
			continue // only sa or any login gives sysadmin
		}
		var evidence map[string]any
		_ = json.Unmarshal([]byte(grant.EvidenceJSON), &evidence)
		host := fallbackString(cpFirstString(evidence, "host"), grant.AffectedObject)
		sessionChain("mssql-sysadmin-session-credentials", "Impersonate a SQL sysadmin and take a privileged session on the same host", host,
			[]attackChainStep{
				{"Impersonate " + cpFirstString(evidence, "impersonates") + " on SQL Server " + host + " (EXECUTE AS LOGIN) to act as sysadmin", grant},
				{"Run commands on " + host + " as the SQL Server service account (xp_cmdshell) and escalate to SYSTEM", grant},
			},
			[]string{"the assessment account is, or can act as, " + cpFirstString(evidence, "grantee"), "xp_cmdshell can be enabled", "the service account can reach SYSTEM (local administrator or SeImpersonate)"},
			"A login may impersonate a SQL sysadmin on a host where a privileged account is signed in; sysadmin runs operating-system commands on that host.")
	}
	return paths
}

// roastControlFamilies are the grouped control Findings whose grants a cracked
// account can use, with what using the grant leads to.
var roastControlFamilies = []struct{ typ, template, title, outcome string }{
	{"ad_shadow_admin_rights", "roast-tier0-control", "Crack a roasted account that controls a Tier 0 object", "Use the right to take over the Tier 0 object, and with it the domain"},
	{"ad_gpo_control_by_non_admin", "roast-gpo-control", "Crack a roasted account that controls Group Policy", "Edit the Group Policy object to run code on the computers it applies to"},
	{"ad_acl_lateral_control", "roast-lateral-control", "Crack a roasted account that controls other accounts", "Use the right to take the object over and continue with its rights"},
}

// roastedAccountPaths joins roast material PwnFlow collected to what the
// account can do once its password is cracked: a privileged account, or a
// control right the directory grants it.
func roastedAccountPaths(byType map[string][]storage.Finding, privileged map[string]storage.Finding) []CriticalPath {
	var paths []CriticalPath
	for _, typ := range []string{"kerberos_ticket_material_collected", "asrep_material_collected"} {
		material := "Kerberoast (TGS) ticket"
		if typ == "asrep_material_collected" {
			material = "AS-REP"
		}
		for _, ticket := range byType[typ] {
			account := strings.TrimSpace(ticket.AffectedObject)
			if account == "" {
				continue
			}
			crack := attackChainStep{"Crack the " + material + " PwnFlow collected for " + account + " offline to recover its password", ticket}
			unverified := []string{"the password is weak enough to crack offline"}
			if source, ok := privileged[normalizeAccountName(account)]; ok {
				paths = append(paths, attackChain("roast-privileged", "Crack the roasted password of a privileged account", account,
					[]attackChainStep{crack, {account + " is privileged", source}}, unverified,
					"Roast material was collected for an account the directory shows to be privileged; cracking it offline needs no further access."))
				continue
			}
			for _, family := range roastControlFamilies {
				for _, control := range byType[family.typ] {
					grants := grantsHeldBy(control, account)
					if len(grants) == 0 {
						continue
					}
					held := grants[0]
					if len(grants) > 1 {
						held += fmt.Sprintf(" (and %d more)", len(grants)-1)
					}
					paths = append(paths, attackChain(family.template, family.title, account,
						[]attackChainStep{crack, {account + " holds " + held, control}, {family.outcome, control}},
						append(unverified, "the right is effective (no deny or conflicting inherited ACE)"),
						"Roast material was collected for an account the directory grants a control right; cracking it offline turns the grant into the operator's."))
					break
				}
			}
		}
	}
	return paths
}

// grantsHeldBy lists "right on target" for each grant of a grouped control
// Finding whose principal is account. Names compare without domain and
// trailing $, and the domains must agree when both are known.
func grantsHeldBy(control storage.Finding, account string) []string {
	var evidence struct {
		Grants []struct{ Principal, Right, Target string } `json:"grants"`
	}
	if json.Unmarshal([]byte(control.EvidenceJSON), &evidence) != nil {
		return nil
	}
	user, domain := splitAccount(account)
	var held []string
	for _, grant := range evidence.Grants {
		grantUser, grantDomain := splitAccount(grant.Principal)
		if grantUser == "" || grantUser != user || !domainsAgree(domain, grantDomain) {
			continue
		}
		held = append(held, grant.Right+" on "+grant.Target)
	}
	return held
}

// splitAccount reduces DOMAIN\user and user@domain to a lower-case name
// without a trailing $ and its domain.
func splitAccount(name string) (user, domain string) {
	name = strings.ToLower(strings.TrimSpace(name))
	if index := strings.LastIndexByte(name, '\\'); index >= 0 {
		domain, name = name[:index], name[index+1:]
	} else if index := strings.IndexByte(name, '@'); index >= 0 {
		name, domain = name[:index], name[index+1:]
	}
	return strings.TrimSuffix(name, "$"), domain
}

// domainsAgree accepts an unknown domain, an exact match, and a NetBIOS name
// that is the first label of the other side's DNS name.
func domainsAgree(left, right string) bool {
	if left == "" || right == "" || left == right {
		return true
	}
	first := func(name string) string { return strings.SplitN(name, ".", 2)[0] }
	return (!strings.Contains(left, ".") && left == first(right)) || (!strings.Contains(right, ".") && right == first(left))
}

// adidnsRelayStep picks the strongest observed relay target for captured
// authentication: AD CS web enrollment, then LDAP without signing or channel
// binding, then SMB without signing.
func adidnsRelayStep(byType map[string][]storage.Finding) (attackChainStep, bool) {
	if list := byType["adcs_esc_esc8"]; len(list) > 0 {
		return attackChainStep{"Relay it to the HTTP web enrollment endpoint of " + list[0].AffectedObject + " and enroll a certificate as the relayed account", list[0]}, true
	}
	for _, typ := range []string{"ldap_signing_policy_not_required", "ldap_signing_not_enforced", "ldap_channel_binding_policy_not_required", "ldap_channel_binding_not_enforced"} {
		if list := byType[typ]; len(list) > 0 {
			return attackChainStep{"Relay HTTP authentication to LDAP on a domain controller that does not require signing or channel binding and act on the directory as the relayed account", list[0]}, true
		}
	}
	for _, typ := range []string{"smb_signing_not_required", "smb_signing_policy_not_required"} {
		if list := byType[typ]; len(list) > 0 {
			target := list[0].AffectedObject
			if others := len(list) - 1; others > 0 {
				target += fmt.Sprintf(" (and %d other host(s))", others)
			}
			return attackChainStep{"Relay it to SMB on " + target + ", which does not require signing", list[0]}, true
		}
	}
	return attackChainStep{}, false
}

// attackChain builds one stitched path from its steps.
func attackChain(template, title, target string, steps []attackChainStep, unverified []string, reason string) CriticalPath {
	assessment := int64(0)
	var confirmed []string
	var evidence []CriticalEvidenceReference
	var ids []int64
	for index, step := range steps {
		if assessment == 0 {
			assessment = step.Finding.AssessmentID
		}
		confirmed = append(confirmed, fmt.Sprintf("Step %d: %s (%s)", index+1, step.Action, step.Finding.Title))
		evidence = append(evidence, CriticalEvidenceReference{FindingID: step.Finding.ID, SourceExecution: step.Finding.SourceExecution, ArtifactPath: step.Finding.ArtifactPath, ArtifactRef: step.Finding.ArtifactRef})
		ids = append(ids, step.Finding.ID)
	}
	path := CriticalPath{
		AssessmentID: assessment, ID: cpStableProjectionID(assessment, attackChainFamily, template, target, ""), State: CriticalPotential,
		Family: attackChainFamily, Target: target, Capability: template, ConfirmedPrereqs: confirmed, UnverifiedPrereqs: unverified,
		Evidence: cpUniqueEvidence(evidence), SupportingFindingIDs: cpUniqueInt64(ids), Reason: reason, Title: "Attack path: " + title,
	}
	path.Finding = projectedFinding(path)
	return path
}

// privilegedAccountNames maps normalized account names that Findings show to
// be privileged to the Finding that shows it.
func privilegedAccountNames(byType map[string][]storage.Finding) map[string]storage.Finding {
	names := map[string]storage.Finding{}
	for _, typ := range []string{"ad_account_privileged_not_protected", "ad_account_privileged_kerberoastable", "ad_account_privileged_pwd_never_expires", "ad_account_privileged_stale", "ad_account_privileged_old_password"} {
		for _, row := range byType[typ] {
			var evidence map[string]any
			if json.Unmarshal([]byte(row.EvidenceJSON), &evidence) != nil {
				continue
			}
			for _, name := range cpStringSlice(evidence["affected_objects"]) {
				if key := normalizeAccountName(name); key != "" {
					if _, exists := names[key]; !exists {
						names[key] = row
					}
				}
			}
		}
	}
	return names
}

func exposedAccount(finding storage.Finding) string {
	var evidence map[string]any
	_ = json.Unmarshal([]byte(finding.EvidenceJSON), &evidence)
	return strings.TrimSpace(fallbackString(cpFirstString(evidence, "account", "account_identity"), finding.AffectedObject))
}

// normalizeAccountName reduces DOMAIN\user, user@domain and USER to "user".
func normalizeAccountName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if index := strings.LastIndexByte(name, '\\'); index >= 0 {
		name = name[index+1:]
	}
	if index := strings.IndexByte(name, '@'); index >= 0 {
		name = name[:index]
	}
	return name
}
