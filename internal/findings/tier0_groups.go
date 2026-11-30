package findings

import "strings"

// tier0NamedGroups are domain groups without a well-known RID that are
// effectively Tier 0: DnsAdmins can make the DNS service on a domain
// controller load a DLL, and the Exchange permission groups hold WriteDACL on
// the domain object in a default Exchange installation (Organization
// Management controls their membership). They are matched by
// sAMAccountName, and only for domain groups (RID 1000 and above).
var tier0NamedGroups = map[string]string{
	"dnsadmins":                    "DnsAdmins",
	"exchange windows permissions": "Exchange Windows Permissions",
	"exchange trusted subsystem":   "Exchange Trusted Subsystem",
	"organization management":      "Organization Management",
}

// tier0GroupRIDs are the well-known groups whose membership is control of
// the domain: Domain Admins, Schema Admins, Enterprise Admins,
// Administrators, Account/Server/Print/Backup Operators, and Key Admins /
// Enterprise Key Admins, which may write msDS-KeyCredentialLink on every
// account.
var tier0GroupRIDs = map[string]bool{"512": true, "518": true, "519": true, "526": true, "527": true, "544": true, "548": true, "549": true, "550": true, "551": true}

// tier0NamedGroup returns the canonical name of a Tier 0 group recognised by
// name, or "".
func tier0NamedGroup(sid, samAccountName, name string) string {
	sid = strings.ToUpper(strings.TrimSpace(sid))
	if !strings.HasPrefix(sid, "S-1-5-21-") {
		return ""
	}
	rid := sid[strings.LastIndexByte(sid, '-')+1:]
	if len(rid) < 4 {
		return ""
	}
	candidate := strings.TrimSpace(samAccountName)
	if candidate == "" {
		candidate = name
		if at := strings.IndexByte(candidate, '@'); at >= 0 {
			candidate = candidate[:at]
		}
	}
	return tier0NamedGroups[strings.ToLower(strings.TrimSpace(candidate))]
}

// isTier0Group reports a group by well-known RID or by name.
func isTier0Group(object collectedObject) bool {
	if !strings.EqualFold(object.Type, "groups") {
		return false
	}
	rid := object.ID[strings.LastIndexByte(object.ID, '-')+1:]
	return tier0GroupRIDs[rid] || tier0NamedGroup(object.ID, firstString(object.Properties, "samaccountname"), object.Name) != ""
}
