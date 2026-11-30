package netexec

import (
	"path/filepath"

	"github.com/pwnflow/pwnflow/internal/modules"
	"github.com/pwnflow/pwnflow/internal/modules/trusteddomains"
)

// trustedLDAPChecks are the Default Enumeration LDAP queries that also run
// against collected trusted domains. They are plain directory reads, answered
// by the trusted DC to the assessed domain's account over NTLM. Kerberoasting
// and AS-REP roasting are not among them: their ticket requests would have to
// cross the trust through Kerberos referrals, which a missing ticket would not
// reveal; RustHound-CE's trusted collection reports the roastable accounts.
var trustedLDAPChecks = []string{"dns-nonsecure", "obsolete", "get-info-users", "get-desc-users", "get-userPassword", "get-unixUserPassword"}

// TrustedDomainLDAPModules returns a "-trusts" registration of each check in
// trustedLDAPChecks, targeting every collected trusted domain's DC in one
// NetExec call. Results go under NetExec/TrustedDomains with the same file
// names, so the same parsers read them.
func TrustedDomainLDAPModules() []modules.Module {
	byID := map[string]Module{}
	for _, module := range RegisteredModules() {
		if registration, ok := module.(Module); ok {
			byID[registration.ID()] = registration
		}
	}
	result := make([]modules.Module, 0, len(trustedLDAPChecks))
	for _, id := range trustedLDAPChecks {
		base, ok := byID[id]
		if !ok {
			continue
		}
		definition := base.definition
		definition.IDValue = id + trusteddomains.RunSuffix
		definition.NameValue += " (trusted domains)"
		definition.DescriptionValue += " Runs against the DC of each trusted domain collected through " + trusteddomains.Option + "."
		definition.OutputValue = filepath.Join("TrustedDomains", definition.OutputValue)
		definition.TrustedDomainsValue = true
		result = append(result, Module{definition: definition})
	}
	return result
}

// IncludeInGlobalPlanForRuntime leaves the trusted-domain registrations out of
// Default Enumeration unless the operator named a trusted domain.
func (m Module) IncludeInGlobalPlanForRuntime(runtime *modules.Runtime) (bool, string) {
	if !m.definition.TrustedDomainsValue || trusteddomains.InScope(runtime) {
		return true, ""
	}
	return false, trusteddomains.PlanReason
}

// trustedTargets are the collected trusted DCs, or a placeholder for the
// preview before any was collected.
func trustedTargets(runtime *modules.Runtime) []string {
	domains, err := trusteddomains.Load(runtime)
	if err != nil || len(domains) == 0 {
		return []string{"<trusted DC>"}
	}
	targets := make([]string, 0, len(domains))
	for _, domain := range domains {
		targets = append(targets, domain.DCAddress)
	}
	return targets
}
