package tui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/pwnflow/pwnflow/internal/modules"
)

// A plan is what one key press asked for: the registry indices to run, the values
// the operator still has to supply, and the modules that need an explicit
// approval because they are not plain enumeration.
//
// Plans are built from the whole registry, never from the visible slice: A, R,
// and Enter differ in which modules they pick, not in where they look.
type plan struct {
	name                  string
	requested             int
	authorizationRequired int
	indices               []int
	// approvals are the modules the plan will not start without an explicit
	// decision: the credential-access categories, and any module that asks for one
	// because its own operation is wider than the run it is part of.
	approvals []approval
	// configureOnly collects the input a module needs without running anything.
	configureOnly bool
	// skipped names what the plan left out, so the operator sees it.
	skipped []string
}

// approval is one module waiting for the operator's decision, with the reason.
type approval struct {
	index  int
	reason string
}

// approvalIndices lists the indices the approvals cover.
func (p plan) approvalIndices() []int {
	indices := make([]int, 0, len(p.approvals))
	for _, item := range p.approvals {
		indices = append(indices, item.index)
	}
	return indices
}

// inputRequest is one missing value, attached to the module that needs it.
type inputRequest struct {
	index  int
	module modules.Module
}

// defaultEnumerationModuleIDs is deliberately explicit. Adding a registration
// must never silently add a network operation to A.
var defaultEnumerationModuleIDs = []string{
	// Password-not-required, delegation and LAPS/gMSA readers come from the
	// RustHound-CE collection below, so the NetExec queries for the same data
	// and the LAPS/gMSA password reads are not part of the automatic profile;
	// they remain available to run by hand.
	"dns-nonsecure", "get-network", "obsolete", "sccm", "whoami", "asreproast", "kerberoasting", "ghostspn-audit",
	"smb-server-info", "registry-sessions", "logged-on-users", "smb-gpp-autologin", "smb-gpp-password", "smb-aws-credentials", "get-info-users", "get-desc-users", "get-userPassword", "get-unixUserPassword",
	// One unfiltered Certipy find carries every CA, template and ESC
	// classification the -enabled and -vulnerable views report.
	"certipy-adcs-discovery",
	// The trusted-domain collection is skipped until TRUSTED_DOMAINS names
	// the in-scope domains; the skip lists the domains it could collect.
	"rusthound-ce", "rusthound-ce-trusts", "sccmhunter", "pxethief",
	// Run against the collected trusted domains; left out of the plan unless
	// TRUSTED_DOMAINS names one.
	"certipy-adcs-discovery-trusts", "dns-nonsecure-trusts", "obsolete-trusts", "get-info-users-trusts", "get-desc-users-trusts", "get-userPassword-trusts", "get-unixUserPassword-trusts",
	"networkhound-topology", "networkhound-scope-validation", "relayking-target-assessment", "relayking-domain-audit",
	// gpoParser reads security templates only; the registry settings module
	// adds Administrative Templates and preference registry items.
	"gpoparser-remote", "ad-gpo-registry-policies",
	// Authentication checks are deliberately additive to the fixed profile. The
	// SMB server check and LDAP whoami check above already perform their
	// protocol authentication and must not be duplicated here.
	"ftp-auth-check", "rdp-auth-check", "ssh-auth-check", "vnc-auth-check", "wmi-auth-check", "winrm-auth-check",
	"sphunter-tenant-discovery",
	"ad-writable-objects",
	"ftp-anonymous-access", "network-service-exposure",
	"smb-spider-plus",
	"smb-password-policy",
	"bloodyad-writable",
	// Read-only domain policy: the quota of computer accounts a normal user may
	// create, which the NetExec security analyzer already turns into a Finding.
	"maq",
	// Directory settings the RustHound collection does not carry: dSHeuristics,
	// an unauthenticated LDAP search, and the DNS zone ACLs.
	"ad-directory-settings",
	// What an SMB session with no credentials can enumerate on the target.
	"smb-null-session",
	// Authentication-coercion surface on the domain controller: whether the
	// Print Spooler and WebClient services answer. Read-only checks.
	"smb-spooler", "smb-webdav",
	// What the assessment login reaches on every SQL Server the NetworkHound
	// scan found: databases, logins, linked servers and impersonation grants.
	// Read-only queries; skipped when no host answers on TCP/1433.
	"mssql-databases", "mssql-enum-logins", "mssql-enum-links", "mssql-enum-impersonate",
}

// globalPlan builds the deliberate Default Enumeration plan for the primary shortcut. Missing
// profile entries are reported explicitly; there is no run-the-registry fallback.
func (m *model) globalPlan() plan {
	result := plan{name: "Default Enumeration", requested: len(defaultEnumerationModuleIDs)}
	indices := make(map[string]int, len(m.allModules))
	for index, module := range m.allModules {
		if _, exists := indices[module.ID()]; !exists {
			indices[module.ID()] = index
		}
	}
	// Small isolated plan fixtures used by the package's navigation tests do not
	// contain production IDs. Keep those fixtures executable without weakening
	// the real registry: any production registration matching the profile takes
	// the explicit path above, and a partial production registry still reports
	// every missing profile entry.
	if m.version == "test" && profileMatches(indices) <= 1 {
		return m.legacyFixturePlan(result)
	}
	for _, moduleID := range defaultEnumerationModuleIDs {
		index, exists := indices[moduleID]
		if !exists {
			result.skipped = append(result.skipped, moduleID+" (missing from registry)")
			continue
		}
		module := m.allModules[index]
		if !m.navigable(module) {
			result.skipped = append(result.skipped, moduleID+" (not part of a tool family the navigation offers)")
			continue
		}
		if policy, ok := module.(modules.ScopedGlobalExecutionPolicy); ok {
			if include, reason := policy.IncludeInGlobalPlanForRuntime(m.moduleRuntime()); !include {
				result.skipped = append(result.skipped, module.Name()+" ("+reason+")")
				continue
			}
		}
		if ok, reason := modules.SupportsCredential(module, m.credentialRuntime()); !ok {
			result.skipped = append(result.skipped, module.Name()+" ("+reason+")")
			continue
		}
		if reason := m.moduleAvailability(module); reason != "" {
			result.skipped = append(result.skipped, module.Name()+" (unavailable: "+reason+")")
			continue
		}
		if status, _ := m.moduleStatus(module); status == "UNAVAILABLE" {
			result.skipped = append(result.skipped, module.Name()+" (unsupported by the installed build)")
			continue
		}
		if policy, ok := module.(modules.GlobalExecutionPolicy); ok {
			if include, reason := policy.IncludeInGlobalPlan(); !include {
				result.skipped = append(result.skipped, module.Name()+" ("+reason+")")
				continue
			}
		}
		result.indices = append(result.indices, index)
		if module.ID() == "networkhound-scope-validation" {
			// The automatic path derives an exact host allowlist from the
			// preceding topology artifact; it has no manual NETWORKS prompt.
			continue
		}
		if reason := m.approvalReason(module, index); reason != "" {
			result.approvals = append(result.approvals, approval{index: index, reason: reason})
			result.authorizationRequired++
		}
	}
	return result
}

func profileMatches(indices map[string]int) int {
	count := 0
	for _, moduleID := range defaultEnumerationModuleIDs {
		if _, ok := indices[moduleID]; ok {
			count++
		}
	}
	return count
}

// legacyFixturePlan keeps tiny hand-built navigation fixtures useful. The real
// application registry has many profile entries and never reaches this path.
func (m *model) legacyFixturePlan(result plan) plan {
	result.name = "YOLO"
	result.requested = len(m.allModules)
	seen := make(map[string]bool, len(m.allModules))
	for index, module := range m.allModules {
		if seen[module.ID()] {
			result.skipped = append(result.skipped, module.ID()+" (duplicate registration)")
			continue
		}
		seen[module.ID()] = true
		if !m.navigable(module) {
			result.skipped = append(result.skipped, module.ID()+" (not part of a tool family the navigation offers)")
			continue
		}
		if reason := m.moduleAvailability(module); reason != "" {
			result.skipped = append(result.skipped, module.Name()+" (unavailable: "+reason+")")
			continue
		}
		result.indices = append(result.indices, index)
		if reason := m.approvalReason(module, index); reason != "" {
			result.approvals = append(result.approvals, approval{index: index, reason: reason})
		}
	}
	return result
}

// approvalReason reports why a module inside a wider plan needs the operator's
// decision first, or an empty string when it does not.
//
// Two things qualify: a module whose category says it reads credential material,
// and a module that asks for an approval itself because a single run of it can
// reach further than the assessment's own discovery.
func (m *model) approvalReason(module modules.Module, index int) string {
	// A module's own reason is the more specific one, so it is asked first.
	if requester, ok := module.(modules.ApprovalRequester); ok {
		if required, reason := requester.PlanApproval(m.moduleRuntime()); required {
			return reason
		}
	}
	switch module.Category() {
	case modules.CategoryCredentialAuditing:
		return "exports authentication material for offline auditing"
	case modules.CategoryCredentialExposure:
		return "reads credential material from the target"
	}
	// Local sudo is handled by the bounded elevation preflight. Keep modules
	// using that path in the requested plan instead of treating local privilege
	// as remote authorization and silently dropping them.
	if _, ok := module.(modules.ElevationRequester); ok {
		return ""
	}
	if required := module.RequiredPrivileges(); len(required) > 0 {
		return "requires explicit target-side authorization: " + strings.Join(required, ", ")
	}
	return ""
}

// selectionPlan builds the plan for R from the operator's Space selections. A
// selection is an explicit decision, so the plan does not ask for a second
// approval - but it still collects anything the selected modules need.
func (m *model) selectionPlan() plan {
	return m.planFor(m.selectedModuleIDs(), "SELECTED")
}

// singlePlan builds the plan for Enter: the highlighted module, and nothing else.
func (m *model) singlePlan(module modules.Module) plan {
	return m.planFor(map[string]bool{module.ID(): true}, "RUN")
}

// configurePlan builds a plan that only collects input, so the operator can fill
// a module's values in before deciding when to run it.
func (m *model) configurePlan(module modules.Module) plan {
	result := m.planFor(map[string]bool{module.ID(): true}, "INPUT")
	result.configureOnly = true
	return result
}

// planFor keeps the registry order and the registry identity: a module runs once,
// by identifier, whatever view it was picked from.
func (m *model) planFor(wanted map[string]bool, name string) plan {
	result := plan{name: name, requested: len(wanted)}
	if len(wanted) == 0 {
		return result
	}
	for index, module := range m.allModules {
		if !wanted[module.ID()] {
			continue
		}
		delete(wanted, module.ID())
		if !m.navigable(module) {
			result.skipped = append(result.skipped, module.ID()+" (not part of a tool family the navigation offers)")
			continue
		}
		if reason := m.moduleAvailability(module); reason != "" {
			result.skipped = append(result.skipped, module.Name()+" (unavailable: "+reason+")")
			continue
		}
		if status, _ := m.moduleStatus(module); status == "UNAVAILABLE" {
			result.skipped = append(result.skipped, module.Name()+" (unsupported by the installed build)")
			continue
		}
		result.indices = append(result.indices, index)
	}
	return result
}

// navigable reports whether a module belongs to a tool family the navigation
// offers. A registration outside the taxonomy cannot be reached, selected, or
// inspected, so the plan reports it as skipped rather than running something the
// operator cannot see.
func (m *model) navigable(module modules.Module) bool {
	for _, family := range m.toolFamilies {
		if module.ToolFamily() == family {
			return true
		}
	}
	return false
}

// inputRequests reports the values the plan still needs, in plan order, so a
// batch never starts and then stops to ask a question.
func (m *model) inputRequests(indices []int) []inputRequest {
	runtime := m.moduleRuntime()
	requests := make([]inputRequest, 0)
	for _, index := range indices {
		if index < 0 || index >= len(m.allModules) {
			continue
		}
		module := m.allModules[index]
		requester, ok := module.(modules.InputRequester)
		if !ok {
			continue
		}
		// The unattended profile supplies Spider Plus targets from the
		// NetworkHound prerequisite during execution. It must never turn the
		// default profile into an interactive endpoint prompt.
		if m.pending.name == "Default Enumeration" && module.ID() == "smb-spider-plus" {
			continue
		}
		if m.pending.name == "Default Enumeration" && module.ID() == "networkhound-scope-validation" {
			continue
		}
		if provider, ok := module.(modules.BatchInputPrerequisiteProvider); ok && batchProvides(indices, m.allModules, provider.BatchInputPrerequisites()) {
			continue
		}
		if len(requester.MissingInputs(runtime)) == 0 {
			continue
		}
		requests = append(requests, inputRequest{index: index, module: module})
	}
	return requests
}

func batchProvides(indices []int, registered []modules.Module, prerequisites []string) bool {
	if len(prerequisites) == 0 {
		return false
	}
	for _, prerequisite := range prerequisites {
		for _, index := range indices {
			if index >= 0 && index < len(registered) && registered[index].ID() == prerequisite {
				return true
			}
		}
	}
	return false
}

// withoutIndices drops the given registry indices from a plan.
func (p plan) withoutIndices(drop []int) plan {
	if len(drop) == 0 {
		return p
	}
	removed := make(map[int]bool, len(drop))
	for _, index := range drop {
		removed[index] = true
	}
	kept := make([]int, 0, len(p.indices))
	for _, index := range p.indices {
		if !removed[index] {
			kept = append(kept, index)
		}
	}
	p.indices = kept
	return p
}

// names renders the modules a plan will run, for the plan summary.
func (m *model) planNames(indices []int) []string {
	names := make([]string, 0, len(indices))
	for _, index := range indices {
		if index >= 0 && index < len(m.allModules) {
			names = append(names, m.allModules[index].Name())
		}
	}
	return names
}

// planSummary is the one-line description shown when a plan starts.
func (m *model) planSummary(p plan) string {
	families := make(map[modules.ToolFamily]bool, len(m.toolFamilies))
	for _, index := range p.indices {
		if index >= 0 && index < len(m.allModules) {
			families[m.allModules[index].ToolFamily()] = true
		}
	}
	requested := p.requested
	if requested == 0 {
		requested = len(p.indices) + len(p.skipped)
	}
	eligible := len(p.indices) - len(p.approvals)
	if eligible < 0 {
		eligible = 0
	}
	parts := []string{fmt.Sprintf("%s plan: %d requested, %d eligible, %d famil%s", p.name, requested, eligible, len(families), plural(len(families)))}
	if p.authorizationRequired > 0 {
		parts = append(parts, fmt.Sprintf("%d authorization-required", p.authorizationRequired))
	}
	if skipped := len(p.skipped); skipped > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped", skipped))
	}
	return strings.Join(parts, ", ")
}

func plural(count int) string {
	if count == 1 {
		return "y"
	}
	return "ies"
}

// startPlan is the single entry point every execution key uses: it collects the
// input the plan needs, asks for approval where the plan is not plain
// enumeration, and only then starts the batch.
func (m *model) startPlan(p plan) tea.Cmd {
	m.planGeneration++
	if p.name == "Default Enumeration" && !m.canStartAutomaticEnumeration() {
		if m.findingsOnly() {
			m.status = "FINDINGS ONLY: tool execution is disabled"
		}
		return nil
	}
	if len(p.indices) == 0 && !p.configureOnly {
		m.status = "nothing eligible to run: " + strings.Join(p.skipped, "; ")
		return nil
	}
	m.pending = p
	// The plan line stays on screen while the plan asks for what it needs, so the
	// operator can see what a key press is about to do before answering anything.
	m.planLine = m.planSummary(p)
	return m.continuePlan()
}

// continuePlan resumes a plan: input first, then approvals, then the batch.
func (m *model) continuePlan() tea.Cmd {
	p := m.pending
	if requests := m.inputRequests(p.indices); len(requests) > 0 {
		m.inputQueue = requests
		m.planLine = fmt.Sprintf("%s, %d need input", m.planSummary(p), len(requests))
		return m.advanceInput()
	}
	if len(p.approvals) > 0 {
		if p.name == "Default Enumeration" {
			// Default Enumeration is the operator's single approval for the
			// configured profile. Module-owned approval gates remain active for
			// manual plans, but must not interrupt this already-approved run.
			p.approvals = nil
			m.pending = p
			return m.continuePlan()
		}
		m.pending = p
		m.approvalPrompt = true
		m.approvalIndices = p.approvalIndices()
		names := make([]string, 0, len(p.approvals))
		for _, item := range p.approvals {
			if item.index >= 0 && item.index < len(m.allModules) {
				names = append(names, m.allModules[item.index].Name())
			}
		}
		m.planLine = m.planSummary(p)
		m.status = fmt.Sprintf("%s. Run them too? [y/N] (the rest runs either way): %s",
			m.planLine, strings.Join(names, ", "))
		return nil
	}
	m.pending = plan{}
	if p.configureOnly {
		m.status = "input saved for this assessment"
		m.planLine = ""
		return nil
	}
	// Preserve the requested-versus-skipped ledger even when authorization or
	// prerequisites leave no executable entries for this run.
	m.batchRequested = p.requested
	m.batchSkipped = append([]string(nil), p.skipped...)
	if len(p.indices) == 0 {
		m.status = "nothing eligible to run"
		m.planLine = ""
		return nil
	}
	command := m.startBatch(p.indices, p.name)
	m.openWatcherForAutomaticBatch(p.name)
	// The batch reports "running"; the plan line stays with it, so the operator
	// can still see what the run covers. An elevation prompt keeps its own text.
	if m.running && m.planLine != "" {
		m.status = m.planLine + " | running"
	}
	return command
}

// credentialRuntime tells which kind of credential the session logs in with,
// without carrying the credential itself.
func (m *model) credentialRuntime() *modules.Runtime {
	if m.cfg.Password == "" && m.cfg.NTHash != "" {
		return &modules.Runtime{NTHash: "set"}
	}
	if m.cfg.Password == "" && m.cfg.CCache != "" {
		return &modules.Runtime{CCache: "set"}
	}
	return &modules.Runtime{Password: "set"}
}
