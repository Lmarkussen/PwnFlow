// Package netexec integrates the NetExec (nxc) executable.
//
// The package is deliberately table driven. Every registration names what
// NetExec actually executes - a native protocol command or a `-M` module the
// installed build advertises - so the registry can be audited against
// `nxc <protocol> --help` and `nxc <protocol> -L` instead of against
// documentation of some other version.
//
// Three facts about a registration matter to the operator and are kept apart:
//
//   - Transport: every protocol has its own command shape. LDAP runs over
//     LDAPS on port 636, SSH/FTP/VNC/NFS take no domain, VNC authenticates with
//     a password only. Those differences live in protocolSpec, never in a
//     builder that assumes one protocol's flags work everywhere.
//   - Target-side privilege: a module that needs local administrator rights on
//     the target, or a domain administrator, says so and is labelled
//     ADMIN-REQ. The label never blocks execution.
//   - Availability: a module the installed build does not advertise, or that
//     needs a value the operator has not supplied, reports UNAVAILABLE with the
//     reason, and is refused at execution time as well.
package netexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pwnflow/pwnflow/internal/dependencies"
	"github.com/pwnflow/pwnflow/internal/ldaptransport"
	"github.com/pwnflow/pwnflow/internal/modules"
	"github.com/pwnflow/pwnflow/internal/modules/networkhound"
	"github.com/pwnflow/pwnflow/internal/modules/trusteddomains"
	"github.com/pwnflow/pwnflow/internal/process"
	"github.com/pwnflow/pwnflow/internal/security"
)

// Definition describes one NetExec invocation.
type Definition struct {
	IDValue, NameValue, DescriptionValue, ToolValue string
	ToolFamilyValue                                 modules.ToolFamily
	CategoryValue                                   modules.Category
	ProtocolValue                                   modules.Protocol
	// Arguments are the protocol flags that select the behaviour, such as
	// "--shares" or "--users". They are passed as a structured list, never as a
	// shell string.
	Arguments []string
	// ModuleName is the value passed to `-M`; it is empty for a native command.
	ModuleName string
	// OptionKeys are the `-o KEY=VALUE` option names the installed module
	// advertises, in the order they are appended. When ModuleName is set the
	// keys are verified against the module's own `--options` output before they
	// are accepted from the operator.
	OptionKeys []string
	// RuntimeOnlyOptions are PwnFlow policy inputs. They are displayed and
	// validated locally, but are never forwarded to NetExec as -o values.
	RuntimeOnlyOptions []string
	// RequiredOptions are option keys without which the module cannot do anything
	// meaningful. A module with an unsatisfied required option reports that it
	// needs input - it is configurable, not unsupported - and PwnFlow asks the
	// operator for the value before the run instead of registering a placeholder
	// argument.
	RequiredOptions []string
	// InputUsage explains each required option in one sentence, so the prompt can
	// say what the value is for instead of only naming the key.
	InputUsage map[string]string
	// OptionDefaults are fixed values PwnFlow passes when the operator has not
	// supplied one. They exist so a module with an obvious starting point - the
	// registry key that names the operating system, the read action of a DACL
	// query - is usable out of the box and still overridable.
	OptionDefaults map[string]string
	// DynamicOptions compute their default from the runtime: the assessment's own
	// output tree, or the account the operator authenticated with.
	DynamicOptions map[string]func(*modules.Runtime) string
	// ForcedOptions are integration-owned values that must never be overridden
	// through operator module options, such as an execution-scoped artifact path.
	ForcedOptions map[string]func(*modules.Runtime) string
	// DynamicArgs contribute arguments that depend on the runtime, such as the
	// file an exported hash list has to be written to.
	DynamicArgs func(*modules.Runtime) []string
	OutputValue string
	// PrerequisiteValues and RequiredPrivilegeValues describe the environment.
	PrerequisiteValues      []string
	RequiredPrivilegeValues []string
	// AdminRequired marks a module that needs elevated rights on the target.
	// AdminReason names the right, so the Module Information pane can
	// distinguish a local administrator from a domain administrator.
	AdminRequiredValue bool
	AdminReasonValue   string
	SensitivityValue   modules.Sensitivity
	ReadOnlyValue      bool
	// AnonymousValue sends an empty user name and password instead of the
	// assessment credentials.
	AnonymousValue bool
	// FanOutValue targets every confirmed SMB endpoint instead of the
	// configured domain controller; see endpointTargets.
	FanOutValue bool
	// TrustedDomainsValue targets the DCs of the trusted domains the
	// RustHound-CE trusted-domain collection collected instead of the
	// configured DC; see TrustedDomainLDAPModules.
	TrustedDomainsValue bool
}

type Module struct{ definition Definition }

func (m Module) ID() string                       { return m.definition.IDValue }
func (m Module) Name() string                     { return m.definition.NameValue }
func (m Module) ToolFamily() modules.ToolFamily   { return m.definition.ToolFamilyValue }
func (m Module) Category() modules.Category       { return m.definition.CategoryValue }
func (m Module) Tool() string                     { return m.definition.ToolValue }
func (m Module) Protocol() modules.Protocol       { return m.definition.ProtocolValue }
func (m Module) Description() string              { return m.definition.DescriptionValue }
func (m Module) Sensitivity() modules.Sensitivity { return m.definition.SensitivityValue }
func (m Module) ReadOnly() bool                   { return m.definition.ReadOnlyValue }

func (m Module) Prerequisites() []string {
	return append([]string(nil), m.definition.PrerequisiteValues...)
}

func (m Module) RequiredPrivileges() []string {
	return append([]string(nil), m.definition.RequiredPrivilegeValues...)
}

func (m Module) OutputFile() string {
	return filepath.Join(categoryPath(m.Category()), "NetExec", m.definition.OutputValue)
}

func (m Module) SecondaryConnections() []string { return nil }

// OptionKeys implements modules.OptionDeclarer: the option keys the installed
// module advertises, which is what the startup check compares the operator's
// configuration against.
func (m Module) OptionKeys() []string {
	return append([]string(nil), m.definition.OptionKeys...)
}

func (m Module) RuntimeOptionKeys() []string {
	return append([]string(nil), m.definition.RuntimeOnlyOptions...)
}

func (m Module) PlanApproval(runtime *modules.Runtime) (bool, string) {
	if m.ID() != "smb-spider-plus" {
		return false, ""
	}
	return true, "recursively reads SMB metadata from current-batch NetworkHound TCP/445 results"
}

func (m Module) BatchPrerequisites() []string {
	if m.definition.TrustedDomainsValue {
		return []string{trusteddomains.CollectorID}
	}
	if m.ID() == "smb-spider-plus" || m.definition.FanOutValue {
		return []string{"networkhound-scope-validation"}
	}
	return nil
}

func (m Module) BatchInputPrerequisites() []string {
	if m.ID() == "smb-spider-plus" || m.definition.FanOutValue {
		return []string{"networkhound-scope-validation"}
	}
	return nil
}

// ModuleName is the `-M` value, exposed so the inventory tooling and the tests
// can compare the registry against `nxc <protocol> -L`.
func (m Module) ModuleName() string { return m.definition.ModuleName }

// AdminRequired reports whether the module needs elevated rights on the target
// and what those rights are. It is informational only.
func (m Module) AdminRequired() (bool, string) {
	if !m.definition.AdminRequiredValue {
		return false, ""
	}
	reason := m.definition.AdminReasonValue
	if reason == "" {
		reason = "target-side administrator rights"
	}
	return true, reason
}

// Status implements modules.StatusProvider. It reads only the cached capability
// snapshot, because the TUI asks for it while a frame is rendered.
func (m Module) Status(runtime *modules.Runtime) modules.Status {
	if reason := m.missingOptionReason(runtime); reason != "" {
		return modules.StatusInputRequired
	}
	if reason := m.missingArgumentReason(runtime); reason != "" {
		return modules.StatusUnavailable
	}
	if !m.capabilitySupported() {
		return modules.StatusUnavailable
	}
	if admin, _ := m.AdminRequired(); admin {
		return modules.StatusAdminRequired
	}
	return modules.StatusAvailable
}

// StatusReason explains a StatusUnavailable result. For an ADMIN-REQ row it
// returns the elevated right the module needs, so Module Information can name it.
func (m Module) StatusReason(runtime *modules.Runtime) string {
	if reason := m.missingOptionReason(runtime); reason != "" {
		return reason
	}
	if reason := m.missingArgumentReason(runtime); reason != "" {
		return reason
	}
	if reason := m.capabilityReason(); reason != "" {
		return reason
	}
	if _, reason := m.AdminRequired(); reason != "" {
		return reason
	}
	return ""
}

func (m Module) missingOptionReason(runtime *modules.Runtime) string {
	missing := m.missingOptionValues(runtime)
	if len(missing) == 0 {
		return ""
	}
	return fmt.Sprintf("needs %s - %s", strings.Join(missing, ", "), m.inputUsageList(missing))
}

// MissingInputs implements modules.InputRequester: the values this registration
// still needs before it can run, each with the sentence that explains it.
func (m Module) MissingInputs(runtime *modules.Runtime) []modules.InputField {
	if m.ID() == "smb-spider-plus" {
		if _, supplied := m.optionValue(runtime, "SMB_ENDPOINTS"); supplied {
			return nil
		}
		return []modules.InputField{{
			Key:     "SMB_ENDPOINTS",
			Prompt:  "provide the exact TCP/445 SMB endpoints Spider Plus may inspect; no subnet is inferred",
			Example: "198.51.100.40:445,198.51.100.41:445",
		}}
	}
	missing := m.missingOptionValues(runtime)
	fields := make([]modules.InputField, 0, len(missing))
	for _, key := range missing {
		usage := m.definition.InputUsage[key]
		if usage == "" {
			usage = fmt.Sprintf("%s needs the %s option before it can run.", m.Name(), key)
		}
		fields = append(fields, modules.InputField{Key: key, Prompt: usage, Example: m.inputExample(key)})
	}
	return fields
}

// inputUsageList renders the explanations for the keys that are still missing.
func (m Module) inputUsageList(missing []string) string {
	parts := make([]string, 0, len(missing))
	for _, key := range missing {
		usage := m.definition.InputUsage[key]
		if usage == "" {
			usage = "the module refuses to run without it"
		}
		parts = append(parts, usage)
	}
	return strings.Join(parts, " ")
}

// inputExample gives the operator a concrete shape for the value, so the prompt
// is answerable without going to find the module's documentation.
func (m Module) inputExample(key string) string {
	switch key {
	case "TARGET":
		return "a sAMAccountName, such as a group or a user name"
	case "TEXT":
		return "a fragment of a computer name or operating system"
	case "PATH":
		return `a registry key, such as HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	default:
		return ""
	}
}

// missingOptionValues reports the required option keys that neither the operator
// nor a default has supplied.
func (m Module) missingOptionValues(runtime *modules.Runtime) []string {
	missing := make([]string, 0, len(m.definition.RequiredOptions))
	for _, key := range m.definition.RequiredOptions {
		if _, ok := m.optionValue(runtime, key); !ok {
			missing = append(missing, key)
		}
	}
	return missing
}

// missingArgumentReason reports an argument the registration cannot build from
// the runtime it was given - currently an export path with no assessment root to
// put it in. A module in that state refuses to run instead of issuing a flag
// whose value never arrived, which the target would reject with a syntax error.
func (m Module) missingArgumentReason(runtime *modules.Runtime) string {
	if m.definition.DynamicArgs == nil {
		return ""
	}
	if len(m.definition.DynamicArgs(runtime)) > 0 {
		return ""
	}
	return "requires the assessment results root, which PwnFlow supplies from the project directory"
}

// optionValue resolves one option: the operator's value first, then the
// registration's default, then the runtime-derived default. A key with any of
// those is not missing, which is what keeps a module with a sensible default out
// of the unavailable list.
func (m Module) optionValue(runtime *modules.Runtime, key string) (string, bool) {
	if value, ok := runtime.ModuleOption(m.ID(), key); ok {
		return value, true
	}
	if compute, ok := m.definition.DynamicOptions[key]; ok {
		if value := compute(runtime); value != "" {
			return value, true
		}
	}
	if value, ok := m.definition.OptionDefaults[key]; ok && value != "" {
		return value, true
	}
	return "", false
}

func (m Module) capabilityReason() string {
	return Capabilities().reason(m.Protocol(), m.definition.ModuleName, m.definition.Arguments)
}

func (m Module) capabilitySupported() bool { return m.capabilityReason() == "" }

// Check validates the registration against the installed executable before
// anything runs: the module has to exist in the installed build, the operator has
// to have supplied what it needs, and the runtime has to be able to build its
// arguments.
func (m Module) Check(ctx context.Context, runtime *modules.Runtime) error {
	if runtime == nil || strings.TrimSpace(runtime.Target) == "" || strings.TrimSpace(runtime.Domain) == "" {
		return fmt.Errorf("runtime target and domain are required")
	}
	dependency := dependencies.DefaultRegistry().CheckOne(ctx, dependencies.NetExec)
	if !dependency.Available {
		return fmt.Errorf("%s: %s", dependency.DisplayName, dependency.Detail)
	}
	if err := m.checkCapabilities(ctx); err != nil {
		return err
	}
	if reason := m.missingOptionReason(runtime); reason != "" {
		return fmt.Errorf("%s", reason)
	}
	if m.ID() == "smb-spider-plus" {
		if _, err := m.spiderTargets(runtime); err != nil {
			return err
		}
	}
	if reason := m.missingArgumentReason(runtime); reason != "" {
		return fmt.Errorf("%s", reason)
	}
	return nil
}

func spiderOutputFolder(runtime *modules.Runtime) string {
	if runtime != nil && runtime.ExecutionOutputPath != "" {
		return filepath.Dir(runtime.ExecutionOutputPath)
	}
	if runtime == nil || runtime.ResultsRoot == "" {
		return ""
	}
	return filepath.Join(runtime.ResultsRoot, "Enumeration", "NetExec", "SMB_spider_plus", "pending")
}

// checkCapabilities performs the live probe. It reuses the cached snapshot when
// one exists and otherwise runs the executable, so both the render path and the
// execution path agree on what the installed build supports.
func (m Module) checkCapabilities(ctx context.Context) error {
	if capability, ok := Capabilities().lookup(ctx, m.Protocol()); !ok || !capability.probed {
		return fmt.Errorf("cannot inspect NetExec %s capabilities", m.Protocol())
	}
	if reason := Capabilities().reason(m.Protocol(), m.definition.ModuleName, m.definition.Arguments); reason != "" {
		return fmt.Errorf("%s", reason)
	}
	return nil
}

// RefreshDetails implements modules.DetailRefresher. The capability probe runs
// here - off the render path, throttled by the snapshot's own age - so pressing
// an arrow key never waits for `nxc`.
func (m Module) RefreshDetails(ctx context.Context, runtime *modules.Runtime) {
	_, _ = Capabilities().lookup(ctx, m.Protocol())
}

// CommandPreview implements modules.CommandPreviewProvider. It exists because
// the Module Information pane must show the exact protocol, target, and flags
// while never printing the operator's runtime password.
func (m Module) CommandPreview(runtime *modules.Runtime) string {
	args := m.CommandArgs(runtime)
	// The preview never carries the runtime password, and it never shows an empty
	// password position either: the operator reads this line to see which protocol
	// and flags a module uses, so the credential is always marked, whatever the
	// runtime happens to hold.
	for index, argument := range args {
		if index > 0 && (args[index-1] == "-p" || args[index-1] == "-H") {
			args[index] = "[REDACTED]"
			continue
		}
		if argument == runtime.Secret() && argument != "" {
			args[index] = "[REDACTED]"
		}
	}
	return strings.Join(args, " ")
}

// DetailLines implements modules.DetailProvider: the fixed configuration of the
// registration, cheap enough to compute while drawing, and free of secrets.
func (m Module) DetailLines(runtime *modules.Runtime) []string {
	transport := spec(m.Protocol()).description
	lines := []string{fmt.Sprintf("Transport: %s (%s)", transport, protocolCommand(m.Protocol()))}
	if capability, ok := Capabilities().cached(m.Protocol()); ok && capability.executable != "" {
		lines = append(lines, "Executable: "+capability.executable)
	}
	if m.definition.ModuleName != "" {
		lines = append(lines, fmt.Sprintf("NetExec module: -M %s", m.definition.ModuleName))
	} else {
		lines = append(lines, "NetExec command: native protocol flag, no -M module")
	}
	if m.ID() == "smb-spider-plus" {
		lines = append(lines,
			"Targeting: current-batch NetworkHound TCP/445 endpoints",
			"Manual override: SMB_ENDPOINTS (optional, exact in-scope hosts)",
			"Approval: required once per assessment; metadata only, no downloads",
		)
	}
	if m.definition.FanOutValue && m.Protocol() == modules.ProtocolMSSQL {
		lines = append(lines,
			"Targeting: every current-batch NetworkHound TCP/1433 endpoint in one NetExec call; skipped when none are known",
			"Manual override: MSSQL_ENDPOINTS (optional, exact in-scope hosts)",
		)
	} else if m.definition.FanOutValue {
		lines = append(lines,
			"Targeting: every current-batch NetworkHound TCP/445 endpoint in one NetExec call; the domain controller when none are known",
			"Manual override: SMB_ENDPOINTS (optional, exact in-scope hosts)",
		)
	}
	if len(m.definition.OptionKeys) > 0 {
		lines = append(lines, "Module options: "+strings.Join(m.definition.OptionKeys, ", "))
	}
	configured := make([]string, 0, len(m.definition.OptionKeys))
	defaulted := make([]string, 0, len(m.definition.OptionKeys))
	for _, key := range m.definition.OptionKeys {
		value, ok := m.optionValue(runtime, key)
		if !ok {
			continue
		}
		if _, fromOperator := runtime.ModuleOption(m.ID(), key); fromOperator {
			configured = append(configured, key+"="+value)
		} else {
			defaulted = append(defaulted, key+"="+value)
		}
	}
	if len(configured) > 0 {
		lines = append(lines, "Configured options: "+strings.Join(configured, ", "))
	}
	if len(defaulted) > 0 {
		lines = append(lines, "Default options: "+strings.Join(defaulted, ", "))
	}
	if missing := m.missingOptionValues(runtime); len(missing) > 0 {
		lines = append(lines, "Needs input before it can run: "+strings.Join(missing, ", ")+" (PwnFlow asks for it when you run the module)")
	}
	if admin, reason := m.AdminRequired(); admin {
		lines = append(lines, "Target privilege: ADMIN-REQ ("+reason+")")
	} else {
		lines = append(lines, "Target privilege: none beyond valid credentials")
	}
	return lines
}

// protocolSpec is the transport-specific command shape. A flag only appears
// here when the installed build advertises it for that protocol.
type protocolSpec struct {
	command     string
	description string
	localAuth   bool
	domain      bool
	username    bool
	password    bool
	// hash marks a protocol whose NetExec login accepts -H (an NT hash).
	hash     bool
	trailing []string
	// requiredHelpFlags are transport flags the installed build has to
	// advertise for the protocol's registrations to be usable at all. They are
	// checked against `nxc <protocol> --help`, so a build that changed the flag
	// reports the protocol as unavailable instead of issuing a bad command.
	requiredHelpFlags []string
}

// ldapSecurePort is the port NetExec's LDAP protocol treats as LDAPS: the
// installed version builds ldaps://<target> whenever the port is 636, and
// NetExec exposes no separate --ldaps switch.
const ldapSecurePort = "636"

func spec(protocol modules.Protocol) protocolSpec {
	switch protocol {
	case modules.ProtocolLDAP:
		return protocolSpec{command: "ldap", description: "LDAP over LDAPS (port " + ldapSecurePort + "; NTLM on 389 when the DC serves no LDAPS)", domain: true, username: true, password: true, hash: true, trailing: []string{"--port", ldapSecurePort}, requiredHelpFlags: []string{"--port"}}
	case modules.ProtocolSMB:
		return protocolSpec{command: "smb", description: "SMB (port 445)", domain: true, username: true, password: true, hash: true}
	case modules.ProtocolWinRM:
		return protocolSpec{command: "winrm", description: "WinRM over HTTP/HTTPS", domain: true, username: true, password: true, hash: true}
	case modules.ProtocolWMI:
		return protocolSpec{command: "wmi", description: "WMI over DCOM/RPC (port 135)", domain: true, username: true, password: true, hash: true}
	case modules.ProtocolMSSQL:
		return protocolSpec{command: "mssql", description: "MSSQL (port 1433)", domain: true, username: true, password: true, hash: true}
	case modules.ProtocolSSH:
		return protocolSpec{command: "ssh", description: "SSH (port 22)", username: true, password: true}
	case modules.ProtocolFTP:
		return protocolSpec{command: "ftp", description: "FTP (port 21)", username: true, password: true}
	case modules.ProtocolRDP:
		return protocolSpec{command: "rdp", description: "RDP (port 3389)", domain: true, username: true, password: true, hash: true}
	case modules.ProtocolVNC:
		// VNC authenticates with a password only; the assessment username is not
		// a VNC credential and is deliberately not passed.
		return protocolSpec{command: "vnc", description: "VNC (port 5900)", password: true}
	case modules.ProtocolNFS:
		// NFS exports are enumerated without credentials.
		return protocolSpec{command: "nfs", description: "NFS (portmapper, port 111)"}
	default:
		return protocolSpec{command: protocolCommand(protocol), description: string(protocol)}
	}
}

func protocolCommand(protocol modules.Protocol) string { return strings.ToLower(string(protocol)) }

// CommandArgs builds the argument vector for one run. The order is fixed so a
// preview, an execution, and a test all agree. LDAP registrations select LDAPS
// unless a recent probe found that the domain controller does not serve it.
func (m Module) CommandArgs(runtime *modules.Runtime) []string {
	ldaps := true
	if m.Protocol() == modules.ProtocolLDAP && runtime != nil {
		if status, ok := ldaptransport.CachedLDAPS(runtime.Target, runtime.LDAPOptions); ok {
			ldaps = status.Served
		}
	}
	return m.commandArgs(runtime, ldaps)
}

// commandArgs builds the argument vector with an explicit LDAPS decision. When
// the domain controller serves no LDAPS, LDAP registrations drop `--port 636`
// and NetExec uses its default LDAP port 389 with NTLM authentication; the
// password is never sent as a simple bind.
func (m Module) commandArgs(runtime *modules.Runtime, ldaps bool) []string {
	protocol := spec(m.Protocol())
	target := runtime.Target
	if m.ID() == "mssql-auth-check" {
		if configured, ok := m.optionValue(runtime, "TARGET"); ok {
			target = configured
		}
	}
	args := []string{protocol.command, target}
	if m.definition.FanOutValue {
		args = append([]string{protocol.command}, m.endpointTargets(runtime)...)
	}
	if m.definition.TrustedDomainsValue {
		args = append([]string{protocol.command}, trustedTargets(runtime)...)
	}
	switch {
	case m.definition.AnonymousValue:
		args = append(args, "-u", "", "-p", "")
	default:
		if protocol.username {
			args = append(args, "-u", runtime.Username)
		}
		switch {
		case protocol.password && protocol.hash && runtime.CredentialKind() == modules.CredentialKerberos:
			// The ticket comes from KRB5CCNAME; the KDC is named below.
			args = append(args, "-k", "--use-kcache")
		case protocol.password && protocol.hash && runtime.CredentialKind() == modules.CredentialNTHash:
			args = append(args, "-H", runtime.NTHash)
		case protocol.password:
			args = append(args, "-p", runtime.Password)
		}
	}
	if protocol.domain && strings.TrimSpace(runtime.Domain) != "" {
		args = append(args, "-d", runtime.Domain)
	}
	args = append(args, m.definition.Arguments...)
	if m.definition.DynamicArgs != nil {
		args = append(args, m.definition.DynamicArgs(runtime)...)
	}
	if m.definition.ModuleName != "" {
		args = append(args, "-M", m.definition.ModuleName)
	}
	args = append(args, m.optionArgs(runtime)...)
	if m.Protocol() == modules.ProtocolLDAP && !m.definition.AnonymousValue && !m.definition.TrustedDomainsValue && advertisesKDCHost() && strings.TrimSpace(target) != "" {
		// Kerberos-based LDAP modules (AS-REP roasting, Kerberoasting) find the
		// KDC by resolving the realm name. An assessment host that does not use
		// the domain's DNS cannot, and NetExec then logs in over LDAP, fails every
		// ticket request and exits 0. The DC is the KDC, so it is named directly.
		args = append(args, "--kdcHost", target)
	} else if runtime.CredentialKind() == modules.CredentialKerberos && !m.definition.AnonymousValue && protocol.hash {
		// The realm's KDC is the configured DC, named so NetExec need not
		// resolve the realm.
		args = append(args, "--kdcHost", runtime.Target)
	}
	if m.Protocol() == modules.ProtocolLDAP && !ldaps {
		return args
	}
	args = append(args, protocol.trailing...)
	return args
}

// optionArgs renders the operator-supplied module options in the order the
// registration declares, so a run is reproducible. Options the module does not
// declare are never passed: an unknown `-o` key would silently do nothing.
func (m Module) optionArgs(runtime *modules.Runtime) []string {
	values := make([]string, 0, len(m.definition.OptionKeys))
	for _, key := range m.definition.OptionKeys {
		if containsString(m.definition.RuntimeOnlyOptions, key) {
			continue
		}
		if value, ok := m.optionValue(runtime, key); ok {
			values = append(values, key+"="+value)
		}
	}
	forcedKeys := make([]string, 0, len(m.definition.ForcedOptions))
	for key := range m.definition.ForcedOptions {
		forcedKeys = append(forcedKeys, key)
	}
	sort.Strings(forcedKeys)
	for _, key := range forcedKeys {
		compute := m.definition.ForcedOptions[key]
		if value := compute(runtime); value != "" {
			values = append(values, key+"="+value)
		}
	}
	if len(values) == 0 {
		return nil
	}
	return append([]string{"-o"}, values...)
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func (m Module) ExecutionArtifactPath(resultsRoot string, started time.Time) string {
	if m.ID() != "smb-spider-plus" {
		return filepath.Join(resultsRoot, m.OutputFile())
	}
	stamp := started.UTC().Format("20060102-150405.000000000")
	return filepath.Join(resultsRoot, "Enumeration", "NetExec", "SMB_spider_plus", "executions", stamp, "transcript.txt")
}

func (m Module) ExecutionArtifactTree() bool { return m.ID() == "smb-spider-plus" }

func (m Module) Run(ctx context.Context, runtime *modules.Runtime, sink modules.OutputSink) (runErr error) {
	authentication := security.NewNetExecAuthenticationSink(sink, runtime.Secret())
	sink = authentication
	executable, err := dependencies.NetExecExecutable(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if err := authentication.Flush(); runErr == nil {
			runErr = err
		}
	}()

	if m.ID() == "smb-spider-plus" {
		return m.runSpiderPlus(ctx, runtime, sink)
	}
	if m.definition.FanOutValue && m.Protocol() == modules.ProtocolMSSQL {
		targets, err := m.spiderTargets(runtime)
		if err != nil {
			return err
		}
		fmt.Fprintf(sink, "[i] SQL Server endpoints: %s\n", strings.Join(targets, ", "))
	}
	probeTarget := ""
	if runtime != nil {
		probeTarget = runtime.Target
	}
	if m.definition.TrustedDomainsValue {
		domains, err := trusteddomains.Load(runtime)
		if err != nil {
			return err
		}
		if len(domains) == 0 {
			return trusteddomains.NotCollected()
		}
		names := make([]string, 0, len(domains))
		for _, domain := range domains {
			names = append(names, domain.Name+" ("+domain.DCAddress+")")
		}
		fmt.Fprintf(sink, "[i] Trusted domains: %s\n", strings.Join(names, ", "))
		// One transport for all of them: the first DC decides.
		probeTarget = domains[0].DCAddress
	}
	ldaps := true
	if m.Protocol() == modules.ProtocolLDAP && runtime != nil {
		status := ldaptransport.ProbeLDAPS(ctx, probeTarget, runtime.LDAPOptions)
		if ldaps = status.Served; !ldaps {
			fmt.Fprintln(sink, status.Note("NetExec", "LDAP on port 389 with NTLM authentication"))
		}
	}
	watcher := modules.WatchFatalOutput(sink, fatalOutput(runtime, m.Protocol()))
	cmd := process.Command(ctx, executable, m.commandArgs(runtime, ldaps)...)
	cmd.Stdout, cmd.Stderr = watcher, watcher
	started := time.Now()
	if err := process.Wait(ctx, cmd); err != nil {
		return fmt.Errorf("netexec failed after %s: %w", time.Since(started).Round(time.Millisecond), err)
	}
	return watcher.Err()
}

// netexecFatal are NetExec lines that mean nothing was collected although the
// process exits 0: an outdated workspace database stops every command of that
// protocol, and a failed LDAPS or LDAP connection ends the run before the query.
var netexecFatal = []*regexp.Regexp{
	regexp.MustCompile(`Schema mismatch detected`),
	regexp.MustCompile(`(?i)LDAPs? connection to \S+ failed`),
	regexp.MustCompile(`LDAPS may not be configured`),
}

// netexecAlwaysFatal fail a run even after a successful login: NetExec could not
// obtain the assessment account's own Kerberos ticket, so no roasting request was
// made.
var netexecAlwaysFatal = []*regexp.Regexp{regexp.MustCompile(`Error retrieving TGT for`)}

// netexecCrash is NetExec's report of an uncaught exception in the protocol
// flow: the module stopped part-way and NetExec still exits 0. A Kerberos
// refusal (clock skew, RC4 disabled, an unreachable KDC) ends roasting this way.
var netexecCrash = regexp.MustCompile(`Exception while calling proto_flow\(\)`)

// netexecSuccess is a successful login on any target. A multi-host run where one
// host fails but another authenticates is partial, not failed.
var netexecSuccess = []*regexp.Regexp{regexp.MustCompile(`\[\+\]`)}

func fatalOutput(runtime *modules.Runtime, protocol modules.Protocol) modules.FatalOutput {
	rules := modules.FatalOutput{Tool: "NetExec", Fatal: append([]*regexp.Regexp{netexecCrash}, netexecFatal...), Success: netexecSuccess, AlwaysFatal: netexecAlwaysFatal, Explain: modules.KerberosExplanations}
	if protocol == modules.ProtocolLDAP {
		// One DC, one run: a crash after the login means the module's work did
		// not happen. On a multi-host run it stays partial.
		rules.AlwaysFatal = append([]*regexp.Regexp{netexecCrash}, netexecAlwaysFatal...)
	}
	if runtime != nil {
		rules.Secret = runtime.Secret()
	}
	return rules
}

func (m Module) runSpiderPlus(ctx context.Context, runtime *modules.Runtime, sink modules.OutputSink) error {
	targets, err := m.spiderTargets(runtime)
	if err != nil {
		return err
	}
	runContext, cancel := context.WithTimeout(ctx, spiderPlusWallClockLimit)
	defer cancel()
	started := time.Now()
	results := m.runSpiderTargets(runContext, runtime, sink, targets, m.runSpiderTarget)
	if err := runContext.Err(); err != nil {
		return err
	}
	writeSpiderSummary(runtime, sink)
	if runContext.Err() == context.DeadlineExceeded {
		return fmt.Errorf("spider_plus timed out after %s", spiderPlusWallClockLimit)
	}
	var failures []string
	for _, result := range results {
		if result.err != nil {
			failures = append(failures, result.target+": "+result.err.Error())
		}
	}
	if len(failures) == len(targets) {
		return fmt.Errorf("spider_plus failed for every discovered SMB endpoint after %s: %s", time.Since(started).Round(time.Millisecond), strings.Join(failures, "; "))
	}
	if len(failures) > 0 {
		fmt.Fprintf(sink, "[i] spider_plus partial completion; failed targets: %s\n", strings.Join(failures, "; "))
		return fmt.Errorf("spider_plus partial completion: %d of %d targets failed: %s", len(failures), len(targets), strings.Join(failures, "; "))
	}
	return nil
}

type spiderTargetResult struct {
	index   int
	target  string
	elapsed time.Duration
	err     error
}

type synchronizedSink struct {
	mu   sync.Mutex
	sink modules.OutputSink
}

func (s *synchronizedSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sink.Write(p)
}

type spiderTargetRunner func(context.Context, *modules.Runtime, modules.OutputSink) error

// runSpiderTargets keeps each discovered host as an independent NetExec
// invocation, but overlaps the bounded network work. The old serial loop made
// a four-host discovery take roughly four times the single-host runtime and
// gave no indication which host was delaying completion.
func (m Module) runSpiderTargets(ctx context.Context, runtime *modules.Runtime, sink modules.OutputSink, targets []string, run spiderTargetRunner) []spiderTargetResult {
	if len(targets) == 0 {
		return nil
	}
	workerCount := minInt(spiderPlusConcurrency, len(targets))
	jobs := make(chan int, len(targets))
	results := make(chan spiderTargetResult, len(targets))
	output := &synchronizedSink{sink: sink}
	var workers sync.WaitGroup
	for worker := 0; worker < workerCount; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for index := range jobs {
				if err := ctx.Err(); err != nil {
					return
				}
				target := targets[index]
				copyRuntime := *runtime
				copyRuntime.Target = target
				started := time.Now()
				fmt.Fprintf(output, "[i] spider_plus target %d/%d: %s\n", index+1, len(targets), target)
				targetContext, cancel := context.WithTimeout(ctx, spiderPlusPerHostLimit)
				err := run(targetContext, &copyRuntime, output)
				cancel()
				if errors.Is(targetContext.Err(), context.DeadlineExceeded) && err == nil {
					err = targetContext.Err()
				}
				elapsed := time.Since(started).Round(time.Millisecond)
				if err != nil {
					fmt.Fprintf(output, "[!] spider_plus target %d/%d: %s failed after %s\n", index+1, len(targets), target, elapsed)
				} else {
					fmt.Fprintf(output, "[i] spider_plus target %d/%d: %s completed in %s\n", index+1, len(targets), target, elapsed)
				}
				results <- spiderTargetResult{index: index, target: target, elapsed: elapsed, err: err}
			}
		}()
	}
	for index := range targets {
		jobs <- index
	}
	close(jobs)
	workers.Wait()
	close(results)
	ordered := make([]spiderTargetResult, 0, len(targets))
	for result := range results {
		ordered = append(ordered, result)
	}
	sort.Slice(ordered, func(left, right int) bool { return ordered[left].index < ordered[right].index })
	return ordered
}

func (m Module) runSpiderTarget(ctx context.Context, runtime *modules.Runtime, sink modules.OutputSink) error {
	executable, err := dependencies.NetExecExecutable(ctx)
	if err != nil {
		return err
	}
	command := process.Command(ctx, executable, m.CommandArgs(runtime)...)
	command.Stdout, command.Stderr = sink, sink
	return process.Wait(ctx, command)
}

// fanOutService is the service a fan-out registration targets: SQL Server on
// TCP/1433 for MSSQL registrations, SMB on TCP/445 for everything else.
type fanOutService struct {
	port   int
	option string
	label  string
}

func (m Module) fanOutService() fanOutService {
	if m.Protocol() == modules.ProtocolMSSQL {
		return fanOutService{port: 1433, option: "MSSQL_ENDPOINTS", label: "MSSQL"}
	}
	return fanOutService{port: 445, option: "SMB_ENDPOINTS", label: "SMB"}
}

func (m Module) spiderTargets(runtime *modules.Runtime) ([]string, error) {
	return m.discoveredEndpoints(runtime, m.fanOutService())
}

// discoveredEndpoints returns the hosts the current batch's NetworkHound scan
// confirmed with the service's port open, or the operator's exact override.
func (m Module) discoveredEndpoints(runtime *modules.Runtime, service fanOutService) ([]string, error) {
	if runtime == nil {
		return nil, fmt.Errorf("runtime is required")
	}
	scope, _ := runtime.ModuleOption("networkhound-scope-validation", "NETWORKS")
	if override, ok := m.optionValue(runtime, service.option); ok {
		if strings.TrimSpace(scope) != "" {
			if err := networkhound.ValidateScope(scope); err != nil {
				return nil, modules.SkipError{Reason: fmt.Sprintf("NetworkHound %s discovery unavailable: approved scope is missing or invalid", service.label)}
			}
		}
		targets, err := parseEndpointTargets(override, scope, service)
		if err != nil {
			return nil, err
		}
		if len(targets) == 0 {
			return nil, modules.SkipError{Reason: fmt.Sprintf("No authorized %s endpoints were selected", service.label)}
		}
		return targets, nil
	}
	artifactKey := "networkhound-scope-validation"
	if runtime.AutomaticBatch {
		artifactKey = networkhound.AutomaticServiceArtifactKey
		topology := ""
		if runtime.BatchArtifacts != nil {
			topology = runtime.BatchArtifacts["networkhound-topology"]
		}
		addresses, err := networkhound.TopologyHostAddresses(topology)
		if err != nil || len(addresses) == 0 {
			return nil, modules.SkipError{Reason: fmt.Sprintf("NetworkHound %s discovery unavailable: current topology scope is missing or invalid", service.label)}
		}
		scope = strings.Join(addresses, ",")
	} else if err := networkhound.ValidateScope(scope); err != nil {
		return nil, modules.SkipError{Reason: fmt.Sprintf("NetworkHound %s discovery unavailable: approved scope is missing or invalid", service.label)}
	}
	artifact := ""
	if runtime.BatchArtifacts != nil {
		artifact = runtime.BatchArtifacts[artifactKey]
	}
	if artifact == "" {
		if runtime.AutomaticBatch {
			return nil, modules.SkipError{Reason: "SKIPPED — NetworkHound current-batch service artifact is missing"}
		}
		return nil, modules.SkipError{Reason: fmt.Sprintf("SKIPPED — NetworkHound %s discovery unavailable", service.label)}
	}
	targets, err := networkhound.OpenPortEndpoints(artifact, scope, service.port)
	if err != nil {
		return nil, modules.SkipError{Reason: fmt.Sprintf("SKIPPED — NetworkHound %s discovery unavailable: %s", service.label, err.Error())}
	}
	if len(targets) == 0 {
		if runtime.AutomaticBatch {
			return nil, modules.SkipError{Reason: fmt.Sprintf("SKIPPED — No confirmed TCP/%d endpoints in current batch", service.port)}
		}
		return nil, modules.SkipError{Reason: fmt.Sprintf("SKIPPED — No open %s endpoints found", service.label)}
	}
	for index := range targets {
		targets[index] = endpointHost(targets[index])
	}
	return targets, nil
}

// endpointTargets is the target list of a fan-out registration. SMB falls back
// to the domain controller, which always serves SMB; SQL Server has no such
// default host, so an MSSQL run without discovered endpoints is skipped in Run
// and the preview shows the configured target.
func (m Module) endpointTargets(runtime *modules.Runtime) []string {
	targets, err := m.spiderTargets(runtime)
	if err != nil || len(targets) == 0 {
		return []string{runtime.Target}
	}
	if m.Protocol() == modules.ProtocolMSSQL {
		return targets
	}
	for _, target := range targets {
		if strings.EqualFold(target, runtime.Target) {
			return targets
		}
	}
	return append([]string{runtime.Target}, targets...)
}

func parseSMBTargets(value, scope string) ([]string, error) {
	return parseEndpointTargets(value, scope, fanOutService{port: 445, option: "SMB_ENDPOINTS", label: "SMB"})
}

func parseEndpointTargets(value, scope string, service fanOutService) ([]string, error) {
	wantedPort := strconv.Itoa(service.port)
	seen := make(map[string]bool)
	var targets []string
	for _, raw := range strings.Split(value, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		host, port := endpointParts(raw)
		if port != "" && port != wantedPort {
			return nil, fmt.Errorf("%s endpoint %q is not TCP/%s", service.label, raw, wantedPort)
		}
		if net.ParseIP(host) == nil {
			return nil, fmt.Errorf("%s endpoint %q is not an IP address", service.label, raw)
		}
		if scope != "" && !networkhound.AddressInScope(host, scope) {
			return nil, fmt.Errorf("%s endpoint %q is outside the approved NetworkHound scope", service.label, raw)
		}
		if !seen[host] {
			seen[host] = true
			targets = append(targets, host)
		}
	}
	return targets, nil
}

func endpointHost(endpoint string) string {
	host, _ := endpointParts(endpoint)
	return host
}

func endpointParts(endpoint string) (string, string) {
	endpoint = strings.TrimSpace(endpoint)
	if host, port, err := net.SplitHostPort(endpoint); err == nil {
		return strings.Trim(host, "[]"), port
	}
	return strings.Trim(endpoint, "[]"), ""
}

var spiderPlusWallClockLimit = 10 * time.Minute
var spiderPlusPerHostLimit = 60 * time.Second
var spiderPlusConcurrency = 4

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func writeSpiderSummary(runtime *modules.Runtime, sink modules.OutputSink) {
	if runtime == nil || runtime.ExecutionOutputPath == "" {
		return
	}
	folder := filepath.Dir(runtime.ExecutionOutputPath)
	paths, _ := filepath.Glob(filepath.Join(folder, "*.json"))
	if len(paths) == 0 {
		_, _ = sink.Write([]byte("\nSPIDER_PLUS SUMMARY\nMetadata JSON: not produced\n"))
		return
	}
	var totalShares, totalFiles int
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var shares map[string]map[string]json.RawMessage
		if json.Unmarshal(data, &shares) != nil {
			continue
		}
		totalShares += len(shares)
		for _, files := range shares {
			totalFiles += len(files)
		}
	}
	_, _ = sink.Write([]byte(fmt.Sprintf("\nSPIDER_PLUS SUMMARY\nMetadata JSON files: %d\nShares recorded: %d\nFile metadata records: %d\nContents downloaded: no (DOWNLOAD_FLAG is not exposed)\n", len(paths), totalShares, totalFiles)))
}

func categoryPath(category modules.Category) string {
	switch category {
	case modules.CategoryCredentialAuditing:
		return "CredentialAuditing"
	case modules.CategoryCredentialExposure:
		// The directory keeps its original name so existing assessments and
		// the Findings that reference their artifacts stay valid.
		return "CredentialDumping"
	case modules.CategoryPrivilegeEscalation:
		return "PrivilegeEscalation"
	default:
		return "Enumeration"
	}
}

// helpSource is the part of the executable's output a capability question is
// answered from.
type helpSource struct {
	help    []byte
	modules []byte
	probed  bool
}

func (h helpSource) supports(argument string) bool {
	if len(argument) < 2 || !strings.HasPrefix(argument, "--") {
		return true
	}
	return bytes.Contains(h.help, []byte(argument))
}

// RegisteredModules returns every module the registry builds, across protocols
// and categories. It exists for the coverage tests and the inventory tooling.
func RegisteredModules() []modules.Module {
	builders := []func() []modules.Module{
		LDAPEnumerationModules, SMBEnumerationModules, WinRMEnumerationModules,
		WMIEnumerationModules, MSSQLEnumerationModules, SSHEnumerationModules,
		FTPEnumerationModules, RDPEnumerationModules, VNCEnumerationModules,
		NFSEnumerationModules,
		CredentialAuditingModules, CredentialDumpingModules,
	}
	result := make([]modules.Module, 0)
	for _, builder := range builders {
		result = append(result, builder()...)
	}
	return result
}

func buildModules(definitions []Definition) []modules.Module {
	result := make([]modules.Module, 0, len(definitions))
	for _, definition := range definitions {
		result = append(result, Module{definition: definition})
	}
	return result
}

// sortedIDs is a test helper that keeps failure messages deterministic.
func sortedIDs(entries []modules.Module) []string {
	ids := make([]string, 0, len(entries))
	for _, entry := range entries {
		ids = append(ids, entry.ID())
	}
	sort.Strings(ids)
	return ids
}

// advertisesKDCHost reports whether the installed NetExec documents --kdcHost for
// LDAP. Before the first probe the answer is yes: every NetExec release has had
// the option, and a build without it would refuse the argument visibly.
func advertisesKDCHost() bool {
	capability, ok := Capabilities().cached(modules.ProtocolLDAP)
	if !ok || !capability.helpOK {
		return true
	}
	return bytes.Contains(capability.help, []byte("--kdcHost"))
}

// CredentialKinds implements modules.CredentialSupporter: an anonymous query
// sends no credential, and an NT hash is accepted where NetExec's protocol
// login takes -H.
func (m Module) CredentialKinds() []modules.CredentialKind {
	protocol := spec(m.Protocol())
	if m.definition.AnonymousValue || !protocol.password {
		return []modules.CredentialKind{modules.CredentialPassword, modules.CredentialNTHash}
	}
	if protocol.hash && !m.definition.TrustedDomainsValue {
		return modules.AnyCredential
	}
	if protocol.hash {
		// A trusted domain's DC is reached across the trust with NTLM.
		return modules.PasswordOrHash
	}
	return modules.PasswordOnly
}
