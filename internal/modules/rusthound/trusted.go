package rusthound

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pwnflow/pwnflow/internal/dependencies"
	"github.com/pwnflow/pwnflow/internal/modules"
	"github.com/pwnflow/pwnflow/internal/modules/trusteddomains"
	"github.com/pwnflow/pwnflow/internal/process"
)

const (
	trustedModuleID = trusteddomains.CollectorID
	trustedLogFile  = "Enumeration/RustHoundCE/rusthound-ce-trusts.log"
	// trustedRunSuffix marks a trusted-domain run directory.
	trustedRunSuffix = trusteddomains.RunSuffix

	// TrustedDomainsOption names the trusted domains that are in scope: a
	// comma-separated list, or "all" for every domain the collected domain's
	// trusts let the account authenticate to. Unset (or "none"), nothing is
	// collected.
	TrustedDomainsOption = trusteddomains.Option
)

// TrustedDomains collects the domains the assessed domain's trusts let the
// supplied account authenticate to: an inbound or bidirectional trust means the
// other domain trusts this one, so its domain controllers accept this account.
//
// Another domain - often another forest - is frequently outside the
// engagement, so nothing is collected until TRUSTED_DOMAINS names the domains
// (or "all"); without it the run is skipped and lists the domains it could
// collect. The trusts come from the RustHound-CE
// collection of the assessed domain, never from operator input alone, so the
// module cannot be pointed at an arbitrary domain.
//
// Cross-forest authentication needs NTLM: the trusted DC rejects a simple bind
// with this domain's credentials, so the collection uses LDAP on 389 with NTLM
// (the NT hash derived from the password), the same fallback RustHound-CE uses
// for a DC without LDAPS. The trusted DC is located through the assessed DC's
// DNS (_ldap._tcp.dc._msdcs.<domain>).
type TrustedDomains struct{}

func (TrustedDomains) ID() string                     { return trustedModuleID }
func (TrustedDomains) Name() string                   { return "RustHound-CE (trusted domains)" }
func (TrustedDomains) ToolFamily() modules.ToolFamily { return modules.ToolFamilyActiveDirectory }
func (TrustedDomains) Category() modules.Category     { return modules.CategoryEnumeration }
func (TrustedDomains) Tool() string                   { return "RustHound-CE" }
func (TrustedDomains) Protocol() modules.Protocol     { return modules.ProtocolNA }
func (TrustedDomains) Description() string {
	return "RustHound-CE LdapOnly collection of the domains that trust the assessed domain (only those named in TRUSTED_DOMAINS, or all)."
}
func (TrustedDomains) Prerequisites() []string {
	return []string{"rusthound-ce executable", "a RustHound-CE collection of the assessed domain", "an inbound or bidirectional trust of the assessed domain"}
}
func (TrustedDomains) RequiredPrivileges() []string { return nil }
func (TrustedDomains) CredentialKinds() []modules.CredentialKind {
	return modules.PasswordOrHash
}
func (TrustedDomains) OutputFile() string               { return trustedLogFile }
func (TrustedDomains) Sensitivity() modules.Sensitivity { return modules.SensitivitySensitive }
func (TrustedDomains) ReadOnly() bool                   { return true }
func (TrustedDomains) SecondaryConnections() []string {
	return []string{"DNS SRV lookup of each trusted domain's DCs through the assessed DC (UDP/TCP 53)", "LDAP on 389 with NTLM to one DC of each trusted domain collected"}
}
func (TrustedDomains) ExecutionEnabled() bool     { return true }
func (TrustedDomains) AvailabilityReason() string { return "" }
func (TrustedDomains) RuntimeOptionKeys() []string {
	return []string{TrustedDomainsOption}
}

// BatchPrerequisites runs the collection after the assessed domain's, whose
// trust list it reads.
func (TrustedDomains) BatchPrerequisites() []string { return []string{moduleID} }

func (TrustedDomains) DetailLines(runtime *modules.Runtime) []string {
	scope := "Scope: no trusted domain named; the run is skipped and lists the domains it could collect"
	if value, ok := runtime.ModuleOption(trustedModuleID, TrustedDomainsOption); ok {
		scope = "Scope: " + TrustedDomainsOption + "=" + value
	}
	return []string{
		"Execution: enabled",
		scope,
		"Source: inbound and bidirectional trusts of the assessed domain, read from its RustHound-CE collection",
		"Domain controller: located through the assessed DC's DNS (_ldap._tcp.dc._msdcs.<domain>)",
		"Collection method: " + collectionMethod + "; LDAP on 389 with NTLM (NT hash derived from the password; a cross-forest simple bind is rejected)",
		"Output directory: " + outputDirectory(runtime),
	}
}

func (TrustedDomains) Check(ctx context.Context, runtime *modules.Runtime) error {
	if runtime == nil || strings.TrimSpace(runtime.Target) == "" || strings.TrimSpace(runtime.Domain) == "" || strings.TrimSpace(runtime.Username) == "" {
		return fmt.Errorf("runtime target, domain and username are required")
	}
	if runtime.Secret() == "" {
		return fmt.Errorf("a password or NT hash is required: the trusted domain is reached with NTLM")
	}
	dependency := dependencies.DefaultRegistry().CheckOne(ctx, dependencies.RustHoundCE)
	if !dependency.Available {
		return fmt.Errorf("%s: %s", dependency.DisplayName, dependency.Detail)
	}
	return nil
}

func (TrustedDomains) CommandPreview(runtime *modules.Runtime) string {
	domain := "<trusted domain>"
	if value, ok := runtime.ModuleOption(trustedModuleID, TrustedDomainsOption); ok && !strings.EqualFold(value, "all") {
		domain = strings.TrimSpace(strings.Split(value, ",")[0])
	}
	preview := trustedRuntime(runtime, domain, "<trusted DC>")
	return strings.Join(append([]string{"rusthound-ce"}, redactArguments(commandArgsFor(preview, filepath.Join(Module{}.ArtifactDirectory(runtime), "<run>", "<domain>"), transportNTLM))...), " ")
}

// trustedRuntime is the runtime for one trusted domain: its name and DC, with
// the account qualified by the assessed domain it belongs to.
func trustedRuntime(runtime *modules.Runtime, domain, dc string) *modules.Runtime {
	username := strings.TrimSpace(runtime.Username)
	if !strings.ContainsAny(username, `@\`) {
		username += "@" + strings.TrimSpace(runtime.Domain)
	}
	return &modules.Runtime{Domain: domain, Target: dc, Username: username, Password: runtime.Password, NTHash: runtime.NTHash}
}

// trust is one trust of the assessed domain as RustHound-CE exported it.
type trust struct {
	Domain, Direction, Type string
}

func (t trust) String() string {
	return fmt.Sprintf("%s (%s, %s)", t.Domain, t.Direction, fallback(t.Type, "unknown type"))
}

func fallback(value, other string) string {
	if value == "" {
		return other
	}
	return value
}

// collectableTrusts reads the domains.json files under dir and returns the
// trusts of the collected domain named domain that let its accounts
// authenticate to the other side: inbound or bidirectional.
func collectableTrusts(dir, domain string) ([]trust, bool, error) {
	var result []trust
	found := false
	seen := map[string]bool{}
	err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), "_domains.json") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var export struct {
			Data []struct {
				Properties map[string]any   `json:"Properties"`
				Trusts     []map[string]any `json:"Trusts"`
			} `json:"data"`
		}
		if err := json.Unmarshal(data, &export); err != nil {
			return fmt.Errorf("read %s: %w", filepath.Base(path), err)
		}
		for _, object := range export.Data {
			name, _ := object.Properties["name"].(string)
			if collected, ok := object.Properties["collected"].(bool); (ok && !collected) || !strings.EqualFold(name, domain) {
				continue
			}
			found = true
			for _, raw := range object.Trusts {
				target, _ := raw["TargetDomainName"].(string)
				target = strings.ToUpper(strings.TrimSpace(target))
				direction := trustDirection(raw["TrustDirection"])
				if target == "" || seen[target] || (direction != "Inbound" && direction != "Bidirectional") {
					continue
				}
				seen[target] = true
				kind, _ := raw["TrustType"].(string)
				result = append(result, trust{Domain: target, Direction: direction, Type: kind})
			}
		}
		return nil
	})
	sort.Slice(result, func(i, j int) bool { return result[i].Domain < result[j].Domain })
	return result, found, err
}

// trustDirection accepts RustHound-CE's name or the raw trustDirection value.
func trustDirection(value any) string {
	switch typed := value.(type) {
	case string:
		for _, name := range []string{"Disabled", "Inbound", "Outbound", "Bidirectional"} {
			if strings.EqualFold(typed, name) {
				return name
			}
		}
		return typed
	case float64:
		switch typed {
		case 1:
			return "Inbound"
		case 2:
			return "Outbound"
		case 3:
			return "Bidirectional"
		}
	}
	return "Disabled"
}

// selectTrusts applies TRUSTED_DOMAINS to the collectable trusts. Names that
// are not among them are returned separately so the operator sees them.
func selectTrusts(available []trust, option string) ([]trust, []string) {
	if strings.EqualFold(strings.TrimSpace(option), "all") {
		return available, nil
	}
	byName := make(map[string]trust, len(available))
	for _, t := range available {
		byName[t.Domain] = t
	}
	var selected []trust
	var unknown []string
	seen := map[string]bool{}
	for _, name := range strings.Split(option, ",") {
		name = strings.ToUpper(strings.TrimSpace(name))
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		if t, ok := byName[name]; ok {
			selected = append(selected, t)
		} else {
			unknown = append(unknown, name)
		}
	}
	return selected, unknown
}

// sourceCollection finds the assessed domain's RustHound-CE collection: the one
// this batch produced, or else the newest run directory that holds the domain.
func sourceCollection(runtime *modules.Runtime) (string, []trust, error) {
	domain := strings.TrimSpace(runtime.Domain)
	if runtime.BatchArtifacts != nil {
		if dir := runtime.BatchArtifacts[moduleID]; dir != "" {
			trusts, found, err := collectableTrusts(dir, domain)
			if err != nil {
				return "", nil, err
			}
			if found {
				return dir, trusts, nil
			}
		}
	}
	base := Module{}.ArtifactDirectory(runtime)
	entries, err := os.ReadDir(base)
	if err != nil && !os.IsNotExist(err) {
		return "", nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() > entries[j].Name() })
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasSuffix(entry.Name(), trustedRunSuffix) {
			continue
		}
		dir := filepath.Join(base, entry.Name())
		trusts, found, err := collectableTrusts(dir, domain)
		if err == nil && found {
			return dir, trusts, nil
		}
	}
	return "", nil, modules.SkipError{Reason: fmt.Sprintf("SKIPPED — no RustHound-CE collection of %s found; run RustHound-CE first", domain)}
}

// locateDC is replaced in tests. It asks the assessed DC's DNS for the trusted
// domain's DC locator record and returns the first DC's address.
var locateDC = func(ctx context.Context, dnsServer, domain string) (string, string, error) {
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, net.JoinHostPort(dnsServer, "53"))
	}}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, records, err := resolver.LookupSRV(ctx, "ldap", "tcp", "dc._msdcs."+domain)
	if err != nil {
		return "", "", fmt.Errorf("DNS SRV _ldap._tcp.dc._msdcs.%s via %s: %w", domain, dnsServer, err)
	}
	for _, record := range records {
		host := strings.TrimSuffix(record.Target, ".")
		addresses, err := resolver.LookupHost(ctx, host)
		if err == nil && len(addresses) > 0 {
			return host, addresses[0], nil
		}
	}
	return "", "", fmt.Errorf("no address for the DCs of %s via %s", domain, dnsServer)
}

func (m TrustedDomains) Run(ctx context.Context, runtime *modules.Runtime, sink modules.OutputSink) error {
	if runtime == nil {
		return fmt.Errorf("runtime is required")
	}
	_, available, err := sourceCollection(runtime)
	if err != nil {
		return err
	}
	if len(available) == 0 {
		return modules.SkipError{Reason: fmt.Sprintf("SKIPPED — %s has no inbound or bidirectional trust, so no other domain accepts its accounts", strings.ToUpper(runtime.Domain))}
	}
	names := make([]string, 0, len(available))
	for _, t := range available {
		names = append(names, t.String())
	}
	fmt.Fprintf(sink, "[i] Trusted domains that accept %s accounts: %s\n", strings.ToUpper(runtime.Domain), strings.Join(names, "; "))
	option, ok := runtime.ModuleOption(trustedModuleID, TrustedDomainsOption)
	if !ok || strings.EqualFold(strings.TrimSpace(option), "none") {
		return modules.SkipError{Reason: fmt.Sprintf("SKIPPED — trusted domains are often outside the engagement, so none is contacted unless named; when in scope, set --module-options %s.%s=%s (or all)", trustedModuleID, TrustedDomainsOption, available[0].Domain)}
	}
	selected, unknown := selectTrusts(available, option)
	for _, name := range unknown {
		fmt.Fprintf(sink, "[!] %s is not an inbound or bidirectional trust of %s; not collected\n", name, strings.ToUpper(runtime.Domain))
	}
	if len(selected) == 0 {
		return modules.SkipError{Reason: fmt.Sprintf("SKIPPED — none of %s=%s is a collectable trust", TrustedDomainsOption, option)}
	}
	dependency := dependencies.DefaultRegistry().CheckOne(ctx, dependencies.RustHoundCE)
	if !dependency.Available {
		return fmt.Errorf("%s: %s", dependency.DisplayName, dependency.Detail)
	}
	path := dependency.Detail
	if path == "" {
		path = dependency.FoundExecutable
	}
	started := time.Now()
	// The suffix keeps this run apart from the assessed domain's collections
	// in the shared artifact folder; the findings engine relies on it.
	runDirectory := Module{}.RunArtifactDirectory(runtime, started) + trustedRunSuffix
	var collected, failed []string
	var located []trusteddomains.Domain
	for _, t := range selected {
		if err := ctx.Err(); err != nil {
			return err
		}
		host, address, err := locateDC(ctx, strings.TrimSpace(runtime.Target), t.Domain)
		if err != nil {
			fmt.Fprintf(sink, "[-] %s: %v\n", t.Domain, err)
			failed = append(failed, t.Domain)
			continue
		}
		fmt.Fprintf(sink, "[i] %s: collecting from %s (%s) over LDAP 389 with NTLM\n", t.Domain, host, address)
		output := filepath.Join(runDirectory, strings.ToLower(t.Domain))
		if err := os.MkdirAll(output, 0750); err != nil {
			return fmt.Errorf("create RustHound-CE artifact directory: %w", err)
		}
		command := process.Command(ctx, path, commandArgsFor(trustedRuntime(runtime, t.Domain, address), output, transportNTLM)...)
		command.Dir = output
		command.Stdout, command.Stderr = sink, sink
		if err := process.Wait(ctx, command); err != nil {
			fmt.Fprintf(sink, "[-] %s: RustHound-CE failed: %v\n", t.Domain, err)
			failed = append(failed, t.Domain)
			continue
		}
		collected = append(collected, t.Domain)
		located = append(located, trusteddomains.Domain{Name: t.Domain, DCHost: host, DCAddress: address})
	}
	if len(collected) > 0 {
		// The other trusted-domain modules query exactly these domains.
		if err := trusteddomains.Write(runDirectory, located); err != nil {
			return fmt.Errorf("record the collected trusted domains: %w", err)
		}
		if runtime.BatchArtifacts == nil {
			runtime.BatchArtifacts = make(map[string]string)
		}
		runtime.BatchArtifacts[trustedModuleID] = runDirectory
	}
	if len(collected) == 0 {
		return fmt.Errorf("trusted domain collection failed for %s after %s", strings.Join(failed, ", "), time.Since(started).Round(time.Millisecond))
	}
	// A partial result is still analyzed; the failed domains stay visible.
	if len(failed) > 0 {
		fmt.Fprintf(sink, "[!] PARTIAL — not collected: %s\n", strings.Join(failed, ", "))
	}
	fmt.Fprintf(sink, "[+] Collected %s\n", strings.Join(collected, ", "))
	return nil
}

// LatestCollection is the newest RustHound-CE collection of the assessed
// domain: the current batch's when it has one, else the newest on disk. It
// returns a SkipError when none exists.
func LatestCollection(runtime *modules.Runtime) (string, error) {
	dir, _, err := sourceCollection(runtime)
	return dir, err
}
