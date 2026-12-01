package certipy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pwnflow/pwnflow/internal/ldaptransport"
	"github.com/pwnflow/pwnflow/internal/modules"
	"github.com/pwnflow/pwnflow/internal/modules/trusteddomains"
	"github.com/pwnflow/pwnflow/internal/process"
)

// TrustedDiscoverySlug names the trusted-domain discovery's log and reports;
// the findings engine recognises its run directories by it.
const TrustedDiscoverySlug = "adcs-discovery-trusts"

// TrustedDiscovery runs the unfiltered AD CS discovery against every trusted
// domain the RustHound-CE trusted-domain collection collected - and so only
// against domains the operator named in TRUSTED_DOMAINS. The account
// authenticates as itself (user@assessed-domain) and Certipy reads the trusted
// domain's naming contexts from that DC's root DSE. Each domain's reports go
// into their own subdirectory of the run directory.
type TrustedDiscovery struct{ Module }

// TrustedDiscoveryModule returns the registration.
func TrustedDiscoveryModule() TrustedDiscovery {
	return TrustedDiscovery{Module{definition: Definition{
		IDValue:     "certipy-adcs-discovery-trusts",
		NameValue:   "AD CS Discovery (trusted domains)",
		SlugValue:   TrustedDiscoverySlug,
		FilterValue: "no template filter (all discovered AD CS objects), per trusted domain",
		DescriptionValue: "Runs the unfiltered Certipy AD CS discovery against each trusted domain collected through TRUSTED_DOMAINS, " +
			"from that domain's DC, so its certificate authorities and templates are assessed like the assessed domain's.",
	}}}
}

func (TrustedDiscovery) BatchPrerequisites() []string { return []string{trusteddomains.CollectorID} }

func (TrustedDiscovery) IncludeInGlobalPlanForRuntime(runtime *modules.Runtime) (bool, string) {
	if trusteddomains.InScope(runtime) {
		return true, ""
	}
	return false, trusteddomains.PlanReason
}

func (m TrustedDiscovery) SecondaryConnections() []string {
	return []string{"LDAP to the DC of each collected trusted domain, plus Certipy CA registry and Web Enrollment checks against the CA hosts that domain reports"}
}

func (m TrustedDiscovery) DetailLines(runtime *modules.Runtime) []string {
	lines := m.Module.DetailLines(runtime)
	return append(lines, "Scope: the trusted domains RustHound-CE collected through "+trusteddomains.Option+"; skipped when none was collected")
}

// trustedRuntime targets one trusted domain's DC with the assessed domain's
// account.
func trustedRuntime(runtime *modules.Runtime, domain trusteddomains.Domain) *modules.Runtime {
	copy := *runtime
	copy.Target = domain.DCAddress
	return &copy
}

func (m TrustedDiscovery) trustedArgs(runtime *modules.Runtime, domain trusteddomains.Domain, prefix string, ldaps bool) []string {
	args := m.commandArgs(trustedRuntime(runtime, domain), prefix, ldaps)
	if host := strings.TrimSpace(domain.DCHost); host != "" {
		args = append(args, "-target", host)
	}
	return args
}

func (m TrustedDiscovery) CommandPreview(runtime *modules.Runtime) string {
	domain := trusteddomains.Domain{Name: "<trusted domain>", DCHost: "<trusted DC>", DCAddress: "<trusted DC address>"}
	args := m.trustedArgs(runtime, domain, m.artifactPrefix(runtime, time.Now()), true)
	return strings.Join(append([]string{toolName}, redactArguments(args)...), " ")
}

func (m TrustedDiscovery) Run(ctx context.Context, runtime *modules.Runtime, sink modules.OutputSink) error {
	domains, err := trusteddomains.Load(runtime)
	if err != nil {
		return err
	}
	if len(domains) == 0 {
		return trusteddomains.NotCollected()
	}
	path, err := executable(ctx)
	if err != nil {
		return err
	}
	if err := m.verifyADCS(ctx, path); err != nil {
		return err
	}
	started := time.Now()
	runDirectory := m.RunArtifactDirectory(runtime, started)
	var done, failed []string
	for _, domain := range domains {
		if err := ctx.Err(); err != nil {
			return err
		}
		directory := filepath.Join(runDirectory, strings.ToLower(domain.Name))
		if err := os.MkdirAll(directory, 0750); err != nil {
			return fmt.Errorf("create Certipy artifact directory: %w", err)
		}
		status := ldaptransport.ProbeLDAPS(ctx, domain.DCAddress, runtime.LDAPOptions)
		if !status.Served {
			fmt.Fprintln(sink, status.Note("Certipy", "LDAP on port "+fallbackPort+" with NTLM and LDAP signing"))
		}
		fmt.Fprintf(sink, "[i] %s: AD CS discovery from %s (%s)\n", domain.Name, domain.DCHost, domain.DCAddress)
		command := process.Command(ctx, path, m.trustedArgs(runtime, domain, m.artifactPrefix(runtime, started), status.Served)...)
		command.Dir = directory
		watcher := modules.WatchFatalOutput(sink, modules.FatalOutput{Tool: "Certipy", Fatal: certipyFatal, Explain: modules.KerberosExplanations, Secret: runtime.Secret()})
		command.Stdout, command.Stderr = watcher, watcher
		runErr := process.Wait(ctx, command)
		if runErr == nil {
			runErr = watcher.Err()
		}
		if runErr != nil {
			err := runErr
			fmt.Fprintf(sink, "[-] %s: %v\n", domain.Name, err)
			failed = append(failed, domain.Name)
			continue
		}
		done = append(done, domain.Name)
	}
	if len(done) == 0 {
		return fmt.Errorf("Certipy trusted-domain discovery failed for %s", strings.Join(failed, ", "))
	}
	if len(failed) > 0 {
		fmt.Fprintf(sink, "[!] PARTIAL — not collected: %s\n", strings.Join(failed, ", "))
	}
	return nil
}

// CredentialKinds: a trusted domain's DC is reached across the trust with NTLM.
func (TrustedDiscovery) CredentialKinds() []modules.CredentialKind { return modules.PasswordOrHash }
