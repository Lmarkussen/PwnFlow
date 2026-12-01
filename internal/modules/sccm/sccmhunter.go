package sccm

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/pwnflow/pwnflow/internal/dependencies"
	"github.com/pwnflow/pwnflow/internal/ldaptransport"
	"github.com/pwnflow/pwnflow/internal/modules"
)

// subcommandProbe are the subcommands the installed CLI has to offer. They are
// documented by the tool's top-level help.
var subcommandProbe = []string{"find", "show"}

// findOptionProbe are the options the discovery workflow uses. The tool documents
// them on the find subcommand, not on the top-level help: probing the top-level help
// for them rejected a working installation.
var findOptionProbe = []string{"-u", "-p", "-d", "-dc-ip", "-ldaps"}

// SCCMHunter discovers SCCM infrastructure through Active Directory.
type SCCMHunter struct {
	// Resolver is the name service used to turn discovered host names into the
	// addresses PXEThief can be pointed at. Tests supply a resolver so discovery
	// never touches a network.
	Resolver Resolver
}

func (SCCMHunter) ID() string                     { return moduleIDSCCMHunter }
func (SCCMHunter) Name() string                   { return "SCCMhunter" }
func (SCCMHunter) ToolFamily() modules.ToolFamily { return modules.ToolFamilySCCM }
func (SCCMHunter) Category() modules.Category     { return modules.CategoryEnumeration }
func (SCCMHunter) Tool() string                   { return "SCCMhunter" }
func (SCCMHunter) Protocol() modules.Protocol     { return modules.ProtocolNA }
func (SCCMHunter) Description() string {
	return "Discovers SCCM/MECM site systems through Active Directory with SCCMhunter's read-only find and show -all " +
		"workflow over LDAPS (signed NTLM LDAP when the DC serves no LDAPS), then records the discovered systems, their SCCM role, and their addresses as this " +
		"assessment's endpoint list."
}
func (SCCMHunter) Prerequisites() []string {
	return []string{"SCCMhunter source checkout with its own virtual environment"}
}
func (SCCMHunter) RequiredPrivileges() []string     { return nil }
func (SCCMHunter) OutputFile() string               { return sccmHunterLog }
func (SCCMHunter) Sensitivity() modules.Sensitivity { return modules.SensitivitySensitive }
func (SCCMHunter) ReadOnly() bool                   { return true }
func (SCCMHunter) DependencyKey() string            { return string(dependencies.SCCMHunter) }

// SecondaryConnections states the scope plainly: the discovery itself is LDAP
// against the configured domain controller, while turning discovered names into
// addresses uses the host resolver.
func (SCCMHunter) SecondaryConnections() []string {
	return []string{"LDAP over LDAPS (signed NTLM LDAP on 389 when it serves no LDAPS) against the configured domain controller; discovered site-system names are resolved through the host resolver to addresses"}
}

// CommandArgs returns the pinned discovery command. The domain, DC, and credentials
// come from the operator-supplied runtime, and LDAPS is requested explicitly, which
// the installed CLI documents as -ldaps - unless a recent probe found that the
// domain controller serves no LDAPS, in which case the run uses signed NTLM LDAP.
func (m SCCMHunter) CommandArgs(runtime *modules.Runtime) []string {
	transport := []string{"-ldaps"}
	if runtime != nil {
		if status, ok := ldaptransport.CachedLDAPS(runtime.Target, runtime.LDAPOptions); ok && !status.Served {
			transport = []string{"-signing"}
		}
	}
	return m.commandArgs(runtime, transport)
}

// commandArgs builds the find command with an explicit transport argument list.
func (SCCMHunter) commandArgs(runtime *modules.Runtime, transport []string) []string {
	args := []string{"find"}
	if runtime != nil {
		if username := strings.TrimSpace(runtime.Username); username != "" {
			args = append(args, "-u", username)
		}
		switch {
		case runtime.CredentialKind() == modules.CredentialKerberos:
			args = append(args, "-k", "-no-pass")
		case runtime.CredentialKind() == modules.CredentialNTHash:
			args = append(args, "-hashes", runtime.LMNTHash())
		case runtime.Password != "":
			args = append(args, "-p", runtime.Password)
		}
		if domain := strings.TrimSpace(runtime.Domain); domain != "" {
			args = append(args, "-d", domain)
		}
		// Under Kerberos the DC is named by host name: SCCMhunter derives the
		// LDAP service principal from it.
		if target := strings.TrimSpace(runtime.DCName()); target != "" {
			args = append(args, "-dc-ip", target)
		}
	}
	return append(args, transport...)
}

// sccmHunterFatal is SCCMhunter's message for a find that never reached the
// directory.
var sccmHunterFatal = []*regexp.Regexp{regexp.MustCompile(`Error connecting to LDAP server`)}

// findTransport picks the find transport for one run. LDAPS is used whenever the
// DC serves it. Otherwise SCCMhunter's NTLM login runs over LDAP on 389, signed
// when the installed version offers -signing; it never sends the password as a
// simple bind.
func (SCCMHunter) findTransport(ctx context.Context, runtime *modules.Runtime, program string, base []string, root string, sink modules.OutputSink) []string {
	status := ldaptransport.ProbeLDAPS(ctx, runtime.Target, runtime.LDAPOptions)
	if status.Served {
		return []string{"-ldaps"}
	}
	findHelp, err := runCombined(ctx, program, append(append([]string(nil), base...), "find", "--help"), root)
	if err == nil && bytes.Contains(findHelp, []byte("-signing")) {
		fmt.Fprintln(sink, status.Note("SCCMhunter", "LDAP on port 389 with NTLM and LDAP signing (-signing)"))
		return []string{"-signing"}
	}
	fmt.Fprintln(sink, status.Note("SCCMhunter", "LDAP on port 389 with NTLM (this version offers no -signing)"))
	return nil
}

func (SCCMHunter) showArgs() []string { return []string{"show", "-all"} }

func (SCCMHunter) CommandPreview(runtime *modules.Runtime) string {
	return strings.Join(append([]string{"sccmhunter.py"}, redactArguments(SCCMHunter{}.CommandArgs(runtime))...), " ")
}

// DiscoveryDirectory is the stable parent of this assessment's discovery runs.
func (SCCMHunter) DiscoveryDirectory(runtime *modules.Runtime) string {
	return filepath.Join(outputDirectory(runtime, sccmHunterFolder), "artifacts")
}

// RunDirectory scopes one discovery run, including the isolated home that holds the
// tool's database, so a run never reads an earlier assessment's results.
func (SCCMHunter) RunDirectory(runtime *modules.Runtime, started time.Time) string {
	return artifactDirectory(runtime, sccmHunterFolder, started)
}

// DetailLines reports the configuration for Module Information. It only reads the
// snapshot a refresh computed: probing here would put a Python capability check on the
// frame-rendering path, which measured 625 ms on the reference host.
func (m SCCMHunter) DetailLines(runtime *modules.Runtime) []string {
	lines, _ := details.snapshot(detailKey(moduleIDSCCMHunter, runtime))
	return lines
}

// RefreshDetails recomputes that snapshot off the render path.
func (m SCCMHunter) RefreshDetails(ctx context.Context, runtime *modules.Runtime) {
	refreshDetail(moduleIDSCCMHunter, runtime, m.computeDetailLines)
}

func (m SCCMHunter) computeDetailLines(ctx context.Context, runtime *modules.Runtime) []string {
	target, domain := "-", "-"
	if runtime != nil {
		target, domain = runtime.Target, runtime.Domain
	}
	dependencyLine := dependencyLine(ctx, dependencies.SCCMHunter, "SCCMhunter", "./install.sh --with-sccmhunter")
	total, usable, detail := endpointCounts(ctx, runtime)
	return []string{
		"Execution: enabled",
		dependencyLine,
		"Authentication: native AD credentials (-u/-p; accepted for this single-operator lab, redacted in previews, logs, and history)",
		"Collection method: find then show -all over LDAPS (-ldaps); signed NTLM LDAP (-signing) when the DC serves no LDAPS",
		fmt.Sprintf("Domain controller: %s (domain %s)", target, domain),
		fmt.Sprintf("Discovered endpoints: %d stored, %d with a usable address%s", total, usable, describeRoles(detail)),
		"Discovery output directory: " + outputDirectory(runtime, sccmHunterFolder),
		"Network scope: LDAP against the configured domain controller; the endpoint list is not a network boundary",
	}
}

func describeRoles(detail string) string {
	if detail == "" {
		return ""
	}
	return " (" + detail + ")"
}

// Check verifies the dependency and that the installed CLI documents the workflow
// this module runs.
func (m SCCMHunter) Check(ctx context.Context, runtime *modules.Runtime) error {
	if runtime == nil || strings.TrimSpace(runtime.Target) == "" || strings.TrimSpace(runtime.Domain) == "" {
		return fmt.Errorf("runtime target and domain are required")
	}
	status, err := dependency(ctx, dependencies.SCCMHunter)
	if err != nil {
		return err
	}
	program, base, err := interpreterCommand(status)
	if err != nil {
		return err
	}
	help, probeErr := runCombined(ctx, program, append(append([]string(nil), base...), "--help"), status.Root)
	if probeErr != nil {
		return fmt.Errorf("SCCMhunter capability probe failed: %w", probeErr)
	}
	for _, required := range subcommandProbe {
		if !bytes.Contains(help, []byte(required)) {
			return fmt.Errorf("SCCMhunter subcommand %s is unsupported by the installed version", required)
		}
	}
	findHelp, findProbeErr := runCombined(ctx, program, append(append([]string(nil), base...), "find", "--help"), status.Root)
	if findProbeErr != nil {
		return fmt.Errorf("SCCMhunter find capability probe failed: %w", findProbeErr)
	}
	for _, required := range findOptionProbe {
		if !bytes.Contains(findHelp, []byte(required)) {
			return fmt.Errorf("SCCMhunter find option %s is unsupported by the installed version", required)
		}
	}
	return nil
}

// Run performs discovery, then reads the structured result the tool stored and
// records it as this assessment's endpoint list.
func (m SCCMHunter) Run(ctx context.Context, runtime *modules.Runtime, sink modules.OutputSink) error {
	if runtime == nil {
		return fmt.Errorf("runtime configuration is required")
	}
	status, err := dependency(ctx, dependencies.SCCMHunter)
	if err != nil {
		return err
	}
	program, base, err := interpreterCommand(status)
	if err != nil {
		return err
	}
	started := time.Now()
	runDirectory := m.RunDirectory(runtime, started)
	if err := prepareDirectory(runDirectory); err != nil {
		return fmt.Errorf("create SCCMhunter run directory: %w", err)
	}
	// The tool writes $HOME/.sccmhunter/logs/db/find.db with no option to redirect
	// it, so the run gets its own home: discovery can then never read an earlier
	// assessment's database.
	home := filepath.Join(runDirectory, discoveryHomeDirectory)
	if err := prepareDirectory(home); err != nil {
		return fmt.Errorf("create SCCMhunter data directory: %w", err)
	}

	output := sink
	transport := m.findTransport(ctx, runtime, program, base, status.Root, output)
	watcher := modules.WatchFatalOutput(output, modules.FatalOutput{Tool: "SCCMhunter find", Fatal: sccmHunterFatal, Explain: modules.KerberosExplanations, Secret: runtime.Secret()})
	if err := runCommand(ctx, program, append(append([]string(nil), base...), m.commandArgs(runtime, transport)...), runDirectory, home, watcher); err != nil {
		// A non-zero exit is a discovery failure, which is not the same as a
		// successful discovery with no results.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("SCCMhunter find failed after %s: %w", time.Since(started).Round(time.Millisecond), err)
	}
	// SCCMhunter reports a failed LDAP connection and exits 0; its database is
	// then empty, which must not read as "no SCCM infrastructure".
	if err := watcher.Err(); err != nil {
		return err
	}

	showOutput, showErr := runCaptured(ctx, program, append(append([]string(nil), base...), m.showArgs()...), runDirectory, home)
	if showErr != nil {
		return fmt.Errorf("SCCMhunter show -all failed: %w", showErr)
	}
	if _, err := output.Write(showOutput); err != nil {
		return err
	}
	showPath := filepath.Join(runDirectory, discoveryShowFile)
	if err := writeArtifactFile(showPath, showOutput); err != nil {
		return fmt.Errorf("store SCCMhunter output: %w", err)
	}

	databasePath := filepath.Join(home, discoveryDBRelative)
	records, databaseErr := readDiscoveryDatabase(databasePath)
	source := "sccmhunter find (database)"
	if databaseErr != nil {
		// The database is the primary, structured source. The tool's own table
		// output is parsed as a fallback so a schema change does not lose the
		// discovery, and the operator is told which source was used.
		records = parseDiscoveryTables(string(showOutput))
		source = "sccmhunter show -all (table output; " + databaseErr.Error() + ")"
		fmt.Fprintf(output, "[i] SCCMhunter database not read (%v); parsed the show -all tables instead.\n", databaseErr)
	}
	records = dedupeRecords(records)
	endpoints := discoveryEndpoints(ctx, m.Resolver, records, runtime.Domain, source, started.UTC())
	if runtime.Endpoints == nil {
		return fmt.Errorf("no assessment discovery store is available; discovered endpoints were not persisted")
	}
	if err := runtime.Endpoints.RecordEndpoints(ctx, endpoints); err != nil {
		return fmt.Errorf("store discovered endpoints: %w", err)
	}
	withAddress := 0
	for _, endpoint := range endpoints {
		if endpoint.Address != "" {
			withAddress++
		}
	}
	fmt.Fprintf(output, "[i] SCCMhunter discovery recorded %d endpoint record(s); %d have an address PXEThief can use.\n", len(endpoints), withAddress)
	if withAddress == 0 {
		fmt.Fprintln(output, "[i] No usable address was discovered. PXEThief will use its explicitly requested mode 1 if you run it.")
	}
	return nil
}

// dedupeRecords removes repeated host name/Role pairs so the endpoint list reflects
// distinct systems.
func dedupeRecords(records []discoveredRecord) []discoveredRecord {
	seen := make(map[string]bool, len(records))
	unique := make([]discoveredRecord, 0, len(records))
	for _, record := range records {
		key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(record.Hostname), ".")) + "|" + record.Role
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, record)
	}
	return unique
}

// writeArtifactFile preserves tool output verbatim in an artifact only the owner can
// read: it is assessment evidence and must not be rewritten.
func writeArtifactFile(path string, contents []byte) error {
	log, err := newArtifactLog(path)
	if err != nil {
		return err
	}
	if _, err := log.Write(contents); err != nil {
		log.Close()
		return err
	}
	return log.Close()
}

// runCombined runs a tool and returns its combined output.
func runCombined(ctx context.Context, program string, args []string, directory string) ([]byte, error) {
	command := commandContext(ctx, program, args, directory)
	return command.CombinedOutput()
}

// runCaptured runs a tool with an isolated home and returns its combined output.
func runCaptured(ctx context.Context, program string, args []string, directory, home string) ([]byte, error) {
	command := commandContext(ctx, program, args, directory)
	command.Env = runEnvironment(home)
	return command.CombinedOutput()
}

// CredentialKinds: SCCMhunter find logs in with -p or -hashes.
func (SCCMHunter) CredentialKinds() []modules.CredentialKind { return modules.AnyCredential }
