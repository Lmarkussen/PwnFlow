package pwntools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/pwnflow/pwnflow/internal/credentials"
	"github.com/pwnflow/pwnflow/internal/modules"
	"github.com/pwnflow/pwnflow/internal/modules/rusthound"
	"github.com/pwnflow/pwnflow/internal/storage"
)

const (
	credentialCorrelationID  = "credential-correlation"
	credentialSourcesOption  = "SOURCES"
	credentialCorrelationDir = "Credentials/Correlation"
	// noNewSources is the SOURCES answer for "only what was imported before".
	noNewSources = "-"
)

// CredentialCorrelation imports credentials recovered elsewhere - Snablr's
// credential export, secretsdump or NetExec dump output, hashcat potfiles,
// the operator's own list - into the assessment's credential store and
// matches them to the directory accounts of the newest RustHound-CE
// collection. It reads files only: nothing is sent to any host.
//
// It is never part of the automatic plan. The secrets stay in the 0600 store;
// the artifact and the Findings carry accounts, kinds and sources only.
type CredentialCorrelation struct{}

func (CredentialCorrelation) ID() string                     { return credentialCorrelationID }
func (CredentialCorrelation) Name() string                   { return "Credential Correlation" }
func (CredentialCorrelation) ToolFamily() modules.ToolFamily { return modules.ToolFamilyPwnTools }
func (CredentialCorrelation) Category() modules.Category     { return modules.CategoryCredentialAuditing }
func (CredentialCorrelation) Tool() string                   { return credentials.CorrelationTool }
func (CredentialCorrelation) Protocol() modules.Protocol     { return modules.ProtocolNA }
func (CredentialCorrelation) Description() string {
	return "Imports recovered credentials from a Snablr credential export, secretsdump or NetExec dumps, hashcat potfiles and manual lists, and matches them to RustHound-CE directory accounts. It shows who each credential belongs to, whether the account is enabled or privileged, whether the password changed after the source was written, and which secrets several accounts share. Offline only: no host is contacted."
}
func (CredentialCorrelation) Prerequisites() []string {
	return []string{"a RustHound-CE collection of the domain (for account matching)"}
}
func (CredentialCorrelation) RequiredPrivileges() []string { return nil }
func (CredentialCorrelation) OutputFile() string {
	return filepath.Join(credentialCorrelationDir, "credential-correlation.json")
}
func (CredentialCorrelation) Sensitivity() modules.Sensitivity { return modules.SensitivitySensitive }
func (CredentialCorrelation) ReadOnly() bool                   { return true }
func (CredentialCorrelation) SecondaryConnections() []string   { return nil }
func (CredentialCorrelation) OptionKeys() []string             { return []string{credentialSourcesOption} }

// IncludeInGlobalPlan keeps credential work out of Ctrl+A: PwnFlow's
// automatic plan enumerates, it does not handle recovered secrets.
func (CredentialCorrelation) IncludeInGlobalPlan() (bool, string) {
	return false, "credential correlation runs only when the operator starts it"
}

func (CredentialCorrelation) MissingInputs(runtime *modules.Runtime) []modules.InputField {
	if _, ok := runtime.ModuleOption(credentialCorrelationID, credentialSourcesOption); ok {
		return nil
	}
	return []modules.InputField{{
		Key:     credentialSourcesOption,
		Prompt:  "Files, folders or globs to import, comma separated (Snablr `find --credentials` export, secretsdump/NetExec dump, hashcat potfile, manual list); a folder imports every file in it; - to reuse what was imported before",
		Example: "/loot/dumps,/loot/snablr-creds.json,~/.local/share/hashcat/hashcat.potfile",
		Default: noNewSources,
	}}
}

func (CredentialCorrelation) ValidateInput(key, value string) error {
	if key != credentialSourcesOption || strings.TrimSpace(value) == noNewSources {
		return nil
	}
	_, err := expandSources(value)
	return err
}

func (CredentialCorrelation) DetailLines(runtime *modules.Runtime) []string {
	lines := []string{
		"Reads: Snablr credential export, secretsdump/NetExec dump output, hashcat potfile, manual list",
		"Store: " + credentials.StorePath(runtime.ResultsRoot) + " (0600; the only place secrets are written)",
		"Matches against the newest RustHound-CE collection; offline, no host is contacted",
		"Not in Ctrl+A",
	}
	if value, ok := runtime.ModuleOption(credentialCorrelationID, credentialSourcesOption); ok {
		lines = append(lines, "SOURCES: "+value)
	}
	return lines
}

func (CredentialCorrelation) CommandPreview(runtime *modules.Runtime) string {
	value, _ := runtime.ModuleOption(credentialCorrelationID, credentialSourcesOption)
	return "PwnFlow credential correlation " + fallbackValue(value, noNewSources)
}

func (CredentialCorrelation) Check(ctx context.Context, runtime *modules.Runtime) error {
	if runtime == nil || strings.TrimSpace(runtime.ResultsRoot) == "" {
		return errors.New("runtime configuration is required")
	}
	return nil
}

func (CredentialCorrelation) ExecutionArtifactPath(resultsRoot string, started time.Time) string {
	name := started.UTC().Format("20060102-150405.000000000") + "-" + uuid.NewString()
	return filepath.Join(resultsRoot, credentialCorrelationDir, "executions", name, "credential-correlation.json")
}

func (m CredentialCorrelation) Run(ctx context.Context, runtime *modules.Runtime, sink modules.OutputSink) error {
	if err := m.Check(ctx, runtime); err != nil {
		return err
	}
	store, err := credentials.Open(credentials.StorePath(runtime.ResultsRoot))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	value, _ := runtime.ModuleOption(credentialCorrelationID, credentialSourcesOption)
	var imports []credentials.Import
	var cracked []credentials.Import
	if strings.TrimSpace(value) != noNewSources {
		paths, err := expandSources(value)
		if err != nil {
			return err
		}
		for _, path := range paths {
			if err := ctx.Err(); err != nil {
				return err
			}
			result := credentials.ParseFile(path, now)
			added := store.Add(result.Records)
			if len(result.Cracked) > 0 {
				cracked = append(cracked, result)
			}
			fmt.Fprintf(sink, "%s: %s, %d read, %d new, %d skipped", path, result.Format, result.Read, added, result.Skipped)
			if len(result.Cracked) > 0 {
				fmt.Fprintf(sink, ", %d cracked NT hashes", len(result.Cracked))
			}
			if result.Error != "" {
				fmt.Fprintf(sink, " — %s", result.Error)
			}
			fmt.Fprintln(sink)
			for _, note := range result.Notes {
				fmt.Fprintf(sink, "  note: %s\n", note)
			}
			imports = append(imports, result)
		}
		// Cracked NT hashes become passwords once every dump is imported, so
		// the order of the inputs does not matter.
		for _, result := range cracked {
			added := store.ApplyCracked(result.Cracked, credentials.Source{Input: result.Input, Location: result.Input, Imported: now})
			fmt.Fprintf(sink, "%s: %d passwords from cracked NT hashes\n", result.Input, added)
		}
		if err := store.Save(); err != nil {
			return err
		}
	}
	if len(store.Records) == 0 {
		return modules.SkipError{Reason: "SKIPPED — the credential store is empty; supply SOURCES to import credentials"}
	}
	collection, collectionErr := rusthound.LatestCollection(runtime)
	if collectionErr != nil {
		fmt.Fprintf(sink, "account matching unavailable: %s\n", collectionErr)
	}
	artifact := credentials.CorrelationArtifact{
		SchemaVersion: 1, Assessment: strings.ToLower(runtime.Domain),
		AssessmentAccount: storage.AccountName(runtime.Username, runtime.Domain),
		Store:             store.Path(), RustHoundCollection: collection, Imports: imports, CreatedAt: now,
	}
	for _, record := range store.Records {
		artifact.Records = append(artifact.Records, store.Public(record))
	}
	output := runtime.ExecutionOutputPath
	if output == "" {
		output = m.ExecutionArtifactPath(runtime.ResultsRoot, now)
	}
	fmt.Fprintf(sink, "credential store: %d credentials (%s)\n", len(store.Records), store.Path())
	if collection != "" {
		fmt.Fprintf(sink, "matched against: %s\n", collection)
	}
	// Written after the console summary: the runner writes the console output
	// to the same path, and the analyzer reads the structured artifact.
	return credentials.WriteJSON(output, artifact)
}

// expandSources turns SOURCES into files: a folder stands for the regular
// files directly inside it (hidden files left out), a glob for its matches.
func expandSources(value string) ([]string, error) {
	var files []string
	seen := map[string]bool{}
	add := func(path string) {
		if !seen[path] {
			seen[path] = true
			files = append(files, path)
		}
	}
	for _, entry := range splitSources(value) {
		matches := []string{entry}
		if strings.ContainsAny(entry, "*?[") {
			globbed, err := filepath.Glob(entry)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", entry, err)
			}
			if len(globbed) == 0 {
				return nil, fmt.Errorf("%s matches no file", entry)
			}
			matches = globbed
		}
		for _, path := range matches {
			info, err := os.Stat(path)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			switch {
			case info.IsDir():
				entries, err := os.ReadDir(path)
				if err != nil {
					return nil, err
				}
				for _, item := range entries {
					child := filepath.Join(path, item.Name())
					if strings.HasPrefix(item.Name(), ".") {
						continue
					}
					if childInfo, err := os.Stat(child); err == nil && childInfo.Mode().IsRegular() {
						add(child)
					}
				}
			case info.Mode().IsRegular():
				add(path)
			default:
				return nil, fmt.Errorf("%s is not a regular file or folder", path)
			}
		}
	}
	if len(files) == 0 {
		return nil, errors.New("SOURCES names no file to import")
	}
	return files, nil
}

func splitSources(value string) []string {
	var paths []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" || part == noNewSources {
			continue
		}
		if strings.HasPrefix(part, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				part = filepath.Join(home, part[2:])
			}
		}
		paths = append(paths, part)
	}
	return paths
}

func fallbackValue(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}
