package credentials

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Tool names the source tool PwnFlow's credential Findings carry.
const (
	CorrelationTool = "PwnFlow Credential Correlation"
	ValidationTool  = "PwnFlow Credential Validation"
)

// PublicRecord is a record without its secret, as artifacts carry it.
type PublicRecord struct {
	ID     string `json:"id"`
	Kind   Kind   `json:"kind"`
	User   string `json:"user"`
	Domain string `json:"domain,omitempty"`
	Host   string `json:"host,omitempty"`
	Scope  string `json:"scope"`
	// SecretGroup is shared by records holding the same secret.
	SecretGroup string   `json:"secret_group"`
	Sources     []Source `json:"sources"`
}

// Public strips the secret from a record.
func (s *Store) Public(record Record) PublicRecord {
	return PublicRecord{ID: record.ID, Kind: record.Kind, User: record.User, Domain: record.Domain, Host: record.Host, Scope: record.Scope, SecretGroup: s.SecretGroup(record), Sources: record.Sources}
}

// Identity is the record's account as DOMAIN\user, or user when no domain
// is known.
func (r PublicRecord) Identity() string {
	return Record{User: r.User, Domain: r.Domain, Host: r.Host, Scope: r.Scope}.Identity()
}

// CorrelationArtifact is what the correlation module writes for the
// Findings analyzer: the store's records without secrets, and the directory
// collection to match them against.
type CorrelationArtifact struct {
	SchemaVersion int    `json:"schema_version"`
	Assessment    string `json:"assessment"`
	// AssessmentAccount is the account PwnFlow itself logs in as; its
	// credential is already known to work.
	AssessmentAccount string `json:"assessment_account"`
	Store             string `json:"store"`
	// RustHoundCollection is the newest RustHound-CE collection of the
	// assessed domain, empty when none exists yet.
	RustHoundCollection string         `json:"rusthound_collection,omitempty"`
	Imports             []Import       `json:"imports"`
	Records             []PublicRecord `json:"records"`
	CreatedAt           time.Time      `json:"created_at"`
}

// ValidationOutcome values.
const (
	OutcomeValid            = "valid"
	OutcomeValidExpired     = "valid_password_expired"
	OutcomeInvalid          = "invalid"
	OutcomeLocked           = "locked_or_disabled"
	OutcomeUnknownPrincipal = "unknown_principal"
	OutcomeUnsupported      = "not_testable"
	OutcomeSkipped          = "skipped"
	OutcomeError            = "error"
)

// ValidationResult is the outcome for one credential.
type ValidationResult struct {
	RecordID string `json:"record_id"`
	Account  string `json:"account"`
	Kind     Kind   `json:"kind"`
	Outcome  string `json:"outcome"`
	Reason   string `json:"reason,omitempty"`
	// Attempted is true when an authentication was sent.
	Attempted bool `json:"attempted"`
	// BadPwdCount is the account's failed-logon count the PDC reported just
	// before the attempt, and Threshold the lockout threshold applied.
	BadPwdCount int            `json:"bad_pwd_count"`
	Threshold   int            `json:"threshold"`
	Sources     []Source       `json:"sources"`
	Privileged  []string       `json:"privileged_groups,omitempty"`
	At          time.Time      `json:"at"`
	Extra       map[string]any `json:"extra,omitempty"`
}

// LockoutPolicy is what validation knew about lockout.
type LockoutPolicy struct {
	DomainThreshold int    `json:"domain_threshold"`
	ObservationMins int    `json:"observation_window_minutes"`
	PSOs            string `json:"psos"`
	AssumedPSO      int    `json:"assumed_pso_threshold,omitempty"`
	Margin          int    `json:"margin"`
}

// ValidationArtifact is what the validation module writes.
type ValidationArtifact struct {
	SchemaVersion int                `json:"schema_version"`
	Assessment    string             `json:"assessment"`
	PDC           string             `json:"pdc"`
	PDCAddress    string             `json:"pdc_address"`
	Method        string             `json:"method"`
	Lockout       LockoutPolicy      `json:"lockout"`
	Results       []ValidationResult `json:"results"`
	StartedAt     time.Time          `json:"started_at"`
	FinishedAt    time.Time          `json:"finished_at"`
}

// WriteJSON writes an artifact with owner-only permissions.
func WriteJSON(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	temp := path + ".tmp"
	if err := os.WriteFile(temp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(temp, path)
}

// ReadCorrelation reads a correlation artifact.
func ReadCorrelation(path string) (CorrelationArtifact, error) {
	var artifact CorrelationArtifact
	data, err := os.ReadFile(path)
	if err != nil {
		return artifact, err
	}
	if err := json.Unmarshal(data, &artifact); err != nil {
		return artifact, fmt.Errorf("credential correlation artifact %s: %w", path, err)
	}
	return artifact, nil
}

// ReadValidation reads a validation artifact.
func ReadValidation(path string) (ValidationArtifact, error) {
	var artifact ValidationArtifact
	data, err := os.ReadFile(path)
	if err != nil {
		return artifact, err
	}
	if err := json.Unmarshal(data, &artifact); err != nil {
		return artifact, fmt.Errorf("credential validation artifact %s: %w", path, err)
	}
	return artifact, nil
}
