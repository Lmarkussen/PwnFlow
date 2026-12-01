// Package credentials keeps the credentials an operator imports from earlier
// work - Snablr share findings, secretsdump output, cracked hashcat results -
// so PwnFlow can match them to directory accounts and, only when the operator
// asks, check whether they still work.
//
// Secret values live in one file only: the store, written 0600 inside the
// assessment's results directory. Everything else PwnFlow writes (artifacts,
// Findings, reports) names a credential by its account, kind, source and an
// opaque identifier, never by its value.
package credentials

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// Kind is the type of secret a record holds.
type Kind string

const (
	KindPassword Kind = "password"
	KindNTHash   Kind = "nt-hash"
	KindAES256   Kind = "aes256"
	KindAES128   Kind = "aes128"
)

// Label is the kind as an operator reads it.
func (k Kind) Label() string {
	switch k {
	case KindNTHash:
		return "NT hash"
	case KindAES256:
		return "AES256 key"
	case KindAES128:
		return "AES128 key"
	}
	return "password"
}

// Scope tells whether an identity is a directory account or an account local
// to one host (a SAM entry). Local accounts are never matched to the
// directory, even when the names agree.
const (
	ScopeDomain = "domain"
	ScopeLocal  = "local"
)

// Source is one place a credential was found.
type Source struct {
	// Tool names what found it: Snablr, secretsdump, hashcat potfile, manual.
	Tool string `json:"tool"`
	// Location is where the credential was: a share path for Snablr, the
	// input file otherwise.
	Location string `json:"location"`
	// Modified is when the source last changed, when known: the share file's
	// modification time for Snablr, the dump file's otherwise. A password
	// changed after this time has probably made the credential stale.
	Modified time.Time `json:"modified,omitempty"`
	// Verification is the finder's own confidence (Snablr: confirmed or review).
	Verification string `json:"verification,omitempty"`
	// Input is the file the operator imported.
	Input string `json:"input"`
	// Imported is when PwnFlow read it.
	Imported time.Time `json:"imported"`
}

// Record is one credential: a secret of one kind for one identity.
type Record struct {
	ID     string `json:"id"`
	Kind   Kind   `json:"kind"`
	User   string `json:"user"`
	Domain string `json:"domain,omitempty"`
	// Host is the machine a local (SAM) account belongs to, when known.
	Host    string   `json:"host,omitempty"`
	Scope   string   `json:"scope"`
	Secret  string   `json:"secret"`
	Sources []Source `json:"sources"`
}

// Identity is the record's account as DOMAIN\user, or user when no domain is
// known.
func (r Record) Identity() string {
	switch {
	case r.Scope == ScopeLocal && r.Host != "":
		return r.Host + `\` + r.User
	case r.Scope == ScopeLocal:
		// Windows writes a local account of an unnamed host as .\user.
		return `.\` + r.User
	case r.Domain != "":
		return r.Domain + `\` + r.User
	}
	return r.User
}

// Store is the on-disk credential store.
type Store struct {
	Version int `json:"version"`
	// Key is a random key for the opaque identifiers, so an identifier never
	// lets anyone test guesses of the secret behind it.
	Key     string   `json:"key"`
	Records []Record `json:"records"`
	path    string
}

// StorePath is the store's location inside an assessment's results directory.
func StorePath(resultsRoot string) string {
	return filepath.Join(resultsRoot, "Credentials", "store.json")
}

// Open reads the store, or starts an empty one when none exists yet.
func Open(path string) (*Store, error) {
	store := &Store{Version: 1, path: path}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(data, store); err != nil {
			return nil, fmt.Errorf("credential store %s is unreadable: %w", path, err)
		}
		store.path = path
	}
	if store.Key == "" {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		store.Key = hex.EncodeToString(key)
	}
	return store, nil
}

// Save writes the store with owner-only permissions.
func (s *Store) Save() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	sort.SliceStable(s.Records, func(i, j int) bool {
		if s.Records[i].Identity() != s.Records[j].Identity() {
			return strings.ToLower(s.Records[i].Identity()) < strings.ToLower(s.Records[j].Identity())
		}
		return s.Records[i].Kind < s.Records[j].Kind
	})
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	temp := s.path + ".tmp"
	if err := os.WriteFile(temp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(temp, s.path)
}

// Path is where the store lives.
func (s *Store) Path() string { return s.path }

func (s *Store) mac(parts ...string) string {
	key, _ := hex.DecodeString(s.Key)
	sum := hmac.New(sha256.New, key)
	sum.Write([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum.Sum(nil))[:16]
}

// recordID identifies a record by its identity, kind and secret.
func (s *Store) recordID(record Record) string {
	return s.mac("record", string(record.Kind), record.Scope, strings.ToLower(record.Host), strings.ToLower(record.Domain), strings.ToLower(record.User), record.Secret)
}

// SecretGroup identifies the secret alone, so the same password found for
// several accounts can be reported without showing it. A password and the
// NT hash computed from it share a group.
func (s *Store) SecretGroup(record Record) string {
	switch record.Kind {
	case KindPassword:
		return s.mac("nt", NTHash(record.Secret))
	case KindNTHash:
		return s.mac("nt", strings.ToLower(record.Secret))
	}
	return s.mac(string(record.Kind), strings.ToLower(record.Secret))
}

// Add merges records into the store. A record already present gains the new
// sources; it returns how many records were new.
func (s *Store) Add(records []Record) int {
	index := map[string]int{}
	for i, record := range s.Records {
		index[record.ID] = i
	}
	added := 0
	for _, record := range records {
		record = normalizeRecord(record)
		if record.User == "" || record.Secret == "" {
			continue
		}
		record.ID = s.recordID(record)
		if i, ok := index[record.ID]; ok {
			s.Records[i].Sources = mergeSources(s.Records[i].Sources, record.Sources)
			continue
		}
		index[record.ID] = len(s.Records)
		s.Records = append(s.Records, record)
		added++
	}
	return added
}

// Find returns the record with the identifier.
func (s *Store) Find(id string) (Record, bool) {
	for _, record := range s.Records {
		if record.ID == id {
			return record, true
		}
	}
	return Record{}, false
}

func mergeSources(existing, incoming []Source) []Source {
	seen := map[string]bool{}
	for _, source := range existing {
		seen[source.Tool+"\x00"+source.Location] = true
	}
	for _, source := range incoming {
		key := source.Tool + "\x00" + source.Location
		if seen[key] {
			continue
		}
		seen[key] = true
		existing = append(existing, source)
	}
	return existing
}

func normalizeRecord(record Record) Record {
	user, domain := SplitIdentity(record.User)
	if domain == "" {
		domain = record.Domain
	}
	record.User = strings.TrimSpace(user)
	record.Domain = strings.TrimSpace(domain)
	record.Host = strings.TrimSpace(record.Host)
	if record.Scope == "" {
		record.Scope = ScopeDomain
	}
	if record.Scope == ScopeLocal {
		record.Domain = ""
	}
	if record.Kind == KindNTHash || record.Kind == KindAES128 || record.Kind == KindAES256 {
		record.Secret = strings.ToLower(strings.TrimSpace(record.Secret))
	}
	return record
}

// SplitIdentity splits DOMAIN\user and user@domain into their parts.
func SplitIdentity(identity string) (user, domain string) {
	identity = strings.TrimSpace(identity)
	if index := strings.LastIndexByte(identity, '\\'); index >= 0 {
		return identity[index+1:], identity[:index]
	}
	if index := strings.LastIndexByte(identity, '@'); index > 0 {
		return identity[:index], identity[index+1:]
	}
	return identity, ""
}

// NTHash is the NT hash of a password: MD4 over its UTF-16LE encoding.
func NTHash(password string) string {
	units := utf16.Encode([]rune(password))
	encoded := make([]byte, 0, 2*len(units))
	for _, unit := range units {
		encoded = append(encoded, byte(unit), byte(unit>>8))
	}
	digest := md4.New()
	digest.Write(encoded)
	return hex.EncodeToString(digest.Sum(nil))
}

// EmptyNTHash is the NT hash of the empty password.
const EmptyNTHash = "31d6cfe0d16ae931b73c59d7e0c089c0"
