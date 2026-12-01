package credentials

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreMergesSourcesAndSavesOwnerOnly(t *testing.T) {
	root := t.TempDir()
	store, err := Open(StorePath(root))
	if err != nil {
		t.Fatal(err)
	}
	first := Record{Kind: KindPassword, User: `CORP\alice`, Secret: "Pw1!", Sources: []Source{{Tool: "Snablr", Location: `\\fs\a`}}}
	second := Record{Kind: KindPassword, User: `CORP\alice`, Secret: "Pw1!", Sources: []Source{{Tool: "manual", Location: "list:1"}}}
	if added := store.Add([]Record{first, second}); added != 1 {
		t.Fatalf("added = %d", added)
	}
	if len(store.Records[0].Sources) != 2 {
		t.Fatalf("sources = %+v", store.Records[0].Sources)
	}
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(StorePath(root))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store mode = %v", info.Mode().Perm())
	}
	dir, _ := os.Stat(filepath.Dir(StorePath(root)))
	if dir.Mode().Perm() != 0o700 {
		t.Fatalf("store directory mode = %v", dir.Mode().Perm())
	}
	reopened, err := Open(StorePath(root))
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Key != store.Key || len(reopened.Records) != 1 || reopened.Records[0].ID != store.Records[0].ID {
		t.Fatalf("reopened store differs")
	}
}

func TestPublicRecordsCarryNoSecretAndSharedSecretsShareAGroup(t *testing.T) {
	store, _ := Open(StorePath(t.TempDir()))
	store.Add([]Record{
		{Kind: KindPassword, User: `CORP\alice`, Secret: "Shared#2026"},
		{Kind: KindNTHash, User: `CORP\bob`, Secret: strings.ToUpper(NTHash("Shared#2026"))},
		{Kind: KindPassword, User: `CORP\carol`, Secret: "Different"},
	})
	groups := map[string]string{}
	for _, record := range store.Records {
		public := store.Public(record)
		groups[record.User] = public.SecretGroup
		if strings.Contains(public.ID+public.SecretGroup, record.Secret) {
			t.Fatalf("public record leaks the secret")
		}
	}
	if groups["alice"] != groups["bob"] || groups["alice"] == groups["carol"] {
		t.Fatalf("groups = %v", groups)
	}
}

func TestApplyCrackedAddsPasswordsForStoredHashes(t *testing.T) {
	store, _ := Open(StorePath(t.TempDir()))
	store.Add([]Record{{Kind: KindNTHash, User: `CORP\jdoe`, Secret: strings.Repeat("4", 32), Sources: []Source{{Tool: "secretsdump", Location: "dc.ntds"}}}})
	added := store.ApplyCracked(map[string]string{strings.Repeat("4", 32): "Cracked!"}, Source{Input: "pot", Location: "pot", Imported: time.Now()})
	if added != 1 {
		t.Fatalf("added = %d", added)
	}
	found := false
	for _, record := range store.Records {
		if record.Kind == KindPassword && record.User == "jdoe" && record.Secret == "Cracked!" && len(record.Sources) == 2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("records = %+v", store.Records)
	}
}

func TestNTHashKnownValue(t *testing.T) {
	if got := NTHash("password"); got != "8846f7eaee8fb117ad06bdd830b7586c" {
		t.Fatalf("NTHash = %s", got)
	}
}
