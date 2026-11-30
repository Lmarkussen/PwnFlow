package modules

import (
	"context"
	"testing"
)

type credentialModule struct {
	Module
	kinds []CredentialKind
}

func (m credentialModule) CredentialKinds() []CredentialKind { return m.kinds }

func TestSupportsCredential(t *testing.T) {
	hash := &Runtime{NTHash: "31d6cfe0d16ae931b73c59d7e0c089c0"}
	password := &Runtime{Password: "p"}
	if ok, _ := SupportsCredential(credentialModule{kinds: PasswordOnly}, password); !ok {
		t.Fatal("password refused by a password-only module")
	}
	if ok, reason := SupportsCredential(credentialModule{kinds: PasswordOnly}, hash); ok || reason != "the tool cannot log in with an NT hash" {
		t.Fatalf("hash accepted by a password-only module (%q)", reason)
	}
	if ok, _ := SupportsCredential(credentialModule{kinds: PasswordOrHash}, hash); !ok {
		t.Fatal("hash refused by a module that takes one")
	}
	if hash.CredentialKind() != CredentialNTHash || hash.Secret() != "31d6cfe0d16ae931b73c59d7e0c089c0" || hash.LMNTHash() != ":31d6cfe0d16ae931b73c59d7e0c089c0" {
		t.Fatalf("runtime helpers: %v %q %q", hash.CredentialKind(), hash.Secret(), hash.LMNTHash())
	}
	_ = context.Background()
}
