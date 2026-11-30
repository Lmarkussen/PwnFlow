package relayking

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestRelayKingHashLogin(t *testing.T) {
	runtime := runtimeWith(t, nil)
	runtime.Password, runtime.NTHash = "", "31d6cfe0d16ae931b73c59d7e0c089c0"
	entry := module(t, "relayking-domain-audit")
	args := entry.CommandArgs(runtime)
	if index := slices.Index(args, "--hashes"); index < 0 || args[index+1] != ":31d6cfe0d16ae931b73c59d7e0c089c0" || slices.Contains(args, "-p") {
		t.Fatalf("args %v", args)
	}
	if strings.Contains(entry.CommandPreview(runtime), "31d6cfe0d16ae931b73c59d7e0c089c0") {
		t.Fatal("preview shows the hash")
	}
}

func TestRelayKingKerberosLogin(t *testing.T) {
	runtime := runtimeWith(t, nil)
	runtime.Password, runtime.CCache, runtime.DCHost = "", "/tmp/user.ccache", "dc01.corp.example"
	args := strings.Join(module(t, "relayking-target-assessment").CommandArgs(runtime), " ")
	if !strings.Contains(args, "--dc-ip dc01.corp.example") || !strings.Contains(args, "-k --no-pass") || !strings.HasSuffix(args, "dc01.corp.example") {
		t.Fatalf("args %s", args)
	}
	if err := module(t, "relayking-target-assessment").Check(context.Background(), runtime); err != nil && strings.Contains(err.Error(), "password") {
		t.Fatalf("Kerberos login refused: %v", err)
	}
}
