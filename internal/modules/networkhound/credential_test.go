package networkhound

import (
	"slices"
	"strings"
	"testing"
)

func TestNetworkHoundHashLogin(t *testing.T) {
	runtime := runtimeWith(t, nil)
	runtime.Password, runtime.NTHash = "", "31d6cfe0d16ae931b73c59d7e0c089c0"
	entry := module(t, "networkhound-topology")
	args := entry.CommandArgs(runtime)
	if index := slices.Index(args, "--hashes"); index < 0 || args[index+1] != "31d6cfe0d16ae931b73c59d7e0c089c0" || slices.Contains(args, "--password") {
		t.Fatalf("args %v", args)
	}
	if strings.Contains(entry.CommandPreview(runtime), "31d6cfe0d16ae931b73c59d7e0c089c0") {
		t.Fatal("preview shows the hash")
	}
}

func TestNetworkHoundKerberosLogin(t *testing.T) {
	runtime := runtimeWith(t, nil)
	runtime.Password, runtime.CCache, runtime.DCHost = "", "/tmp/user.ccache", "dc01.corp.example"
	args := strings.Join(module(t, "networkhound-topology").CommandArgs(runtime), " ")
	if !strings.Contains(args, "--dc dc01.corp.example") || !strings.Contains(args, " -k") || strings.Contains(args, "--password") {
		t.Fatalf("args %s", args)
	}
}
