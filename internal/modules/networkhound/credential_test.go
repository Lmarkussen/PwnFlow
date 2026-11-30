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
