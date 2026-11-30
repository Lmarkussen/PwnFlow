package sccm

import (
	"slices"
	"strings"
	"testing"
)

func TestSCCMHunterHashLogin(t *testing.T) {
	runtime := testRuntime(t, nil)
	runtime.Password, runtime.NTHash = "", "31d6cfe0d16ae931b73c59d7e0c089c0"
	args := SCCMHunter{}.commandArgs(runtime, nil)
	if index := slices.Index(args, "-hashes"); index < 0 || args[index+1] != ":31d6cfe0d16ae931b73c59d7e0c089c0" || slices.Contains(args, "-p") {
		t.Fatalf("args %v", args)
	}
	if strings.Contains(SCCMHunter{}.CommandPreview(runtime), "31d6cfe0d16ae931b73c59d7e0c089c0") {
		t.Fatal("preview shows the hash")
	}
}

func TestSCCMHunterKerberosLogin(t *testing.T) {
	runtime := testRuntime(t, nil)
	runtime.Password, runtime.CCache, runtime.DCHost = "", "/tmp/user.ccache", "dc01.corp.example"
	args := strings.Join(SCCMHunter{}.commandArgs(runtime, nil), " ")
	if !strings.Contains(args, "-k -no-pass") || !strings.Contains(args, "-dc-ip dc01.corp.example") {
		t.Fatalf("args %s", args)
	}
}
